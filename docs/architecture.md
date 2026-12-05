# System Architecture & Internals

This document describes the architecture, runtime invariants, data structures, and execution lifecycle of `bazel-sandbox-windows` from a systems-architecture perspective.

---

## 1. Architectural Problem & Core Design Thesis

On Linux and macOS, Bazel isolates build actions *constructively*: `linux-sandbox` creates a user/mount/network namespace (or per-action directory) and populates a symlink farm containing **only** the action's declared inputs and writable output directories. Undeclared files do not exist in the action's filesystem view, and temporary writes land in a throwaway scratch tree that is deleted after declared outputs are moved out.

On Windows, constructive per-action filesystem materialization fails on two fronts:

1. **NTFS metadata latency:** Creating and deleting tens of thousands of symlinks or hardlinks per build action (e.g. a TypeScript / Node.js action with 80,000+ `node_modules` entries) saturates NTFS journal and metadata locks, turning millisecond actions into multi-second bottlenecks — and NTFS symlinks require `SeCreateSymbolicLinkPrivilege` / Developer Mode.
2. **Kernel filter driver friction:** Kernel filesystem minifilters (`FltMgr`) or Windows Projected File System (`ProjFS` / `PrjFlt`) require Administrator privileges, driver signing, or steep per-open kernel-to-user upcall latency (~8–11 ms/open measured under `ProjFS`; see [`history-and-design-evolution.md`](history-and-design-evolution.md)).

### The Subtractive In-Place Architecture

`bazel-sandbox-windows` inverts the Linux model. Instead of constructing a new filesystem tree per action, actions execute **in place inside Bazel's `execroot`**, and an injected user-mode hook library (`DetoursServices.dll`) enforces hermeticity *subtractively* at the Win32 / NT / Winsock API boundary:

| Isolation Dimension | Linux (`linux-sandbox`) | Windows (`bazel-sandbox-windows`) |
|---------------------|-------------------------|-----------------------------------|
| **Host OS & toolchains** | Read-only bind mounts (`/usr`, `/lib`, ...) | Read-only baseline outside `-W` (`execroot`) |
| **Undeclared inputs in `execroot`** | Absent from per-action symlink farm (`ENOENT`) | Masked as `NOT_FOUND` + stripped from directory listings (`--filter-inputs`) |
| **Declared inputs (`-r`)** | Symlinked into sandbox tree | Marked `Read + DeclaredInput` in path trie (including resolved junction targets) |
| **Declared outputs (`-w`)** | Written to sandbox, moved into `execroot` | Parent dirs pre-created; written directly in place |
| **Undeclared scratch writes in `execroot`** | Land in throwaway sandbox dir, deleted on exit | Redirected via CoW `--write-overlay` into private backing dir, deleted on exit |
| **Process tree & orphan cleanup** | PID namespace | Detours child-spawn propagation + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` |
| **Network isolation (`-N` / `-n`)** | Network namespace (`lo` only or empty) | Winsock2 destination/DNS detours (`-N`/`-n`) + `\Device\Afd` block under `-n` |

---

## 2. Component Decomposition

The repository compiles into two co-located x64 native binaries (`BazelSandbox.exe` and `DetoursServices.dll`) built from five logical modules:

```
┌───────────────────────────┐       ┌────────────────────────────────────────┐
│     BazelSandbox.exe      │       │          DetoursServices.dll           │
│                           │       │                                        │
│  ┌─────────────────────┐  │       │  ┌──────────────────────────────────┐  │
│  │ main + launcher_core│  │       │  │ src/enforcement/                 │  │
│  │  CLI, Job Object,   │  │       │  │  • DetoursServices.cpp (attach)  │  │
│  │  output parent dirs,│  │       │  │  • Hooks*.cpp (Win32 / NT hooks) │  │
│  │  stats & -D summary │  │       │  │  • PolicySearch / CanonicalPath  │  │
│  └──────────┬──────────┘  │       │  │  • DetouredProcessInjector       │  │
│             │             │       │  └────────┬───────────────┬─────────┘  │
│             ▼             │       │           │               │            │
│  ┌─────────────────────┐  │       │           ▼               ▼            │
│  │ manifest_builder.cpp│  │       │  ┌─────────────────┐ ┌──────────────┐  │
│  │  Binary FAM blob &  │──┼───────┼─►│overlay_engine + │ │network_      │  │
│  │  FNV-1 path trie    │  │payload│  │overlay_enum     │ │detours.cpp   │  │
│  └─────────────────────┘  │       │  │(CoW/filter,src/)│ │(Winsock/AFD) │  │
└───────────────────────────┘       │  └─────────────────┘ └──────────────┘  │
                                    └────────────────────────────────────────┘
```

1. **Launcher (`src/main.cpp` + `//:launcher_core` + `src/child_launcher.{h,cpp}`):** Pure Win32/C++17 executable (links zero BuildXL code). Modularized into Detours-free testable units (`cli_options`, `launcher_paths`, `tool_resolver`, `overlay_store`, `launcher_manifest`, `stats_writer`, `denial_summary`) plus `child_launcher` (`DetourCreateProcessWithDllExW`, `DetourCopyPayloadToProcess`, kill-on-close Job Object, and `-T`/`-t` timeouts).
2. **Manifest Compiler (`src/manifest_builder.{h,cpp}`):** Clean-room native serializer for the binary `FileAccessManifest` (FAM) blob consumed by `DetoursServices.dll`. Compiles hierarchical `-r`/`-w`/`-b` scopes into an open-addressing hash-indexed path trie using invariant UTF-16 uppercase folding and FNV-1 hashing, preceded by 4-byte-aligned header blocks for flags, report path, DLL paths, and overlay backing/source roots.
3. **Interception & Policy Core (`src/enforcement/`):** Hard-forked C++ engine originating from `microsoft/BuildXL` (MIT), built directly against stock upstream `microsoft/Detours`. Centralizes `DetourAttach` registration in `DetoursServices.cpp` and splits the intercepted API surface across focused `Hooks*.cpp` modules alongside canonical path normalization, O(depth) trie lookups (`FindFileAccessPolicyInTree`), NT root-alias translation, and `CreateProcessW/A` child-process re-injection.
4. **Write Overlay & Enumeration Engine (`src/overlay_engine.{h,cpp}`, `src/overlay_enumeration.{h,cpp}`, `src/overlay_paths.{h,cpp}`, `src/dir_enum_records.{h,cpp}`):** Project-owned virtual filesystem and directory-filtering layer implementing `--write-overlay` (backing-store-as-truth redirection, copy-up, handle overlay tracking, working-directory reverse mapping) and `--filter-inputs` (`NtQueryDirectoryFile[Ex]`, `GetFileInformationByHandleEx`, and `FindFirstFile`/`FindNextFile` buffer filtering and overlay entry splicing), with pure path-mapping and `FILE_*_DIR_INFORMATION` record codecs isolated into standalone unit-tested libraries.
5. **Network Sandbox (`src/network_detours.{h,cpp}`):** Separate translation unit (so `<winsock2.h>` precedes `<windows.h>`) detouring 15 `ws2_32.dll` entry points for `-N` (loopback destinations/DNS only) and `-n` (total network block), paired with raw `\Device\Afd` kernel socket blocking in `NtCreateFile`/`ZwCreateFile` under `-n`.

---

## 3. End-to-End Lifecycle of a Sandboxed Action

```
Bazel (Java)             BazelSandbox.exe                 Child Tree (DetoursServices.dll)
────────────             ────────────────                 ────────────────────────────────
1. Materialize runfiles
   Create <id>/work
   Spill @sandbox_args
         │
         ├──CreateProcessW──► 2. Parse CLI + @args
                                 Validate x64 target PE
                                 Pre-create -w parent dirs
                                 Allocate overlay dir & FAM trie
                                 Create Job Object
                                       │
                                       ├─DetourCreateProcessWithDllExW (CREATE_SUSPENDED)─►
                                       ├─DetourCopyPayloadToProcess (FAM + overlay root)──►
                                       ├─AssignProcessToJobObject
                                       └─ResumeThread ────────────────────────────────────►
                                                                  3. DllMain(DLL_PROCESS_ATTACH)
                                                                     Parse FAM payload & overlay root
                                                                     Discover \Device\HarddiskVolumeN
                                                                     Install Win32/NT/Winsock detours
                                                                               │
                                                                  4. Action executes:
                                                                     • Reads checked against FAM trie
                                                                     • Undeclared -W reads -> NOT_FOUND
                                                                     • Scratch -W writes -> overlay dir
                                                                     • Sub-spawns re-injected via hooks
                                                                               │
                              5. WaitForSingleObject(child) ◄───────── Process exits
                                 Wait/terminate Job tree (-T/-t)
                                 Query Job CPU/RAM/IO -> -S proto
                                 Deduplicate denial report -> -D log
                                 Delete temp overlay & denial log
         ◄──exit code─────────── Return child exit code
6. Read stats.out / debug.out
   Async-delete <id>/ scratch
```

---

## 4. Deep Dive: Policy Compilation & Path Trie Lookup

### 4.1 Binary `FileAccessManifest` (FAM) Wire Layout

The launcher communicates the immutable sandbox policy to the root child (and transitively to every grandchild) via a Detours in-memory payload GUID. Every variable-length string block is padded to a 4-byte boundary so `ManifestRecord` child offsets preserve their low bucket-chain flag bits:

```
┌───────────────────────────────────────────────────────────────────┐
│ Payload Wrapper Header: [u32 totalSize][u32 handleCount = 0]      │
├───────────────────────────────────────────────────────────────────┤
│ 1. u32 flags      (BlockAccesses, FailUnexpectedFileAccesses,     │
│                    ReportFileAccesses, ReportUnexpected, ...)     │
│ 2. u32 extraFlags (DeniedReadsAsNotFound, FilterDirectoryEnum,    │
│                    WriteOverlay, StageOutputs, Network*)          │
│ 3. ReportPath block   : [u32 paddedBytes][NUL-term UTF-16 + pad]  │
│ 4. DllBlock           : [u32 size][u32 count=2][off0][off1]       │
│                         [padded ANSI x86=""][padded ANSI x64=dll] │
│ 5. OverlayRoot block  : [u32 paddedBytes][g_bazelWriteOverlayRoot]│
│ 6. OverlaySource block: [u32 paddedBytes][g_bazelOverlaySourceRoot│
│                          (workingDir)]                            │
│ 7. MappedConfigs block: [u32 paddedBytes][u32 count][NUL-term     │
│                          UTF-16 cfg[0..count-1] + pad]            │
│ 8. ManifestTree root  : recursive ManifestRecord trie             │
│    ([u32 Hash][u32 ConePolicy][u32 NodePolicy][u32 BucketCount]   │
│     [u32 Buckets[BucketCount]][NUL-term UTF-16 PartialPath])      │
└───────────────────────────────────────────────────────────────────┘
```

### 4.2 Hierarchical Cone Policy & Precedence

Every node in the manifest path trie stores two 32-bit `FileAccessPolicy` masks (`ConePolicy` and `NodePolicy`):

* **`ConePolicy`** applies to the path itself **and all descendants** that do not have a more specific child record.
* **`NodePolicy`** applies **only** to that exact path (used for output parent directories so `stat("bazel-out/x64_windows-fastbuild/bin/pkg")` and `mkdir -p` succeed while sibling files inside `pkg/` remain hidden and read-denied).

Baseline scopes established by `BazelSandbox.exe`:

1. **Global root (`""`):** Read-only (`AllowRead | AllowReadIfNonExistent`, writes denied). Allows Windows system DLLs and external toolchains (`C:\Windows`, `C:\Program Files\Microsoft Visual Studio`, etc.) to load without enumerating host installation files.
2. **Working directory (`-W`, Bazel's `execroot`):** Under default hermetic mode (`-H`), read bits are stripped (`Policy_Deny` for reads, while opening existing directories themselves remains permitted by the directory-probe rule in `PolicyResult::CheckReadAccess`). When `--write-overlay` is enabled, `AllowWrite | AllowCreateDirectory | OverrideAllowWriteForExistingFiles` is OR'd onto the cone so overlay-routed scratch creates/writes pass policy while pre-existing undeclared files stay protected.
3. **Output parent directories:** Derived automatically for every `-w` path strictly beneath `-W`; pre-created on disk before spawn and granted `NodePolicy = AllowRead | AllowReadIfNonExistent | AllowWrite | AllowCreateDirectory | DeclaredInput` while leaving their descendant cone unchanged.
4. **Explicit `-r` / `-w` / `-b` scopes:** `-r` replaces the subtree policy (`Policy_MaskAll`) with `AllowRead | AllowReadIfNonExistent | DeclaredInput` (strictly read-only, clearing overlay write bits), `-w` grants `AllowAll | DeclaredInput`, and `-b` is applied last on both cone and exact node (`Policy_ExplicitBlock`) so `-b` wins unconditionally regardless of CLI flag order.

### 4.3 Case-Folding & NT Device Root Aliasing

Windows paths are case-insensitive over UTF-16 code units and traverse multiple namespace prefixes (`C:\foo`, `\\?\C:\foo`, `\??\C:\foo`, `\Device\HarddiskVolume3\foo`). Consistency between compile time and runtime relies on two invariants:

* **Invariant UTF-16 case folding:** Both `manifest_builder.cpp` (`LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, ...)` / `CharUpperBuffW`) and `DetoursServices.dll` (`CharUpperW`) fold BMP code points identically without locale-dependent hazards (such as Turkish dotted/dotless `I`) and compute an identical 32-bit FNV-1 hash per path atom.
* **NT root-alias registration:** During DLL attach, `DetoursServices.dll` resolves drive-letter DOS devices (`QueryDosDeviceW` / `GetFinalPathNameByHandleW`) and registers `\Device\HarddiskVolumeN\` -> `X:\` aliases so native `NtCreateFile` / `NtOpenFile` / `NtSetInformationFile` calls using kernel device paths or `OBJECT_ATTRIBUTES::RootDirectory` handles resolve against the exact same drive-letter policy trie as Win32 calls.

---

## 5. Deep Dive: Subtractive Input Filtering (`--filter-inputs`)

Running in place inside `execroot` exposes two subtle problems if undeclared reads simply fail with `ERROR_ACCESS_DENIED`:

1. **Upward directory & probe walks crash on `EACCES`:** Toolchains like Node.js module resolution, Rollup, Angular `ng_package`, Python `importlib`, and MSVC header search probe candidate paths expecting `ENOENT` (`ERROR_FILE_NOT_FOUND`) when a file is absent, but abort immediately on `EACCES` (`ERROR_ACCESS_DENIED`).
2. **Bazel's `execroot` symlink/junction forest:** On Windows, Bazel populates `execroot\_main\<top-level-dir>` as directory junctions pointing back to the user's real source workspace (`D:\repo\<top-level-dir>`). Because `D:\repo` lies *outside* `-W` (`execroot`), it falls under the global read-only baseline! If an action follows a junction or resolves its final path into `D:\repo\...`, a naive check on the target path would allow reading undeclared source files; conversely, blocking the junction outright breaks declared inputs reached through it.

`--filter-inputs` solves both problems cleanly:

### 5.1 `NOT_FOUND` Masking

When a read/attribute/open probe is denied under `--filter-inputs`, the hook synthesizes `ERROR_FILE_NOT_FOUND` / `STATUS_OBJECT_NAME_NOT_FOUND` (or `STATUS_OBJECT_PATH_NOT_FOUND` when an intermediate directory is hidden) instead of `ACCESS_DENIED`. Explicit `-b` (`Policy_ExplicitBlock`) paths are still masked as `NOT_FOUND` to the caller, while `Policy_ExplicitBlock` prevents junction target rescue and ensures `-D` always records the denial even if the target path is absent on disk.

### 5.2 The `DeclaredInput` (`0x2000`) Junction Rescue Marker

To separate *"explicitly granted by Bazel"* from *"readable only because of the outside-`-W` host OS baseline"*, `manifest_builder.cpp` stamps `FileAccessPolicy_DeclaredInput` (`0x2000`) **only** onto explicit `-r`, `-w`, output-parent, and tool scopes — never onto the global root baseline.

When a **read-only open or probe on a denied literal path** inside `-W` traverses a symlink or junction (`TryCheckReadViaReparseTarget`), `DetoursServices.dll` opens/resolves the final target path and rescues the denied access **only** if the target carries `DeclaredInput` (and the literal path is not marked `Policy_ExplicitBlock`):
* Declared input (`pkg/declared.ts` -> `D:\repo\pkg\declared.ts`, granted via `-r` from `Artifact.getPath()`): literal path is denied under `-W`, resolved target has `DeclaredInput` -> **RESCUED / ALLOWED**.
* Undeclared sibling (`pkg/secret.ts` -> `D:\repo\pkg\secret.ts`, covered only by `D:\` baseline): resolved target lacks `DeclaredInput` -> **DENIED / MASKED (`NOT_FOUND`)**.
* Note: Paths whose literal location is *already* allowed (or opened directly via `D:\repo\...` outside `-W`) are governed by their literal scope rather than universal target revalidation; see Section 9.

### 5.3 In-Place Directory Enumeration Compaction

`HooksDirectoryEnum.cpp` + `src/overlay_enumeration.cpp` + `src/dir_enum_records.cpp` intercept `NtQueryDirectoryFile`, `NtQueryDirectoryFileEx`, `GetFileInformationByHandleEx`, and `FindFirstFile`/`FindNextFile` across all 8 Windows directory `FILE_INFORMATION_CLASS` layouts (`FileDirectoryInformation`, `FileFullDirectoryInformation`, `FileBothDirectoryInformation`, `FileNamesInformation`, `FileIdBothDirectoryInformation`, `FileIdFullDirectoryInformation`, `FileIdExtdDirectoryInformation`, and `FileIdExtdBothDirectoryInformation`; unrecognized classes pass through unchanged).

After the kernel fills the caller's buffer:
1. Entries inside filtered directories whose child path does not pass `IsEnumChildVisible` (`AllowRead()`, presence of manifest child records beneath that directory, or a live overlay backing shadow) are unlinked from the `NextEntryOffset` chain and compacted in place from byte offset 0.
2. If stripping hidden entries empties a non-final kernel batch, the hook loops and fetches subsequent kernel batches transparently until at least one visible entry is returned or `STATUS_NO_MORE_FILES` is reached — preventing callers from misinterpreting an empty buffer as end-of-directory.
3. Asynchronous overlapped directory queries that return `STATUS_PENDING` (`0x00000103`) return immediately without touching the caller's unpopulated buffer (on NTFS/ReFS, standard Win32/CRT/JVM/.NET directory enumerations use synchronous directory handles and complete synchronously).

---

## 6. Deep Dive: Disk-Backed Write Overlay VFS (`--write-overlay`)

Many real-world compilers and bundlers write undeclared scratch artifacts inside the working tree during execution:
* `goyacc` writes `y.output` into the current working directory (`execroot`) — two concurrent `goyacc` actions running in place collide and corrupt each other if allowed to write directly to `execroot`.
* Vite, Vitest, Rollup, and Angular create `.vite-temp` or cache directories adjacent to `node_modules` or `package.json`.
* `JavaBuilder` spawns helper subprocesses that create and unlink scratch directories.

`src/overlay_engine.{h,cpp}` provides a lightweight, per-action copy-on-write (CoW) virtual filesystem rooted at `g_bazelWriteOverlayRoot` (`<sandbox_dir>\bzlsbx-<pid>-<tick>\overlay`, placed automatically inside Bazel's `<sandboxBase>\windows-sandbox\<id>\` directory when `-S` points there). Because the backing store lives on disk and its root path is carried immutably in the FAM payload, state is shared across all child/grandchild processes with **zero IPC or shared-memory synchronization**: physical file existence in the backing directory is the single source of truth.

### 6.1 Routing Rules ("Backing-Store-as-Truth")

For any path $P$ inside `-W`:

1. **Declared writable scope (`-w`, e.g. declared Bazel outputs and `%TMP%`):** Bypasses the overlay and mutates $P$ directly in place so Bazel sees final outputs with zero post-action copy cost.
2. **Declared read-only scope (`-r`) or explicitly blocked scope (`-b`):** Explicit `-r` scopes clear the overlay write bits (`Policy_MaskAll`), so writes/deletes/renames on declared `-r` inputs fail with `ACCESS_DENIED` (matching `linux-sandbox` read-only input semantics); `-b` fails all accesses.
3. **Undeclared path inside `-W` (governed by the overlay-enabled `-W` cone):**
   * **Create / Write / Overwrite:** Redirected to `<overlay_root>\<relpath_under_W(P)>` (stripping `g_bazelOverlaySourceRoot`, or falling back to `<drive>\<rel>` outside the source root). If $P$ already exists on disk, is visible (e.g. under `--permissive` / `--no-filter-inputs`), and is opened for non-truncating modification (`OPEN_EXISTING` / `OPEN_ALWAYS` with write access), its bytes are **copied up** (`StageOverlayCopyFromReal`) into the backing store before opening so the real `execroot` file is never mutated.
   * **Subsequent Reads / Stats (`HasOverlayBackingShadow`):** Check the backing directory first:
     * If present in `<overlay_root>` -> served from the overlay copy.
     * Otherwise -> falls through to the normal FAM policy check on `execroot` (meaning if an action creates an overlay file over a hidden undeclared input and later deletes that overlay copy, the backing file disappears and the underlying undeclared input remains masked as `NOT_FOUND`!).
   * **Delete / Rename (`ResolveOverlayDelete` / `ResolveOverlayRenameDest`):**
     * Deleting or renaming an **overlay-backed** entry mutates the backing store directly — **unless** a visible real lower file exists at $P$ (e.g. under `--permissive`), in which case deletion/rename-away is denied (`ACCESS_DENIED`) because no whiteout table exists and removing the shadow would re-expose the unmodified lower file.
     * Deleting or renaming a **real visible input** (with no overlay shadow) is denied (`ACCESS_DENIED`).
     * Deleting or renaming a **hidden undeclared file** (with no overlay copy) returns `NOT_FOUND` without touching `execroot`.
   * **Directory Enumeration Splice (`InsertOverlayEntries`):** Per-handle enumeration state (`HandleOverlay`) snapshots backing-store children matching the caller's wildcard filter and appends them after visible real entries across `NtQueryDirectoryFile[Ex]` and `FindFirstFile`/`FindNextFile` (deduplicating case-insensitively when an overlay copy shadows a real file).
   * **Working-Directory Virtualization (`ResolveOverlayWorkingDirectory` / `ReverseOverlayFinalPath`):** If a child `cd`s into or spawns from an overlay-only directory (physically under `<overlay_root>\sub`), `CreateProcess*` points the child's OS working directory at the concrete de-prefixed backing directory (avoiding `ERROR_DIRECTORY` and `\\?\` `cmd.exe`/JVM quirks), while `GetCurrentDirectoryW/A`, `GetFinalPathNameByHandleW/A`, and relative-path hooks reverse-map the backing prefix back to the logical `execroot` path.

### 6.2 Per-Action Path Mapping & Staged Outputs (`--map-config` + `--stage-outputs`)

When Bazel runs with `--experimental_output_paths=strip` and `--experimental_windows_sandbox_path_mapping`, action command lines reference configuration-stripped `bazel-out/cfg/...` paths while physical inputs reside across one or more real `bazel-out/<cfg_i>/...` trees (target, host/exec, and split transition configurations):

1. **Multi-Layer Virtual `bazel-out\cfg\...` Resolution (`src/vfs_config_map.{h,cpp}`):**
   * **Layer 0 (Mutable Upper):** `<overlay_root>\bazel-out\cfg\<subpath>` holds newly created files, staged `--stage-outputs` artifacts, and CoW copies.
   * **Layers 1..N (Read-Only Lower):** `<execroot>\bazel-out\<cfg_i>\<subpath>` are searched in priority order (`FindFirstExistingMappedPath`). Directly declared (`DeclaredInput`) files take precedence over undeclared symlink/junction rescue candidates so multi-config merges remain deterministic.
2. **Staged Declared Outputs (`--stage-outputs` + `--keep-overlay`):** Instead of writing `-w` outputs into a literal `execroot\bazel-out\cfg\...` directory (which would collide across concurrent configurations), `--stage-outputs` routes `-w` writes inside `-W` into `<overlay_root>\...`. After `BazelSandbox.exe` exits, `WindowsSandboxedSpawn` moves declared files and `TreeArtifact` directories from `<sandboxPath>\overlay\bazel-out\cfg\...` to their concrete `execroot\bazel-out\<cfg>\...` destinations via `SandboxHelpers.moveOutputs`.
3. **Kernel PE Loader Staging (`StageMappedToolForLaunch`):** Because the kernel PE loader (`NtCreateUserProcess` / `LdrpLoadDll`) resolves static `.dll` imports before user-mode Detours hooks run in a new child, launching a virtual `bazel-out\cfg\...` PE image scans its merged directory across Layer 0 and `cfg_1..cfg_N`: if visible sibling `.dll` files exist, it hardlinks (with copy fallback) the `.exe` and visible `.dll`s into `<sandboxPath>\exe_stage\s<seq>\`; standalone `.exe` tools with zero sibling `.dll`s launch directly from disk with zero staging overhead.
4. **Reverse Path Canonicalization:** `GetModuleFileNameW/A`, `GetFinalPathNameByHandleW/A`, `GetCurrentDirectoryW/A`, and `DeviceIoControl(FSCTL_GET_REPARSE_POINT)` rewrite `exe_stage`, `<overlay_root>`, and concrete `bazel-out\<cfg_i>\...` paths back to `bazel-out\cfg\...` so self-relative runfiles discovery and Node.js `realpathSync.native` / `readlink` preserve virtual `cfg` semantics without shadowing NTFS junctions.

---

## 7. Cross-Process State & Diagnostics

Build actions frequently spawn deep process trees (`cmd.exe` -> `bash.exe` -> `python.exe` -> `cl.exe` -> `link.exe`). Three mechanisms keep the entire tree coherent:

1. **Hooked `CreateProcess*` Injection:** `DetouredProcessInjector` intercepts `CreateProcessW`, `CreateProcessA`, `CreateProcessAsUserW`, and `CreateProcessAsUserA`, checks target bitness (failing closed on 32-bit children rather than letting them escape unsandboxed), stages cross-config `.dll` imports when needed, injects `DetoursServices.dll` suspended, and copies the immutable FAM payload (including `g_bazelWriteOverlayRoot`, mapped configs, and the report file path) into the child before resuming.
2. **Cross-Process File/Network Access & Denial Reporting (`--trace` and `-D`):**
   * `SendReport.cpp` opens the report path configured in the FAM with `FILE_APPEND_DATA` so every process in the tree atomically appends UTF-16LE `[pid=...] ALLOW|DENY ...` lines without a background IPC server.
   * Under `-D <debug.out>` (Bazel's `--sandbox_debug`), `BazelSandbox.exe` enables `ReportUnexpectedAccess` into a temporary report file (or reuses `--trace` when both are specified), filters out benign `NOT_FOUND` probes on non-existent search paths inside `-W` (preserving explicit `-b` blocks), and appends a deduplicated `denied accesses` summary to `debug.out` after the tree exits.
3. **Kill-on-Close Job Object & Graceful `CTRL_BREAK_EVENT` (`-T` / `-t` / `-S`):** All processes belong to a single Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. When both `-T` and `-t` are configured, the root child is spawned in its own console process group (`CREATE_NEW_PROCESS_GROUP`; omitted otherwise so interactive `Ctrl+C` behaves normally), and when `-T` expires the launcher sends best-effort `CTRL_BREAK_EVENT` (`GenerateConsoleCtrlEvent`) to console-attached processes in that group and waits up to `-t` seconds for the entire Job Object (`ActiveProcesses == 0`) to drain before calling `TerminateJobObject` and exiting with code `1`.

---

## 8. Critical Build & Runtime Invariants

 Maintainers modifying `src/` or `src/enforcement/` must preserve five non-negotiable invariants:

1. **Static CRT Linkage (`/MT`, No `_DLL`):**
   * `DetoursServices.dll` is injected into arbitrary binaries (which may load incompatible `vcruntime` / `msvcp` DLL versions or run before CRT initialization stabilizes). Linking `/MT` (`--features=static_link_msvcrt` in `.bazelrc`, enforced by `#ifdef _DLL` `#error` in `DetoursServices.cpp`) embeds a self-contained static CRT in the DLL.
2. **TLS Recursion Guard (`TlsContext`):** Inside any detoured hook, internal helper calls (`GetFileAttributesW`, `CreateFileW`, overlay copy-up, report file writes) must run under recursion suppression or call saved `Real_*` trampolines directly so hooks never re-enter themselves infinitely.
3. **Zero Heap Allocation Inside `g_handleOverlayLock` & First-Writer-Wins Copy-Up:** `HandleOverlayMap` uses C++17 `std::map::node_type` (`extract`/`insert`) so all heap allocations and `HandleOverlay` destructions occur *outside* `g_handleOverlayLock` (avoiding `HeapLock -> NtClose -> g_handleOverlayLock` lock-order inversion), per-handle `SRWLOCK EnumLock` serializes shared-handle `NtQueryDirectoryFile` state, and CoW staging publishes via first-writer-wins `MoveFileExW(..., /*dwFlags=*/0)` while propagating genuine copy-up read errors instead of truncating upper files.
4. **Pre-Operation Checks on Compound Win32 Routines:** High-level Win32 APIs (`CopyFileExW`, `MoveFileWithProgressW`, `ReplaceFileW`, `CreateHardLinkW`) perform multiple internal NT calls and can create partial destination files or truncate targets before failing. Hooks must validate *both* source read policy and destination write policy **before** invoking any underlying trampoline.
5. **Warning-Clean Core Targets (`/W4 /WX`):** All root and enforcement targets (`//:manifest_builder`, `//:network_detours`, `//:BazelSandbox`, `//tests:*`, `//tests/e2e:e2e_harness`) build with `/W4 /WX`.

---

## 9. Security Boundary and Known Limitations

* **Cooperative hermeticity vs. hostile containment:** User-mode API detouring assumes build tools use standard Windows DLLs (`ntdll.dll`, `kernelbase.dll`, `ws2_32.dll`). Untrusted malware can issue direct `syscall` instructions or overwrite in-memory inline hooks.
* **x64-only child processes:** Only 64-bit `DetoursServices.dll` is built; 32-bit (WoW64) child spawns fail closed (`exit 3` at launch or `ERROR_ACCESS_DENIED` on sub-spawn). Supporting 32-bit tools would require adding an x86 toolchain transition for `DetoursServices32.dll` and populating the manifest's 32-bit DLL path slot.
* **Child `longPathAware` requirement for raw `> 260` char paths:** Windows' own Win32 path layer truncates/rejects unprefixed `> MAX_PATH` paths before user-mode hooks see the full string unless the child binary's PE manifest declares `longPathAware` (and OS `LongPathsEnabled=1`) or passes `\\?\` paths.
* **Custom tilde-free / UNC short aliases, outside-`-W` direct workspace paths, & intra-scope junctions:** Standard `~`-bearing NTFS 8.3 short filenames (`RUNNER~1`, `LONGFI~1.TXT`) on drive-rooted paths are expanded to long names on both launcher scopes and detoured paths (leaving UNC shares, per-directory `setCaseSensitiveInfo` folders, and custom tilde-free aliases created via privileged `SetFileShortNameW` unexpanded), direct accesses via absolute paths outside `-W` receive the host read-only baseline unless explicitly blocked with `-b`, and junctions placed *inside* an already-allowed scope are governed by their literal path rather than target `DeclaredInput` rescue.
