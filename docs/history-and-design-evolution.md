# Project History & Design Evolution

`bazel-sandbox-windows` is the product of several years of experimentation into a deceptively hard systems problem: **how do you give Bazel on Windows the same hermeticity as `linux-sandbox` without killing NTFS build performance or requiring kernel drivers?**

This document records where the project originated, every major architectural approach that was prototyped (including the ones we abandoned and why), and how real-world builds shaped the current design.

---

## 1. Lineage: GSoC 2018 and BuildXL `DetoursServices`

### 1.1 The 2018 Google Summer of Code Prototype

In **Google Summer of Code 2018**, **Rong Jie Loo** (`rongjiecomputer`) authored the proposal [*"Sandboxing on Windows"*](https://docs.google.com/document/d/1ygpKUM_DwQDH9NX31p1MJlLGaYRzImCFD4F0rdvMqZk/edit) to bring action sandboxing to Bazel on Windows.

Rather than writing an API interception engine from scratch, Rong Jie built a thin C# CLI wrapper (`Public/Src/BazelSandbox/Program.cs` in [rongjiecomputer/BuildXL](https://github.com/rongjiecomputer/BuildXL)) on top of **Microsoft BuildXL's** native `DetoursServices` C++ DLL — the engine Microsoft uses internally to observe and enforce file accesses across Windows builds.

Upstream Bazel merged the host-side Java scaffolding (`WindowsSandboxedStrategy`, `WindowsSandboxedSpawnRunner`, `WindowsSandboxUtil`, and `--experimental_windows_sandbox_path`), expecting users to supply an external `BazelSandbox.exe`. However:

1. Building `BazelSandbox` required cloning and building a custom fork of the entire C#/.NET BuildXL monorepo plus Microsoft's internal Detours fork.
2. Upstream Bazel's `WindowsSandboxedSpawnRunner` remained frozen in its 2018–2019 state: it threw `IOException("Windows sandbox does not support unresolved symlinks yet")` on any runfiles tree, leaked `windows-sandbox.*` temp folders directly into `execRoot`, and only passed basic `-r`/`-w`/`-b` flags.
3. Because actions ran in place inside `execRoot` with `-H` returning `ACCESS_DENIED` (or permissive reads), modern Bazel rulesets (`rules_js`, `rules_ts`, `rules_go`, `rules_java`, `rules_dotnet`) broke immediately when tested.

### 1.2 Re-Grounding on Native C++17 and Stock Upstream Detours

`bazel-sandbox-windows` started by extracting the core value of `DetoursServices` while severing the heavyweight dependencies:

* **Zero .NET / C# runtime:** Replaced `Program.cs`, `SandboxOption.cs`, and BuildXL's managed `FileAccessManifest` serializer with a standalone ~1,000-line C++17 launcher (`src/main.cpp`) and a clean-room binary manifest & FNV-1 path-trie builder (`src/manifest_builder.cpp`).
* **Stock upstream `microsoft/Detours`:** Replaced BuildXL's custom Detours fork with pinned upstream `microsoft/Detours` fetched via Bzlmod, bridged by a minimal compatibility header (`src/detours_compat.h`) and direct `DetourCreateProcessWithDllExW` + `DetourCopyPayloadToProcess` injection.
* **Aggressive post-fork pruning:** Removed macOS `utf8proc` code, internal NT `DeviceMap` virtualization, BuildXL PIP telemetry/report pipes, input timestamp faking (`NormalizeReadTimestamps`), and over 1,050 lines of dead BuildXL-specific helpers (`FileAccessHelpers.cpp`, `Report.cpp`, `SendReport.cpp`, `DetoursHelpers.cpp`).

---

## 2. Approaches Explored (and Why Earlier Ones Failed)

Getting a minimal probe binary to pass `allow`/`deny` unit tests was only step one. Running real multi-thousand-target repositories (`aspect-build/rules_js`, `rules_ts`, `abseil-cpp`, `jgit`, and Bazel's own self-build) exposed fundamental architectural trade-offs. Below are the four major iterations we went through.

### Iteration 1: Per-Action NTFS Symlink / Hardlink Trees (Linux-Style)

* **What we considered:** Mirroring `linux-sandbox` / `darwin-sandbox` (`SymlinkedSandboxedSpawn`) by creating a fresh per-action sandbox directory and populating symlinks or hardlinks for every declared input.
* **Why it failed on Windows:**
  * NTFS file/symlink creation is roughly an order of magnitude heavier than Linux `tmpfs`/`ext4` dentry creation due to transactional metadata logging, defender/filter callbacks, and security-descriptor inheritance. Materializing 50,000–90,000 `node_modules` inputs per action dominates total build time.
  * NTFS file symlinks require `SeCreateSymbolicLinkPrivilege` (off by default on non-admin Windows workstations without Developer Mode), while NTFS hardlinks cannot span volumes and allow in-place mutation of shared input blobs unless read-only ACLs are toggled.

### Iteration 2: Windows Projected File System (`ProjFS` / `PrjFlt`)

* **What we tried (`projfs_spike`):** Windows 10 1809+ includes `ProjectedFSLib.dll` (`PrjFlt.sys`), the kernel virtualization driver originally created for VFS for Git (GVFS). In theory, `ProjFS` sounded ideal: project a constructive virtual `execroot` backed by memory tables where only declared inputs exist, with zero symlink privileges and kernel-enforced read isolation.
* **What happened in benchmarks:**
  * **Zero-hydration directory enumeration worked** for simple layouts, and hybrid directory-symlink experiments avoided hydrating every file.
  * **Per-file open latency was prohibitive:** Every first open of a virtualized file triggered a kernel-to-user `PRJ_GET_PLACEHOLDER_INFO_CB` / hydration round-trip into NTFS placeholder metadata. Against an **88,954-entry `node_modules` tree**, `PrjFlt` measured **~8–11 ms per file open** versus **~0.25 ms native NTFS open** (~34–44× slower!).
  * **Coarse directory symlinks broke hermeticity:** Attempting to bypass `ProjFS` per-file cost by projecting directory junctions for whole input packages re-exposed undeclared sibling files inside those directories — defeating the entire purpose of input sandboxing.
* **Outcome:** `ProjFS` was shelved. Running directly against warm native NTFS caches with in-process user-mode interception (`~0–6%` total wall-clock overhead) beat `ProjFS` by more than an order of magnitude.

### Iteration 3: From Blocking (`ACCESS_DENIED`) to Subtractive Input Filtering (`--filter-inputs`)

* **What we tried first:** Running in place in `execroot` with `-H` (hermetic block): blocking `-W` by default and returning `ERROR_ACCESS_DENIED` on undeclared reads.
* **What broke in real builds:**
  1. **Ancestor `package.json` / config walks:** Node.js ESM/CJS resolvers, Rollup, TypeScript, and Angular's `ng_package` walk up parent directories (`./package.json`, `../package.json`, `../../package.json`) until they receive `ENOENT` (`ERROR_FILE_NOT_FOUND`). Returning `ERROR_ACCESS_DENIED` caused immediate fatal exceptions instead of stopping the search cleanly.
  2. **Directory globbing (`readdir` / `FindFirstFile`):** Compilers and bundlers that scan a directory (`glob("src/**/*.ts")`, Go package directory loaders, test runners) saw undeclared files in `FindFirstFile`/`NtQueryDirectoryFile` listings, then crashed when opening them — or worse, altered behavior based on their presence.
  3. **Execroot junction escape:** Bazel's Windows `execroot\_main\pkg` is an NTFS junction to `D:\repo\pkg`. When tools resolved symlinks (`realpath` / `GetFinalPathNameByHandleW`), the resulting `D:\repo\pkg\undeclared.ts` path lay *outside* `-W` and matched the outside-`execroot` read-only OS baseline — silently leaking undeclared workspace files!
* **How `--filter-inputs` solved all three:**
  * Undeclared reads inside `-W` return `NOT_FOUND` (`STATUS_OBJECT_NAME_NOT_FOUND`), making undeclared files indistinguishable from non-existent files.
  * `NtQueryDirectoryFile[Ex]` compacts directory buffers in place to strip undeclared entries before user code sees them.
  * A dedicated `FileAccessPolicy_DeclaredInput` (`0x2000`) marker bit is stamped *only* on explicit `-r`/`-w`/output-parent/tool grants (never on the host OS baseline), rescuing denied read-only opens inside `-W` that traverse symlinks or junctions if and only if Bazel declared the resolved target as an action input.

### Iteration 4: Write Confinement — From Created-Sets to `--write-overlay` VFS

* **Stage A — Strict `-w` only:** Denied all writes inside `execroot` except exact declared `-w` output paths.
  * *Failure:* Many compilers (`cl.exe`, `Javac`, `Rollup`, `Vite`, `pytest`) create temporary scratch files or cache directories relative to the working directory rather than `%TMP%`.
* **Stage B — Per-process `--execroot-writable` created-set:** Allowed creating *new* files inside `execroot` (tracking created paths in memory so pre-existing inputs could not be overwritten) and unlinking them on exit.
  * *Failure 1 (Cross-process gap):* Bazel's `JavaBuilder` spawned child processes that created temp dirs which the parent later tried to clean up -> fixed by moving the created-set into an inherited shared-memory table.
  * *Failure 2 (Concurrent action collision — the `goyacc` bug):* During a full Bazel self-build (`//src:bazel`), multiple Go `goyacc` actions ran in parallel in `execroot` and each wrote an undeclared scratch file named `y.output` at the working-directory root. Because they shared the physical `execroot`, parallel actions clobbered and deleted each other's `y.output` mid-run!
* **Stage C — Per-Action Disk-Backed Write Overlay (`--write-overlay`):** Informed by a clean-room study of user-space VFS designs (such as Mod Organizer 2's `usvfs`), we built `src/overlay_engine.cpp` and eliminated the shared-memory created-set altogether:
  * Every action gets its own private backing directory on disk (`g_bazelWriteOverlayRoot`, carried in the FAM payload). Physical file existence in the backing directory serves as the single cross-process source of truth (no IPC or tombstone table required; real declared `-r` inputs remain immutable).
  * Undeclared creates, copy-on-write edits, renames, and overlay deletions inside `-W` stay completely isolated inside the backing directory, spliced seamlessly into directory listings and working-directory queries, while declared `-w` outputs still write directly in place with zero copy overhead.
  * `--filter-inputs` and `--write-overlay` became **default-on** in `BazelSandbox.exe`, allowing a completely standard, backend-agnostic Bazel `windows-sandbox` command line to achieve full RBE-grade read and write isolation.

---

## 3. Hardening, Edge-Case Parity, and Usability Polish

Once the core `--filter-inputs` + `--write-overlay` architecture passed differential smoke testing across 7 open-source ecosystems, three final engineering phases hardened the implementation:

1. **Closing Native NT & Compound Win32 Bypass Vectors (Phase 1):**
   * Added handle-relative `OBJECT_ATTRIBUTES::RootDirectory` resolution across `NtCreateFile`, `NtOpenFile`, and `ZwSetInformationFile`.
   * Enforced pre-operation source + destination policy checks on `CopyFileExW`, `ReplaceFileW`, `MoveFileWithProgressW`, and `CreateHardLinkW` so targets are never partially created or truncated before denial.
   * Blocked raw `\Device\Afd` socket creation under `-n` so code bypassing `ws2_32.dll` cannot open kernel sockets.
   * Fixed Bazel Windows runfiles parity for `rules_js` (`js_binary` / `vitest`) by granting `Artifact.getPath()`, `<bin>.runfiles_manifest`, `<tree>.symlink_tree_manifest`, and `<root>/MANIFEST` in `WindowsSandboxedSpawnRunner`.
   * Added exact `CommandLineToArgvW` length calculation and `@sandbox_args.txt` response-file spilling in Bazel so large C++/JS actions exceeding Win32's 32,767-character `CreateProcessW` limit never fail.
2. **Human-Readable Denial Summaries (Phase 2):**
   * Simplified `SendReport.cpp` to atomic UTF-16LE `ALLOW|DENY` lines and wired `-D` (`bazel build --sandbox_debug`) to automatically collect, filter, and append a concise deduplicated `denied accesses` summary to `debug.out` across the entire child process tree.
3. **Warning-Clean Build & Multi-Version Bazel Patches (Phase 3–4):**
   * Enabled `/W4 /WX` across all first-party C++ targets, pruned unused build dependencies, added GitHub Actions Windows CI, and maintained verified integration patches for both **Bazel 9 LTS** and **Bazel 10 (`master`)**.
