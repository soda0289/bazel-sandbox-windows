# bazel-sandbox-windows

A zero-admin, user-mode Windows process sandbox for [Bazel](https://bazel.build/) (`windows-sandbox`), built in native C++17 on stock upstream [Microsoft Detours](https://github.com/microsoft/Detours).

`bazel-sandbox-windows` brings Linux/macOS/RBE-grade action hermeticity to Windows builds **without** per-action NTFS symlink farms, kernel drivers, or administrator privileges:

* **Hermetic read isolation (`--filter-inputs`, default on):** Undeclared files in the Bazel `execroot` return `ERROR_FILE_NOT_FOUND` / `STATUS_OBJECT_NAME_NOT_FOUND` and are stripped from directory listings, matching `linux-sandbox` and remote execution.
* **Copy-on-write scratch isolation (`--write-overlay`, default on):** Undeclared scratch writes inside the working directory are transparently redirected to a private per-action overlay directory and discarded on exit — concurrent actions never collide or pollute `execroot`.
* **Bazel path mapping (`--map-config` / `--experimental_windows_sandbox_path_mapping`):** Virtualizes `bazel-out/cfg/...` across target and exec configurations without per-action symlink farms, staging path-mapped outputs in the per-action overlay for cross-configuration action cache hits (`--experimental_output_paths=strip`).
* **Network isolation (`-N` / `-n`):** Enforces Bazel's `block-network` / `--sandbox_default_allow_network=false` policies across Winsock2 (`ws2_32.dll` destination/DNS filtering under `-N`, plus raw `\Device\Afd` socket creation blocking under `-n`).
* **Process-tree & Job containment:** Automatically propagates Detours hooks and shared overlay state across `CreateProcessW`/`CreateProcessA`/`CreateProcessAsUserW`/`CreateProcessAsUserA` child trees, sends `CTRL_BREAK_EVENT` for graceful `-T`/`-t` shutdown before Job Object force-kill, collects tree-wide CPU/RAM/I/O protobuf metrics (`-S`), and terminates lingering descendants via a kill-on-close Job Object.
* **Actionable diagnostics (`-D` / `--trace`):** Emits a deduplicated, human-readable denial summary under Bazel's `--sandbox_debug` so missing `deps` / `data` declarations are obvious in seconds.

---

## Quick Start

### Prerequisites

* **Windows 10 / 11 or Windows Server 2022+ (x64)**
* **Visual Studio 2022+** with the *Desktop development with C++* workload (MSVC x64)
* **[Bazelisk](https://github.com/bazelbuild/bazelisk)** installed as `bazel` on `PATH`
* **Git for Windows** (or MSYS2)

### 1. Build the Sandbox Binaries

```powershell
git clone https://github.com/soda0289/bazel-sandbox-windows.git
cd bazel-sandbox-windows

bazel build -c opt //:BazelSandbox //:DetoursServices.dll

# Install both binaries side-by-side in a stable directory:
New-Item -ItemType Directory -Force -Path C:\tools\bazel-sandbox | Out-Null
Copy-Item bazel-bin\BazelSandbox.exe, bazel-bin\DetoursServices.dll C:\tools\bazel-sandbox\
```

> **Important:** `BazelSandbox.exe` loads `DetoursServices.dll` from its own directory at runtime. Always keep the two files together.

### 2. Build Bazel with the `windows-sandbox` Patch (Bazel 9 or Bazel 10)

Upstream Bazel includes an unfinished `windows-sandbox` stub that lacks input-tree resolution, runfiles support, network flags, and `@argfile` spilling. Apply the matching Java-only integration patch from [`integration/`](integration/) to complete it:

| Bazel Line | Patch File | Verified Targets |
|------------|------------|------------------|
| **Bazel 9 LTS** | [`integration/bazel-9-windows-sandbox.patch`](integration/bazel-9-windows-sandbox.patch) | `9.0.x` – `9.2.x` (e.g. tag `9.2.0`) |
| **Bazel 10 (rolling)** | [`integration/bazel-10-windows-sandbox.patch`](integration/bazel-10-windows-sandbox.patch) | `master` (verified at `dbd767eb6f`) |

```powershell
git clone https://github.com/bazelbuild/bazel.git
cd bazel

# Choose ONE:
# --- Option A: Bazel 9 LTS (recommended for production workspaces) ---
git checkout 9.2.0
git apply C:\path\to\bazel-sandbox-windows\integration\bazel-9-windows-sandbox.patch
$env:USE_BAZEL_VERSION = "9.1.1"
bazel build //src:bazel --embed_label=9.2.0-windows-sandbox

# --- Option B: Bazel 10 / master ---
# git checkout dbd767eb6f69d90bffde0b1d00703356addc03dc
# git apply --3way C:\path\to\bazel-sandbox-windows\integration\bazel-10-windows-sandbox.patch
# bazel build --repo_env=BAZEL_MSVC_RUNTIME_VISUAL_STUDIO_EULA=1 //src:bazel --embed_label=10.0.0-windows-sandbox

Copy-Item bazel-bin\src\bazel.exe C:\tools\bazel-sandbox\bazel-sandboxed.exe
```

### 3. Point Bazelisk at Your Custom Bazel Binary

[Bazelisk](https://github.com/bazelbuild/bazelisk) natively accepts an absolute path to a `bazel.exe` binary in `USE_BAZEL_VERSION`, or a workspace `tools\bazel.bat` wrapper:

```powershell
# Ad-hoc in the current PowerShell session (works in any repo, overrides .bazelversion):
$env:USE_BAZEL_VERSION = "C:\tools\bazel-sandbox\bazel-sandboxed.exe"
bazel --version   # -> bazel 9.2.0-windows-sandbox
```

Or make it automatic per workspace without setting environment variables by adding `tools\bazel.bat` (Bazelisk delegates to `<workspace>\tools\bazel.bat` automatically):

```bat
@echo off
"C:\tools\bazel-sandbox\bazel-sandboxed.exe" %*
```

See [`integration/README.md`](integration/README.md) for persistent user/CI setup and side-by-side PowerShell aliases.

### 4. Configure `.bazelrc` in Your Project

Add a `windows` (or `sandbox`) config block to your workspace `.bazelrc` or `user.bazelrc`:

```ini
# Enable real NTFS symlinks for fast runfiles trees (requires Windows Developer Mode
# or SeCreateSymbolicLinkPrivilege; strongly recommended for sandbox performance).
startup --windows_enable_symlinks
build:windows --enable_runfiles

# Activate windows-sandbox for build & test spawns.
# Use 'worker,windows-sandbox,local' to keep persistent workers fast while sandboxing
# non-worker spawns, or 'windows-sandbox,local' to force one-shot sandboxes everywhere.
build:windows --experimental_use_windows_sandbox=yes
build:windows --experimental_windows_sandbox_path=C:/tools/bazel-sandbox/BazelSandbox.exe
build:windows --spawn_strategy=worker,windows-sandbox,local

# Optional: enable path-mapped execution (--experimental_output_paths=strip) inside windows-sandbox.
# build:windows --experimental_output_paths=strip
# build:windows --experimental_windows_sandbox_path_mapping

# Optional: block external network access by default (allow only targets tagged 'requires-network').
# build:windows --nosandbox_default_allow_network

# Optional: inspect sandbox command lines and human-readable denial logs on failure.
# build:windows --sandbox_debug
```

Run your build with `bazel build //... --config=windows` (or enable `--enable_platform_specific_config` in `.bazelrc` so `build:windows` applies automatically on Windows).

---

## Architecture at a Glance

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Patched Bazel Server (WindowsSandboxedSpawnRunner)                      │
│  • Materializes runfiles & resolves declared inputs / symlink targets   │
│  • Isolates TMP/TEMP/TMPDIR to <sandboxBase>/windows-sandbox/<id>/work  │
│  • Emits standard flags (-W, -r, -w, -b, -N/-n, -T, -D, -S, @argfile)   │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ spawns
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ BazelSandbox.exe (Native C++17 Launcher — no BuildXL code linked)       │
│  • Pre-creates output parent dirs & compiles binary FileAccessManifest  │
│    (open-addressing FNV-1 UTF-16 path trie + DeclaredInput markers)     │
│  • Allocates per-run overlay dir & kill-on-close Job Object             │
│  • Spawns suspended child via DetourCreateProcessWithDllExW             │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ injects payload + DLL
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Sandboxed Child Process Tree + DetoursServices.dll                      │
│  • Hooks Win32 file APIs, NT native (NtCreateFile / NtOpenFile /        │
│    NtQueryDirectoryFile[Ex] / ZwSetInformationFile), CreateProcess*,    │
│    current-directory APIs, and Winsock2 / \Device\Afd                   │
│  • --filter-inputs: masks undeclared execroot files as NOT_FOUND and    │
│    compacts directory-enumeration buffers in place                      │
│  • --write-overlay: redirects undeclared writes to private overlay      │
│    backing store (copy-up + backing-store-as-truth + enum splice)       │
│  • Propagates DLL + manifest payload to every 64-bit child/grandchild   │
└─────────────────────────────────────────────────────────────────────────┘
```

Unlike `linux-sandbox` (which constructs a per-action mount namespace or symlink farm), `BazelSandbox` executes **in place inside Bazel's `execroot`** and enforces hermeticity *subtractively* at the API boundary:

1. **Outside `-W` (`execroot`):** Read-only by default so OS DLLs (`C:\Windows\System32`), MSVC, JDK, Python, and SDK toolchains execute without enumerating thousands of host files; all writes outside `-w` are blocked.
2. **Inside `-W` (`execroot`):** Denied and hidden (`NOT_FOUND`) by default. Only paths explicitly granted via `-r` (declared inputs, resolved junction targets, runfiles manifests) or `-w` (declared outputs and per-action `%TMP%`) are visible.
3. **Scratch mutations inside `-W`:** Redirected into a process-tree-private overlay directory (`bzlsbx-<pid>-<tick>\overlay` under the per-action sandbox scratch dir or `%TMP%`) and discarded when the action exits, while declared `-w` outputs write directly to their real locations.

---

## Standalone CLI Reference

`BazelSandbox.exe` can also be invoked directly outside Bazel:

```text
BazelSandbox.exe [options...] -- <command> [args...]

Core Bazel windows-sandbox flags:
  -W <dir>              Working directory (default: current directory)
  -w <path>             Grant read-write access in place (repeatable)
  -r <path>             Grant read-only access (repeatable)
  -b <path>             Block all access, overriding broader -r/-w grants (repeatable)
  -T <seconds>          Timeout before terminating the process tree
  -t <seconds>          Grace period (after CTRL_BREAK_EVENT) before force-kill
  -e, --clear-env       Start child with an empty environment block
  -E <K=V>              Set/override an environment variable in the child (repeatable)
  -l <file>             Redirect child stdout to <file>
  -L <file>             Redirect child stderr to <file>
  -N                    Allow loopback destinations/localhost DNS only (Winsock)
  -n                    Block all network access (Winsock + raw \Device\Afd)
  -D <file>             Write launcher config + deduplicated denial summary
  -S <file>             Write ExecutionStatistics protobuf (CPU, peak memory, I/O)
  @<response-file>      Read newline-separated options (before --) from UTF-8 file

Isolation & diagnostic extensions:
  --filter-inputs       Hide undeclared files in -W as NOT_FOUND (default: ON)
  --no-filter-inputs    Return ACCESS_DENIED instead of masking undeclared files
  --write-overlay       Redirect undeclared writes in -W to private overlay (default: ON)
  --no-write-overlay    Fail undeclared writes in -W with ACCESS_DENIED
  --overlay-dir <dir>   Parent directory (or exact root with --keep-overlay) for write-overlay
  --map-config <cfg>    Map virtual bazel-out\cfg\... reads to bazel-out\<cfg>\... (repeatable)
  --stage-outputs       Redirect declared -w writes inside -W into the write-overlay
  --keep-overlay        Use --overlay-dir directly and retain staged outputs on exit
  -H                    Hermetic execroot reads (default: ON; pass -H --no-filter-inputs for ACCESS_DENIED mode)
  --permissive          Allow unconfined reads inside -W (legacy read-only FS mode)
  --trace <file>        Append per-access UTF-16LE ALLOW/DENY trace across child tree
```

### Example: Diagnosing Missing Inputs with `-D`

When Bazel runs with `--sandbox_debug` (passing `-D debug.out`), `BazelSandbox.exe` appends a deduplicated denial report across all processes in the action tree:

```text
denied accesses (2 unique, 3 total):
  DENY READ CreateFile D:\repo\execroot\_main\pkg\undeclared_header.h (err=2) (x2)
  DENY NET connect 93.184.216.34:443 (err=10013)
```

---

## Trust Model & Known Limitations

`bazel-sandbox-windows` is a **cooperative build-hermeticity sandbox** (catching undeclared inputs, accidental workspace writes, stray network calls, and leaked child processes), **not** a hostile-code security boundary:

* **User-mode API interception:** Detours hooks `kernel32`/`kernelbase`/`ntdll`/`ws2_32` in user space. Deliberately hostile code issuing raw `syscall` instructions or unmapping hooks can bypass user-mode enforcement. For untrusted-code isolation, use a kernel driver, Hyper-V container, or VM.
* **64-bit child processes only:** `DetoursServices.dll` is built for x64. Launching a 32-bit (WoW64) executable fails closed immediately (exit code `3` at root launch, `ERROR_ACCESS_DENIED` on child spawn) rather than running unsandboxed.
* **Long paths (`> MAX_PATH`):** Supported end-to-end when the child tool is `longPathAware` (with `LongPathsEnabled=1`) or passes `\\?\` extended paths. Non-`longPathAware` Win32 tools truncate raw `> 260`-character paths in Windows before hooks run, failing closed.
* **Custom tilde-free / UNC short aliases & intra-scope junctions:** Standard `~`-bearing 8.3 short names (`RUNNER~1`, `LONGFI~1.TXT`) on drive-rooted paths are expanded to long names on both CLI scopes and detoured accesses, leaving UNC paths, per-directory case-sensitive folders, and privileged tilde-free `SetFileShortNameW` aliases unexpanded; junctions inside an already-allowed scope follow literal path policy rather than target `DeclaredInput` rescue (see [`docs/architecture.md`](docs/architecture.md#security-boundary-and-known-limitations)).

---

## Testing

```powershell
# Run fast unit + GoogleTest enforcement suites (16 test targets, /W4 /WX clean):
bazel test //...

# Run pure Detours-free unit suites under MSVC AddressSanitizer:
bazel test --config=asan_units //...

# Run hermetic multi-language E2E suites (native C++, coreutils, MSYS2, Python, Go, Java, .NET, Node.js):
$env:USE_BAZEL_VERSION = (Get-Content .bazelversion -Raw).Trim()
Push-Location tests\e2e\native; bazel test //...; Pop-Location
```

See [`docs/testing-and-benchmarks.md`](docs/testing-and-benchmarks.md) for the full 3-tier verification strategy and differential benchmark numbers across `rules_js`, `rules_ts`, `rules_dotnet`, `abseil-cpp`, `jgit`, and Bazel self-builds (`~0–6%` overhead).

---

## Documentation

Start at [`docs/README.md`](docs/README.md) for the complete architecture and history documentation:

* **[`integration/README.md`](integration/README.md)** — Compiling Bazel 9 & 10 with the patches, Bazelisk setup (`USE_BAZEL_VERSION` & `tools\bazel.bat`), and `.bazelrc` profiles.
* **[`docs/troubleshooting.md`](docs/troubleshooting.md)** — Diagnosing `--sandbox_debug` (`-D`) / `--trace` denials, standalone `-e`/`-E` action replay, symlink/worker/path-mapping recipes, and common failure modes.
* **[`docs/architecture.md`](docs/architecture.md)** — Software Architect reference: spawn lifecycle, FNV-1 manifest trie, `--filter-inputs` masking, `--write-overlay` CoW VFS, `--map-config` path mapping, cross-process state, and CRT invariants.
* **[`docs/history-and-design-evolution.md`](docs/history-and-design-evolution.md)** — Origin in GSoC 2018 (`rongjiecomputer/BuildXL`), why physical symlink trees and Windows ProjFS failed at scale, and the design iterations that led to the current engine.
* **[`docs/hooked-functions.md`](docs/hooked-functions.md)** — Complete catalog of intercepted Win32, NT native, process, directory, and Winsock APIs.
* **[`docs/comparisons.md`](docs/comparisons.md)** — Architectural comparison against `linux-sandbox`, Microsoft Execution Containers (`windows-sandbox-mxc`) / filter drivers (`ProjFS` / `WinFsp`), and the original GSoC 2018 prototype.
* **[`docs/testing-and-benchmarks.md`](docs/testing-and-benchmarks.md)** — GoogleTest enforcement suite, 8-ecosystem E2E matrix, real-world differential smoke tests, and `rules_js` Windows runfiles notes.
* **[`src/enforcement/PROVENANCE.md`](src/enforcement/PROVENANCE.md)** — Upstream `microsoft/BuildXL` commit lineage and hard-fork divergence summary.

---

## License

MIT License — see [`LICENSE`](LICENSE) and [`src/enforcement/PROVENANCE.md`](src/enforcement/PROVENANCE.md).

