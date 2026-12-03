# Architectural Comparisons

This document compares `bazel-sandbox-windows` against three key reference points:
1. **Bazel's `linux-sandbox`** (the behavioral north star for flag and hermeticity semantics)
2. **Alternative Windows sandboxing mechanisms** ([`bluecmd`'s `windows-sandbox-mxc`](https://github.com/bluecmd/bazel/tree/windows-sandbox-mxc/src/main/tools/windows-sandbox-mxc) on Microsoft Execution Containers / PSEC, and filesystem filter drivers such as `ProjFS` / `WinFsp`)
3. **The GSoC 2018 `rongjiecomputer/BuildXL` prototype** (the historical predecessor of this project)

---

## 1. User-Mode Detours (`bazel-sandbox-windows`) vs. `windows-sandbox-mxc` (MXC / PSEC) & Filter Drivers

Three distinct Windows sandboxing architectures have been explored for Bazel's `windows-sandbox` protocol:
* **`bazel-sandbox-windows` (this repository):** User-mode API interception via Microsoft Detours (`BazelSandbox.exe` + `DetoursServices.dll`) running in place inside `execroot` with subtractive `--filter-inputs` (`NOT_FOUND` masking + enumeration filtering) and `--write-overlay` scratch virtualization.
* **`windows-sandbox-mxc` (`bluecmd` / Microsoft Execution Containers):** Adapter over Windows 11 25H2's built-in process security environment (`CreateProcessSecurityEnvironment` / **PSEC** via `mxc-sdk`), enforcing a kernel path ACL + network policy across the process tree without DLL injection, but returning `ACCESS_DENIED` on undeclared files rather than hiding them.
* **Filesystem filter drivers (`ProjFS` / `PrjFlt.sys`, `WinFsp`, custom `FltMgr` minifilters):** Kernel VFS filter drivers capable of projecting constructive per-action directory views, but either incurring steep per-open kernel-to-user hydration upcalls (`~8–11 ms/open` measured in our `ProjFS` spike; see [`history-and-design-evolution.md`](history-and-design-evolution.md)) or requiring Administrator privileges and EV-signed kernel drivers.

| Dimension | `bazel-sandbox-windows` (User-Mode Detours) | `windows-sandbox-mxc` (Win11 25H2 MXC / PSEC) |
|-----------|---------------------------------------------|-----------------------------------------------|
| **OS & session requirements** | **Windows 10 / 11 / Server 2022+**, interactive or headless SSH / service CI runners, zero admin privileges. | **Windows 11 25H2 build `26200.9550+` only** (PSEC 1.1 preview CU) **and an interactive logon session** (`USER32.dll` tools fail with `STATUS_DLL_INIT_FAILED` over SSH / Session 0 services). |
| **Security boundary** | **Cooperative build hermeticity.** Catches accidental undeclared reads, workspace writes, network calls, and orphan processes; bypassable by deliberate raw `syscall` stubs. | **Kernel-enforced PSEC boundary.** Enforced by the OS on the process container token; cannot be bypassed by user-mode `syscall` stubs. |
| **Undeclared sibling input behavior** | **Hidden (`NOT_FOUND` + stripped from `FindFirstFile` / `NtQueryDirectoryFile`).** Upward `package.json` / `tsconfig.json` / header probes behave like a clean `linux-sandbox` tree. | **Visible in listings, fails with `ACCESS_DENIED` on open** (like our `-H` mode without `--filter-inputs`; `cwd` and grant ancestors are added to `enumerate_paths`). |
| **Outputs & scratch writes in `execroot`** | Exact per-file `-w` grants + copy-on-write `--write-overlay` isolates undeclared scratch writes (`_javac`, temp dirs) per action. | PSEC cannot grant non-existent files, so `-w <file>` widens to the **parent directory**; undeclared `execroot` scratch writes fail with `ACCESS_DENIED`. |
| **Tool & shell compatibility** | Native MSVC, Clang, JDK, Node, Python (`--build_python_zip`), MSYS2 `git-bash` (`genrule`, `sh_*`), and in-sandbox symlink/junction creation all work; x64-only today. | Native 64-bit & 32-bit tools work, **except** MSYS2 `git-bash` (`microsoft/mxc#1061`), symlink/junction creation inside the container (`microsoft/mxc#462`), and owner-only DACL temp dirs (`--build_python_zip`). |
| **Toolchain discovery** | Host OS/toolchain paths outside `-W` are readable by default without manual flags. | External toolchains (MSVC, Windows Kits, JDK, Node) must be listed via `--action_env=BAZEL_MXC_EXTRA_RO=...`. |
| **Network isolation (`-N` / `-n`)** | Built-in (`-N` loopback-only + `-n` full Winsock & `\Device\Afd` block). | Built-in PSEC ingress/egress network policy. |
| **Build-scale overhead** | **~0–6% wall-clock** across multi-hundred-action `rules_js`, `rules_ts`, `rules_dotnet`, and Bazel builds (~18 ms spawn cost, O(1) per path lookup). | **+59% wall-clock** on Bazel self-build with per-file grants (`~0.2 s + 6.5 ms` per read grant at 16 jobs; **+38%** with coarse directory grants). |
| **Bazel Java host patch** | **Identical.** Our Bazel 9 & 10 patches emit pure backend-agnostic `windows-sandbox` flags (`-W`, `-r`, `-w`, `-b`, `-N`/`-n`, `-T`, `-t`, `-D`, `-S`, `@argfile`) usable by either backend. | Compatible with the exact same Java `WindowsSandboxedSpawnRunner` CLI protocol. |

**When to choose which:**
* Choose **`bazel-sandbox-windows`** when you need broad Windows 10/11/Server and headless CI support today, `linux-sandbox`-style file hiding (`NOT_FOUND`) + `--write-overlay` scratch isolation, MSYS2 `bash` / `rules_js` compatibility, and single-digit percentage build overhead.
* Choose **`windows-sandbox-mxc` (PSEC)** as Windows 11 25H2+ matures when you need a kernel-enforced boundary against untrusted/32-bit binaries on interactive Win11 25H2 workstations and your build actions do not rely on MSYS2 `bash`, symlink creation, or sibling file hiding.

---

## 2. Flag & Behavioral Comparison with Bazel's `linux-sandbox`

`BazelSandbox.exe` mirrors the `linux-sandbox` CLI contract wherever the underlying OS concepts translate:

| Flag | `linux-sandbox` Behavior | `BazelSandbox.exe` Behavior | Status |
|------|--------------------------|-----------------------------|--------|
| `-W <dir>` | Working directory (`chdir`) | Sets child working directory (`execroot`) and anchors `-H` / `--filter-inputs` / `--write-overlay` | **Implemented** |
| `-T <sec>` | `SIGALRM` -> `SIGTERM` timeout | Root-process wait timeout (returns exit code `1` once `-T` expires) | **Implemented** |
| `-t <sec>` | Grace delay before `SIGKILL` | Passively waits up to `<sec>` on the root child handle before `TerminateJobObject` + Job process-zero drain | **Implemented** |
| `-l <file>` / `-L <file>` | Redirect stdout / stderr | Redirects child `hStdOutput` / `hStdError` (repairing invalid/null `hStdInput`) | **Implemented** |
| `-w <path>` | Writable file or directory | In-place read/write grant + automatic output parent-dir creation | **Implemented** |
| `-r <path>` | Read-only input grant (extension on Windows) | Grants `AllowRead` + `DeclaredInput` in FAM path trie | **Implemented** |
| `-b <path>` | Inaccessible path | Grants `Policy_ExplicitBlock` (overrides `-r` and `-w` at equal or broader specificity) | **Implemented** |
| `-N` | New netns with `lo` up (loopback only) | Detours Winsock outbound destinations/DNS to `127.0.0.0/8`, `::1`, `localhost` | **Implemented** |
| `-n` | New netns with `lo` down (no network) | Blocks all Winsock calls + blocks `\Device\Afd` in `NtCreateFile` | **Implemented** |
| `-D <file>` | Write debug logs to `<file>` | Writes resolved config, scopes, exit code, and deduplicated `denied accesses` summary | **Implemented** |
| `-S <file>` | Write `ExecutionStatistics` protobuf | Writes `ExecutionStatistics` protobuf from Win32 Job Object accounting | **Implemented** |
| `@<file>` | Response-file expansion | Expands UTF-8 newline-separated options prior to `--` | **Implemented** |
| *(default)* | Symlink farm hides undeclared inputs; scratch writes discarded | `--filter-inputs` masks undeclared inputs as `NOT_FOUND`; `--write-overlay` isolates scratch writes to `bzlsbx-*\overlay` | **Implemented** |
| `-M` / `-m` | Bind-mount source to target | Not implemented (`WindowsSandboxedSpawnRunner.canExec` declines path-mapped spawns) | **N/A (in-place)** |
| `-U` / `-R` / `-H` (hostname) | UID/GID userns & UTS hostname faking | Linux namespace primitives with no Win32 user-mode equivalent | **N/A on Windows** |
| `-i` | Forward `SIGINT` to child as `SIGTERM` | Not implemented (unrecognized flag on Windows) | **Unsupported** |

---

## 3. Comparison with the GSoC 2018 Prototype (`rongjiecomputer/BuildXL`)

| Capability | GSoC 2018 (`Program.cs` on BuildXL fork) | `bazel-sandbox-windows` (Current) |
|------------|------------------------------------------|-----------------------------------|
| **Implementation language** | C#/.NET host + custom BuildXL repo build | Standalone C++17 (`BazelSandbox.exe`) + stock upstream `microsoft/Detours` |
| **Undeclared input reads in `execroot`** | Returned `ACCESS_DENIED` (broke upward `package.json`/header walks) or left permissive | Masked as `NOT_FOUND` + stripped from directory enumerations (`--filter-inputs`) |
| **Execroot junction / symlink forest** | Rejected unresolved symlinks; leaked workspace targets via host read baseline | Materializes runfiles trees + enforces `DeclaredInput` (`0x2000`) marker across junctions |
| **Undeclared scratch writes in `execroot`** | Failed with `ACCESS_DENIED` | Isolated per action via disk-backed CoW `--write-overlay` VFS |
| **Network isolation (`-N` / `-n`)** | Not implemented | Winsock2 detours + `\Device\Afd` kernel socket block |
| **Execution statistics (`-S`)** | Not implemented | Job Object CPU / peak RAM / I/O `ExecutionStatistics` protobuf |
| **Long command lines (`> 32 KiB`)** | Failed `CreateProcessW` limit | Automatic `@sandbox_args.txt` response-file spilling |
| **Failure diagnostics (`-D`)** | Verbose internal debug text only | Structured scope dump + deduplicated cross-process `denied accesses` summary |
