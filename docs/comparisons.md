# Architectural Comparisons

This document compares `bazel-sandbox-windows` against three key reference points:
1. **Bazel's `linux-sandbox`** (the behavioral north star for flag and hermeticity semantics)
2. **Kernel minifilter Windows sandboxes** (specifically [`bluecmd`'s `windows-sandbox-mxc`](https://github.com/bluecmd/bazel/tree/windows-sandbox-mxc/src/main/tools/windows-sandbox-mxc))
3. **The GSoC 2018 `rongjiecomputer/BuildXL` prototype** (the historical predecessor of this project)

---

## 1. User-Mode Detours (`bazel-sandbox-windows`) vs. Kernel Minifilter (`windows-sandbox-mxc`)

Two distinct Windows sandboxing architectures have been built for Bazel's `windows-sandbox` protocol:
* **`bazel-sandbox-windows` (this repository):** User-mode API interception via Microsoft Detours (`BazelSandbox.exe` + `DetoursServices.dll`) running in place inside `execroot` with subtractive `--filter-inputs` and `--write-overlay`.
* **`windows-sandbox-mxc` (`bluecmd`):** Kernel filesystem minifilter / container driver (`mxc`) presenting per-action virtualized mount/bind projections enforced in ring 0.

| Dimension | `bazel-sandbox-windows` (User-Mode Detours) | `windows-sandbox-mxc` (Kernel Minifilter) |
|-----------|---------------------------------------------|-------------------------------------------|
| **Installation & privileges** | **Zero privileges.** Plain `.exe` + `.dll` copy; works on locked-down developer laptops, non-admin CI runners, and GitHub-hosted `windows-latest` VMs. | **Requires Administrator + kernel driver installation** (EV code signing / Secure Boot / HVCI policy approval in enterprise fleets). |
| **Security boundary** | **Cooperative build hermeticity.** Catches accidental undeclared reads, workspace writes, network calls, and orphan processes; bypassable by deliberate raw `syscall` stubs. | **Kernel-enforced filesystem boundary.** Enforced in the Windows I/O Manager (`IRP_MJ_CREATE` / `FltMgr`); cannot be bypassed from user mode. |
| **32-bit (WoW64) & static syscalls** | x64-only today (fails closed with exit `3` on 32-bit binaries; extensible via an x86 `DetoursServices32.dll` build). | Transparently covers 64-bit, 32-bit WoW64, and direct NT syscalls alike. |
| **Path virtualization / bind mounts (`-M` / `-m`)** | Runs in place (`canExec` declines path-mapped spawns); virtualizes undeclared scratch writes via `--write-overlay`. | Can project arbitrary kernel namespace mappings in ring 0. |
| **Network isolation (`-N` / `-n`)** | Built-in (`ws2_32.dll` Winsock hooks + `\Device\Afd` block under `-n`). | Requires separate WFP / AppContainer / firewall integration if network isolation is desired. |
| **Runtime overhead** | **~0–6% wall-clock** on real multi-hundred-action builds (`rules_js`, `rules_ts`, `rules_dotnet`, Bazel self-build); zero per-action symlink tree setup. | Very low per-I/O overhead inside kernel `FltMgr` once driver mappings are registered. |
| **Crash blast radius** | A bug crashes only the single build action process. | A bug in ring-0 driver logic risks an OS bugcheck (BSOD). |
| **Bazel Java host patch** | **Identical.** Our Bazel 9 & 10 patches emit pure backend-agnostic `windows-sandbox` flags (`-W`, `-r`, `-w`, `-b`, `-N`/`-n`, `-T`, `-t`, `-D`, `-S`, `@argfile`) usable by either backend. | Compatible with the exact same Java `WindowsSandboxedSpawnRunner` CLI protocol. |

**When to choose which:**
* Choose **`bazel-sandbox-windows`** when you need immediate rollout across developer workstations and CI agents without deploying signed kernel drivers, or when you want integrated `-N`/`-n` network sandboxing and `-D` denial diagnostics in user space.
* Choose **a kernel minifilter (`mxc`)** when running untrusted third-party binaries, 32-bit legacy toolchains without x86 Detours builds, or Bazel `--experimental_output_paths=strip` path-mapped spawns on fleet-managed build machines where custom kernel drivers are permitted.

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
