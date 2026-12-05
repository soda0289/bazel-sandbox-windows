# Troubleshooting & Diagnostic Guide

This guide covers diagnosing sandboxed build failures, replaying individual actions standalone with `BazelSandbox.exe`, and configuring Windows-specific toolchains and Bazel strategies.

---

## 1. Fast Diagnosis with `--sandbox_debug` (`-D`)

When a target passes with `--spawn_strategy=local` but fails under `windows-sandbox`, re-run the single failing target with `--sandbox_debug --verbose_failures`:

```powershell
bazel build //pkg:my_target --config=windows --sandbox_debug --verbose_failures
```

Under `--sandbox_debug`:

1. **Preserved scratch directory:** Bazel retains `<output_base>\sandbox\windows-sandbox\<id>\` instead of deleting it on exit, including:
   * `debug.out` — launcher configuration, resolved `-r`/`-w`/`-b` scopes, child exit code, and a **deduplicated denial summary**.
   * `sandbox_args.txt` — spilled `@response-file` flags when the command line exceeded 30k characters.
   * `work\` — isolated per-action `%TMP%` / `%TEMP%`.
   * `overlay\` (or `bzlsbx-*\overlay\`) — any scratch or staged files written by the action.
2. **Deduplicated denial summary (`debug.out`):** Look at the bottom of `debug.out`:

```text
denied accesses (2 unique, 4 total):
  DENY READ CreateFile D:\repo\execroot\_main\libs\common\version.json (err=2) (x3)
  DENY NET connect 140.82.112.4:443 (err=10013)
```

| Denial Prefix | Meaning | Typical Fix |
|---------------|---------|-------------|
| `DENY READ <op> <path> (err=2)` | Action tried to read an undeclared file inside `execroot` (`-W`), masked as `ERROR_FILE_NOT_FOUND` (`err=2`) by `--filter-inputs`. | Add the missing file/target to `srcs`, `data`, `deps`, or `toolchains` in `BUILD.bazel`. |
| `DENY WRITE <op> <path> (err=5)` | Action tried to write outside `-W`/`-w`, mutate a declared read-only `-r` input, or delete/rename a real lower `execroot` file. | Write temp files to `%TMP%` or a scratch subdir, or declare the output in the rule's `outs`. |
| `DENY NET <op> <addr> (err=10013)` | Action attempted an external network connection or DNS lookup under `-N` / `-n` (`--nosandbox_default_allow_network`). | Remove network calls at build time (fetch via repository rules) or add `tags = ["requires-network"]` to the target. |

---

## 2. Replaying an Action Standalone (`@sandbox_args.txt`, `-e`, `-E`, `--trace`)

Because `--sandbox_debug` leaves `<output_base>\sandbox\windows-sandbox\<id>\` on disk and prints the full `BazelSandbox.exe` command line, you can re-run and iterate on a single spawn in milliseconds without Bazel:

```powershell
# Replay with clean environment (-e), explicit env overrides (-E), and full ALLOW/DENY trace:
C:\tools\bazel-sandbox\BazelSandbox.exe `
  @C:\_bazel\out\sandbox\windows-sandbox\42\sandbox_args.txt `
  -e `
  -E "SystemRoot=C:\Windows" `
  -E "TMP=C:\_bazel\out\sandbox\windows-sandbox\42\work" `
  -E "TEMP=C:\_bazel\out\sandbox\windows-sandbox\42\work" `
  -E "PATH=C:\Windows\System32;C:\Windows" `
  --trace C:\temp\action_trace.log `
  -- bazel-out\x64_windows-fastbuild\bin\tools\my_gen.exe --input pkg\in.txt --out bazel-out\x64_windows-fastbuild\bin\pkg\out.txt
```

* **`-e` / `--clear-env`:** Starts the child with an empty environment block so your interactive shell's `PATH`, `PYTHONPATH`, or credentials never mask environment bugs.
* **`-E KEY=VALUE`:** Sets or overrides individual child environment variables (case-insensitively on key name) and also drives `BazelSandbox.exe`'s own `PATH` lookup when resolving bare command names after `--`.
* **`--trace <file>`:** Writes every allowed and denied file/network operation (`[pid=...] ALLOW|DENY ...`) across the entire child process tree as UTF-16LE text (`Get-Content C:\temp\action_trace.log`).

---

## 3. Common Issues & Solutions

### 3.1 Slow Runfiles Setup or Missing `node_modules` Links (`rules_js` / `rules_python`)

**Symptom:** Actions spend seconds copying thousands of runfiles before `BazelSandbox.exe` starts, or JS/TS tools (`tsc`, `ngc`, `vite`, `eslint`) cannot resolve `node_modules` symlinks.

**Fix:** Enable Windows Developer Mode (or grant `SeCreateSymbolicLinkPrivilege` in Local Security Policy for CI runners) and add both flags to `.bazelrc`:

```ini
startup --windows_enable_symlinks
common --enable_runfiles
```

> Note: `startup --windows_enable_symlinks` is a **startup** option (before `build`/`test`); changing it restarts the Bazel server.

### 3.2 Persistent Workers + Path Mapping (`--experimental_output_paths=strip`)

**Symptom:** When enabling `--experimental_output_paths=strip` and `--experimental_windows_sandbox_path_mapping` in a workspace that uses persistent workers (such as `rules_dotnet` C# compiler workers or TypeScript/Angular workers) alongside `no-sandbox` targets, worker spawns fail or lose path mapping.

**Fix:** Keep `worker` ahead of `windows-sandbox` in `--spawn_strategy` and enable `--worker_sandboxing` so worker-capable actions run inside isolated worker sandboxes while one-shot actions use `windows-sandbox` VFS path mapping:

```ini
build:windows --spawn_strategy=worker,windows-sandbox,local
build:windows --experimental_output_paths=strip
build:windows --experimental_windows_sandbox_path_mapping
build:windows --worker_sandboxing
```

### 3.3 `BazelSandbox: refusing to run non-x64 target` (Exit Code `3`)

**Symptom:** A legacy 32-bit (`x86` / `IMAGE_FILE_MACHINE_I386`, `0x014C`) tool fails immediately with exit code `3` (or `ERROR_ACCESS_DENIED` when spawned by a 64-bit parent inside the sandbox).

**Why:** `DetoursServices.dll` is x64-only and fails closed rather than letting a 32-bit child execute unsandboxed.

**Fix:** Switch to the x64 build of the tool (preferred), or opt that specific rule/target out of sandboxing with `tags = ["no-sandbox"]` (with `local` as fallback in `--spawn_strategy=worker,windows-sandbox,local`).

### 3.4 Actions Deleting or Renaming Pre-Existing `execroot` Inputs

**Symptom:** An action attempts `unlink()` / `DeleteFileW` or `MoveFileExW` directly on a pre-existing source/input file in `execroot` and receives `ERROR_ACCESS_DENIED` (with `DENY WRITE` in `debug.out`).

**Why:** Matching Bazel's `--experimental_use_hermetic_linux_sandbox`, `bazel-sandbox-windows` treats pre-existing `execroot` inputs as immutable: files created *by the current action* inside the `--write-overlay` can be freely modified, renamed, and deleted, whereas pre-existing lower files cannot be unlinked.

**Fix:** Copy inputs to a scratch directory (or `%TMP%`) before deleting/renaming them in place.

### 3.5 Timeout Behavior (`-T` and `-t`)

When Bazel's test/action timeout (`--test_timeout` or `-T <secs>`) expires:
1. If a grace delay (`-t <secs>`, Bazel's `--local_termination_grace_seconds`, default `15`) is configured, `BazelSandbox.exe` spawns the root child in a dedicated console process group (`CREATE_NEW_PROCESS_GROUP`, which suppresses `Ctrl+C` inside that group in exchange for targeted `Ctrl+Break`), sends best-effort `CTRL_BREAK_EVENT` to console-attached processes in that group at `-T`, and waits up to `-t` seconds for the entire Job Object (`ActiveProcesses == 0`) to finish flushing logs/coverage.
2. Any remaining processes in the Job Object are force-terminated via `TerminateJobObject` once `-t` elapses, and `BazelSandbox.exe` exits with code `1`.

### 3.6 Building Patched Bazel Behind a Corporate TLS Proxy

**Symptom:** `bazel build //src:bazel` fails with `PKIX path building failed` when downloading Bazel Central Registry modules behind Zscaler or a corporate proxy.

**Fix:** Instruct Bazel's host JVM to use the Windows OS certificate store:

```powershell
bazel --host_jvm_args=-Djavax.net.ssl.trustStoreType=Windows-ROOT build //src:bazel
```
