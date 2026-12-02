# Integrating with Bazel (`windows-sandbox` strategy)

`BazelSandbox.exe` is the launcher Bazel invokes for its `windows-sandbox` spawn
strategy. Upstream Bazel already *knows about* a `windows-sandbox` strategy, but
its wiring is incomplete: the built-in `WindowsSandboxedSpawnRunner` only passes
`-r`/`-w`/`-b`/`-D`, rejects runfiles symlink trees outright, and never enables
the input-filtering / write-overlay / output-directory / network flags this
sandbox implements. To get behavioral parity with `linux-sandbox` / remote
execution you must run a **patched Bazel**.

[`bazel-windows-sandbox.patch`](bazel-windows-sandbox.patch) is that patch.

## What the patch does

It only touches the Java host (no native/C++ changes) and is completely
**backend-agnostic** — it emits only standard `windows-sandbox` flags (`-W`,
`-T`, `-t`, `-l`, `-L`, `-w`, `-r`, `-b`, `-N`, `-n`, `-D`, `-S`, `@argfile`,
`--`), while `BazelSandbox.exe` enables `--filter-inputs` and `--write-overlay`
by default and places its per-invocation overlay store under the per-spawn
sandbox directory (`<output_base>/sandbox/windows-sandbox/<id>`):

| File | Change |
|------|--------|
| `.../sandbox/WindowsSandboxUtil.java` | Adds `NetworkPolicy` (`-N` loopback-only / `-n` block-all), `Set<Path>` readable paths, `-D <file>` debug output path, `-S <file>` execution statistics path, backslash path normalization, and response-file spilling past `CreateProcessW`'s 32K command-line limit. |
| `.../sandbox/WindowsSandboxedSpawnRunner.java` | Allocates per-spawn scratch under `<sandboxBase>/windows-sandbox/<id>` (fixing the old `execRoot/windows-sandbox.*` leak) and isolates `TMP`/`TEMP`/`TMPDIR` to a writable subdirectory inside it; passes `-W <execRoot>`; materializes `RunfilesTree` inputs; grants declared inputs' execroot paths, resolved targets, unresolved symlinks, and `<bin>.runfiles_manifest` / `<bin>.runfiles/MANIFEST`; wires network isolation (`-N`/`-n`), `-D` (`--sandbox_debug`), and `-S`; declines path-mapped spawns; and marks outputs in-place for dynamic-execution locking. |
| `.../sandbox/WindowsSandboxedSpawn.java` | Plumbs `sandboxDebugPath`, `statisticsPath`, and `writesOutputsInPlace()`, and deletes the per-spawn `sandboxPath` via `TreeDeleter` in `delete()` (retained under `--sandbox_debug`). |
| `.../sandbox/SandboxedSpawn.java` & `AbstractSandboxSpawnRunner.java` | Locks outputs up front when `context.speculating() && spawn.writesOutputsInPlace()` so in-place `windows-sandbox` cannot race with a parallel local branch under `--internal_spawn_scheduler`. |
| `.../sandbox/SandboxModule.java` | Passes `sandboxBase` and `treeDeleter` to `WindowsSandboxedSpawnRunner`. |
| `.../sandbox/BUILD` & unit tests | Adds sandbox dependencies and unit tests (`WindowsSandboxUtilTest`, `WindowsSandboxedSpawnTest`, `AbstractSandboxSpawnRunnerTest`). |

There are **no filename special-cases** and **no Detours-specific flags** in
Bazel — grants are driven purely by the action's declared inputs/outputs.

## Target version

The patch was generated against **Bazel `master`** and verified to build and
pass unit tests at commit
[`dbd767eb6f`](https://github.com/bazelbuild/bazel/commit/dbd767eb6f69d90bffde0b1d00703356addc03dc).
It relies on the post-9.x `SandboxOptions` **getter** API (`getSandboxDebug()`,
`getSandboxEnableLoopbackDevice()`, etc.), so it does **not** apply to the
`9.1.1` release tag as-is (that release still uses public fields, e.g.
`sandboxDebug`). `master` moves, so on a later HEAD `git apply` may need `-3`
(3-way merge); to reproduce the exact tree, check out the pinned commit above.

> This repo's [`.bazelversion`](../.bazelversion) (`9.1.1`) pins the Bazel used to
> **build this sandbox**, which is unrelated to the Bazel you patch to *consume*
> it. The consumer `bazel-dev.exe` is built from `master`.

## Applying it and building `bazel-dev.exe`

```powershell
# 1. Get the matching Bazel source (recent master; the patch uses the post-9.x
#    SandboxOptions getter API and does NOT apply to the 9.1.1 release tag).
git clone https://github.com/bazelbuild/bazel
cd bazel
git checkout dbd767eb6f69d90bffde0b1d00703356addc03dc   # verified; or a nearby master

# 2. Apply the patch (from this repo).
git apply --3way C:\path\to\bazel-sandbox-windows\integration\bazel-windows-sandbox.patch

# 3. Build a Bazel binary (needs an existing Bazel/Bazelisk to bootstrap;
#    recent master uses hermetic msvc_runtime and requires accepting the VS EULA).
bazel build --repo_env=BAZEL_MSVC_RUNTIME_VISUAL_STUDIO_EULA=1 //src:bazel

# 4. Copy it somewhere on PATH; the smoke harness expects C:\tmp\bazel-dev.exe.
Copy-Item bazel-bin\src\bazel.exe C:\tmp\bazel-dev.exe
```

## Running a build under the sandbox

```powershell
# Build the launcher + DLL in this repo first (see the top-level README):
#   bazel build //...   ->   bazel-bin\BazelSandbox.exe (+ DetoursServices.dll)

# Then, from your consumer workspace, run the patched Bazel with the strategy.
# List "local" as a fallback so actions the sandbox refuses (never ones that
# merely fail) still run.
C:\tmp\bazel-dev.exe build //... `
  --spawn_strategy=windows-sandbox,local `
  --experimental_use_windows_sandbox=yes `
  --experimental_windows_sandbox_path=C:\path\to\bazel-sandbox-windows\bazel-bin\BazelSandbox.exe `
  --enable_runfiles=yes
```

`--windows_enable_symlinks` (a **startup** option) is recommended so runfiles
trees use real symlinks instead of copies (copies are intercepted per-op by
Detours and inflate wall-clock). It requires `SeCreateSymbolicLinkPrivilege`
(Developer Mode / the privilege granted to your account).

See [`../docs/e2e/smoke-testing.md`](../docs/e2e/smoke-testing.md) for the
differential test harness (`tests/integration/smoke.ps1`) that exercises this end-to-end
against real repos.
