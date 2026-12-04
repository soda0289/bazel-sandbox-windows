# Getting Started: Building & Configuring Bazel with `windows-sandbox`

`BazelSandbox.exe` implements Bazel's `windows-sandbox` execution protocol. Because upstream Bazel's built-in `WindowsSandboxedSpawnRunner` is still an experimental stub from 2019 (it rejects runfiles trees, leaks temp directories into `execRoot`, omits `-W` / `-N` / `-n` / `-S`, and lacks response-file spilling above Win32's 32 KiB command-line limit), driving `BazelSandbox.exe` from Bazel requires compiling Bazel with one of the Java-only patches in this directory.

Both patches emit standard `windows-sandbox` flags (`-W`, `-r`, `-w`, `-b`, `-N`, `-n`, `-T`, `-t`, `-D`, `-S`, `@argfile`, `--`) for default in-place execution, and add optional per-action VFS path-mapping support (`--experimental_windows_sandbox_path_mapping` emitting `--overlay-dir`, `--stage-outputs`, `--keep-overlay`, and `--map-config <cfg>`) for `--experimental_output_paths=strip`.

---

## 1. Choose Your Bazel Patch

| Patch File | Target Bazel Version | Notes |
|------------|----------------------|-------|
| [`bazel-9-windows-sandbox.patch`](bazel-9-windows-sandbox.patch) | **Bazel 9 LTS (`9.0.x` – `9.2.x`)** | **Recommended** for existing workspaces pinned to Bazel 9. Verified cleanly against tags `9.0.0`, `9.0.1`, `9.1.1`, and `9.2.0` (`SmallTests` green on `9.2.0`). |
| [`bazel-10-windows-sandbox.patch`](bazel-10-windows-sandbox.patch) | **Bazel 10 (`master`)** | Tracks post-9.x `master` (`@OptionsClass` getters on `SandboxOptions` and single-arg `SpawnExecutionContext.getInputMapping`). Verified at [`dbd767eb6f`](https://github.com/bazelbuild/bazel/commit/dbd767eb6f69d90bffde0b1d00703356addc03dc). |

> **Note:** Building `bazel-sandbox-windows` itself uses stock Bazel `9.1.1` (pinned in [`.bazelversion`](../.bazelversion)) — you do **not** need a patched Bazel to build `BazelSandbox.exe` and `DetoursServices.dll`.

---

## 2. Build `BazelSandbox.exe` and `DetoursServices.dll`

From the root of `bazel-sandbox-windows`:

```powershell
bazel build -c opt //:BazelSandbox //:DetoursServices.dll

$InstallDir = "C:\tools\bazel-sandbox"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item bazel-bin\BazelSandbox.exe, bazel-bin\DetoursServices.dll $InstallDir
```

Keep `BazelSandbox.exe` and `DetoursServices.dll` in the same directory; the launcher resolves `DetoursServices.dll` adjacent to its own executable image.

---

## 3. Compile Patched Bazel

Prerequisites for compiling Bazel on Windows: Visual Studio 2022+ (C++ workload), MSYS2 (`C:\msys64\usr\bin` on `PATH`), Python 3, and [Bazelisk](https://github.com/bazelbuild/bazelisk) installed as `bazel`.

### Option A: Compile Bazel 9 LTS (`9.2.0`)

```powershell
git clone https://github.com/bazelbuild/bazel.git D:\src\bazel
Set-Location D:\src\bazel
git checkout 9.2.0

git apply C:\path\to\bazel-sandbox-windows\integration\bazel-9-windows-sandbox.patch

# Bootstrap with stock Bazel 9 via Bazelisk and stamp a recognizable version string:
$env:USE_BAZEL_VERSION = "9.1.1"
bazel build //src:bazel --embed_label=9.2.0-windows-sandbox

Copy-Item bazel-bin\src\bazel.exe C:\tools\bazel-sandbox\bazel-9.2.0-sandbox.exe
```

### Option B: Compile Bazel 10 (`master`)

```powershell
git clone https://github.com/bazelbuild/bazel.git D:\src\bazel
Set-Location D:\src\bazel
git checkout dbd767eb6f69d90bffde0b1d00703356addc03dc   # or recent master with --3way

git apply --3way C:\path\to\bazel-sandbox-windows\integration\bazel-10-windows-sandbox.patch

# Recent Bazel 10 master uses hermetic msvc_runtime and requires accepting the VS EULA:
Remove-Item Env:USE_BAZEL_VERSION -ErrorAction SilentlyContinue
bazel build --repo_env=BAZEL_MSVC_RUNTIME_VISUAL_STUDIO_EULA=1 //src:bazel --embed_label=10.0.0-windows-sandbox

Copy-Item bazel-bin\src\bazel.exe C:\tools\bazel-sandbox\bazel-10-sandbox.exe
```

> **Behind a corporate TLS-inspecting proxy?** Pass `--host_jvm_args=-Djavax.net.ssl.trustStoreType=Windows-ROOT` before `build` (e.g., `bazel --host_jvm_args=-Djavax.net.ssl.trustStoreType=Windows-ROOT build ...`) so Bazel's embedded JDK trusts the Windows OS certificate store when fetching BCR modules.

---

## 4. Using Your Custom Bazel Binary with Bazelisk

You do **not** need to uninstall Bazelisk or break `.bazelversion` in other repositories. Bazelisk has built-in support for custom local Bazel binaries:

### Pattern 1: `USE_BAZEL_VERSION` Environment Variable (Zero Repo Changes)

Bazelisk accepts a **full file path** to any `bazel.exe` binary in `USE_BAZEL_VERSION`, overriding `.bazelversion` for that shell or CI job:

```powershell
$env:USE_BAZEL_VERSION = "C:\tools\bazel-sandbox\bazel-9.2.0-sandbox.exe"
bazel --version
# -> bazel 9.2.0-windows-sandbox
```

To make a convenient opt-in command in your PowerShell profile (`$PROFILE`) while keeping plain `bazel` untouched:

```powershell
function bazel-sb {
  $prev = $env:USE_BAZEL_VERSION
  try {
    $env:USE_BAZEL_VERSION = "C:\tools\bazel-sandbox\bazel-9.2.0-sandbox.exe"
    bazel @args
  } finally {
    $env:USE_BAZEL_VERSION = $prev
  }
}
```

### Pattern 2: Workspace `tools\bazel.bat` Wrapper (Automatic Per Repo)

Whenever `<workspace>\tools\bazel.bat` (or `<workspace>\tools\bazel.exe`) exists, **Bazelisk delegates execution to that wrapper** (after resolving `.bazelversion`, unless `BAZELISK_SKIP_WRAPPER=true` is set; keep `.bazelversion` set to a valid upstream version such as `9.2.0`). Drop this 2-line script into a workspace's `tools\bazel.bat` so every `bazel build` / `bazel test` in that workspace invokes your patched binary transparently:

```bat
@echo off
"C:\tools\bazel-sandbox\bazel-9.2.0-sandbox.exe" %*
```

If you only want the patched binary when present on a developer's machine and graceful fallback to stock Bazelisk otherwise (avoiding `if (...)` blocks so `%ERRORLEVEL%` is never expanded prematurely):

```bat
@echo off
if not exist "C:\tools\bazel-sandbox\bazel-9.2.0-sandbox.exe" goto :fallback
"C:\tools\bazel-sandbox\bazel-9.2.0-sandbox.exe" %*
exit /b %ERRORLEVEL%

:fallback
set BAZELISK_SKIP_WRAPPER=true
bazel %*
exit /b %ERRORLEVEL%
```

---

## 5. Configuring Bazel (`.bazelrc`)

Once your patched Bazel is active, add the following to your workspace `.bazelrc` (or `%USERPROFILE%\.bazelrc`):

```ini
# ---------------------------------------------------------------------------
# Windows Sandbox configuration
# ---------------------------------------------------------------------------

# Use real NTFS symlinks instead of file copies for runfiles trees.
# Requires Windows Developer Mode or SeCreateSymbolicLinkPrivilege.
startup --windows_enable_symlinks

# Materialize runfiles trees (required by many Python / JS / shell rules on Windows).
common:sandbox --enable_runfiles

# Enable windows-sandbox and point Bazel at BazelSandbox.exe.
# Use forward slashes in .bazelrc so backslashes are not parsed as escapes.
build:sandbox --experimental_use_windows_sandbox=yes
build:sandbox --experimental_windows_sandbox_path=C:/tools/bazel-sandbox/BazelSandbox.exe

# Strategy ordering (Bazel selects the FIRST capable strategy in the list):
#   • 'worker,windows-sandbox,local' keeps persistent workers (e.g. Javac,
#     TypeScript, Kotlin) fast while sandboxing all non-worker spawns, falling
#     back to 'local' only for targets tagged 'no-sandbox'.
#   • Use 'windows-sandbox,local' if you want worker-capable actions forced
#     through one-shot sandboxes as well (strict CI hermeticity checks).
build:sandbox --spawn_strategy=worker,windows-sandbox,local

# Optional: sandbox path-mapped actions (--experimental_output_paths=strip) via per-action VFS
# mapping and staged overlay outputs for cross-configuration cache hits.
# Keep 'worker' in --spawn_strategy with --worker_sandboxing if the workspace uses persistent
# workers (e.g. rules_dotnet compiler workers) alongside targets tagged 'no-sandbox'.
# build:sandbox --experimental_output_paths=strip
# build:sandbox --experimental_windows_sandbox_path_mapping
# build:sandbox --worker_sandboxing

# Optional: strict offline hermeticity (blocks external internet access unless a
# target or action carries the 'requires-network' tag; loopback remains allowed
# unless --nosandbox_enable_loopback_device is also passed).
build:sandbox --nosandbox_default_allow_network
```

Then build and test with:

```powershell
bazel build //... --config=sandbox
bazel test  //... --config=sandbox
```

### Debugging Sandboxed Failures (`--sandbox_debug`)

When an action fails because of an undeclared dependency or blocked network call, re-run the failing target with `--sandbox_debug`:

```powershell
bazel build //path/to:target --config=sandbox --sandbox_debug --verbose_failures
```

Under `--sandbox_debug`:
1. Bazel prints the exact `BazelSandbox.exe` invocation (and retains `<output_base>\sandbox\windows-sandbox\<id>\`, including `sandbox_args.txt` and `bzlsbx-*\overlay` scratch files).
2. `<output_base>\sandbox\windows-sandbox\<id>\debug.out` contains the resolved scope list and a deduplicated `denied accesses` summary pinpointing the exact file path or IP:port that was denied.

---

## 6. Summary of Changes in the Bazel Patch

Both `bazel-9-windows-sandbox.patch` and `bazel-10-windows-sandbox.patch` modify `src/main/java/com/google/devtools/build/lib/sandbox/` and `RemoteExecutionService.java` (plus unit tests under `src/test/java/...`):

| File | Responsibility |
|------|----------------|
| `SandboxOptions.java` | Adds `--experimental_windows_sandbox_path_mapping` (default `false`) to opt path-mapped spawns into `windows-sandbox`. |
| `WindowsSandboxUtil.java` | Adds `NetworkPolicy` (`-N` loopback-only / `-n` block-all), `Set<Path>` readable grants, `-D <debugPath>`, `-S <statsPath>`, path-mapping overlay flags (`--overlay-dir`, `--stage-outputs`, `--keep-overlay`, `--map-config`), Windows path normalization, and exact `CommandLineToArgvW` length estimation. |
| `WindowsSandboxedSpawnRunner.java` | Allocates per-action scratch under `<sandboxBase>/windows-sandbox/<id>`, isolates `TMP`/`TEMP`/`TMPDIR` to `<sandboxPath>/work`, materializes `RunfilesTree` inputs via `RunfilesTreeUpdater`, grants declared inputs + symlink targets + `Artifact.getPath()` + runfiles manifests (`MANIFEST`, `_manifest`, `.symlink_tree_manifest`), extracts ordered `--map-config` segments when `--experimental_windows_sandbox_path_mapping` is enabled, spills long option lists to `@sandbox_args.txt`, and wires network/debug/stats flags. |
| `WindowsSandboxedSpawn.java` | Reports `writesOutputsInPlace() = true` for standard spawns or stages outputs under `<sandboxPath>/overlay` (`writesOutputsInPlace() = false`, moving outputs via `SandboxHelpers.moveOutputs`) for path-mapped spawns; reads `ExecutionStatistics` protos from `stats.out`; and schedules asynchronous cleanup of `<sandboxPath>` via `TreeDeleter` unless `--sandbox_debug` is set. |
| `SandboxedSpawn.java` & `AbstractSandboxSpawnRunner.java` | Acquires `context.lockOutputFiles(...)` *before* launching an in-place sandbox (`writesOutputsInPlace()`) so dynamic execution (`--internal_spawn_scheduler`) never races a remote branch against in-place local writes. |
| `SandboxModule.java` | Supplies `sandboxBase` and `treeDeleter` when constructing `WindowsSandboxedSpawnRunner`. |
| `RemoteExecutionService.java` | Fixes in-flight deduplication of path-mapped `TreeArtifact` outputs on Windows (`waitForAndReuseOutputs` -> `moveOutputsToFinalLocation`) by deleting pre-created empty output directory placeholders before `FileSystemUtils.moveFile`. |

