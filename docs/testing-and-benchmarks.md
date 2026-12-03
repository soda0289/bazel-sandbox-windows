# Testing Architecture & Real-World Benchmarks

`bazel-sandbox-windows` is validated by a three-tier verification pyramid:
1. **Tier 1 — Unit & GoogleTest Enforcement Suite (`bazel test //...`):** Fast, deterministic C++ tests exercising every API hook, path form, overlay transition, and launcher edge case.
2. **Tier 2 — Multi-Ecosystem Hermetic E2E Matrix (`tests/e2e/`):** Standalone Bazel workspaces testing real compilers and runtimes across 8 tool ecosystems.
3. **Tier 3 — Differential OSS Smoke Harness (`tests/integration/smoke.ps1`):** Cell-by-cell behavioral and wall-clock comparison between `--spawn_strategy=local` and `--spawn_strategy=windows-sandbox` across large open-source repositories and Bazel's own self-build.

---

## 1. Tier 1: Unit & GoogleTest Enforcement Suite (`tests/`)

Run the entire Tier 1 suite from the repository root:

```powershell
bazel test //...
```

All 10 test targets compile cleanly under MSVC `/W4 /WX` and execute serially (`--local_test_jobs=1` in `.bazelrc`) so heavy process-tree tests never contend on Windows process creation:

| Target | Coverage Focus |
|--------|----------------|
| `//tests:manifest_unit` | Byte-for-byte `FileAccessManifest` header layout, golden FNV-1 UTF-16 path hashes, invariant Unicode case folding, and `-b` over `-r`/`-w` same-path precedence. |
| `//tests:enforce_scopes_cc` | Read-only outside-`-W` baseline, blocked `-W`, nested `-r`/`-w`/`-b` overrides, single-file vs directory cones, case-insensitivity, and 3-level child/grandchild propagation. |
| `//tests:enforce_filesystem_cc` | Win32 + NT native (`NtCreateFile`, `NtOpenFile`, `NtSetInformationFile` with `RootDirectory` handles), ANSI `*A` wrappers, pre-op compound checks (`CopyFileEx`, `CopyFile2`, `ReplaceFile`, `MoveFileWithProgress`, `CreateHardLink`), `FILE_DISPOSITION_INFO`, and `DELETE_ON_CLOSE`. |
| `//tests:enforce_modes_cc` | Default `--filter-inputs` + `--write-overlay` matrix, `NOT_FOUND` masking, directory enumeration compaction (including entry-0 removal & multi-batch refill), CoW copy-up, whiteouts, CWD virtualization, `-S` protobuf stats, and `-D` human-readable denial summaries. |
| `//tests:enforce_overlay_cc` | Concurrent overlay creation, copy-up, rename-over-existing, directory-enumeration splicing, and scratch isolation stress tests. |
| `//tests:enforce_network_cc` | `-N` (loopback IPv4/IPv6/`localhost` allowed, external TCP/UDP/DNS blocked) and `-n` (total Winsock + raw `\Device\Afd` socket block), including child inheritance. |
| `//tests:enforce_launcher_cc` | `-l`/`-L` stdio redirection, null-stdin repair (`stdio_launcher`), `-T` timeout + `-t` kill-delay grace period, orphan grandchild Job termination, `@response` files, and x86 WoW64 fail-closed exit code `3`. |
| `//tests:enforce_pathforms_cc` | Forward slashes, `.`/`..` segments, `\\?\` extended prefixes, `\??\` NT prefixes, UNC/volume GUID fail-closed paths, NTFS alternate data streams (`::$DATA`), `NUL` device passthrough, and non-ASCII UTF-16 paths. |
| `//tests:enforce_reparse_cc` | NTFS directory junctions, file symlinks, directory symlinks (`mklink /D`), and `DeclaredInput` target rescue under `--filter-inputs`. |
| `//tests:enforce_limitations_cc` | Pins known architectural boundaries: `> MAX_PATH` with `longPathAware` (`probe_lpa`), 8.3 short names, and intra-scope reparse targets. |

---

## 2. Tier 2: Multi-Ecosystem Hermetic E2E Suite (`tests/e2e/`)

Each subdirectory under [`tests/e2e/`](../tests/e2e/README.md) is an independent Bzlmod workspace driven by the shared GoogleTest runner (`//tests/e2e:e2e_harness`). Every workspace verifies **7 sandbox properties** using real toolchain binaries rather than synthetic Win32 probes:

1. **Declared input read + declared output write succeeds**
2. **Undeclared sibling file read is masked (`ENOENT`)**
3. **Directory listing inside `execroot` shows only declared inputs + overlay scratch**
4. **Undeclared scratch writes inside `execroot` succeed via `--write-overlay` without mutating the real workspace**
5. **Writes outside `execroot` (e.g. host temp/parent dirs not in `-w`) are denied**
6. **External network access is blocked under `-N` while loopback (`127.0.0.1`) works**
7. **Subprocess trees spawned by the runtime inherit full file + network policy**

| Suite | Toolchain / Runtime Exercised |
|-------|-------------------------------|
| `tests/e2e/native` | MSVC `cl.exe` / `link.exe` C++ compilation & native binaries |
| `tests/e2e/coreutils` | Hermetic Rust `uutils/coreutils` (`ls`, `cp`, `mv`, `rm`, `cat`) |
| `tests/e2e/msys2` | MSYS2 `bash.exe` pipelines, shell globs, and POSIX path translation (`cygpath`) |
| `tests/e2e/python` | Hermetic `rules_python` interpreter (`os.listdir`, `pathlib`, `urllib`/`socket`, `subprocess`) |
| `tests/e2e/nodejs` | Hermetic `rules_nodejs` (`fs.readdirSync`, upward `package.json` walk, `net`/`fetch`, child `node`) |
| `tests/e2e/go` | Hermetic `rules_go` toolchain compilation + Go stdlib `os`/`net` runtime |
| `tests/e2e/java` | Hermetic JDK (`Javac` + JVM `java.nio.file` & `Socket` tests) |
| `tests/e2e/dotnet` | Hermetic `rules_dotnet` C# Roslyn `csc` compilation + CoreCLR runtime |

Run any E2E workspace with Bazelisk pinned to the repo's `.bazelversion`:

```powershell
$env:USE_BAZEL_VERSION = (Get-Content .bazelversion -Raw).Trim()
Push-Location tests\e2e\python
bazel test //... --test_output=errors
Pop-Location
```

> In GitHub Actions (`.github/workflows/ci.yml`), `native` and `coreutils` run automatically on every push/PR, and the full 8-ecosystem matrix can be triggered via `workflow_dispatch` (`full_e2e = true`).

---

## 3. Tier 3: Differential Real-World Benchmarks (`tests/integration/smoke.ps1`)

Unit and synthetic E2E tests only prove rules we thought to write. [`tests/integration/smoke.ps1`](../tests/integration/README.md) clones real open-source Bazel repositories and builds/tests identical target sets under both `--spawn_strategy=local` and `--spawn_strategy=windows-sandbox,local` (with `--experimental_local_lockfree_output=no` and `--experimental_ReuseSandboxDirectories=no`), classifying every target into four cells:

* **`both-pass`:** Passes identically under `local` and `windows-sandbox`
* **`both-fail`:** Pre-existing upstream Windows failure (unrelated to sandboxing)
* **`pass-sandbox / fail-local`:** Sandbox *fixes* a build/test that fails under `local` due to workspace pollution or cross-action collisions!
* **`fail-sandbox / pass-local` (Regression):** **Must be 0** (unless caused by a genuine undeclared dependency bug in the upstream repo).

### 3.1 Summary of Differential Results & Overhead

Measured on Windows x64 with a patched Bazel (`--windows_enable_symlinks`, default `--filter-inputs --write-overlay`):

| Repository / Workload | Targets / Actions | Regressions (`fail-sandbox` vs `local`) | `both-pass` | `pass-sandbox / fail-local` | Wall-Clock Ratio (`sandbox / local`) |
|-----------------------|-------------------|---------------------------------------:|------------:|----------------------------:|-------------------------------------:|
| **Bazel Self-Build (`//src:bazel`)** | 6,651 actions (1,264 sandboxed Javac/Cpp/Genrule) | **0** | All | 0 | **0.96x – 1.00x** (~0% overhead) |
| **`aspect-build/rules_js`** (`e2e/pnpm_workspace`, examples, tests) | 244 targets | **0** | 240 | 0 (4 upstream Win fails) | **0.89x – 1.06x** |
| **`aspect-build/rules_ts`** | 674 targets | **0** | 558 | **+116** (hermeticity win!) | **~1.04x** |
| **`bazel-contrib/rules_dotnet`** | Core C# / F# build + test suite | **0** | All | 0 | **~1.06x** |
| **`abseil/abseil-cpp`** (`//absl/...`) | C++ MSVC compile + link + test targets | **0** | All | 0 | **~1.03x** |
| **`eclipse-jgit/jgit` & `google/gitiles`** | Java `JavaBuilder` + JUnit test suites | **0** | All | 0 | **~1.02x – 1.05x** |

**Why did 116 targets in `rules_ts` pass in `windows-sandbox` while failing in `local`?**
Under `local` execution on Windows, TypeScript (`tsc`) walked out of target subdirectories and picked up root/sibling `tsconfig.json` and undeclared `@types/*` packages present in the shared `execroot`, triggering type conflicts and strict-check failures that never happened on Linux CI. Under `windows-sandbox` (`--filter-inputs`), those undeclared sibling files were invisible (`NOT_FOUND`), giving Windows developers exact behavioral parity with Linux CI!

---

## 4. Operational Notes: `rules_js` and Windows Runfiles

Testing `aspect-build/rules_js` and Node.js monorepos surfaced three important Windows-specific interactions that are now handled automatically by the Bazel patch + `BazelSandbox.exe`, worth knowing when configuring JS/TS builds:

1. **Always enable `startup --windows_enable_symlinks` and `build --enable_runfiles`:**
   Without `--windows_enable_symlinks`, Bazel materializes runfiles trees by copying thousands of `node_modules` files per test target rather than creating lightweight NTFS junctions/symlinks. Ensure Windows Developer Mode (or `SeCreateSymbolicLinkPrivilege`) is enabled on build machines.
2. **Runfiles manifest trio (`MANIFEST`, `_manifest`, `.symlink_tree_manifest`):**
   On Windows, `rules_js` launchers (`js_binary.bat` / `@bazel/runfiles`) inspect both `<target>.exe.runfiles\MANIFEST` and sibling `<target>.exe.runfiles_manifest` files, and resolve symlink entries back to `Artifact.getPath()` in the output base or external repository cache. `WindowsSandboxedSpawnRunner.collectReadablePaths` automatically grants all three plus backing `Artifact.getPath()` locations so symlinked `node_modules` packages resolve cleanly under `--filter-inputs`.
3. **Bundler scratch caches (`.vite-temp`, `.cache`, `node_modules/.cache`):**
   Tools like Vite, Vitest, and Rollup write ephemeral caches inside `execroot` next to `package.json` or inside `node_modules`. Default-on `--write-overlay` redirects these writes transparently into `<sandboxPath>\bzlsbx-*\overlay` so actions succeed without mutating shared `node_modules` directories.
