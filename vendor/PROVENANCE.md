# Vendored source provenance

`vendor/detours-services/` contains a permanently forked, Windows-only derivative of the native `DetoursServices` enforcement engine from [microsoft/BuildXL](https://github.com/microsoft/BuildXL), licensed under the MIT License (see [`LICENSE`](../LICENSE)).

## Upstream Attribution

| Component | Upstream Repository | Pinned Commit | License |
| --- | --- | --- | --- |
| `vendor/detours-services/` | [`microsoft/BuildXL`](https://github.com/microsoft/BuildXL) (`Public/Src/Sandbox/Windows/DetoursServices/`) | `13c5c9d4a2c80da70038cb4cf81e4833a3422f68` | MIT |
| `@detours` (fetched via `MODULE.bazel`) | [`microsoft/Detours`](https://github.com/microsoft/Detours) | `d644ce94e8c7f7f5a31591577c78134ea3ac1fae` | MIT |

## Hard-Fork Status

This enforcement engine is an **independently maintained hard fork** and does not track upstream `microsoft/BuildXL` or maintain wire-format compatibility with BuildXL's `FileAccessManifest`:

- The manifest serializer is implemented clean-room in [`src/manifest_builder.cpp`](../src/manifest_builder.cpp) (`Public/Src/Sandbox/Common/` is not vendored).
- The last close-to-upstream snapshot (prior to post-fork subsystem removals and modularization) is preserved in git history at tag **`vendored-buildxl-baseline-13c5c9d`**.

## Architectural Divergence Summary

### Removed BuildXL Subsystems
- **Cross-platform & managed-host scaffolding:** Non-Windows `#if` branches/headers, `BUILDXL_NATIVES_LIBRARY` managed P/Invoke exports (`CreateDetachedProcess`, `CreateDetouredProcess`), `ManifestIterator`, `FilesCheckedForAccess`, `PathTree`/`TreeNode`, and empty PCH `stdafx.cpp`.
- **Unused BuildXL features & wire blocks:** `SubstituteProcessExecution`, `DeviceMap`, NTFS USN verification/reporting, input timestamp virtualization, job-object breakaway child lists, path-translation tables, injection-timeout manifest header word, deferred-`NtClose` SList drain thread, ETW TraceLogging, semaphore message-count handshakes, 3-handle remote-injector/report pipes, and 27+ unused FAM flags/policy bits.
- **Redundant passthrough hooks:** Pure passthrough wrappers (`OpenFileMappingW/A`, `GetTempFileNameW/A`, `OpenFileById`, `EncryptFile*`, `DecryptFile*`, `OpenEncryptedFileRaw*`) already enforced by lower-layer `CreateFileW`/`NtCreateFile` hooks.

### Added `bazel-sandbox-windows` Capabilities
- **Hermetic input hiding (`--filter-inputs`):** Masks denied reads/probes on undeclared existing files as `ERROR_FILE_NOT_FOUND` / `STATUS_OBJECT_NAME_NOT_FOUND`, filters undeclared entries out of `NtQueryDirectoryFile`/`NtQueryDirectoryFileEx` and ANSI/Wide `FindFirstFile*` enumerations, rescues symlink/junction hops targeting declared inputs, and hooks `GetFileInformationByName`.
- **Copy-on-write scratch backing store (`--write-overlay`):** Redirects undeclared scratch writes, deletes, renames, directory metadata touches, and virtual CWD operations into a per-action backing root (`src/overlay_engine.*`) while splicing overlay children into directory enumerations and reverse-mapping `GetFinalPathNameByHandleW/A` and `GetCurrentDirectoryW/A`.
- **Network isolation (`-N` / `-n`):** Winsock connect/send/DNS hooks (`src/network_detours.*`) backstopped by `\Device\Afd` blocking in `NtCreateFile`/`NtOpenFile`.
- **Human-readable diagnostics (`-D` / `--trace`):** UTF-16LE `[pid=...] ALLOW|DENY <READ|WRITE|PROBE|NET>` file logger consumed by the launcher's deduplicated denial summary.