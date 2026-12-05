// tool_resolver.h - Child executable path resolution & PE machine inspection.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <windows.h>

#include <string>
#include <string_view>
#include <vector>

namespace bazelsandbox {

bool HasExtensionInBasename(std::wstring_view tool);

// Parses a semicolon-delimited raw Windows `Environment\Path` string, substituting
// `%SystemRoot%` / `%windir%` with `winDir`, expanding environment variables, and
// returning the deduplicated absolute directories that reside equal to or strictly
// under `winDir` (preserving hermeticity against third-party host directories).
std::vector<std::wstring> ParseSystemRootScopedPathEntries(
    std::wstring rawRegistryPath,
    const std::wstring& winDir);

// Resolves `normalizedArg0` relative to `workingDir` and Windows CreateProcessW
// search rules (including the `%SystemRoot%`-scoped OS Path fallback when `PATH`
// is unset or empty). When `envOpts` specifies `-e` or `-E`, resolves against the
// effective child `PATH` rather than the launcher's parent `PATH`.
std::wstring ResolveToolPath(
    const std::wstring& normalizedArg0,
    const std::wstring& workingDir,
    const struct LauncherOptions* envOpts = nullptr);

struct ResolvedToolPaths {
    // Logical path in the action's virtual namespace (e.g. `...\bazel-out\cfg\bin\tool.exe`).
    std::wstring virtualPath;
    // Physical file path on disk (e.g. `...\bazel-out\x64_windows-fastbuild\bin\tool.exe`).
    std::wstring physicalPath;
};

ResolvedToolPaths ResolveToolPaths(
    const std::wstring& normalizedArg0,
    const std::wstring& workingDir,
    const std::vector<std::wstring>& mappedConfigs,
    const std::wstring& overlayDir = std::wstring(),
    const struct LauncherOptions* envOpts = nullptr);

// Reads IMAGE_FILE_HEADER.Machine from a PE image, returning false for non-PE
// scripts (.bat/.cmd) or unreadable files.
bool PeMachine(const std::wstring& path, USHORT* out);

}  // namespace bazelsandbox
