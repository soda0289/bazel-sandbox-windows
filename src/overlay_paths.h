// overlay_paths.h - Pure lexical path-mapping helpers for the write-overlay.
//
// Zero dependency on Detours, BuildXL PolicyResult, or global runtime state so
// these routines can be exercised directly by fast in-process unit tests.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace bazelsandbox {

// Splits any NTFS stream suffix (e.g. ":ads" or "::$DATA" on the final path
// component) from `path` into `basePath` and `streamSuffix`. Drive-letter colons
// ("C:...") are never treated as stream separators. An explicit default unnamed
// data stream ("::$DATA", case-insensitive) normalizes to streamSuffix == "".
void SplitNtfsStreamSuffix(
    std::wstring_view path,
    std::wstring& basePath,
    std::wstring& streamSuffix);

// Computes the extended-length sibling staging directory path
// ("\\?\...\bzlsbx-<pid>-<tick>\stage") adjacent to `backingRoot`
// ("...\bzlsbx-<pid>-<tick>\overlay"). Returns "" if `backingRoot` is empty.
std::wstring ComputeOverlayStagePath(std::wstring_view backingRoot);

// Computes the plain sibling executable-staging directory path
// ("...\exe_stage") adjacent to `backingRoot` ("...\overlay"). Used to stage
// a launched .exe and its declared sibling .dll/.manifest/.config files outside
// `backingRoot` so ntdll's pre-DllMain static PE loader finds cross-config
// sibling DLLs without exposing undeclared sibling DLLs or polluting staged outputs.
std::wstring ComputeOverlayExeStageDir(std::wstring_view backingRoot);

// Reverse-maps a path inside `<exeStageDir>\<slot>\<relPath>` back to
// `<sourceRoot>\<relPath>`, preserving any leading "\\?\" or "\??\" prefix.
bool ReverseMapOverlayExeStageToVirtual(
    std::wstring_view finalPath,
    std::wstring_view sourceRoot,
    std::wstring_view backingRoot,
    std::wstring& virtualOut);

// Maps a virtual path (plain "X:\...", "\\server\share\...", or "UNC\server\share\...")
// to its extended-length backing-store path ("\\?\<backingRoot>\...").
// Strips `sourceRoot` when `virtualPath` lies within it on a segment boundary;
// otherwise falls back to a full drive-letter mirror ("\\?\<backingRoot>\C\...")
// for drive-rooted paths, or returns "" for unmappable inputs (e.g. outside-root UNC
// or volume-GUID paths).
std::wstring MapVirtualToOverlayBacking(
    std::wstring_view virtualPath,
    std::wstring_view sourceRoot,
    std::wstring_view backingRoot);

// Reverse of MapVirtualToOverlayBacking: maps a physical backing-store path
// (optionally prefixed with "\\?\" or "\??\") back to its virtual source path,
// preserving any leading "\\?\" or "\??\" prefix on `virtualOut`.
// Returns false if `sourceRoot` or `backingRoot` is empty or `finalPath` is not
// equal to or under `backingRoot` on a path-segment boundary.
bool ReverseMapOverlayBackingToVirtual(
    std::wstring_view finalPath,
    std::wstring_view sourceRoot,
    std::wstring_view backingRoot,
    std::wstring& virtualOut);

// Case-insensitive ordinal check whether `path` (after stripping any leading
// "\\?\" or "\??\" prefix) equals `root` or is a strict child under `root` on a
// "\" segment boundary.
bool IsPathUnderRootOrdinalCi(std::wstring_view path, std::wstring_view root);

// Strips a leading "\\?\" prefix from `backingPath` when the resulting plain path
// fits within MAX_PATH (< 260 chars) and is not a "\\?\UNC\" path; otherwise returns
// `backingPath` unchanged.
std::wstring StripExtendedPrefixForChild(std::wstring_view backingPath);

// Joins `dir` (trimming trailing '\' or '/') and `name` with a single '\'.
std::wstring JoinDirectoryAndName(std::wstring_view dir, std::wstring_view name);

// Converts a Win32, UNC, or "\??\" path to extended-length "\\?\" / "\\?\UNC\" form.
std::wstring ToExtendedWin32Path(std::wstring_view path);

// ----------------------------------------------------------------------------
// Bazel Path Mapping (`--map-config <cfg>`) pure lexical helpers
// ----------------------------------------------------------------------------

// Validates a single Bazel configuration mnemonic segment for `--map-config <name>`.
// Must be non-empty, not "." or "..", not "cfg" (case-insensitive), and free of
// path separators, colons, semicolons, wildcards, and control characters.
bool IsValidMappedConfigName(std::wstring_view name) noexcept;

// Checks whether `virtualPath` (after stripping any leading "\\?\" or "\??\" and
// normalizing '/' to '\') equals `<sourceRoot>\bazel-out` case-insensitively.
bool IsBazelOutRootPath(
    std::wstring_view virtualPath,
    std::wstring_view sourceRoot);

// Checks whether `virtualPath` equals `<sourceRoot>\bazel-out\cfg` (`subPathOut`
// set to "") or `<sourceRoot>\bazel-out\cfg\<subPath>` (`subPathOut` set to
// `<subPath>` normalized with '\' separators and any NTFS stream suffix preserved).
bool TryParseBazelOutCfgSubpath(
    std::wstring_view virtualPath,
    std::wstring_view sourceRoot,
    std::wstring& subPathOut);

// Constructs `<sourceRoot>\bazel-out\<configName>` (when `subPath` is empty) or
// `<sourceRoot>\bazel-out\<configName>\<subPath>`.
std::wstring BuildMappedConfigPath(
    std::wstring_view sourceRoot,
    std::wstring_view configName,
    std::wstring_view subPath);

// Checks whether `realPath` starts with `<sourceRoot>\bazel-out\<C_i>` (for any
// `C_i` in `mappedConfigs`, matched case-insensitively on a segment boundary) and,
// if so, rewrites that `<C_i>` segment to `cfg` in `virtualOut`, preserving any
// leading "\\?\" or "\??\" prefix on `realPath`. Optionally writes the matched
// `C_i` entry into `*matchedConfigOut`.
bool TryRewriteRealConfigToCfgVirtual(
    std::wstring_view realPath,
    std::wstring_view sourceRoot,
    const std::vector<std::wstring>& mappedConfigs,
    std::wstring& virtualOut,
    std::wstring* matchedConfigOut = nullptr);

// Serializes `mappedConfigs` into a semicolon-delimited string for the FAM payload
// (empty string when `mappedConfigs` is empty), and parses it back preserving order.
std::wstring SerializeMappedConfigsPayload(const std::vector<std::wstring>& mappedConfigs);
std::vector<std::wstring> ParseMappedConfigsPayload(std::wstring_view payload);

// Returns true if `fileName` has an extension consulted by ntdll's pre-DllMain
// static PE loader or SxS activation context (.dll, .manifest, .local, .config,
// .ocx, .drv, .cpl), case-insensitively. Sibling .exe/.pdb/.obj/.a files are NOT
// pre-DllMain loader siblings and never need hardlink/copy staging into exe_stage.
bool IsPreDllMainLoaderSibling(std::wstring_view fileName) noexcept;

}  // namespace bazelsandbox
