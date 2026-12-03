// overlay_paths.h - Pure lexical path-mapping helpers for the write-overlay.
//
// Zero dependency on Detours, BuildXL PolicyResult, or global runtime state so
// these routines can be exercised directly by fast in-process unit tests.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <string>
#include <string_view>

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

}  // namespace bazelsandbox
