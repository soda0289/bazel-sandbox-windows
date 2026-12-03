// launcher_paths.h - Path normalization and prefix predicates for BazelSandbox.exe.
//
// Pure launcher-side helpers with zero Detours dependency.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <string>
#include <string_view>

namespace bazelsandbox {

[[noreturn]] void LauncherDie(const std::wstring& msg);

// Resolves `path` via GetFullPathNameW and expands 8.3 short components on disk
// best-effort. Returns false if GetFullPathNameW fails.
bool TryToAbsolute(const std::wstring& path, std::wstring& out);
std::wstring ToAbsoluteOrDie(const std::wstring& path);

// Ordinal case-insensitive equality ignoring trailing separators (except on
// 3-character drive roots like "C:\").
bool PathEqualsOrdinalIgnoreCase(std::wstring_view a, std::wstring_view b);

// Case-insensitive test whether `path` is a strict descendant of `root`.
bool IsStrictlyUnder(std::wstring_view path, std::wstring_view root);

// Case-insensitive test whether `path` equals `root` or is strictly under it.
bool IsSameOrUnder(std::wstring_view path, std::wstring_view root);

// Parent directory of an absolute path (preserving "X:\" for root-level files).
std::wstring ParentDir(std::wstring_view path);

// Prefixes a canonical Win32 or UNC path with "\\?\" or "\\?\UNC\".
std::wstring ToExtendedPath(std::wstring_view path);

// Converts UTF-16 path text to active code page ANSI (for Detours DLL path APIs).
std::string ToAnsi(const std::wstring& w);

// Directory containing the running executable.
std::wstring ExeDir();

}  // namespace bazelsandbox
