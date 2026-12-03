// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#pragma warning (push)
// This STL library produces a CS4710 (a function marked for inlining the compiler could not inline)
// https://learn.microsoft.com/en-us/cpp/error-messages/compiler-warnings/compiler-warning-level-4-c4710?view=msvc-170
#pragma warning (disable:4710)
#include <algorithm>
#pragma warning (pop)

#include "stdafx.h"
#include "StringOperations.h"
#include <cwctype>

#include <pathcch.h>

#define _MAX_EXTENDED_DIR_LENGTH (_MAX_EXTENDED_PATH_LENGTH - _MAX_DRIVE - _MAX_FNAME - _MAX_EXT - 4)
#define _MAX_EXTENDED_PATH_LENGTH 32768 // see https://docs.microsoft.com/en-us/cpp/c-runtime-library/path-field-limits?view=vs-2019

// warning C26472: Don't use a static_cast for arithmetic conversions. Use brace initialization, gsl::narrow_cast or gsl::narrow (type.1).
// warning C26493: Don't use C-style casts (type.4).
// warning C26461: The pointer argument 'pBuffer1' for function 'AreBuffersEqual' can be marked as a pointer to const
// warning C26446: Prefer to use gsl::at() instead of unchecked subscript operator (bounds.4).
// warning C26482: Only index into arrays using constant expressions (bounds.2).
// 
#pragma warning( disable : 26472 26493 26461 26446 26482 )

// Magic numbers known to provide good hash distributions.
// See here: http://www.isthe.com/chongo/tech/comp/fnv/

constexpr DWORD Fnv1Prime32 = 16777619;
constexpr DWORD Fnv1Basis32 = static_cast<const unsigned int>(2166136261);

constexpr inline static DWORD _Fold(DWORD hash, BYTE value) noexcept
{
    return (hash * Fnv1Prime32) ^ (DWORD)value;
}

constexpr inline static DWORD Fold(DWORD hash, WORD value) noexcept
{
    return _Fold(_Fold(hash, (BYTE)value), (BYTE)(((WORD)value) >> 8));
}

DWORD WINAPI HashPath(
    __in_ecount(nLength)        PCPathChar pPath,
    __in                        size_t nLength) noexcept
{
    assert(pPath != nullptr);

    // not the fastest hashing implementation, but gives awesome distribution
    DWORD hash = Fnv1Basis32;
    size_t i;
    for (i = 0; i < nLength; i++) {
        const PathChar c = NormalizePathChar(pPath[i]);
        hash = Fold(hash, c);
    }

    return hash;
}

BOOL WINAPI ArePathsEqual(
    __in_ecount(nLength)        PCPathChar pPath,
    __in_ecount(nLength + 1)    PCPathChar pNormalizedPath,
    __in                        size_t nLength) noexcept
{
    assert(pPath != nullptr);
    assert(pNormalizedPath != nullptr);

    size_t i;
    for (i = 0; i < nLength; i++) {
        const PathChar c = NormalizePathChar(pPath[i]);
        if (c != pNormalizedPath[i]) {
            return false;
        }
    }

    return !pNormalizedPath[i];
}

bool HasPrefix(PCPathChar str, PCPathChar prefix) noexcept
{
    assert(str != nullptr);
    assert(prefix != nullptr);

    for (size_t i = 0;; i++) {
        if (str[i] == 0) {
            return prefix[i] == 0;
        }

        if (prefix[i] == 0) {
            return true;
        }

        if (!IsPathCharEqual(str[i], prefix[i])) {
            return false;
        }
    }
}

#pragma warning(push)
// warning C6387: 'suffix' could be '0'.
#pragma warning( disable : 6387 )
bool HasSuffix(PCPathChar str, size_t str_length, PCPathChar suffix) noexcept
{
    assert(str != nullptr);
    assert(suffix != nullptr);

    const size_t suffix_length = pathlen(suffix);
    if (suffix_length > str_length) {
        return false;
    }

    for (size_t i = 0; i < suffix_length; i++) {
        const PathChar c1 = str[str_length - i - 1];
        const PathChar c2 = suffix[suffix_length - i - 1];
        if (!IsPathCharEqual(c1, c2)) {
            return false;
        }
    }

    return true;
}
#pragma warning(pop)

size_t FindFinalPathSeparator(PCPathChar const path) noexcept
{
    assert(path != nullptr);

    size_t newTerminatorPosition = 0;
    size_t currentPosition = 0;

    wchar_t current;
    while ((current = path[currentPosition]) != L'\0') {
        if (IsDirectorySeparator(current)) {
            newTerminatorPosition = currentPosition;
        }

        currentPosition++;
    }

    // newTerminatorPosition is now either the position of the last separator, or 0 (entire string).
    return newTerminatorPosition;
}

size_t GetRootLength(PCPathChar path) noexcept
{
    if (path == nullptr)
    {
        return 0;
    }

    size_t i = 0;
    size_t volumeSeparatorLength = 2;  // Length to the colon "C:"
    size_t uncRootLength = 2;          // Length to the start of the server name "\\"

    const bool extendedSyntax = HasPrefix(path, NT_LONG_PATH_PREFIX) || HasPrefix(path, NT_PATH_PREFIX);
    const bool extendedUncSyntax = HasPrefix(path, LONG_UNC_PATH_PREFIX);
    const size_t pathLength = pathlen(path);

    if (extendedSyntax)
    {
        // Shift the position we look for the root from to account for the extended prefix
        if (extendedUncSyntax)
        {
            // "\\" -> "\\?\UNC\"
            uncRootLength = pathlen(LONG_UNC_PATH_PREFIX);
        }
        else
        {
            // "C:" -> "\\?\C:"
            volumeSeparatorLength += pathlen(NT_LONG_PATH_PREFIX);
        }
    }

    if ((!extendedSyntax || extendedUncSyntax) && pathLength > 0 && IsDirectorySeparator(path[0]))
    {
        // UNC or simple rooted path (e.g. "\foo", NOT "\\?\C:\foo")

        i = 1; //  Drive rooted (\foo) is one character
        if (extendedUncSyntax || (pathLength > 1 && IsDirectorySeparator(path[1])))
        {
            // UNC (\\?\UNC\ or \\), scan past the next two directory separators at most
            // (e.g. to \\?\UNC\Server\Share or \\Server\Share\)
            i = uncRootLength;
            int n = 2;
            while (i < pathLength && (!IsDirectorySeparator(path[i]) || --n > 0))
            {
                ++i;
            }
        }
    }
    else if (pathLength >= volumeSeparatorLength && path[volumeSeparatorLength - 1] == L':')
    {
        // Path is at least longer than where we expect a colon, and has a colon (\\?\A:, A:)
        // If the colon is followed by a directory separator, move past it
        i = volumeSeparatorLength;
        if (pathLength >= volumeSeparatorLength + 1 && IsDirectorySeparator(path[volumeSeparatorLength]))
        {
            ++i;
        }
    }

    return i;
}

#pragma warning( push )
// warning C26485: Expression 'buffer': No array to pointer decay (bounds.3).
#pragma warning( disable : 26485 )
std::wstring NormalizePath(const std::wstring& path)
{
    if (GetRootLength(path.c_str()) == 0)
    {
        return std::wstring(path);
    }

    std::wstring normalizedPath;
    if (path.length() < MAX_PATH)
    {
        PathChar buffer[MAX_PATH];

        // Deliberately not using PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS to align the long-name capability with
        // what the process is capable of natively.
        PathCchCanonicalizeEx(buffer, MAX_PATH, path.c_str(), PATHCCH_ALLOW_LONG_PATHS);
        normalizedPath.assign(buffer);
    }
    else
    {
        auto buffer = std::make_unique<PathChar[]>(PATHCCH_MAX_CCH);

        // Deliberately not using PATHCCH_FORCE_ENABLE_LONG_NAME_PROCESS to align the long-name capability with
        // what the process is capable of natively.
        PathCchCanonicalizeEx(buffer.get(), PATHCCH_MAX_CCH, path.c_str(), PATHCCH_ALLOW_LONG_PATHS);
        normalizedPath.assign(buffer.get());
    }

    return normalizedPath;
}
#pragma warning( pop )

std::wstring PathCombine(const std::wstring& fragment1, const std::wstring& fragment2) noexcept
{
    if (fragment2.size() == 0)
    {
        return fragment1;
    }

    if (fragment1.size() == 0)
    {
        return fragment2;
    }

    if (GetRootLength(fragment2.c_str()) > 0)
    {
        return fragment2;
    }

    const auto ch = fragment1.back();

    return ch != NT_DIRECTORY_SEPARATOR && ch != UNIX_DIRECTORY_SEPARATOR && ch != NT_VOLUME_SEPARATOR
        ? fragment1 + NT_DIRECTORY_SEPARATOR + fragment2
        : fragment1 + fragment2;
}