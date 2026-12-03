// overlay_paths.cpp - Pure lexical path-mapping helpers for the write-overlay.
//
// Licensed under the MIT License (see LICENSE).

#include "overlay_paths.h"

#include <windows.h>

namespace bazelsandbox {
namespace {

std::wstring_view TrimTrailingBackslashes(std::wstring_view s) noexcept
{
    while (!s.empty() && s.back() == L'\\')
    {
        s.remove_suffix(1);
    }
    return s;
}

bool EqualsOrdinalCi(std::wstring_view a, std::wstring_view b) noexcept
{
    if (a.size() != b.size())
    {
        return false;
    }
    if (a.empty())
    {
        return true;
    }
    return CompareStringOrdinal(
               a.data(), static_cast<int>(a.size()),
               b.data(), static_cast<int>(b.size()),
               TRUE) == CSTR_EQUAL;
}

bool StartsWithOrdinalCi(std::wstring_view text, std::wstring_view prefix) noexcept
{
    if (text.size() < prefix.size())
    {
        return false;
    }
    if (prefix.empty())
    {
        return true;
    }
    return CompareStringOrdinal(
               text.data(), static_cast<int>(prefix.size()),
               prefix.data(), static_cast<int>(prefix.size()),
               TRUE) == CSTR_EQUAL;
}

}  // namespace

void SplitNtfsStreamSuffix(
    std::wstring_view path,
    std::wstring& basePath,
    std::wstring& streamSuffix)
{
    const size_t lastSep = path.find_last_of(L"\\/");
    const size_t compStart = (lastSep == std::wstring_view::npos) ? 0 : (lastSep + 1);
    const size_t scanFrom =
        (lastSep == std::wstring_view::npos && path.size() >= 2 && path[1] == L':')
            ? 2
            : compStart;
    const size_t colonPos = path.find(L':', scanFrom);
    if (colonPos != std::wstring_view::npos)
    {
        basePath.assign(path.substr(0, colonPos));
        std::wstring_view rawStream = path.substr(colonPos);
        if (EqualsOrdinalCi(rawStream, L"::$DATA"))
        {
            streamSuffix.clear();
        }
        else
        {
            streamSuffix.assign(rawStream);
        }
    }
    else
    {
        basePath.assign(path);
        streamSuffix.clear();
    }
}

std::wstring ComputeOverlayStagePath(std::wstring_view backingRoot)
{
    std::wstring_view root = TrimTrailingBackslashes(backingRoot);
    if (root.empty())
    {
        return std::wstring();
    }
    const size_t sep = root.find_last_of(L'\\');
    std::wstring stage = (sep != std::wstring_view::npos)
        ? (std::wstring(root.substr(0, sep + 1)) + L"stage")
        : (std::wstring(root) + L".stage");
    return ToExtendedWin32Path(stage);
}

std::wstring MapVirtualToOverlayBacking(
    std::wstring_view virtualPath,
    std::wstring_view sourceRoot,
    std::wstring_view backingRoot)
{
    std::wstring_view trimmedBacking = TrimTrailingBackslashes(backingRoot);
    if (virtualPath.empty() || trimmedBacking.empty())
    {
        return std::wstring();
    }

    std::wstring baseVirtual;
    std::wstring streamSuffix;
    SplitNtfsStreamSuffix(virtualPath, baseVirtual, streamSuffix);
    if (baseVirtual.empty())
    {
        return std::wstring();
    }

    // Normalize "UNC\server\share\..." (from \\?\UNC\...) to "\\server\share\..."
    // so it matches sourceRoot regardless of Win32 vs Win32Nt UNC form.
    std::wstring normVirtual;
    std::wstring_view vp = baseVirtual;
    if (StartsWithOrdinalCi(vp, L"UNC\\"))
    {
        normVirtual = L"\\\\";
        normVirtual.append(vp.substr(4));
        vp = normVirtual;
    }

    std::wstring_view src = TrimTrailingBackslashes(sourceRoot);
    if (!src.empty())
    {
        const size_t n = src.size();
        const bool prefixMatch =
            vp.size() >= n &&
            StartsWithOrdinalCi(vp, src) &&
            (vp.size() == n || vp[n] == L'\\');
        if (prefixMatch)
        {
            std::wstring_view rest = vp.substr(n);
            std::wstring backing = ToExtendedWin32Path(trimmedBacking);
            if (!rest.empty() && rest.front() != L'\\')
            {
                backing.push_back(L'\\');
            }
            backing.append(rest);
            backing.append(streamSuffix);
            return backing;
        }
    }

    if (vp.size() < 3 || vp[1] != L':' || vp[2] != L'\\')
    {
        return std::wstring();
    }

    // Defensive fallback: full drive-letter mirror (\\?\<backingRoot>\<drive>\<rest>).
    std::wstring backing = ToExtendedWin32Path(trimmedBacking);
    backing.push_back(L'\\');
    backing.push_back(vp[0]);
    backing.append(vp.substr(2));
    backing.append(streamSuffix);
    return backing;
}

bool ReverseMapOverlayBackingToVirtual(
    std::wstring_view finalPath,
    std::wstring_view sourceRoot,
    std::wstring_view backingRoot,
    std::wstring& virtualOut)
{
    std::wstring_view src = TrimTrailingBackslashes(sourceRoot);
    std::wstring_view root = TrimTrailingBackslashes(backingRoot);
    if (src.empty() || root.empty())
    {
        return false;
    }

    enum class PrefixKind { None, ExtendedWin32, NtNamespace };
    PrefixKind prefixKind = PrefixKind::None;
    std::wstring uncBody;
    std::wstring_view body = finalPath;
    if (StartsWithOrdinalCi(body, L"\\\\?\\UNC\\"))
    {
        prefixKind = PrefixKind::ExtendedWin32;
        uncBody = L"\\\\";
        uncBody.append(body.substr(8));
        body = uncBody;
    }
    else if (StartsWithOrdinalCi(body, L"\\??\\UNC\\"))
    {
        prefixKind = PrefixKind::NtNamespace;
        uncBody = L"\\\\";
        uncBody.append(body.substr(8));
        body = uncBody;
    }
    else if (body.substr(0, 4) == L"\\\\?\\")
    {
        prefixKind = PrefixKind::ExtendedWin32;
        body.remove_prefix(4);
    }
    else if (body.substr(0, 4) == L"\\??\\")
    {
        prefixKind = PrefixKind::NtNamespace;
        body.remove_prefix(4);
    }

    const size_t n = root.size();
    if (body.size() < n || !StartsWithOrdinalCi(body, root))
    {
        return false;
    }
    if (body.size() != n && body[n] != L'\\')
    {
        return false;
    }

    std::wstring_view rest = body.substr(n);
    virtualOut.clear();
    if (prefixKind == PrefixKind::ExtendedWin32)
    {
        virtualOut = ToExtendedWin32Path(src);
    }
    else if (prefixKind == PrefixKind::NtNamespace)
    {
        if (src.substr(0, 2) == L"\\\\")
        {
            virtualOut = L"\\??\\UNC\\";
            virtualOut.append(src.substr(2));
        }
        else
        {
            virtualOut = L"\\??\\";
            virtualOut.append(src);
        }
    }
    else
    {
        virtualOut.assign(src);
    }
    virtualOut.append(rest);
    return true;
}

bool IsPathUnderRootOrdinalCi(std::wstring_view path, std::wstring_view root)
{
    std::wstring_view trimmedRoot = TrimTrailingBackslashes(root);
    if (trimmedRoot.empty())
    {
        return false;
    }
    std::wstring uncNormalized;
    if (StartsWithOrdinalCi(path, L"\\\\?\\UNC\\") || StartsWithOrdinalCi(path, L"\\??\\UNC\\"))
    {
        uncNormalized = L"\\\\";
        uncNormalized.append(path.substr(8));
        path = uncNormalized;
    }
    else if (path.substr(0, 4) == L"\\\\?\\" || path.substr(0, 4) == L"\\??\\")
    {
        path.remove_prefix(4);
    }
    const size_t n = trimmedRoot.size();
    return path.size() >= n &&
           StartsWithOrdinalCi(path, trimmedRoot) &&
           (path.size() == n || path[n] == L'\\');
}

std::wstring StripExtendedPrefixForChild(std::wstring_view backingPath)
{
    if (StartsWithOrdinalCi(backingPath, L"\\\\?\\UNC\\"))
    {
        std::wstring plain = L"\\\\";
        plain.append(backingPath.substr(8));
        return (plain.size() >= MAX_PATH) ? std::wstring(backingPath) : plain;
    }
    if (backingPath.substr(0, 4) != L"\\\\?\\")
    {
        return std::wstring(backingPath);
    }
    std::wstring_view plain = backingPath.substr(4);
    if (plain.size() >= MAX_PATH)
    {
        return std::wstring(backingPath);
    }
    return std::wstring(plain);
}

std::wstring JoinDirectoryAndName(std::wstring_view dir, std::wstring_view name)
{
    while (!dir.empty() && (dir.back() == L'\\' || dir.back() == L'/'))
    {
        dir.remove_suffix(1);
    }
    std::wstring out;
    out.reserve(dir.size() + 1 + name.size());
    out.append(dir);
    out.push_back(L'\\');
    out.append(name);
    return out;
}

std::wstring ToExtendedWin32Path(std::wstring_view path)
{
    if (path.empty())
    {
        return std::wstring();
    }
    if (path.substr(0, 4) == L"\\\\?\\")
    {
        return std::wstring(path);
    }
    if (path.substr(0, 4) == L"\\??\\")
    {
        return std::wstring(L"\\\\?\\") + std::wstring(path.substr(4));
    }
    if (path.substr(0, 2) == L"\\\\")
    {
        return std::wstring(L"\\\\?\\UNC\\") + std::wstring(path.substr(2));
    }
    return std::wstring(L"\\\\?\\") + std::wstring(path);
}

}  // namespace bazelsandbox
