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

bool HasDedicatedWrapperParent(std::wstring_view root, size_t sep) noexcept
{
    if (sep == std::wstring_view::npos || sep == 0)
    {
        return false;
    }
    if (!EqualsOrdinalCi(root.substr(sep + 1), L"overlay"))
    {
        return false;
    }
    std::wstring_view parent = root.substr(0, sep);
    // Drive root ("C:") has no parent component; require at least "C:\<wrapper>".
    if (parent.size() == 2 && parent[1] == L':')
    {
        return false;
    }
    // UNC share root ("\\server\share" or "UNC\server\share") has no wrapper component.
    std::wstring_view uncRest;
    if (StartsWithOrdinalCi(parent, L"\\\\"))
    {
        uncRest = parent.substr(2);
    }
    else if (StartsWithOrdinalCi(parent, L"UNC\\"))
    {
        uncRest = parent.substr(4);
    }
    if (!uncRest.empty())
    {
        const size_t shareSep = uncRest.find(L'\\');
        if (shareSep == std::wstring_view::npos)
        {
            return false;
        }
        if (uncRest.find(L'\\', shareSep + 1) == std::wstring_view::npos)
        {
            return false;
        }
    }
    return true;
}

std::wstring ComputeOverlayStagePath(std::wstring_view backingRoot)
{
    std::wstring_view root = TrimTrailingBackslashes(backingRoot);
    if (root.empty())
    {
        return std::wstring();
    }
    std::wstring_view unprefixed = root;
    if (unprefixed.substr(0, 4) == L"\\\\?\\" || unprefixed.substr(0, 4) == L"\\??\\")
    {
        unprefixed.remove_prefix(4);
    }
    if (unprefixed.empty())
    {
        return std::wstring();
    }
    const size_t sep = unprefixed.find_last_of(L'\\');
    std::wstring stage = HasDedicatedWrapperParent(unprefixed, sep)
        ? (std::wstring(unprefixed.substr(0, sep + 1)) + L"stage")
        : (std::wstring(unprefixed) + L".bzlsbx_stage");
    return ToExtendedWin32Path(stage);
}

std::wstring ComputeOverlayExeStageDir(std::wstring_view backingRoot)
{
    std::wstring_view root = TrimTrailingBackslashes(backingRoot);
    if (root.empty() || root.substr(0, 4) == L"\\\\?\\" || root.substr(0, 4) == L"\\??\\")
    {
        if (root.substr(0, 4) == L"\\\\?\\" || root.substr(0, 4) == L"\\??\\")
        {
            root.remove_prefix(4);
        }
        if (root.empty())
        {
            return std::wstring();
        }
    }
    const size_t sep = root.find_last_of(L'\\');
    return HasDedicatedWrapperParent(root, sep)
        ? (std::wstring(root.substr(0, sep + 1)) + L"exe_stage")
        : (std::wstring(root) + L".bzlsbx_exe_stage");
}

bool ReverseMapOverlayExeStageToVirtual(
    std::wstring_view finalPath,
    std::wstring_view sourceRoot,
    std::wstring_view backingRoot,
    std::wstring& virtualOut)
{
    std::wstring_view src = TrimTrailingBackslashes(sourceRoot);
    std::wstring exeStage = ComputeOverlayExeStageDir(backingRoot);
    std::wstring_view stageRoot = TrimTrailingBackslashes(exeStage);
    if (src.empty() || stageRoot.empty())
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

    const size_t n = stageRoot.size();
    if (body.size() <= n + 1 || !StartsWithOrdinalCi(body, stageRoot) || body[n] != L'\\')
    {
        return false;
    }

    // Strip the "<slot>" directory component immediately under exeStageDir.
    std::wstring_view afterStage = body.substr(n + 1);
    const size_t slotSep = afterStage.find(L'\\');
    std::wstring_view rest =
        (slotSep == std::wstring_view::npos) ? std::wstring_view() : afterStage.substr(slotSep);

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

namespace {

enum class PathPrefixKind { None, ExtendedWin32, NtNamespace };

std::wstring NormalizeSlashesAndStripPrefix(
    std::wstring_view raw,
    PathPrefixKind& prefixKindOut)
{
    prefixKindOut = PathPrefixKind::None;
    std::wstring norm;
    norm.reserve(raw.size());
    for (wchar_t ch : raw)
    {
        norm.push_back(ch == L'/' ? L'\\' : ch);
    }
    std::wstring_view v = norm;
    if (StartsWithOrdinalCi(v, L"\\\\?\\UNC\\"))
    {
        prefixKindOut = PathPrefixKind::ExtendedWin32;
        std::wstring unc = L"\\\\";
        unc.append(v.substr(8));
        return unc;
    }
    if (StartsWithOrdinalCi(v, L"\\??\\UNC\\"))
    {
        prefixKindOut = PathPrefixKind::NtNamespace;
        std::wstring unc = L"\\\\";
        unc.append(v.substr(8));
        return unc;
    }
    if (v.substr(0, 4) == L"\\\\?\\")
    {
        prefixKindOut = PathPrefixKind::ExtendedWin32;
        return std::wstring(v.substr(4));
    }
    if (v.substr(0, 4) == L"\\??\\")
    {
        prefixKindOut = PathPrefixKind::NtNamespace;
        return std::wstring(v.substr(4));
    }
    if (StartsWithOrdinalCi(v, L"UNC\\"))
    {
        std::wstring unc = L"\\\\";
        unc.append(v.substr(4));
        return unc;
    }
    return norm;
}

std::wstring RestorePathPrefixKind(PathPrefixKind kind, std::wstring_view plainPath)
{
    if (kind == PathPrefixKind::ExtendedWin32)
    {
        return ToExtendedWin32Path(plainPath);
    }
    if (kind == PathPrefixKind::NtNamespace)
    {
        if (plainPath.substr(0, 2) == L"\\\\")
        {
            return std::wstring(L"\\??\\UNC\\") + std::wstring(plainPath.substr(2));
        }
        return std::wstring(L"\\??\\") + std::wstring(plainPath);
    }
    return std::wstring(plainPath);
}

}  // namespace

bool IsValidMappedConfigName(std::wstring_view name) noexcept
{
    if (name.empty() || name == L"." || name == L".." || EqualsOrdinalCi(name, L"cfg"))
    {
        return false;
    }
    if (name.back() == L' ' || name.back() == L'.')
    {
        return false;
    }
    for (wchar_t ch : name)
    {
        if (ch < 0x20 || ch == L'\\' || ch == L'/' || ch == L':' || ch == L';' ||
            ch == L'*' || ch == L'?' || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|')
        {
            return false;
        }
    }
    return true;
}

bool IsBazelOutRootPath(
    std::wstring_view virtualPath,
    std::wstring_view sourceRoot)
{
    PathPrefixKind dummySrcKind = PathPrefixKind::None;
    PathPrefixKind dummyVpKind = PathPrefixKind::None;
    std::wstring normSrc = NormalizeSlashesAndStripPrefix(sourceRoot, dummySrcKind);
    std::wstring normVp = NormalizeSlashesAndStripPrefix(virtualPath, dummyVpKind);
    std::wstring_view src = TrimTrailingBackslashes(normSrc);
    std::wstring_view vp = TrimTrailingBackslashes(normVp);
    if (src.empty() || vp.size() != src.size() + 10)
    {
        return false;
    }
    return StartsWithOrdinalCi(vp, src) &&
           EqualsOrdinalCi(vp.substr(src.size()), L"\\bazel-out");
}

bool TryParseBazelOutCfgSubpath(
    std::wstring_view virtualPath,
    std::wstring_view sourceRoot,
    std::wstring& subPathOut)
{
    subPathOut.clear();
    PathPrefixKind dummySrcKind = PathPrefixKind::None;
    PathPrefixKind dummyVpKind = PathPrefixKind::None;
    std::wstring normSrc = NormalizeSlashesAndStripPrefix(sourceRoot, dummySrcKind);
    std::wstring normVp = NormalizeSlashesAndStripPrefix(virtualPath, dummyVpKind);
    std::wstring_view src = TrimTrailingBackslashes(normSrc);
    if (src.empty())
    {
        return false;
    }

    constexpr std::wstring_view kCfgSuffix = L"\\bazel-out\\cfg";
    const size_t prefixLen = src.size() + kCfgSuffix.size();
    if (normVp.size() < prefixLen ||
        !StartsWithOrdinalCi(normVp, src) ||
        !StartsWithOrdinalCi(std::wstring_view(normVp).substr(src.size()), kCfgSuffix))
    {
        return false;
    }

    std::wstring_view tail = std::wstring_view(normVp).substr(prefixLen);
    if (tail.empty())
    {
        return true;
    }
    if (tail.front() != L'\\')
    {
        // Reject e.g. "<src>\bazel-out\cfg2\..." or "<src>\bazel-out\cfg:ads".
        return false;
    }
    while (!tail.empty() && tail.front() == L'\\')
    {
        tail.remove_prefix(1);
    }
    tail = TrimTrailingBackslashes(tail);
    subPathOut.assign(tail);
    return true;
}

std::wstring BuildMappedConfigPath(
    std::wstring_view sourceRoot,
    std::wstring_view configName,
    std::wstring_view subPath)
{
    PathPrefixKind dummySrcKind = PathPrefixKind::None;
    std::wstring normSrc = NormalizeSlashesAndStripPrefix(sourceRoot, dummySrcKind);
    std::wstring_view src = TrimTrailingBackslashes(normSrc);
    if (src.empty() || configName.empty())
    {
        return std::wstring();
    }

    std::wstring out;
    out.reserve(src.size() + 11 + configName.size() + (subPath.empty() ? 0 : (1 + subPath.size())));
    out.append(src);
    out.append(L"\\bazel-out\\");
    out.append(configName);
    if (!subPath.empty())
    {
        out.push_back(L'\\');
        for (wchar_t ch : subPath)
        {
            out.push_back(ch == L'/' ? L'\\' : ch);
        }
    }
    return out;
}

bool TryRewriteRealConfigToCfgVirtual(
    std::wstring_view realPath,
    std::wstring_view sourceRoot,
    const std::vector<std::wstring>& mappedConfigs,
    std::wstring& virtualOut,
    std::wstring* matchedConfigOut)
{
    if (mappedConfigs.empty())
    {
        return false;
    }
    PathPrefixKind dummySrcKind = PathPrefixKind::None;
    PathPrefixKind pathKind = PathPrefixKind::None;
    std::wstring normSrc = NormalizeSlashesAndStripPrefix(sourceRoot, dummySrcKind);
    std::wstring normPath = NormalizeSlashesAndStripPrefix(realPath, pathKind);
    std::wstring_view src = TrimTrailingBackslashes(normSrc);
    if (src.empty())
    {
        return false;
    }

    constexpr std::wstring_view kBazelOut = L"\\bazel-out\\";
    const size_t cfgStart = src.size() + kBazelOut.size();
    if (normPath.size() <= cfgStart ||
        !StartsWithOrdinalCi(normPath, src) ||
        !StartsWithOrdinalCi(std::wstring_view(normPath).substr(src.size()), kBazelOut))
    {
        return false;
    }

    std::wstring_view afterBazelOut = std::wstring_view(normPath).substr(cfgStart);
    const size_t nextSep = afterBazelOut.find(L'\\');
    std::wstring_view seg =
        (nextSep == std::wstring_view::npos) ? afterBazelOut : afterBazelOut.substr(0, nextSep);
    std::wstring_view rest =
        (nextSep == std::wstring_view::npos) ? std::wstring_view() : afterBazelOut.substr(nextSep);

    for (const std::wstring& cfg : mappedConfigs)
    {
        if (!cfg.empty() && EqualsOrdinalCi(seg, cfg))
        {
            std::wstring plainVirtual;
            plainVirtual.reserve(src.size() + 14 + rest.size());
            plainVirtual.append(src);
            plainVirtual.append(L"\\bazel-out\\cfg");
            plainVirtual.append(rest);
            virtualOut = RestorePathPrefixKind(pathKind, plainVirtual);
            if (matchedConfigOut != nullptr)
            {
                *matchedConfigOut = cfg;
            }
            return true;
        }
    }
    return false;
}

std::wstring SerializeMappedConfigsPayload(const std::vector<std::wstring>& mappedConfigs)
{
    std::wstring out;
    for (const std::wstring& cfg : mappedConfigs)
    {
        if (cfg.empty())
        {
            continue;
        }
        if (!out.empty())
        {
            out.push_back(L';');
        }
        out.append(cfg);
    }
    return out;
}

std::vector<std::wstring> ParseMappedConfigsPayload(std::wstring_view payload)
{
    std::vector<std::wstring> result;
    size_t start = 0;
    while (start <= payload.size())
    {
        const size_t sep = payload.find(L';', start);
        std::wstring_view token =
            (sep == std::wstring_view::npos)
                ? payload.substr(start)
                : payload.substr(start, sep - start);
        if (IsValidMappedConfigName(token))
        {
            bool dup = false;
            for (const std::wstring& existing : result)
            {
                if (EqualsOrdinalCi(existing, token))
                {
                    dup = true;
                    break;
                }
            }
            if (!dup)
            {
                result.emplace_back(token);
            }
        }
        if (sep == std::wstring_view::npos)
        {
            break;
        }
        start = sep + 1;
    }
    return result;
}

bool IsPreDllMainLoaderSibling(std::wstring_view fileName) noexcept
{
    const size_t dot = fileName.find_last_of(L'.');
    if (dot == std::wstring_view::npos || dot == 0 || dot + 1 >= fileName.size())
    {
        return false;
    }
    const std::wstring_view ext = fileName.substr(dot);
    return EqualsOrdinalCi(ext, L".dll") ||
           EqualsOrdinalCi(ext, L".manifest") ||
           EqualsOrdinalCi(ext, L".local") ||
           EqualsOrdinalCi(ext, L".config") ||
           EqualsOrdinalCi(ext, L".ocx") ||
           EqualsOrdinalCi(ext, L".drv") ||
           EqualsOrdinalCi(ext, L".cpl");
}

}  // namespace bazelsandbox
