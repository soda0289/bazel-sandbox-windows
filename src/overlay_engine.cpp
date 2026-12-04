// overlay_engine.cpp - Bazel write-overlay (Model W) redirect + input-filter helpers.
//
// Project-owned code. Implements the write-overlay backing-store redirection
// and input-filter visibility predicates used by src/enforcement/Hooks*.cpp.
// See docs/architecture.md.
//
// Licensed under the MIT License (see LICENSE).

#include "stdafx.h"

#include "overlay_engine.h"
#include "overlay_paths.h"

#include "DetouredScope.h"
#include "HandleOverlay.h"
#include "DetoursHelpers.h"
#include "FileAccessHelpers.h"
#include "PolicyResult.h"
#include "globals.h"

#include <algorithm>
#include <cwctype>
#include <set>

// ---------------------------------------------------------------------------
// Model W write-overlay + Bazel Path Mapping (`--map-config` / `--stage-outputs`).
// ---------------------------------------------------------------------------

static std::wstring ToExtendedWin32Path(const std::wstring& p)
{
    if (p.empty())
    {
        return std::wstring();
    }
    if (p.compare(0, 4, L"\\\\?\\") == 0)
    {
        return p;
    }
    if (p.compare(0, 4, L"\\??\\") == 0)
    {
        return L"\\\\?\\" + p.substr(4);
    }
    if (p.compare(0, 2, L"\\\\") == 0)
    {
        return L"\\\\?\\UNC\\" + p.substr(2);
    }
    return L"\\\\?\\" + p;
}

static std::wstring TrimmedSourceRoot()
{
    std::wstring s(g_bazelOverlaySourceRoot != nullptr ? g_bazelOverlaySourceRoot : L"");
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/'))
    {
        s.pop_back();
    }
    return s;
}

static bool IsUnderOverlaySourceRoot(const std::wstring& virtualPathNoPrefix, bool strict)
{
    const std::wstring src = TrimmedSourceRoot();
    if (src.empty() || !bazelsandbox::IsPathUnderRootOrdinalCi(virtualPathNoPrefix, src))
    {
        return false;
    }
    if (!strict)
    {
        return true;
    }
    std::wstring trimmed = virtualPathNoPrefix;
    while (trimmed.size() > 3 && (trimmed.back() == L'\\' || trimmed.back() == L'/'))
    {
        trimmed.pop_back();
    }
    return CompareStringOrdinal(trimmed.c_str(), -1, src.c_str(), -1, TRUE) != CSTR_EQUAL;
}

bool IsPathInWriteOverlayBacking(const std::wstring& path)
{
    return ShouldWriteOverlay()
        && g_bazelWriteOverlayRoot != nullptr
        && g_bazelWriteOverlayRoot[0] != L'\0'
        && bazelsandbox::IsPathUnderRootOrdinalCi(path, g_bazelWriteOverlayRoot);
}

bool IsBazelCfgVirtualPath(const std::wstring& virtualPathNoPrefix, std::wstring* subPathOut)
{
    if (g_bazelMappedConfigs == nullptr || g_bazelMappedConfigs->empty() ||
        g_bazelOverlaySourceRoot == nullptr || g_bazelOverlaySourceRoot[0] == L'\0')
    {
        return false;
    }
    std::wstring sub;
    if (!bazelsandbox::TryParseBazelOutCfgSubpath(virtualPathNoPrefix, g_bazelOverlaySourceRoot, sub))
    {
        return false;
    }
    if (subPathOut != nullptr)
    {
        *subPathOut = std::move(sub);
    }
    return true;
}

bool IsMappedBazelOutRoot(const PolicyResult& directoryPolicyResult)
{
    if (g_bazelMappedConfigs == nullptr || g_bazelMappedConfigs->empty() ||
        g_bazelOverlaySourceRoot == nullptr || g_bazelOverlaySourceRoot[0] == L'\0')
    {
        return false;
    }
    const wchar_t* virt = directoryPolicyResult.GetTranslatedPathWithoutTypePrefix();
    return virt != nullptr && bazelsandbox::IsBazelOutRootPath(virt, g_bazelOverlaySourceRoot);
}

bool ShouldRedirectToOverlay(const PolicyResult& pr)
{
    if (!ShouldWriteOverlay()
        || g_bazelWriteOverlayRoot == nullptr
        || g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return false;
    }
    if (pr.OverrideAllowWriteForExistingFiles())
    {
        return true;
    }
    const wchar_t* rawVirt = pr.GetTranslatedPathWithoutTypePrefix();
    if (rawVirt == nullptr || rawVirt[0] == L'\0')
    {
        return false;
    }
    const std::wstring virt(rawVirt);
    if (ShouldStageOutputs() && IsUnderOverlaySourceRoot(virt, /*strict=*/true))
    {
        return true;
    }
    if (g_bazelMappedConfigs != nullptr && !g_bazelMappedConfigs->empty() &&
        g_bazelOverlaySourceRoot != nullptr && g_bazelOverlaySourceRoot[0] != L'\0')
    {
        if (IsBazelCfgVirtualPath(virt) ||
            bazelsandbox::IsBazelOutRootPath(virt, g_bazelOverlaySourceRoot))
        {
            return true;
        }
    }
    return false;
}

// Map a virtual (plain "X:\...") path to its backing-store path by stripping the
// overlay source root (g_bazelOverlaySourceRoot) and appending the remainder under
// the backing root, e.g. with source root C:\ws and backing \\?\<root>,
// C:\ws\a\b.txt -> \\?\<root>\a\b.txt. The \\?\ prefix keeps deep paths under the
// MAX_PATH ceiling. The source-root strip is case-insensitive and tolerant of a
// trailing separator on either side. If the source root is unset or the virtual
// path is not under it (should not happen: the redirect cone == the source root by
// construction), we fall back to a full drive-letter mirror (\\?\<root>\C\ws\...)
// as defensive insurance. Returns "" if the input is not a drive-letter path.
// Splits any NTFS stream suffix (e.g. ":ads" or "::$DATA" on the final path
// component) from `path` into `basePath` and `streamSuffix`. Drive-letter colons
// ("C:...") are never treated as stream separators.
static void SplitNtfsStreamSuffix(
    const std::wstring& path,
    std::wstring& basePath,
    std::wstring& streamSuffix)
{
    bazelsandbox::SplitNtfsStreamSuffix(path, basePath, streamSuffix);
}

// Compute the process-private sibling staging directory ("...\bzlsbx-<pid>-<tick>\stage")
// adjacent to g_bazelWriteOverlayRoot ("...\bzlsbx-<pid>-<tick>\overlay") so copy-up
// temporary files sit on the same volume outside the enumerated overlay tree.
static std::wstring OverlayStageDir()
{
    if (g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return std::wstring();
    }
    std::wstring extStage = bazelsandbox::ComputeOverlayStagePath(g_bazelWriteOverlayRoot);
    if (!extStage.empty())
    {
        CreateDirectoryW(extStage.c_str(), nullptr);
    }
    return extStage;
}

std::wstring OverlayBackingPath(const std::wstring& virtualPath)
{
    if (g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return std::wstring();
    }
    const std::wstring_view srcRoot =
        (g_bazelOverlaySourceRoot != nullptr) ? std::wstring_view(g_bazelOverlaySourceRoot) : std::wstring_view{};
    return bazelsandbox::MapVirtualToOverlayBacking(virtualPath, srcRoot, g_bazelWriteOverlayRoot);
}

bool OverlayCanMapPath(const std::wstring& virtualPathNoPrefix)
{
    if (!ShouldWriteOverlay() || g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return false;
    }
    return !OverlayBackingPath(virtualPathNoPrefix).empty();
}

bool OverlayVirtualParentExists(const std::wstring& virtualPathNoPrefix)
{
    if (!ShouldWriteOverlay() || g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return false;
    }
    std::wstring baseVirtual;
    std::wstring streamSuffix;
    SplitNtfsStreamSuffix(virtualPathNoPrefix, baseVirtual, streamSuffix);
    const size_t vsep = baseVirtual.find_last_of(L'\\');
    if (vsep == std::wstring::npos || vsep == 0)
    {
        return false;
    }
    const std::wstring vParent = baseVirtual.substr(0, vsep);
    const std::wstring parentBacking = OverlayBackingPath(vParent);
    if (!parentBacking.empty() && OverlayIsDirectory(parentBacking))
    {
        return true;
    }
    if (IsBazelCfgVirtualPath(vParent))
    {
        std::wstring parentLower;
        bool parentIsDir = false;
        return ResolveLowerMappedPath(vParent, parentLower, &parentIsDir) && parentIsDir;
    }
    return false;
}

// Reverse of OverlayBackingPath: map a physical backing-store path back to the
// virtual (real cone) path it stands in for, so a tool that canonicalizes an
// overlay-redirected handle observes the LOGICAL execroot path, not the private
// backing location.
bool ReverseOverlayFinalPath(const std::wstring& finalPath, std::wstring& out)
{
    if (!ShouldWriteOverlay()
        || g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0'
        || g_bazelOverlaySourceRoot == nullptr || g_bazelOverlaySourceRoot[0] == L'\0')
    {
        return false;
    }
    return bazelsandbox::ReverseMapOverlayBackingToVirtual(
        finalPath, g_bazelOverlaySourceRoot, g_bazelWriteOverlayRoot, out);
}

bool CanonicalizeVirtualHandleFinalPath(const std::wstring& finalPath, std::wstring& out)
{
    if (!ShouldWriteOverlay()
        || g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0'
        || g_bazelOverlaySourceRoot == nullptr || g_bazelOverlaySourceRoot[0] == L'\0')
    {
        return false;
    }

    std::wstring current = finalPath;
    bool changed = false;

    std::wstring rev;
    if (bazelsandbox::ReverseMapOverlayBackingToVirtual(
            current, g_bazelOverlaySourceRoot, g_bazelWriteOverlayRoot, rev))
    {
        current = std::move(rev);
        changed = true;
    }
    else if (bazelsandbox::ReverseMapOverlayExeStageToVirtual(
                 current, g_bazelOverlaySourceRoot, g_bazelWriteOverlayRoot, rev))
    {
        current = std::move(rev);
        changed = true;
    }

    if (g_bazelMappedConfigs != nullptr && !g_bazelMappedConfigs->empty())
    {
        std::wstring cfgVirt;
        if (bazelsandbox::TryRewriteRealConfigToCfgVirtual(
                current, g_bazelOverlaySourceRoot, *g_bazelMappedConfigs, cfgVirt))
        {
            current = std::move(cfgVirt);
            changed = true;
        }
    }

    if (changed)
    {
        out = std::move(current);
        return true;
    }
    return false;
}

// Reverse-map a TOP-LEVEL backing-rooted open back to its virtual execroot path, in
// \??\ NT form, for substitution into an NtCreateFile/ZwCreateFile ObjectAttributes.
//
// When a child process is launched with its current directory set to an overlay-only
// scratch dir, the OS records the concrete BACKING directory in the PEB (the virtual
// dir has no on-disk counterpart). ntdll's RtlDosPathNameToNtPathName_U therefore
// joins RELATIVE paths (e.g. "..\input") against the backing store BEFORE any of our
// file hooks run, so the NT-layer hook sees an already-absolute BACKING path with
// RootDirectory==NULL and misses the real declared input. A PEB rewrite cannot fix
// this reliably (ntdll caches the cwd length, so lengthening fails); usvfs shows the
// robust fix is at the hook layer. Reverse-mapping the incoming backing path back to
// its virtual path here lets the normal overlay resolution run on the logical path:
// backing-first (a scratch file already written to the cwd redirects to backing) then
// real-fallback (a relative reference to a real declared input opens the real file).
//
// Only reached for TOP-LEVEL opens: our own overlay redirects call Real_ directly with
// DetouredScope disabled, so they never re-enter the hook and are never reverse-mapped.
// `incoming` is the canonicalized path string (plain, no type prefix). Returns false
// (no substitution) when the path is not under the backing root or the overlay is off.
bool ReverseMapOverlayBackingOpen(const wchar_t* incoming, std::wstring& outNt)
{
    if (incoming == nullptr || incoming[0] == L'\0')
    {
        return false;
    }
    std::wstring virtualPath;
    if (!ReverseOverlayFinalPath(std::wstring(incoming), virtualPath))
    {
        return false;  // not under the backing root (or overlay disabled)
    }
    // Strip any \\?\ / \??\ prefix ReverseOverlayFinalPath preserved, then emit \??\
    // NT form (the form NtCreateFile expects for an absolute RootDirectory==NULL open).
    if (virtualPath.compare(0, 4, L"\\\\?\\") == 0 || virtualPath.compare(0, 4, L"\\??\\") == 0)
    {
        virtualPath.erase(0, 4);
    }
    if (virtualPath.size() < 3 || virtualPath[1] != L':')
    {
        return false;  // expect a drive-letter virtual path
    }
    // The incoming path IS under the overlay backing root. If it physically exists, this
    // is a genuine access to the action's OWN backing content (the backing root is granted
    // AllowAll), so pass it through unmapped — EXCEPT for existing directories under
    // virtual `bazel-out\cfg[...]` (whose handle policy must carry the virtual path so
    // directory enumeration splices lower mapped `<cfg_i>` entries as well).
    {
        std::wstring checkPath(incoming);
        if (checkPath.compare(0, 4, L"\\??\\") == 0) checkPath.replace(0, 4, L"\\\\?\\");
        if (OverlayPathExists(checkPath) &&
            !(IsBazelCfgVirtualPath(virtualPath) && OverlayIsDirectory(checkPath)))
        {
            return false;
        }
    }
    outNt = L"\\??\\" + virtualPath;
    return true;
}

// Win32-layer reverse-map: resolve an incoming Win32 path (relative OR absolute) to an
// absolute path, then map it from the backing store back to its virtual execroot path.
//
// The Win32 file hooks (Detoured_CreateFileW, GetFileAttributes*, FindFirstFileEx,
// DeleteFile, CopyFile, MoveFile, ...) intercept ABOVE ntdll and, with nested detours
// disabled, the NT-layer reverse-map in Detoured_NtCreateFile never runs for them. When
// the process cwd is an overlay-only scratch dir, a RELATIVE name resolves against the
// backing store (GetFullPathNameW uses the PEB cwd, which points at the concrete backing
// dir), and an already-absolute backing path can also be handed in (e.g. a tool that
// called GetFullPathNameW itself). In both cases the logical target is a virtual execroot
// path. Resolving via GetFullPathNameW collapses "." / ".." for us; ReverseOverlayFinalPath
// then maps backing->virtual. Substituting the result as the hook's path makes policy,
// overlay resolution (backing-first / real-fallback), and the Real_ call all operate on the
// virtual namespace. Returns false (no substitution) for paths not under the backing root
// or when the overlay is off. `out` is a plain drive-letter virtual path.
bool ReverseMapWin32Path(const wchar_t* lpFileName, std::wstring& out)
{
    if (!ShouldWriteOverlay()
        || g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0'
        || g_bazelOverlaySourceRoot == nullptr || g_bazelOverlaySourceRoot[0] == L'\0'
        || lpFileName == nullptr || lpFileName[0] == L'\0')
    {
        return false;
    }
    // Skip paths that are already NT-form or extended-length (\\?\ / \??\); those are
    // handled at the NT layer and GetFullPathNameW does not normalize them usefully.
    if (lpFileName[0] == L'\\' && (lpFileName[1] == L'\\' || lpFileName[1] == L'?'))
    {
        return false;
    }
    // Resolve relative names against the (backing) PEB cwd and collapse ".."/".".
    // GetFullPathNameW is not detoured, so this reflects the real OS resolution.
    DWORD need = GetFullPathNameW(lpFileName, 0, nullptr, nullptr);
    if (need == 0) return false;
    std::wstring abs(need, L'\0');
    DWORD got = GetFullPathNameW(lpFileName, need, &abs[0], nullptr);
    if (got == 0 || got >= need) return false;
    abs.resize(got);
    CanonicalizedPath::ExpandShortDrivePathBestEffort(abs);
    // If the resolved absolute path is a genuine, existing path under the overlay backing
    // root, pass it through unmapped (the backing root is granted AllowAll): reverse-mapping
    // an EXISTING backing file to the virtual namespace would mask its stat to NOT_FOUND
    // under --filter-inputs, desyncing stat from open. Only reverse-map ABSENT backing paths
    // (a relative name resolved against the backing cwd that targets a real declared input).
    // See ReverseMapOverlayBackingOpen for the full rationale.
    std::wstring virt;
    if (!ReverseOverlayFinalPath(abs, virt)) return false;  // not under backing root
    const std::wstring extAbs = ToExtendedWin32Path(abs);
    if (OverlayPathExists(extAbs) &&
        !(IsBazelCfgVirtualPath(virt) && OverlayIsDirectory(extAbs)))
    {
        return false;
    }
    out = std::move(virt);
    return true;
}

// detours on this thread), so no policy is re-applied. Failures are benign
// (ERROR_ALREADY_EXISTS or a parent that a later step recreates).
void EnsureBackingParentDirs(const std::wstring& backingPath)
{
    size_t start = (backingPath.compare(0, 4, L"\\\\?\\") == 0) ? 4 : 0;
    for (size_t i = start; i < backingPath.size(); ++i)
    {
        if (backingPath[i] == L'\\')
        {
            std::wstring dir = backingPath.substr(0, i);
            if (dir.size() > start)
            {
                CreateDirectoryW(dir.c_str(), nullptr);
            }
        }
    }
}

bool OverlayPathExists(const std::wstring& p)
{
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// True if `p` exists and is a directory.
bool OverlayIsDirectory(const std::wstring& p)
{
    DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool ResolveLowerMappedPath(
    const std::wstring& baseVirtual,
    std::wstring& lowerExtOut,
    bool* outIsDirectory,
    bool* outHiddenOnly,
    bool* outIsOrTraversesReparse)
{
    lowerExtOut.clear();
    if (outIsDirectory != nullptr) *outIsDirectory = false;
    if (outHiddenOnly != nullptr) *outHiddenOnly = false;
    if (outIsOrTraversesReparse != nullptr) *outIsOrTraversesReparse = false;

    std::wstring subPath;
    if (!IsBazelCfgVirtualPath(baseVirtual, &subPath))
    {
        return false;
    }

    if (subPath.empty())
    {
        const std::wstring backing = OverlayBackingPath(baseVirtual);
        if (!backing.empty())
        {
            EnsureBackingParentDirs(backing);
            CreateDirectoryW(backing.c_str(), nullptr);
            if (OverlayIsDirectory(backing))
            {
                lowerExtOut = backing;
                if (outIsDirectory != nullptr) *outIsDirectory = true;
                return true;
            }
        }
        return false;
    }

    auto resolveFinalLinkTarget = [](const std::wstring& extSrc) -> std::wstring {
        HANDLE h = CreateFileW(
            extSrc.c_str(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr);
        if (h == INVALID_HANDLE_VALUE)
        {
            return std::wstring();
        }
        wchar_t stackBuf[MAX_PATH + 1];
        DWORD n = GetFinalPathNameByHandleW(h, stackBuf, MAX_PATH + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n > 0 && n <= MAX_PATH)
        {
            CloseHandle(h);
            return std::wstring(stackBuf, n);
        }
        if (n > MAX_PATH)
        {
            std::wstring dyn(n, L'\0');
            DWORD n2 = GetFinalPathNameByHandleW(h, &dyn[0], n, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
            CloseHandle(h);
            if (n2 > 0 && n2 < n)
            {
                dyn.resize(n2);
                return dyn;
            }
        }
        else
        {
            CloseHandle(h);
        }
        return std::wstring();
    };

    auto hasReparsePointInMappedChain = [](const std::wstring& cfgRootPlain,
                                           const std::wstring& candPlain,
                                           DWORD candAttrs) -> bool {
        if ((candAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return true;
        }
        size_t sep = candPlain.find_last_of(L'\\');
        while (sep != std::wstring::npos && sep >= cfgRootPlain.size())
        {
            const std::wstring anc = candPlain.substr(0, sep);
            const DWORD ancAttrs = GetFileAttributesW(ToExtendedWin32Path(anc).c_str());
            if (ancAttrs != INVALID_FILE_ATTRIBUTES &&
                (ancAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                return true;
            }
            if (sep == 0) break;
            sep = candPlain.find_last_of(L'\\', sep - 1);
        }
        return false;
    };

    struct RescueCandidate {
        std::wstring extCand;
        bool isDir = false;
        bool isOrTraversesReparse = false;
    };
    std::vector<RescueCandidate> rescueCandidates;
    bool sawHidden = false;

    // Pass 1: Prefer directly declared/allowed candidates across all mapped
    // configurations before falling back to link-target rescue, so an undeclared
    // link in an earlier config never shadows a directly declared artifact in a
    // later config, and plain undeclared files never pay CreateFileW+GetFinalPath.
    for (const std::wstring& cfg : *g_bazelMappedConfigs)
    {
        const std::wstring cand =
            bazelsandbox::BuildMappedConfigPath(g_bazelOverlaySourceRoot, cfg, subPath);
        if (cand.empty())
        {
            continue;
        }
        const std::wstring extCand = ToExtendedWin32Path(cand);
        const DWORD attrs = GetFileAttributesW(extCand.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES)
        {
            continue;
        }
        const bool isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const std::wstring cfgRoot =
            bazelsandbox::BuildMappedConfigPath(g_bazelOverlaySourceRoot, cfg, L"");
        const bool inReparseChain = hasReparsePointInMappedChain(cfgRoot, cand, attrs);

        PolicyResult candPr;
        const bool initOk = candPr.Initialize(cand.c_str());
        bool allowed = !initOk || candPr.IsIndeterminate() ||
                       candPr.AllowRead() || (isDir && candPr.HasManifestChildNodes());
        if (allowed && inReparseChain)
        {
            // Enforce --sandbox_block_path on the resolved link target even when the
            // mapped alias itself lies under a readable scope.
            const std::wstring resolvedTarget = resolveFinalLinkTarget(extCand);
            if (!resolvedTarget.empty())
            {
                PolicyResult targetPr;
                if (targetPr.Initialize(resolvedTarget.c_str()) &&
                    !targetPr.IsIndeterminate() &&
                    targetPr.IsExplicitlyBlocked())
                {
                    allowed = false;
                }
            }
        }
        if (!allowed)
        {
            sawHidden = true;
            if (!candPr.IsExplicitlyBlocked() && inReparseChain)
            {
                rescueCandidates.push_back(RescueCandidate{
                    extCand,
                    isDir,
                    isDir ? inReparseChain : ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)});
            }
            continue;
        }
        lowerExtOut = extCand;
        if (outIsDirectory != nullptr) *outIsDirectory = isDir;
        if (outIsOrTraversesReparse != nullptr)
        {
            *outIsOrTraversesReparse = isDir
                ? inReparseChain
                : ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
        }
        return true;
    }

    // Pass 2: Rescue reparse-point / junction-traversed candidates whose resolved
    // target is a declared, non-blocked input (matching handle-resolution read fallback).
    for (const RescueCandidate& rc : rescueCandidates)
    {
        const std::wstring resolvedTarget = resolveFinalLinkTarget(rc.extCand);
        if (resolvedTarget.empty())
        {
            continue;
        }
        PolicyResult targetPr;
        if (targetPr.Initialize(resolvedTarget.c_str()) &&
            !targetPr.IsIndeterminate() &&
            !targetPr.IsExplicitlyBlocked() &&
            targetPr.IsDeclaredInput() &&
            (targetPr.AllowRead() || (rc.isDir && targetPr.HasManifestChildNodes())))
        {
            lowerExtOut = rc.extCand;
            if (outIsDirectory != nullptr) *outIsDirectory = rc.isDir;
            if (outIsOrTraversesReparse != nullptr) *outIsOrTraversesReparse = rc.isOrTraversesReparse;
            return true;
        }
    }

    if (sawHidden && outHiddenOnly != nullptr)
    {
        *outHiddenOnly = true;
    }
    return false;
}

bool ResolveVirtualOnlyDirectoryToBacking(const std::wstring& dirVirtual, std::wstring& backingDirOut)
{
    backingDirOut.clear();
    if (!ShouldWriteOverlay() || dirVirtual.empty())
    {
        return false;
    }
    if (OverlayIsDirectory(ToExtendedWin32Path(dirVirtual)))
    {
        return false;
    }
    std::wstring backingDir = OverlayBackingPath(dirVirtual);
    if (backingDir.empty())
    {
        return false;
    }
    if (OverlayIsDirectory(backingDir))
    {
        backingDirOut = std::move(backingDir);
        return true;
    }
    std::wstring lowerExt;
    bool lowerIsDir = false;
    bool lowerIsOrTraversesReparse = false;
    if (ResolveLowerMappedPath(dirVirtual, lowerExt, &lowerIsDir, nullptr, &lowerIsOrTraversesReparse) &&
        lowerIsDir && !lowerIsOrTraversesReparse)
    {
        EnsureBackingParentDirs(backingDir);
        CreateDirectoryW(backingDir.c_str(), nullptr);
        if (OverlayIsDirectory(backingDir))
        {
            backingDirOut = std::move(backingDir);
            return true;
        }
    }
    return false;
}

bool ResolveOverlayFindDirectory(
    const std::wstring& dirVirtual,
    std::wstring& searchDirOut,
    bool* outOpenedFromBacking)
{
    searchDirOut.clear();
    if (outOpenedFromBacking != nullptr) *outOpenedFromBacking = false;
    if (!ShouldWriteOverlay() || dirVirtual.empty())
    {
        return false;
    }
    if (OverlayIsDirectory(ToExtendedWin32Path(dirVirtual)))
    {
        return false;
    }
    std::wstring backingDir = OverlayBackingPath(dirVirtual);
    if (backingDir.empty())
    {
        return false;
    }
    if (OverlayIsDirectory(backingDir))
    {
        searchDirOut = std::move(backingDir);
        if (outOpenedFromBacking != nullptr) *outOpenedFromBacking = true;
        return true;
    }
    std::wstring lowerExt;
    bool lowerIsDir = false;
    bool lowerIsOrTraversesReparse = false;
    if (ResolveLowerMappedPath(dirVirtual, lowerExt, &lowerIsDir, nullptr, &lowerIsOrTraversesReparse) &&
        lowerIsDir)
    {
        if (lowerIsOrTraversesReparse)
        {
            searchDirOut = std::move(lowerExt);
            return true;
        }
        EnsureBackingParentDirs(backingDir);
        CreateDirectoryW(backingDir.c_str(), nullptr);
        if (OverlayIsDirectory(backingDir))
        {
            searchDirOut = std::move(backingDir);
            if (outOpenedFromBacking != nullptr) *outOpenedFromBacking = true;
            return true;
        }
    }
    return false;
}

bool OverlayVisibleLowerExists(const PolicyResult& policyResult, bool* outIsDirectory)
{
    if (outIsDirectory != nullptr)
    {
        *outIsDirectory = false;
    }
    const std::wstring virt(policyResult.GetTranslatedPathWithoutTypePrefix());
    if (virt.empty())
    {
        return false;
    }
    if (IsBazelCfgVirtualPath(virt))
    {
        std::wstring lowerExt;
        return ResolveLowerMappedPath(virt, lowerExt, outIsDirectory);
    }
    const std::wstring realExt = ToExtendedWin32Path(virt);
    if (!OverlayPathExists(realExt) || OverlayRealFileHiddenByFilter(policyResult))
    {
        return false;
    }
    if (outIsDirectory != nullptr)
    {
        *outIsDirectory = OverlayIsDirectory(realExt);
    }
    return true;
}

// List the immediate child names present in this action's backing store under the
// virtual directory `virtualDir` (plain "X:\..." form). This is the Model W
// "backing store is the source of truth" enumeration source (see design doc
// §6.3): the overlay entries to splice into a directory listing are exactly the
// children of the mirrored backing subdirectory, obtained via one OS directory
// scan - O(children-in-this-dir) - rather than a walk of a whole-tree index. The
// backing subdirectory exists only once some
// path under it has been redirected (EnsureBackingParentDirs mirrors ancestors),
// so an absent backing dir simply contributes nothing. "." and ".."
// are skipped. Nested FindFirstFile/FindNextFile pass through to the real API
// (DetouredScope disables nested detours on this thread), so no policy is applied
// to the backing scan itself.
void ListBackingChildren(const std::wstring& virtualDir, std::vector<std::wstring>& out)
{
    const std::wstring backingDir = OverlayBackingPath(virtualDir);
    if (backingDir.empty() || !OverlayIsDirectory(backingDir))
    {
        return;
    }

    std::wstring pattern = backingDir;
    while (!pattern.empty() && (pattern.back() == L'\\' || pattern.back() == L'/'))
    {
        pattern.pop_back();
    }
    pattern += L"\\*";

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
    {
        return;
    }
    do
    {
        const wchar_t* nm = fd.cFileName;
        if (nm[0] == L'.' && (nm[1] == L'\0' || (nm[1] == L'.' && nm[2] == L'\0')))
        {
            continue; // skip "." and ".."
        }
        out.push_back(std::wstring(nm));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void ListLowerMappedChildren(const std::wstring& virtualDir, std::vector<std::wstring>& out)
{
    std::wstring cfgSubPath;
    if (!IsBazelCfgVirtualPath(virtualDir, &cfgSubPath))
    {
        return;
    }

    const std::wstring backingDir = OverlayBackingPath(virtualDir);
    std::set<std::wstring> seenLowerNames;
    auto toLowerCopy = [](std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return s;
    };

    for (const std::wstring& cfg : *g_bazelMappedConfigs)
    {
        const std::wstring candDir =
            bazelsandbox::BuildMappedConfigPath(g_bazelOverlaySourceRoot, cfg, cfgSubPath);
        if (candDir.empty())
        {
            continue;
        }
        const std::wstring extDir = ToExtendedWin32Path(candDir);
        if (!OverlayIsDirectory(extDir))
        {
            continue;
        }

        PolicyResult candDirPolicy;
        const bool hasDirPolicy = candDirPolicy.Initialize(candDir.c_str());

        std::wstring pattern = extDir;
        while (!pattern.empty() && (pattern.back() == L'\\' || pattern.back() == L'/'))
        {
            pattern.pop_back();
        }
        pattern += L"\\*";

        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE)
        {
            continue;
        }
        do
        {
            const wchar_t* nm = fd.cFileName;
            if (nm[0] == L'.' && (nm[1] == L'\0' || (nm[1] == L'.' && nm[2] == L'\0')))
            {
                continue;
            }
            std::wstring nameStr(nm);
            const std::wstring lowerKey = toLowerCopy(nameStr);
            if (seenLowerNames.count(lowerKey) != 0)
            {
                continue;
            }
            if (!backingDir.empty())
            {
                std::wstring inBacking = bazelsandbox::JoinDirectoryAndName(backingDir, nameStr);
                if (OverlayPathExists(inBacking))
                {
                    seenLowerNames.insert(lowerKey);
                    continue;
                }
            }
            if (hasDirPolicy)
            {
                PolicyResult childPr = candDirPolicy.GetPolicyForSubpath(nameStr.c_str());
                if (!childPr.IsIndeterminate() &&
                    !(childPr.AllowRead() || childPr.HasManifestChildNodes()))
                {
                    continue;
                }
            }
            seenLowerNames.insert(lowerKey);
            out.push_back(std::move(nameStr));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

std::wstring ResolveOverlayEnumEntryPath(const std::wstring& enumDir, const std::wstring& childName)
{
    const std::wstring childVirt = bazelsandbox::JoinDirectoryAndName(enumDir, childName);
    const std::wstring backing = OverlayBackingPath(childVirt);
    if (!backing.empty() && OverlayPathExists(backing))
    {
        return backing;
    }
    std::wstring lowerExt;
    if (ResolveLowerMappedPath(childVirt, lowerExt))
    {
        return lowerExt;
    }
    return backing;
}

// Cross-TU (declared in PolicyResult.h): true if `virtualPathNoPrefix` (plain
// "X:\..." form) has a shadow in THIS action's Model W backing store. This is the
// "backing store is the source of truth" primitive (design doc §6.3): PolicyResult
// treats "exists in the backing store" as "created by this action this run", so the
// rewrite-vs-clobber decision (AllowWrite) and the enumeration/read visibility
// carve-out (HasOverlayBackingShadow) are answered from the filesystem. Because
// the backing store is shared by
// the whole action tree (per-invocation root in the manifest), this is inherently
// cross-process-consistent. Returns false whenever the overlay is inactive (no
// --write-overlay / no root). Callers are always inside an active DetouredScope,
// so the nested
// GetFileAttributesW passes through to the real API (no policy re-applied).
bool OverlayBackingExists(const std::wstring& virtualPathNoPrefix)
{
    if (!ShouldWriteOverlay() ||
        g_bazelWriteOverlayRoot == nullptr ||
        g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return false;
    }
    std::wstring baseVirtual;
    std::wstring streamSuffix;
    SplitNtfsStreamSuffix(virtualPathNoPrefix, baseVirtual, streamSuffix);
    const std::wstring baseBacking = OverlayBackingPath(baseVirtual);
    return !baseBacking.empty() && OverlayPathExists(baseBacking);
}

bool OverlayRealFileHiddenByFilter(const PolicyResult& policyResult)
{
    if (!ShouldDeniedReadsAsNotFound())
    {
        return false;
    }
    return !(policyResult.AllowRead() || policyResult.HasManifestChildNodes());
}

static void CleanupTempStageFile(const std::wstring& tmpStage)
{
    const DWORD savedErr = GetLastError();
    const DWORD attrs = GetFileAttributesW(tmpStage.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0)
    {
        SetFileAttributesW(tmpStage.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    DeleteFileW(tmpStage.c_str());
    SetLastError(savedErr);
}

bool StageOverlayCopyFromReal(
    const std::wstring& realSourcePath,
    const std::wstring& destBacking,
    bool allowReplace,
    bool acceptExistingWinner)
{
    if (realSourcePath.empty() || destBacking.empty())
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    const std::wstring stageDir = OverlayStageDir();
    if (stageDir.empty())
    {
        SetLastError(ERROR_PATH_NOT_FOUND);
        return false;
    }

    if (!allowReplace && OverlayPathExists(destBacking) && !OverlayIsDirectory(destBacking))
    {
        if (acceptExistingWinner)
        {
            return true;
        }
        SetLastError(ERROR_ALREADY_EXISTS);
        return false;
    }

    EnsureBackingParentDirs(destBacking);

    std::wstring extSrc;
    if (realSourcePath.compare(0, 4, L"\\\\?\\") == 0)
    {
        extSrc = realSourcePath;
    }
    else if (realSourcePath.compare(0, 4, L"\\??\\") == 0)
    {
        extSrc = L"\\\\?\\" + realSourcePath.substr(4);
    }
    else if (realSourcePath.compare(0, 2, L"\\\\") == 0)
    {
        extSrc = L"\\\\?\\UNC\\" + realSourcePath.substr(2);
    }
    else
    {
        extSrc = L"\\\\?\\" + realSourcePath;
    }

    static volatile LONG s_copyUpSeq = 0;
    std::wstring tmpStage;
    BOOL copied = FALSE;
    DWORD copyErr = ERROR_SUCCESS;
    const DWORD kRetryDelaysMs[] = { 5, 10 };
    for (size_t attempt = 0; ; ++attempt)
    {
        LONG seq = InterlockedIncrement(&s_copyUpSeq);
        wchar_t leaf[64];
        swprintf_s(leaf, L"\\stage.%lu.%lu.%ld.tmp",
                   GetCurrentProcessId(), GetCurrentThreadId(), seq);
        tmpStage = stageDir + leaf;

        copied = CopyFileW(extSrc.c_str(), tmpStage.c_str(), TRUE /*failIfExists*/);
        if (copied)
        {
            break;
        }
        copyErr = GetLastError();
        CleanupTempStageFile(tmpStage);
        if (!allowReplace && OverlayPathExists(destBacking) && !OverlayIsDirectory(destBacking))
        {
            if (acceptExistingWinner)
            {
                return true;
            }
            SetLastError(ERROR_ALREADY_EXISTS);
            return false;
        }
        if (attempt >= (sizeof(kRetryDelaysMs) / sizeof(kRetryDelaysMs[0])) ||
            (copyErr != ERROR_SHARING_VIOLATION && copyErr != ERROR_ACCESS_DENIED))
        {
            SetLastError(copyErr);
            return false;
        }
        Sleep(kRetryDelaysMs[attempt]);
    }

    // Bazel marks bazel-out artifacts read-only on disk; strip READONLY on the
    // private overlay shadow so subsequent in-overlay mutations succeed.
    DWORD attrs = GetFileAttributesW(tmpStage.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0)
    {
        SetFileAttributesW(tmpStage.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }

    DWORD moveFlags = allowReplace ? MOVEFILE_REPLACE_EXISTING : 0;
    const DWORD kMoveRetryDelaysMs[] = { 5, 10, 20 };
    for (size_t attempt = 0; ; ++attempt)
    {
        if (MoveFileExW(tmpStage.c_str(), destBacking.c_str(), moveFlags))
        {
            return true;
        }
        DWORD err = GetLastError();
        if (!allowReplace)
        {
            // When another thread or sibling process already published destBacking:
            //   - Copy-up callers (`acceptExistingWinner == true`) treat first-writer-wins
            //     publication as satisfied.
            //   - Exclusive callers like no-replace hard-link creation (`acceptExistingWinner == false`)
            //     must report the collision as ERROR_ALREADY_EXISTS.
            if ((err == ERROR_ALREADY_EXISTS ||
                 err == ERROR_FILE_EXISTS ||
                 err == ERROR_ACCESS_DENIED ||
                 err == ERROR_SHARING_VIOLATION) &&
                OverlayPathExists(destBacking) &&
                !OverlayIsDirectory(destBacking))
            {
                CleanupTempStageFile(tmpStage);
                if (acceptExistingWinner)
                {
                    return true;
                }
                SetLastError(ERROR_ALREADY_EXISTS);
                return false;
            }
        }
        if (attempt >= (sizeof(kMoveRetryDelaysMs) / sizeof(kMoveRetryDelaysMs[0])) ||
            (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED))
        {
            CleanupTempStageFile(tmpStage);
            SetLastError(err);
            return false;
        }
        Sleep(kMoveRetryDelaysMs[attempt]);
    }
}

OverlayOpenAction ResolveOverlayOpen(
    const PolicyResult& policyResult,
    DWORD dwDesiredAccess,
    DWORD dwCreationDisposition,
    std::wstring& backingOut,
    DWORD* failErrorOut,
    bool* constrainMaxAllowedOut)
{
    backingOut.clear();
    if (failErrorOut != nullptr)
    {
        *failErrorOut = ERROR_SUCCESS;
    }
    if (constrainMaxAllowedOut != nullptr)
    {
        *constrainMaxAllowedOut = false;
    }
    if (!ShouldRedirectToOverlay(policyResult))
    {
        return OverlayOpenAction::PassThrough;
    }

    const std::wstring virtualPath(policyResult.GetTranslatedPathWithoutTypePrefix());
    std::wstring baseVirtual;
    std::wstring streamSuffix;
    SplitNtfsStreamSuffix(virtualPath, baseVirtual, streamSuffix);

    std::wstring baseBacking = OverlayBackingPath(baseVirtual);
    if (baseBacking.empty())
    {
        return OverlayOpenAction::PassThrough;
    }
    std::wstring backing = baseBacking + streamSuffix;

    const std::wstring realWidePath = ToExtendedWin32Path(baseVirtual);
    std::wstring srcRootTrimmed = TrimmedSourceRoot();
    const bool isSourceRoot = !srcRootTrimmed.empty() &&
        CompareStringOrdinal(baseVirtual.c_str(), -1, srcRootTrimmed.c_str(), -1, TRUE) == CSTR_EQUAL;
    const bool isCfgVirtual = IsBazelCfgVirtualPath(baseVirtual);

    std::wstring lowerMappedExt;
    bool lowerMappedIsDir = false;
    bool lowerMappedIsOrTraversesReparse = false;
    if (isCfgVirtual)
    {
        ResolveLowerMappedPath(
            baseVirtual, lowerMappedExt, &lowerMappedIsDir, nullptr, &lowerMappedIsOrTraversesReparse);
    }

    const bool hiddenByFilter = !isSourceRoot && OverlayRealFileHiddenByFilter(policyResult);
    const bool visibleRealDir = isCfgVirtual
        ? lowerMappedIsDir
        : (OverlayIsDirectory(realWidePath) && !hiddenByFilter);

    if (streamSuffix.empty())
    {
        if (visibleRealDir)
        {
            if (dwCreationDisposition == CREATE_NEW)
            {
                if (isCfgVirtual)
                {
                    if (failErrorOut != nullptr) *failErrorOut = ERROR_ALREADY_EXISTS;
                    return OverlayOpenAction::FailWithError;
                }
                return OverlayOpenAction::PassThrough;
            }
            if ((dwDesiredAccess & (DELETE | WRITE_DAC | WRITE_OWNER)) != 0 ||
                dwCreationDisposition == CREATE_ALWAYS ||
                dwCreationDisposition == TRUNCATE_EXISTING)
            {
                return OverlayOpenAction::FailAccessDenied;
            }
            if (WantsWriteAccess(dwDesiredAccess))
            {
                EnsureBackingParentDirs(baseBacking);
                CreateDirectoryW(baseBacking.c_str(), nullptr);
                if (OverlayIsDirectory(baseBacking))
                {
                    backingOut = std::move(baseBacking);
                    return OverlayOpenAction::Redirect;
                }
                return OverlayOpenAction::FailAccessDenied;
            }
            if (constrainMaxAllowedOut != nullptr && (dwDesiredAccess & MAXIMUM_ALLOWED) != 0)
            {
                *constrainMaxAllowedOut = true;
            }
            if (isCfgVirtual)
            {
                // Preserve NTFS junctions/symlinks (and directories traversed through
                // them) on read-only opens so FILE_OPEN_REPARSE_POINT (lstat/readlink)
                // and GetFinalPathNameByHandleW (realpath) see the true reparse point
                // instead of shadowing it with an empty directory in `overlay\`.
                if (!OverlayIsDirectory(baseBacking) && lowerMappedIsOrTraversesReparse)
                {
                    backingOut = lowerMappedExt;
                    return OverlayOpenAction::Redirect;
                }
                EnsureBackingParentDirs(baseBacking);
                CreateDirectoryW(baseBacking.c_str(), nullptr);
                if (OverlayIsDirectory(baseBacking))
                {
                    backingOut = std::move(baseBacking);
                    return OverlayOpenAction::Redirect;
                }
                return OverlayOpenAction::FailAccessDenied;
            }
            return OverlayOpenAction::PassThrough;
        }
        if (OverlayIsDirectory(baseBacking))
        {
            if (dwCreationDisposition == CREATE_NEW)
            {
                if (failErrorOut != nullptr) *failErrorOut = ERROR_ALREADY_EXISTS;
                return OverlayOpenAction::FailWithError;
            }
            backingOut = std::move(baseBacking);
            return OverlayOpenAction::Redirect;
        }
    }

    const bool backingExists = OverlayPathExists(baseBacking);
    const std::wstring& lowerSourcePath = isCfgVirtual ? lowerMappedExt : realWidePath;
    const bool visibleRealExists = isCfgVirtual
        ? (!lowerMappedExt.empty() && !lowerMappedIsDir)
        : (OverlayPathExists(realWidePath) && !hiddenByFilter);
    const bool dispositionCreatesOrTruncates =
        dwCreationDisposition == CREATE_NEW ||
        dwCreationDisposition == CREATE_ALWAYS ||
        dwCreationDisposition == TRUNCATE_EXISTING ||
        (dwCreationDisposition == OPEN_ALWAYS && !backingExists && !visibleRealExists);
    const bool wantsWrite =
        WantsWriteAccess(dwDesiredAccess) ||
        ((dwDesiredAccess & MAXIMUM_ALLOWED) != 0) ||
        dispositionCreatesOrTruncates;

    auto isVirtualParentVisible = [&]() -> bool {
        const size_t vsep = baseVirtual.find_last_of(L'\\');
        const size_t bsep = baseBacking.find_last_of(L'\\');
        if (bsep != std::wstring::npos && OverlayIsDirectory(baseBacking.substr(0, bsep)))
        {
            return true;
        }
        if (vsep != std::wstring::npos)
        {
            std::wstring vParent = baseVirtual.substr(0, vsep);
            if (IsBazelCfgVirtualPath(vParent))
            {
                std::wstring parentLower;
                bool parentIsDir = false;
                return ResolveLowerMappedPath(vParent, parentLower, &parentIsDir) && parentIsDir;
            }
            std::wstring realParentWide = ToExtendedWin32Path(vParent);
            if (OverlayIsDirectory(realParentWide))
            {
                if (!srcRootTrimmed.empty() &&
                    CompareStringOrdinal(vParent.c_str(), -1, srcRootTrimmed.c_str(), -1, TRUE) == CSTR_EQUAL)
                {
                    return true;
                }
                PolicyResult parentPolicy;
                return !ShouldDeniedReadsAsNotFound() ||
                    !parentPolicy.Initialize(vParent.c_str()) ||
                    !OverlayRealFileHiddenByFilter(parentPolicy);
            }
        }
        return false;
    };

    if (wantsWrite)
    {
        if (dwCreationDisposition == CREATE_NEW && !backingExists && streamSuffix.empty())
        {
            if (visibleRealExists)
            {
                if (isCfgVirtual || ShouldStageOutputs())
                {
                    if (failErrorOut != nullptr) *failErrorOut = ERROR_ALREADY_EXISTS;
                    return OverlayOpenAction::FailWithError;
                }
                return OverlayOpenAction::PassThrough;
            }
        }

        if ((dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == TRUNCATE_EXISTING) &&
            !backingExists && !visibleRealExists)
        {
            return isVirtualParentVisible()
                ? OverlayOpenAction::FailFileNotFound
                : OverlayOpenAction::FailPathNotFound;
        }

        EnsureBackingParentDirs(baseBacking);

        const bool isAlternateNamedStream = !streamSuffix.empty();

        if (!backingExists && visibleRealExists)
        {
            if (isAlternateNamedStream ||
                (dwCreationDisposition != CREATE_ALWAYS &&
                 dwCreationDisposition != CREATE_NEW))
            {
                if (!StageOverlayCopyFromReal(lowerSourcePath, baseBacking, false, true))
                {
                    DWORD stageErr = GetLastError();
                    if ((stageErr == ERROR_FILE_NOT_FOUND || stageErr == ERROR_PATH_NOT_FOUND) &&
                        !OverlayPathExists(lowerSourcePath) &&
                        OverlayIsDirectory(OverlayStageDir()))
                    {
                        if (!isAlternateNamedStream &&
                            (dwCreationDisposition == OPEN_ALWAYS ||
                             dwCreationDisposition == CREATE_ALWAYS))
                        {
                            backingOut = std::move(backing);
                            return OverlayOpenAction::Redirect;
                        }
                        return (stageErr == ERROR_PATH_NOT_FOUND)
                            ? OverlayOpenAction::FailPathNotFound
                            : OverlayOpenAction::FailFileNotFound;
                    }
                    if (failErrorOut != nullptr)
                    {
                        *failErrorOut = (stageErr != ERROR_SUCCESS) ? stageErr : ERROR_ACCESS_DENIED;
                    }
                    return OverlayOpenAction::FailWithError;
                }
            }
        }

        backingOut = std::move(backing);
        return OverlayOpenAction::Redirect;
    }

    // Read-intent: Layer 0 backing copy wins first.
    if (backingExists)
    {
        backingOut = std::move(backing);
        return OverlayOpenAction::Redirect;
    }

    // Read-intent under bazel-out\cfg: redirect to the first visible lower <C_i> file,
    // or fail with authentic FILE_NOT_FOUND vs PATH_NOT_FOUND if absent across all <C_i>.
    if (isCfgVirtual)
    {
        if (visibleRealExists)
        {
            backingOut = lowerMappedExt + streamSuffix;
            return OverlayOpenAction::Redirect;
        }
        return isVirtualParentVisible()
            ? OverlayOpenAction::FailFileNotFound
            : OverlayOpenAction::FailPathNotFound;
    }

    // Non-cfg path with no backing copy: if its parent directory exists ONLY in the
    // backing store, redirect to backing so the OS reports NAME_NOT_FOUND rather than
    // PATH_NOT_FOUND.
    {
        const size_t vsep = baseVirtual.find_last_of(L'\\');
        const size_t bsep = baseBacking.find_last_of(L'\\');
        if (vsep != std::wstring::npos && bsep != std::wstring::npos)
        {
            const std::wstring vParent = baseVirtual.substr(0, vsep);
            const std::wstring realParentWide = ToExtendedWin32Path(vParent);
            const std::wstring backingParent = baseBacking.substr(0, bsep);
            if (!OverlayPathExists(realParentWide) && OverlayIsDirectory(backingParent))
            {
                backingOut = std::move(backing);
                return OverlayOpenAction::Redirect;
            }
        }
    }
    return OverlayOpenAction::PassThrough;
}

std::wstring ResolveOverlayOpenPath(
    const PolicyResult& policyResult,
    DWORD dwDesiredAccess,
    DWORD dwCreationDisposition)
{
    std::wstring backing;
    if (ResolveOverlayOpen(policyResult, dwDesiredAccess, dwCreationDisposition, backing) ==
        OverlayOpenAction::Redirect)
    {
        return backing;
    }
    return std::wstring();
}

// Strip the \\?\ extended-length prefix from an overlay backing directory before it
// becomes a child process's current directory. cmd.exe (and other \\?\-averse tools)
// reject an extended-length or UNC current directory - "UNC paths are not supported.
// Defaulting to Windows directory." - and silently start in C:\Windows, which breaks
// cwd-relative I/O. OverlayBackingPath always \\?\-prefixes the backing path (to clear
// the MAX_PATH ceiling for deep trees), so a child inheriting or receiving it hits that
// degradation. De-prefix to the plain form so cmd accepts it, but only when the plain
// path stays within MAX_PATH (a current directory cannot exceed MAX_PATH without the
// \\?\ prefix); for longer paths keep the \\?\ form (the pre-existing behavior - a deep
// cmd child there still degrades, but non-cmd children accept it and the launch works).
std::wstring PlainOverlayChildPath(const std::wstring& backing)
{
    return bazelsandbox::StripExtendedPrefixForChild(backing);
}

// lpCurrentDirectory == NULL case for ResolveOverlayWorkingDirectory: the child
// inherits THIS process's current directory. If this action previously cd'd into an
// overlay-only scratch dir (SetCurrentDirectoryW's internal directory-open is redirected
// through the write-overlay), the PEB current directory is the \\?\-prefixed backing
// path, and a cmd.exe child rejects it and degrades to C:\Windows. Detect that and
// return the de-prefixed backing path so the caller can pass it explicitly; return ""
// (leave the inherited cwd untouched) when the current directory is not inside this
// action's overlay backing store (the real execroot, an outside-cone dir, etc.).
static std::wstring InheritedOverlayWorkingDirectory()
{
    if (g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0')
    {
        return std::wstring();
    }

    std::wstring cwd;
    for (int attempt = 0; attempt < 4; ++attempt)
    {
        const DWORD len = GetCurrentDirectoryW(0, nullptr);
        if (len == 0)
        {
            return std::wstring();
        }
        cwd.assign(len, L'\0');
        const DWORD got = GetCurrentDirectoryW(len, &cwd[0]);
        if (got == 0)
        {
            return std::wstring();
        }
        if (got < len)
        {
            cwd.resize(got);
            break;
        }
        if (attempt == 3)
        {
            return std::wstring();
        }
    }

    if (bazelsandbox::IsPathUnderRootOrdinalCi(cwd, g_bazelWriteOverlayRoot))
    {
        return PlainOverlayChildPath(cwd);
    }

    // SetCurrentDirectoryW into a virtual-only directory (`bazel-out\cfg\...` or an
    // overlay-created directory) leaves the virtual path in PEB->CurrentDirectory.DosPath
    // because RtlSetCurrentDirectory_U records its caller buffer while Detoured_NtOpenFile
    // opens the redirected backing directory via a local OBJECT_ATTRIBUTES copy. Resolve
    // that virtual path to its concrete backing directory so child launches with
    // lpCurrentDirectory == nullptr do not fail with ERROR_DIRECTORY (267).
    if (IsBazelCfgVirtualPath(cwd) ||
        (IsUnderOverlaySourceRoot(cwd, /*strict=*/false) &&
         !OverlayIsDirectory(ToExtendedWin32Path(cwd))))
    {
        return ResolveOverlayWorkingDirectory(cwd.c_str());
    }
    return std::wstring();
}

// See overlay_engine.h.
std::wstring ResolveOverlayWorkingDirectory(const wchar_t* workingDirectory)
{
    if (!ShouldWriteOverlay())
    {
        return std::wstring();
    }

    // NULL working directory: the child inherits this process's (possibly overlay
    // backing) current directory. See InheritedOverlayWorkingDirectory.
    if (workingDirectory == nullptr || workingDirectory[0] == L'\0')
    {
        return InheritedOverlayWorkingDirectory();
    }

    PolicyResult policy;
    if (!policy.Initialize(workingDirectory))
    {
        return std::wstring();
    }

    const wchar_t* virtDir = policy.GetTranslatedPathWithoutTypePrefix();
    if (virtDir != nullptr && virtDir[0] != L'\0' && IsBazelCfgVirtualPath(virtDir))
    {
        std::wstring cfgBacking;
        if (ResolveVirtualOnlyDirectoryToBacking(virtDir, cfgBacking))
        {
            return PlainOverlayChildPath(cfgBacking);
        }
    }

    // A process-private overlay scratch directory (one this action created, redirected
    // into the backing store) has no counterpart on the real execroot, so CreateProcess
    // cannot set it as the child's current directory - the launch fails with
    // ERROR_DIRECTORY (267). Resolve it to the concrete backing directory so the child
    // starts with a real cwd. ResolveOverlayOpenPath returns "" when the directory
    // exists on the real disk (no redirect needed) or lies outside the overlay cone.
    std::wstring backing = ResolveOverlayOpenPath(policy, GENERIC_READ, OPEN_EXISTING);
    if (backing.empty())
    {
        return std::wstring();
    }
    return PlainOverlayChildPath(backing);
}

// Model W (write-overlay) delete/rename-source resolution. Decides how removing
// policyResult's path must be handled so the real execroot is NEVER mutated. See
// docs/architecture.md §6.1 (backing-store-as-truth, no
// whiteout markers). On RedirectToBacking, backingOut receives the backing-store
// path the unlink/move must operate on instead of the real path.
// (OverlayDeleteAction is declared in overlay_engine.h.)
OverlayDeleteAction ResolveOverlayDelete(PolicyResult& policyResult, std::wstring& backingOut)
{
    backingOut.clear();
    if (!ShouldRedirectToOverlay(policyResult))
    {
        return OverlayDeleteAction::PassThrough;
    }

    const std::wstring virtualPath(policyResult.GetTranslatedPathWithoutTypePrefix());
    std::wstring backing = OverlayBackingPath(virtualPath);
    if (backing.empty())
    {
        return OverlayDeleteAction::DenyAccess;
    }

    const std::wstring realWide = ToExtendedWin32Path(virtualPath);
    const bool backingExists = OverlayPathExists(backing.c_str());

    bool visibleLowerExists = false;
    bool hiddenLowerExists = false;
    if (IsBazelCfgVirtualPath(virtualPath))
    {
        std::wstring lowerExt;
        bool hiddenOnly = false;
        visibleLowerExists = ResolveLowerMappedPath(virtualPath, lowerExt, nullptr, &hiddenOnly);
        hiddenLowerExists = !visibleLowerExists && hiddenOnly;
    }
    else
    {
        const bool realExists = OverlayPathExists(realWide.c_str());
        const bool hiddenByFilter = OverlayRealFileHiddenByFilter(policyResult);
        visibleLowerExists = realExists && !hiddenByFilter;
        hiddenLowerExists = realExists && hiddenByFilter;
    }

    if (backingExists)
    {
        if (visibleLowerExists)
        {
            return OverlayDeleteAction::DenyAccess;
        }
        backingOut = std::move(backing);
        return OverlayDeleteAction::RedirectToBacking;
    }

    if (visibleLowerExists)
    {
        return OverlayDeleteAction::DenyAccess;
    }
    if (hiddenLowerExists)
    {
        return OverlayDeleteAction::NotFound;
    }

    // Neither backing nor lower exists: under bazel-out\cfg, return NotFound
    // (ERROR_FILE_NOT_FOUND) when parent VFS dir exists, or RedirectToBacking
    // (whose parent is absent in `overlay\`, yielding ERROR_PATH_NOT_FOUND) without
    // creating any empty directories in `overlay\`.
    if (IsBazelCfgVirtualPath(virtualPath))
    {
        const size_t vsep = virtualPath.find_last_of(L'\\');
        if (vsep != std::wstring::npos)
        {
            const std::wstring vParent = virtualPath.substr(0, vsep);
            const std::wstring backingParent = OverlayBackingPath(vParent);
            std::wstring lowerParentExt;
            bool lowerParentIsDir = false;
            if ((!backingParent.empty() && OverlayIsDirectory(backingParent)) ||
                (ResolveLowerMappedPath(vParent, lowerParentExt, &lowerParentIsDir) && lowerParentIsDir))
            {
                return OverlayDeleteAction::NotFound;
            }
        }
        backingOut = std::move(backing);
        return OverlayDeleteAction::RedirectToBacking;
    }

    return OverlayDeleteAction::PassThrough;
}

// Model W rename destination resolution. The move's destination half mirrors the
// filter-aware CREATE_NEW of §5.6.2: when policyResult is inside the write-overlay
// redirect cone, the moved file must land in the backing store (creating parent
// dirs), never the real execroot. Returns the backing dest path, or "" to pass the
// destination through to the real path unchanged (e.g. a declared -w output).
std::wstring ResolveOverlayRenameDest(PolicyResult& policyResult)
{
    if (!ShouldRedirectToOverlay(policyResult))
    {
        return std::wstring();
    }
    const std::wstring virtualPath(policyResult.GetTranslatedPathWithoutTypePrefix());
    std::wstring backing = OverlayBackingPath(virtualPath);
    if (backing.empty())
    {
        return std::wstring();
    }
    EnsureBackingParentDirs(backing);
    return backing;
}

std::wstring ResolveOverlayProbePath(PolicyResult& policyResult)
{
    if (!ShouldRedirectToOverlay(policyResult))
    {
        return std::wstring();
    }
    const std::wstring virtualPath(policyResult.GetTranslatedPathWithoutTypePrefix());
    std::wstring baseVirtual;
    std::wstring streamSuffix;
    SplitNtfsStreamSuffix(virtualPath, baseVirtual, streamSuffix);

    std::wstring baseBacking = OverlayBackingPath(baseVirtual);
    if (baseBacking.empty())
    {
        return std::wstring();
    }
    if (OverlayPathExists(baseBacking.c_str()))
    {
        return baseBacking + streamSuffix;
    }

    if (IsBazelCfgVirtualPath(baseVirtual))
    {
        std::wstring lowerExt;
        bool lowerHiddenOnly = false;
        if (ResolveLowerMappedPath(baseVirtual, lowerExt, nullptr, &lowerHiddenOnly))
        {
            return lowerExt + streamSuffix;
        }
        // Target absent (or hidden) across Layer 0 and all <C_i>: if its parent VFS
        // directory exists, probe against an ALREADY-EXISTING parent directory (either
        // Layer 0 `backingParent` or lower `lowerParentExt`) so the kernel returns
        // ERROR_FILE_NOT_FOUND rather than ERROR_PATH_NOT_FOUND WITHOUT creating
        // empty directories in `overlay\` (which would shadow lower junctions).
        // When `lowerHiddenOnly` is true, never reconstruct `lowerParentExt\<leaf>`
        // (which physically exists in a hidden <C_k> and would leak attributes if
        // another config granted a virtual directory scope); probe an absent sentinel
        // leaf under `lowerParentExt` instead.
        const size_t vsep = baseVirtual.find_last_of(L'\\');
        if (vsep != std::wstring::npos)
        {
            const std::wstring vParent = baseVirtual.substr(0, vsep);
            const std::wstring backingParent = OverlayBackingPath(vParent);
            if (!backingParent.empty() && OverlayIsDirectory(backingParent))
            {
                return baseBacking + streamSuffix;
            }
            std::wstring lowerParentExt;
            bool lowerParentIsDir = false;
            if (ResolveLowerMappedPath(vParent, lowerParentExt, &lowerParentIsDir) && lowerParentIsDir)
            {
                if (lowerHiddenOnly)
                {
                    return bazelsandbox::JoinDirectoryAndName(
                        lowerParentExt, L".__bzlsbx_absent_7f9a3c2e__");
                }
                return bazelsandbox::JoinDirectoryAndName(lowerParentExt, baseVirtual.substr(vsep + 1)) +
                       streamSuffix;
            }
        }
        return baseBacking + streamSuffix;
    }
    else
    {
        // Non-cfg path whose parent exists ONLY in Layer 0: redirect probe to
        // `baseBacking` so absent leaf returns FILE_NOT_FOUND instead of PATH_NOT_FOUND.
        const size_t vsep = baseVirtual.find_last_of(L'\\');
        const size_t bsep = baseBacking.find_last_of(L'\\');
        if (vsep != std::wstring::npos && bsep != std::wstring::npos)
        {
            const std::wstring vParent = baseVirtual.substr(0, vsep);
            const std::wstring backingParent = baseBacking.substr(0, bsep);
            if (!OverlayPathExists(ToExtendedWin32Path(vParent)) &&
                OverlayIsDirectory(backingParent))
            {
                return baseBacking + streamSuffix;
            }
        }
    }
    return std::wstring();
}

static bool IsPeExecutableHeader(const std::wstring& extPath)
{
    HANDLE h = CreateFileW(
        extPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        return false;
    }
    BYTE hdr[2]{};
    DWORD nRead = 0;
    const BOOL ok = ReadFile(h, hdr, 2, &nRead, nullptr);
    CloseHandle(h);
    return ok && nRead == 2 && hdr[0] == 'M' && hdr[1] == 'Z';
}

static std::wstring ResolveFinalFileForLinkInHook(const std::wstring& extSrc)
{
    HANDLE h = CreateFileW(
        extSrc.c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        return extSrc;
    }
    wchar_t stackBuf[MAX_PATH + 1];
    DWORD n = GetFinalPathNameByHandleW(h, stackBuf, MAX_PATH + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (n > 0 && n <= MAX_PATH)
    {
        CloseHandle(h);
        return std::wstring(stackBuf, n);
    }
    if (n > MAX_PATH)
    {
        std::wstring dyn(n, L'\0');
        DWORD n2 = GetFinalPathNameByHandleW(h, &dyn[0], n, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        CloseHandle(h);
        if (n2 > 0 && n2 < n)
        {
            dyn.resize(n2);
            return dyn;
        }
        return extSrc;
    }
    CloseHandle(h);
    return extSrc;
}

static bool LinkOrCopyReadOnlySafeInHook(const std::wstring& extSrc, const std::wstring& extDst)
{
    const std::wstring resolvedSrc = ResolveFinalFileForLinkInHook(extSrc);
    if (CreateHardLinkW(extDst.c_str(), resolvedSrc.c_str(), nullptr))
    {
        return true;
    }
    if (!CopyFileW(resolvedSrc.c_str(), extDst.c_str(), FALSE))
    {
        return false;
    }
    const DWORD attrs = GetFileAttributesW(extDst.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0)
    {
        SetFileAttributesW(extDst.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    return true;
}

std::wstring MaybeStageChildExecutableWithSiblings(
    const PolicyResult& imagePolicy,
    const std::wstring& resolvedOverlayOrLowerImage,
    bool* outStageFailed)
{
    if (outStageFailed != nullptr)
    {
        *outStageFailed = false;
    }
    if (!ShouldWriteOverlay()
        || g_bazelWriteOverlayRoot == nullptr || g_bazelWriteOverlayRoot[0] == L'\0'
        || g_bazelOverlaySourceRoot == nullptr || g_bazelOverlaySourceRoot[0] == L'\0')
    {
        return std::wstring();
    }

    const wchar_t* rawVirt = imagePolicy.GetTranslatedPathWithoutTypePrefix();
    if (rawVirt == nullptr || rawVirt[0] == L'\0')
    {
        return std::wstring();
    }
    const std::wstring originalVirtualImage(rawVirt);
    std::wstring virtualImage = originalVirtualImage;
    if (!IsUnderOverlaySourceRoot(virtualImage, /*strict=*/true))
    {
        return std::wstring();
    }

    // If invoked via a concrete mapped config path (`bazel-out\<C_k>\...`), normalize
    // its virtual directory to `bazel-out\cfg\...` so cross-config siblings in `<C_j>`
    // are also discovered and GetModuleFileNameW reverse-maps cleanly. Preserve
    // `originalVirtualImage` for reading the physical PE image when
    // `resolvedOverlayOrLowerImage` is empty (pass-through concrete `<C_k>` open).
    if (g_bazelMappedConfigs != nullptr && !g_bazelMappedConfigs->empty())
    {
        std::wstring cfgRewritten;
        if (bazelsandbox::TryRewriteRealConfigToCfgVirtual(
                virtualImage, g_bazelOverlaySourceRoot, *g_bazelMappedConfigs, cfgRewritten))
        {
            virtualImage = std::move(cfgRewritten);
        }
    }

    const size_t lastSep = virtualImage.find_last_of(L'\\');
    if (lastSep == std::wstring::npos || lastSep + 1 >= virtualImage.size())
    {
        return std::wstring();
    }
    const std::wstring virtualDir = virtualImage.substr(0, lastSep);
    const std::wstring exeName = virtualImage.substr(lastSep + 1);

    const std::wstring physicalImage = !resolvedOverlayOrLowerImage.empty()
        ? resolvedOverlayOrLowerImage
        : originalVirtualImage;
    const std::wstring extPhysicalImage = ToExtendedWin32Path(physicalImage);
    if (!IsPeExecutableHeader(extPhysicalImage))
    {
        return std::wstring();
    }

    std::wstring cfgSubDir;
    const bool isUnderCfg = IsBazelCfgVirtualPath(virtualDir, &cfgSubDir);

    std::wstring plainPhysical = bazelsandbox::StripExtendedPrefixForChild(physicalImage);
    const size_t physSep = plainPhysical.find_last_of(L'\\');
    const std::wstring physicalDir = (physSep != std::wstring::npos)
        ? plainPhysical.substr(0, physSep)
        : std::wstring();
    const bool imageInBacking = IsPathInWriteOverlayBacking(physicalImage);

    auto toLowerCopy = [](std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return s;
    };
    const std::wstring exeLowerKey = toLowerCopy(exeName);

    auto evaluateLoaderSibling = [&](const std::wstring& scanDir,
                                     const std::wstring& nameStr,
                                     DWORD fileAttrs,
                                     bool enforceFilter) -> bool {
        const std::wstring srcFile = bazelsandbox::JoinDirectoryAndName(scanDir, nameStr);
        const std::wstring virtFile = bazelsandbox::JoinDirectoryAndName(virtualDir, nameStr);

        PolicyResult physPr;
        const bool physOk = physPr.Initialize(srcFile.c_str()) && !physPr.IsIndeterminate();
        PolicyResult virtPr;
        const bool virtOk = virtPr.Initialize(virtFile.c_str()) && !virtPr.IsIndeterminate();

        if ((physOk && physPr.IsExplicitlyBlocked()) ||
            (virtOk && virtPr.IsExplicitlyBlocked()))
        {
            return false;
        }
        bool reparseTargetDeclared = false;
        if ((fileAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            HANDLE hLink = CreateFileW(
                ToExtendedWin32Path(srcFile).c_str(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                nullptr);
            if (hLink != INVALID_HANDLE_VALUE)
            {
                wchar_t targetBuf[MAX_PATH + 1];
                std::wstring resolvedTarget;
                DWORD n = GetFinalPathNameByHandleW(
                    hLink, targetBuf, MAX_PATH + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (n > 0 && n <= MAX_PATH)
                {
                    resolvedTarget.assign(targetBuf, n);
                }
                else if (n > MAX_PATH)
                {
                    resolvedTarget.assign(n, L'\0');
                    DWORD n2 = GetFinalPathNameByHandleW(
                        hLink, &resolvedTarget[0], n, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                    if (n2 > 0 && n2 < n) resolvedTarget.resize(n2);
                    else resolvedTarget.clear();
                }
                CloseHandle(hLink);
                if (!resolvedTarget.empty())
                {
                    PolicyResult targetPr;
                    if (targetPr.Initialize(resolvedTarget.c_str()) && !targetPr.IsIndeterminate())
                    {
                        if (targetPr.IsExplicitlyBlocked())
                        {
                            return false;
                        }
                        reparseTargetDeclared = targetPr.IsDeclaredInput() && targetPr.AllowRead();
                    }
                }
            }
        }
        if (!enforceFilter)
        {
            return true;
        }
        // Check physical candidate readability (`physPr.AllowRead()`, not `virtPr.AllowRead()`),
        // because launcher_manifest already expands virtual `-r bazel-out\cfg\...` grants onto
        // each `<C_k>` while keeping `-r bazel-out\<C_2>\...` scoped strictly to `<C_2>`.
        return (physOk && physPr.AllowRead()) || reparseTargetDeclared;
    };

    // Only stage into `exe_stage` when pre-DllMain loader siblings (.dll, .manifest,
    // .local, .config, etc.) actually differ between `physicalDir` and the merged VFS
    // view (either an undeclared/blocked sibling in `physicalDir` must be hidden, or
    // a visible sibling in Layer 0 / another mapped `<C_j>` must be merged). Single-
    // binary tools with zero DLL siblings (e.g. Go toolchain `builder.exe`, `asm.exe`,
    // `compile.exe`) execute directly in place without creating `exe_stage` copies.
    bool needsStaging = false;
    std::set<std::wstring> physicalVisibleSiblings;
    if (!physicalDir.empty() && OverlayIsDirectory(ToExtendedWin32Path(physicalDir)))
    {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((ToExtendedWin32Path(physicalDir) + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE)
        {
            do
            {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
                std::wstring nameStr(fd.cFileName);
                if (!bazelsandbox::IsPreDllMainLoaderSibling(nameStr)) continue;
                const std::wstring lowerKey = toLowerCopy(nameStr);
                if (lowerKey == exeLowerKey) continue;
                if (!evaluateLoaderSibling(physicalDir, nameStr, fd.dwFileAttributes, /*enforceFilter=*/!imageInBacking))
                {
                    needsStaging = true;
                    break;
                }
                physicalVisibleSiblings.insert(lowerKey);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }

    const std::wstring backingDirExt = OverlayBackingPath(virtualDir);
    const std::wstring backingDirPlain =
        !backingDirExt.empty() ? bazelsandbox::StripExtendedPrefixForChild(backingDirExt) : std::wstring();

    auto dirHasVisibleLoaderSibling = [&](const std::wstring& scanDir,
                                          bool enforceFilter,
                                          bool onlyMissingFromPhysical) -> bool {
        if (scanDir.empty()) return false;
        const std::wstring extScan = ToExtendedWin32Path(scanDir);
        if (!OverlayIsDirectory(extScan)) return false;

        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((extScan + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return false;
        bool found = false;
        do
        {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
            std::wstring nameStr(fd.cFileName);
            if (!bazelsandbox::IsPreDllMainLoaderSibling(nameStr)) continue;
            const std::wstring lowerKey = toLowerCopy(nameStr);
            if (lowerKey == exeLowerKey) continue;
            if (onlyMissingFromPhysical && physicalVisibleSiblings.count(lowerKey) != 0) continue;
            if (evaluateLoaderSibling(scanDir, nameStr, fd.dwFileAttributes, enforceFilter))
            {
                found = true;
                break;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        return found;
    };

    if (!needsStaging)
    {
        if (imageInBacking)
        {
            if (isUnderCfg)
            {
                for (const std::wstring& cfg : *g_bazelMappedConfigs)
                {
                    if (dirHasVisibleLoaderSibling(
                            bazelsandbox::BuildMappedConfigPath(g_bazelOverlaySourceRoot, cfg, cfgSubDir),
                            /*enforceFilter=*/true,
                            /*onlyMissingFromPhysical=*/true))
                    {
                        needsStaging = true;
                        break;
                    }
                }
            }
            else if (dirHasVisibleLoaderSibling(
                         virtualDir, /*enforceFilter=*/true, /*onlyMissingFromPhysical=*/true))
            {
                needsStaging = true;
            }
        }
        else
        {
            if (dirHasVisibleLoaderSibling(
                    backingDirPlain, /*enforceFilter=*/false, /*onlyMissingFromPhysical=*/false))
            {
                needsStaging = true;
            }
            else if (isUnderCfg)
            {
                bool reachedPhysical = false;
                for (const std::wstring& cfg : *g_bazelMappedConfigs)
                {
                    const std::wstring cfgDir =
                        bazelsandbox::BuildMappedConfigPath(g_bazelOverlaySourceRoot, cfg, cfgSubDir);
                    if (!physicalDir.empty() &&
                        CompareStringOrdinal(cfgDir.c_str(), -1, physicalDir.c_str(), -1, TRUE) == CSTR_EQUAL)
                    {
                        reachedPhysical = true;
                        continue;
                    }
                    if (dirHasVisibleLoaderSibling(
                            cfgDir, /*enforceFilter=*/true, /*onlyMissingFromPhysical=*/reachedPhysical))
                    {
                        needsStaging = true;
                        break;
                    }
                }
            }
        }
    }

    if (!needsStaging)
    {
        return std::wstring();
    }

    const std::wstring exeStageRoot = bazelsandbox::ComputeOverlayExeStageDir(g_bazelWriteOverlayRoot);
    const std::wstring srcRoot = TrimmedSourceRoot();
    if (exeStageRoot.empty() || virtualDir.size() <= srcRoot.size())
    {
        if (outStageFailed != nullptr) *outStageFailed = true;
        return std::wstring();
    }

    static volatile LONG s_childExeStageSeq = 0;
    const LONG seq = InterlockedIncrement(&s_childExeStageSeq);
    const std::wstring relVirtualDir = virtualDir.substr(srcRoot.size());
    const std::wstring stageTargetDir =
        exeStageRoot + L"\\" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(seq) + relVirtualDir;
    const std::wstring extStageExe =
        ToExtendedWin32Path(bazelsandbox::JoinDirectoryAndName(stageTargetDir, exeName));
    EnsureBackingParentDirs(extStageExe);
    if (!LinkOrCopyReadOnlySafeInHook(extPhysicalImage, extStageExe))
    {
        if (outStageFailed != nullptr) *outStageFailed = true;
        return std::wstring();
    }

    std::set<std::wstring> stagedLowerNames;
    stagedLowerNames.insert(exeLowerKey);

    auto stageFromDir = [&](const std::wstring& scanDir, bool enforceFilter) {
        if (scanDir.empty()) return;
        const std::wstring extScan = ToExtendedWin32Path(scanDir);
        if (!OverlayIsDirectory(extScan)) return;

        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((extScan + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return;
        do
        {
            const wchar_t* nm = fd.cFileName;
            if (nm[0] == L'.' && (nm[1] == L'\0' || (nm[1] == L'.' && nm[2] == L'\0'))) continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
            std::wstring nameStr(nm);
            if (!bazelsandbox::IsPreDllMainLoaderSibling(nameStr)) continue;
            const std::wstring lowerKey = toLowerCopy(nameStr);
            if (stagedLowerNames.count(lowerKey) != 0) continue;
            if (!evaluateLoaderSibling(scanDir, nameStr, fd.dwFileAttributes, enforceFilter))
            {
                continue;
            }
            const std::wstring srcFile = bazelsandbox::JoinDirectoryAndName(scanDir, nameStr);
            const std::wstring extDst =
                ToExtendedWin32Path(bazelsandbox::JoinDirectoryAndName(stageTargetDir, nameStr));
            if (LinkOrCopyReadOnlySafeInHook(ToExtendedWin32Path(srcFile), extDst))
            {
                stagedLowerNames.insert(lowerKey);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    };

    if (!backingDirPlain.empty())
    {
        stageFromDir(backingDirPlain, /*enforceFilter=*/false);
    }
    if (isUnderCfg)
    {
        for (const std::wstring& cfg : *g_bazelMappedConfigs)
        {
            stageFromDir(
                bazelsandbox::BuildMappedConfigPath(g_bazelOverlaySourceRoot, cfg, cfgSubDir),
                /*enforceFilter=*/true);
        }
    }
    else
    {
        stageFromDir(virtualDir, /*enforceFilter=*/true);
    }

    return PlainOverlayChildPath(extStageExe);
}
