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

// ---------------------------------------------------------------------------
// Model W write-overlay: write/read redirection to a process-private backing
// store (ShouldWriteOverlay()). Undeclared writes in the write-overlay redirect
// cone are redirected under g_bazelWriteOverlayRoot (mirroring the virtual path)
// so the real execroot is never mutated and each action's scratch is isolated.
// The backing copy's on-disk existence is the record: reads redirect to it and
// enumeration inserts it (ListBackingChildren). All policy/reporting still runs on
// the VIRTUAL path; only the path handed to the Real_ call is swapped. Everything
// here is gated by ShouldWriteOverlay().
// ---------------------------------------------------------------------------

// True if `pr` names an undeclared write target in the write-overlay redirect cone
// (OverrideAllowWriteForExistingFiles) that should be redirected. That bit is set
// ONLY on the execroot cone under --write-overlay; declared -w
// outputs and -d output dirs are granted with Policy_MaskAll (no inheritance) and
// without the override bit, so they are naturally excluded and land in the real
// execroot where Bazel harvests them in place. (Note: IndicateUntracked() is NOT a
// usable discriminator here - the cone's policy equals the DLL's AllowAll mask, so
// both the cone and declared -w outputs report untracked.)
bool ShouldRedirectToOverlay(const PolicyResult& pr)
{
    return ShouldWriteOverlay()
        && g_bazelWriteOverlayRoot != nullptr
        && g_bazelWriteOverlayRoot[0] != L'\0'
        && pr.OverrideAllowWriteForExistingFiles();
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
    // The incoming path IS under the overlay backing root. If it physically exists, this
    // is a genuine access to the action's OWN backing content (the backing root is granted
    // AllowAll), so pass it through unmapped. Reverse-mapping an existing backing file to
    // the virtual namespace would, under --filter-inputs, mask the undeclared virtual path
    // to NOT_FOUND and desync stat from open: a JVM whose entire runtime is unzipped into
    // an overlay scratch dir opens <backing>\lib\modules (open resolves to backing) but
    // stats it as MISSING, disabling CDS / failing SystemImage init and jimage.dll
    // dependent-library loading. Only reverse-map backing paths that are ABSENT - the
    // relative-name-resolved-against-backing-cwd -> real-declared-input case.
    {
        std::wstring checkPath(incoming);
        if (checkPath.compare(0, 4, L"\\??\\") == 0) checkPath.replace(0, 4, L"\\\\?\\");
        if (OverlayPathExists(checkPath)) return false;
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
    if (OverlayPathExists(abs)) return false;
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
    DWORD* failErrorOut)
{
    backingOut.clear();
    if (failErrorOut != nullptr)
    {
        *failErrorOut = ERROR_SUCCESS;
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

    const std::wstring realWidePath = (baseVirtual.compare(0, 2, L"\\\\") == 0)
        ? (L"\\\\?\\UNC\\" + baseVirtual.substr(2))
        : (L"\\\\?\\" + baseVirtual);
    std::wstring srcRootTrimmed(g_bazelOverlaySourceRoot ? g_bazelOverlaySourceRoot : L"");
    while (!srcRootTrimmed.empty() && srcRootTrimmed.back() == L'\\') srcRootTrimmed.pop_back();
    const bool isSourceRoot = !srcRootTrimmed.empty() &&
        CompareStringOrdinal(baseVirtual.c_str(), -1, srcRootTrimmed.c_str(), -1, TRUE) == CSTR_EQUAL;
    const bool hiddenByFilter = !isSourceRoot && OverlayRealFileHiddenByFilter(policyResult);
    if (streamSuffix.empty())
    {
        if (OverlayIsDirectory(realWidePath) && !hiddenByFilter)
        {
            if (dwCreationDisposition == CREATE_NEW)
            {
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
            return OverlayOpenAction::PassThrough;
        }
        if (OverlayIsDirectory(baseBacking))
        {
            backingOut = std::move(baseBacking);
            return OverlayOpenAction::Redirect;
        }
    }

    const bool backingExists = OverlayPathExists(baseBacking);
    const bool realExists = OverlayPathExists(realWidePath);
    const bool visibleRealExists = realExists && !hiddenByFilter;
    const bool dispositionCreatesOrTruncates =
        dwCreationDisposition == CREATE_NEW ||
        dwCreationDisposition == CREATE_ALWAYS ||
        dwCreationDisposition == TRUNCATE_EXISTING ||
        (dwCreationDisposition == OPEN_ALWAYS && !visibleRealExists);
    const bool wantsWrite = WantsWriteAccess(dwDesiredAccess) || dispositionCreatesOrTruncates;

    if (wantsWrite)
    {
        if (dwCreationDisposition == CREATE_NEW && !backingExists && streamSuffix.empty())
        {
            if (visibleRealExists)
            {
                return OverlayOpenAction::PassThrough;
            }
        }

        // Non-creating disposition (OPEN_EXISTING / TRUNCATE_EXISTING) when the
        // target is absent from both the backing store and the visible lower tree:
        // fail directly without materializing phantom parent directories in the
        // overlay or relying on a synthetic filename.
        if ((dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == TRUNCATE_EXISTING) &&
            !backingExists && !visibleRealExists)
        {
            bool parentVisible = false;
            const size_t vsep = baseVirtual.find_last_of(L'\\');
            const size_t bsep = baseBacking.find_last_of(L'\\');
            if (bsep != std::wstring::npos && OverlayIsDirectory(baseBacking.substr(0, bsep)))
            {
                parentVisible = true;
            }
            else if (vsep != std::wstring::npos)
            {
                std::wstring vParent = baseVirtual.substr(0, vsep);
                std::wstring realParentWide = (vParent.compare(0, 2, L"\\\\") == 0)
                    ? (L"\\\\?\\UNC\\" + vParent.substr(2))
                    : (L"\\\\?\\" + vParent);
                if (OverlayIsDirectory(realParentWide))
                {
                    if (!srcRootTrimmed.empty() &&
                        CompareStringOrdinal(vParent.c_str(), -1, srcRootTrimmed.c_str(), -1, TRUE) == CSTR_EQUAL)
                    {
                        parentVisible = true;
                    }
                    else
                    {
                        PolicyResult parentPolicy;
                        parentVisible = !ShouldDeniedReadsAsNotFound() ||
                            !parentPolicy.Initialize(vParent.c_str()) ||
                            !OverlayRealFileHiddenByFilter(parentPolicy);
                    }
                }
            }
            return parentVisible
                ? OverlayOpenAction::FailFileNotFound
                : OverlayOpenAction::FailPathNotFound;
        }

        EnsureBackingParentDirs(baseBacking);

        // Determine whether this write targets a named stream (e.g. ":Zone.Identifier")
        // rather than the default unnamed data stream (normalized to "" by SplitNtfsStreamSuffix).
        const bool isAlternateNamedStream = !streamSuffix.empty();

        if (!backingExists && visibleRealExists)
        {
            if (isAlternateNamedStream ||
                (dwCreationDisposition != CREATE_ALWAYS &&
                 dwCreationDisposition != CREATE_NEW))
            {
                // Stage original bytes + attributes into `baseBacking` (rather than
                // publishing an empty seed before the caller's open runs) so that if
                // the caller's subsequent open/truncate fails (e.g. missing write
                // access or a concurrent reader holding `baseBacking` without
                // FILE_SHARE_WRITE), concurrent and later readers still observe the
                // original lower-file content rather than 0 bytes.
                if (!StageOverlayCopyFromReal(realWidePath, baseBacking, false, true))
                {
                    DWORD stageErr = GetLastError();
                    // If the lower file vanished between `realExists` and `CopyFileW`
                    // (while the staging directory itself still exists), re-evaluate
                    // the disposition as a missing-target open: OPEN_ALWAYS /
                    // CREATE_ALWAYS proceed to create the upper file, whereas
                    // OPEN_EXISTING / TRUNCATE_EXISTING fail with FILE_NOT_FOUND.
                    if ((stageErr == ERROR_FILE_NOT_FOUND || stageErr == ERROR_PATH_NOT_FOUND) &&
                        !OverlayPathExists(realWidePath) &&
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

    // Read-intent: only redirect when this action already has a backing copy.
    if (backingExists)
    {
        backingOut = std::move(backing);
        return OverlayOpenAction::Redirect;
    }

    // The leaf has no backing copy. If its PARENT directory exists ONLY in the
    // backing store (an overlay-only scratch dir with no real counterpart), redirect
    // the missing leaf open to the backing path so the OS reports NAME_NOT_FOUND
    // rather than PATH_NOT_FOUND (needed for cygwin/msys .exe completion).
    {
        const size_t vsep = baseVirtual.find_last_of(L'\\');
        const size_t bsep = baseBacking.find_last_of(L'\\');
        if (vsep != std::wstring::npos && bsep != std::wstring::npos)
        {
            const std::wstring vParent = baseVirtual.substr(0, vsep);
            const std::wstring realParentWide = (vParent.compare(0, 2, L"\\\\") == 0)
                ? (L"\\\\?\\UNC\\" + vParent.substr(2))
                : (L"\\\\?\\" + vParent);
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

    if (!bazelsandbox::IsPathUnderRootOrdinalCi(cwd, g_bazelWriteOverlayRoot))
    {
        return std::wstring();
    }
    return PlainOverlayChildPath(cwd);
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

    const std::wstring realWide = L"\\\\?\\" + virtualPath;
    const bool backingExists = OverlayPathExists(backing.c_str());
    const bool realExists = OverlayPathExists(realWide.c_str());
    const bool hiddenByFilter = OverlayRealFileHiddenByFilter(policyResult);

    if (backingExists)
    {
        // Written-over lower file with the real original still visible (permissive
        // mode): removing the backing copy would re-expose the real bytes, which we
        // cannot hide without mutating the real execroot. Deny.
        if (realExists && !hiddenByFilter)
        {
            return OverlayDeleteAction::DenyAccess;
        }
        // Backing-only file, or written-over lower whose real original stays hidden
        // by the input filter: remove the backing copy. The tool's merged view then
        // shows the path as gone.
        backingOut = std::move(backing);
        return OverlayDeleteAction::RedirectToBacking;
    }

    // No backing copy exists.
    if (realExists)
    {
        // Pre-existing lower-only file: the real bytes are read-only and must never be
        // deleted. Under the input filter the file is hidden, so the merged view has no
        // such entry -> NOT_FOUND no-op. In permissive mode it is a visible undeclared
        // input -> deny the clobber.
        return hiddenByFilter ? OverlayDeleteAction::NotFound : OverlayDeleteAction::DenyAccess;
    }

    // Neither backing nor real exists: nothing to redirect; let the real call return
    // NOT_FOUND on its own.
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

// Model W (write-overlay) probe/metadata resolution. For a read-only metadata query
// (GetFileAttributes(Ex), GetFileInformationByName, exact FindFirstFile) of a path that
// has a backing copy, return the backing path so the query observes the scratch file
// the action wrote - so stat of a file the process created in the overlay works. Returns
// "" to probe the real path unchanged. Mirrors the read-intent branch of
// ResolveOverlayOpenPath (redirect only when a backing copy already exists).
std::wstring ResolveOverlayProbePath(PolicyResult& policyResult)
{
    if (!ShouldRedirectToOverlay(policyResult))
    {
        return std::wstring();
    }
    const std::wstring virtualPath(policyResult.GetTranslatedPathWithoutTypePrefix());
    std::wstring backing = OverlayBackingPath(virtualPath);
    if (backing.empty() || !OverlayPathExists(backing.c_str()))
    {
        return std::wstring();
    }
    return backing;
}
