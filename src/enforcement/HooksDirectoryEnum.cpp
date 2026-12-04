// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

IMPLEMENTED(Detoured_FindFirstFileW)
HANDLE WINAPI Detoured_FindFirstFileW(
    _In_  LPCWSTR            lpFileName,
    _Out_ LPWIN32_FIND_DATAW lpFindFileData)
{
    // FindFirstFileExW is a strict superset. This line is essentially the same as the FindFirstFileW thunk in \minkernel\kernelbase\filefind.c
    return Detoured_FindFirstFileExW(lpFileName, FindExInfoStandard, lpFindFileData, FindExSearchNameMatch, NULL, 0);
}

IMPLEMENTED(Detoured_FindFirstFileA)
HANDLE WINAPI Detoured_FindFirstFileA(
    _In_   LPCSTR             lpFileName,
    _Out_  LPWIN32_FIND_DATAA lpFindFileData)
{
    // FindFirstFileExA is a strict superset (mirrors the wide thunk above), so route
    // through it to inherit the directory-enumeration filter + write-overlay splice.
    return Detoured_FindFirstFileExA(lpFileName, FindExInfoStandard, lpFindFileData, FindExSearchNameMatch, NULL, 0);
}
// Directory-enumeration input filtering + write-overlay enumeration splice helpers
// (IsEnumChildVisible, FilterDirectoryInformation, ApplyEnumerationFilterNt/Ex,
// InsertOverlayEntries, EnsureOverlayEnumSnapshot, TrySynthesizeOverlayFindFirstW, ...)
// live in src/overlay_engine.{h,cpp} (project-owned; declared in overlay_engine.h).

/// <summary>
/// Enforces allowed access for a path that leads to the target of a reparse point.
/// </summary>
static HANDLE WINAPI ReportFindFirstFileExWAccesses(
    _In_       LPCWSTR            lpFileName,
    _In_       FINDEX_INFO_LEVELS fInfoLevelId,
    _Out_      LPVOID             lpFindFileData,
    _In_       FINDEX_SEARCH_OPS  fSearchOp,
    __reserved LPVOID             lpSearchFilter,
    _In_       DWORD              dwAdditionalFlags)
{
    // Both of the currently understood info levels return WIN32_FIND_DATAW.
    LPWIN32_FIND_DATAW findFileDataAtLevel = (LPWIN32_FIND_DATAW)lpFindFileData;
    FileOperationContext fileOperationContext = FileOperationContext::CreateForProbe(L"FindFirstFileEx", lpFileName);

    // There are two categories of FindFirstFile invocation that we can model differently:
    // - Probe: FindFirstFile("C:\componentA\componentB") where componentB is a normal path component.
    //          We model this as a normal probe to the full path. If FindFirstFile returns ERROR_FILE_NOT_FOUND, this is a normal anti-dependency.
    // - Enumeration: FindFirstFile("C:\componentA\wildcard") where the last component is a wildcard, e.g. "*cpp" or "*".
    //          We model this as (filtered) directory enumeration. This access is to C:\componentA, with imaginary anti-dependencies on everything
    //          that _could_ match the filter. This call starts enumerating, but also might return the first match to the wildcard (which requires its own access check).
    //          TODO: We currently cannot report or model invalidation of enumeration 'anti-dependencies', but can report what files are actually found.
    CanonicalizedPath canonicalizedPathIncludingFilter = CanonicalizedPath::Canonicalize(lpFileName);
    if (canonicalizedPathIncludingFilter.IsNull())
    {
        // TODO: This really shouldn't have failure cases. Maybe just failfast on allocation failure, etc.
        Dbg(L"FindFirstFileEx: Failed to canonicalize the search path; passing through.");
        return Real_FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    }

    // First, get the policy for the directory itself; this entails removing the last component.
    CanonicalizedPath canonicalizedPathExcludingFilter = canonicalizedPathIncludingFilter.RemoveLastComponent();
    FileOperationContext directoryOperationContext = FileOperationContext::CreateForProbe(L"FindFirstFileEx", canonicalizedPathExcludingFilter.GetPathString());
    PolicyResult directoryPolicyResult;
    directoryPolicyResult.Initialize(canonicalizedPathExcludingFilter);

    DWORD error = ERROR_SUCCESS;

    // Model W (write-overlay): an exact (non-wildcard) FindFirstFile is a stat-style
    // probe of a single path. When that path was written into the overlay, probe the
    // backing file so tools whose stat() rides on FindFirstFile observe the scratch
    // file. Wildcard enumeration is not redirected here (that is the mw-enum-classes
    // phase); only a concrete last component with an existing backing copy is.
    LPCWSTR findTarget = lpFileName;
    std::wstring overlayFindProbe;
    {
        wchar_t const* lastComp = canonicalizedPathIncludingFilter.GetLastComponent();
        if (lastComp != nullptr && !PathContainsWildcard(lastComp))
        {
            PolicyResult probePolicy = directoryPolicyResult.GetPolicyForSubpath(lastComp);
            overlayFindProbe = ResolveOverlayProbePath(probePolicy);
            if (!overlayFindProbe.empty())
            {
                findTarget = overlayFindProbe.c_str();
            }
        }
    }

    // Model W (write-overlay): the enumerated DIRECTORY itself may be overlay-only -
    // created via CreateDirectoryW into the backing store and absent from the real
    // disk (e.g. a tool that mkdir's a scratch subdir then lists it, or a recursive
    // walk such as `dir /s` descending into it). Real_FindFirstFileExW on the
    // original path fails with PATH_NOT_FOUND, and the nested Nt open that would
    // redirect (ResolveOverlayOpenPath's directory branch) is shielded by the
    // DetouredScope of this Win32 wrapper. Redirect the whole search into the backing
    // directory so its children enumerate directly. All children of an overlay-only
    // dir live in the backing store, so no separate splice is needed - the
    // EnsureOverlayEnumSnapshot guard suppresses the FindNextFile append for this
    // handle to avoid double-listing. Only when we did not already redirect to an
    // exact backing probe above.
    std::wstring overlayDirSearch;
    bool findOpenedFromBacking = false;
    if (ShouldWriteOverlay() && findTarget == lpFileName)
    {
        const std::wstring dirVirtual(directoryPolicyResult.GetTranslatedPathWithoutTypePrefix());
        if (!dirVirtual.empty())
        {
            std::wstring searchDir;
            if (ResolveOverlayFindDirectory(dirVirtual, searchDir, &findOpenedFromBacking))
            {
                wchar_t const* lastComp = canonicalizedPathIncludingFilter.GetLastComponent();
                overlayDirSearch = JoinDirAndName(searchDir, (lastComp != nullptr && *lastComp) ? lastComp : L"*");
                findTarget = overlayDirSearch.c_str();
            }
        }
    }

    HANDLE searchHandle = Real_FindFirstFileExW(findTarget, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    error = GetLastError();

    // Note that we check success via the returned handle. This function does not call SetLastError(ERROR_SUCCESS) on success. We stash
    // and restore the error code anyway so as to not perturb things.
    bool success = searchHandle != INVALID_HANDLE_VALUE;

    // Model W (write-overlay): when we redirected an exact (non-wildcard) probe to a
    // backing-store path, Real_FindFirstFileExW filled cFileName with the BACKING
    // entry's name, which differs from the virtual name wherever the mapping is not
    // 1:1 - most importantly for the cone ROOT itself, whose virtual last component
    // (e.g. the working-dir name) maps to the backing root's last component ("overlay").
    // A tool that uses FindFirstFile to recover a path component's canonical CASE (the
    // JVM class loader canonicalizes every classpath entry this way) would otherwise
    // substitute the backing name and resolve in-cone paths to the backing location,
    // breaking its "resource under classpath dir" check. Restore the caller's requested
    // last component so the returned name reflects the VIRTUAL path. (For a normal
    // overlay file the names already coincide, so this is a no-op there.)
    if (success && !overlayFindProbe.empty() && findFileDataAtLevel != nullptr)
    {
        wchar_t const* virtualLast = canonicalizedPathIncludingFilter.GetLastComponent();
        if (virtualLast != nullptr && *virtualLast)
        {
            wcsncpy_s(findFileDataAtLevel->cFileName,
                      _countof(findFileDataAtLevel->cFileName),
                      virtualLast, _TRUNCATE);
            findFileDataAtLevel->cAlternateFileName[0] = L'\0';
        }
    }

    // ERROR_DIRECTORY means we had an lpFileName like X:\a\b where X:\a is a file rather than a directory.
    // In other words, this access is equivalent to a non-enumerating probe on a file X:\a.
    bool searchPathIsFile = error == ERROR_DIRECTORY;
    wchar_t const* filter = canonicalizedPathIncludingFilter.GetLastComponent();
    bool isEnumeration = !searchPathIsFile && PathContainsWildcard(filter);
    bool isProbeOfLastComponent = !isEnumeration && !searchPathIsFile;

    // Bazel input filtering: advance past undeclared entries so that the first
    // result we report and return is a visible (declared) one. "." and ".." always
    // match a wildcard filter, so enumerating an existing directory keeps at least
    // those entries; a narrower filter matching only hidden entries collapses to
    // "no matches" (ERROR_FILE_NOT_FOUND), just like an empty directory.
    if ((ShouldFilterDirectoryEnumeration() || IsMappedBazelOutRoot(directoryPolicyResult)) &&
        success && isEnumeration)
    {
        while (!IsEnumChildVisible(directoryPolicyResult, findFileDataAtLevel->cFileName))
        {
            if (!Real_FindNextFileW(searchHandle, findFileDataAtLevel))
            {
                FindClose(searchHandle);
                searchHandle = INVALID_HANDLE_VALUE;
                success = false;
                error = ERROR_FILE_NOT_FOUND;
                break;
            }
        }
    }

    // Read context used for access-checking a probe to the search-directory.
    // This is only used if searchPathIsFile, i.e., we got ERROR_DIRECTORY.
    FileReadContext directoryProbeContext;
    directoryProbeContext.Existence = FileExistence::Existent;
    directoryProbeContext.OpenedDirectory = !searchPathIsFile;

    fileOperationContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(!searchPathIsFile);

    // ReportDirectoryEnumerationAccess is never set by this launcher, so directory
    // enumeration is never explicitly reported by policy.
    const bool explicitlyReportDirectoryEnumeration = false;

    // TODO: Perhaps should have a specific access check for enumeration.
    //       For now, we always allow enumeration and report it.
    //       Since enumeration has historically not been understood or reported at all, this is a fine incremental move -
    //       given a policy flag for allowing enumeration, we'd apply it globally anyway.
    // TODO: Should include the wildcard in enumeration reports, so that directory enumeration assertions can be more precise.

    AccessCheckResult directoryAccessCheck = searchPathIsFile
        ? directoryPolicyResult.CheckReadAccess(RequestedReadAccess::Probe, directoryProbeContext) // Given X:\d\* we're probing X:\d (a file)
        : AccessCheckResult( // Given X:\d\* we're enumerating X:\d (may or may not exist).
            isEnumeration ? RequestedAccess::Enumerate : RequestedAccess::Probe,
            ResultAction::Allow,
            explicitlyReportDirectoryEnumeration ? ReportLevel::ReportExplicit : ReportLevel::Ignore);

    if (!searchPathIsFile && !explicitlyReportDirectoryEnumeration && ReportAnyAccess(false))
    {
        // Ensure access is reported (not explicit) when report all accesses is specified
        directoryAccessCheck.Level = ReportLevel::Report;
    }

    // Now, we can establish a policy for the file actually found.
    // - If enumerating, we can only do this on success (some file actually found) - if the wildcard matches nothing, we can't invent a name for which to report an antidependency.
    //   TODO: This is okay, but we need to complement this behavior with reporting the enumeration on the directory.
    // - If probing, we can do this even on failure. If nothing is found, we have a simple anti-dependency on the fully-canonicalized path.
    PolicyResult filePolicyResult;
    bool canReportPreciseFileAccess;
    if (success && isEnumeration)
    {
        assert(!searchPathIsFile);
        // Start enumeration: append the found name to get a sub-policy for the first file found.
        wchar_t const* enumeratedComponent = &findFileDataAtLevel->cFileName[0];
        filePolicyResult = directoryPolicyResult.GetPolicyForSubpath(enumeratedComponent);
        canReportPreciseFileAccess = true;
    }
    else if (isProbeOfLastComponent)
    {
        assert(!searchPathIsFile);
        // Probe: success doesn't matter; append the last component to get a sub-policy (we excluded it before to get the directory policy).
        filePolicyResult = directoryPolicyResult.GetPolicyForSubpath(canonicalizedPathIncludingFilter.GetLastComponent());
        canReportPreciseFileAccess = true;
    }
    else
    {
        // One of:
        // a) Enumerated an empty directory with a wildcard (!success)
        // b) Search-path is actually a file (searchPathIsFile)
        // In either case we don't have a concrete path for the final component and so can only report the directory access.
        canReportPreciseFileAccess = false;
    }

    // For the enumeration itself, we report ERROR_SUCCESS in the case that no matches were found (the directory itself exists).
    // FindFirstFileEx indicates no matches with ERROR_FILE_NOT_FOUND.
    DWORD enumerationError = (success || error == ERROR_FILE_NOT_FOUND) ? ERROR_SUCCESS : error;
    ReportIfNeeded(directoryAccessCheck, fileOperationContext, directoryPolicyResult, GetReportedError(success, enumerationError), error, filter);

    // TODO: Respect ShouldDenyAccess for directoryAccessCheck.

    if (canReportPreciseFileAccess)
    {
        assert(!filePolicyResult.IsIndeterminate());

        FileReadContext readContext;
        DWORD reportedError = GetReportedError(success, error);
        readContext.InferExistenceFromError(reportedError);
        readContext.OpenedDirectory =
            success
            && findFileDataAtLevel != nullptr
            && IsDirectoryFromAttributes(
                findFileDataAtLevel->dwFileAttributes,
                false);

        fileOperationContext.OpenedFileOrDirectoryAttributes = success && findFileDataAtLevel != nullptr
            ? findFileDataAtLevel->dwFileAttributes
            : INVALID_FILE_ATTRIBUTES;

        AccessCheckResult fileAccessCheck = filePolicyResult.CheckReadAccess(
            isEnumeration ? RequestedReadAccess::EnumerationProbe : RequestedReadAccess::Probe,
            readContext);
        if (success && isProbeOfLastComponent && fileAccessCheck.ShouldDenyAccess())
        {
            TryRescueProbeViaDeclaredTarget(findTarget, filePolicyResult, readContext, fileAccessCheck);
        }

        const DWORD rawFileError = reportedError;
        if (fileAccessCheck.ShouldDenyAccess())
        {
            // Note that we won't hard-deny enumeration probes (isEnumeration == true, requested EnumerationProbe). See CheckReadAccess.
            // So this branch is a probe of a concrete file path (e.g. FindFirstFileEx("dir\\file")), which tools such as
            // cmd.exe's `type` and many CRT stat() implementations use as an existence check. Under Bazel input filtering,
            // an undeclared-but-existing file must look ABSENT (ERROR_FILE_NOT_FOUND), not ACCESS_DENIED, to match
            // linux-sandbox's symlink forest (where the path simply is not there) - otherwise these probes diverge.
            error = fileAccessCheck.DenialError(ShouldDeniedReadsAsNotFound());
            reportedError = error;

            if (searchHandle != INVALID_HANDLE_VALUE)
            {
                FindClose(searchHandle);
                searchHandle = INVALID_HANDLE_VALUE;
            }
        }
        else if (success && isEnumeration)
        {
            // We are returning a find handle that might return more results; mark it so that we can respond to FindNextFile on it.
            RegisterHandleOverlay(
                searchHandle, directoryAccessCheck, directoryPolicyResult, HandleType::Find, findOpenedFromBacking);

            // Model W write-overlay (gap #1): remember the caller's wildcard on the Find
            // handle so the overlay tail appended at FindNextFile exhaustion is filtered
            // by the same pattern the OS applied to the real entries.
            if (ShouldWriteOverlay())
            {
                HandleOverlayRef ov = TryLookupHandleOverlay(searchHandle);
                if (ov != nullptr && filter != nullptr)
                {
                    HandleOverlayEnumLock enumGuard(*ov);
                    ov->OverlayEnumFilter = filter;
                    ov->OverlayEnumFilterSet = true;
                }
            }
        }

        // FindFirstFile is the most common way to determine short-names for files and directories (observed to be called by even GetShortPathName).
        // We want to hide short file names, since they are not deterministic, not always present, and we don't canonicalize them for enforcement.
        if (success)
        {
            ScrubShortFileName(findFileDataAtLevel);
        }

        ReportIfNeeded(fileAccessCheck, fileOperationContext, filePolicyResult, reportedError, rawFileError);
    }

    // Model W write-overlay (gap #2): a narrow wildcard that matches ONLY overlay-only
    // files leaves the OS with no matches and no Find handle. Synthesize one so those
    // files are still returned. Guarded so it only fires for a genuine enumeration that
    // came up empty on the real disk.
    if (searchHandle == INVALID_HANDLE_VALUE && isEnumeration && !searchPathIsFile &&
        error == ERROR_FILE_NOT_FOUND && ShouldWriteOverlay())
    {
        HANDLE synth = TrySynthesizeOverlayFindFirstW(
            canonicalizedPathExcludingFilter.GetPathString(),
            filter != nullptr ? filter : L"",
            directoryAccessCheck, directoryPolicyResult,
            findFileDataAtLevel, fInfoLevelId, fSearchOp, dwAdditionalFlags);
        if (synth != INVALID_HANDLE_VALUE)
        {
            searchHandle = synth;
            error = ERROR_SUCCESS;
        }
    }

    SetLastError(error);
    return searchHandle;
}

IMPLEMENTED(Detoured_FindFirstFileExW)
HANDLE WINAPI Detoured_FindFirstFileExW(
    _In_       LPCWSTR            lpFileName,
    _In_       FINDEX_INFO_LEVELS fInfoLevelId,
    _Out_      LPVOID             lpFindFileData,
    _In_       FINDEX_SEARCH_OPS  fSearchOp,
    __reserved LPVOID             lpSearchFilter,
    _In_       DWORD              dwAdditionalFlags)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(lpFileName) ||
        lpFindFileData == NULL ||
        lpSearchFilter != NULL ||
        (fInfoLevelId != FindExInfoStandard && fInfoLevelId != FindExInfoBasic) ||
        IsSpecialDeviceName(lpFileName))
    {
        return Real_FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    }

    std::wstring revFindW;
    if (ReverseMapWin32Path(lpFileName, revFindW))
    {
        lpFileName = revFindW.c_str();
    }

    return ReportFindFirstFileExWAccesses(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
}

// Convert a wide find record (returned by the wide Find* hooks) to the ANSI record
// callers of the *A enumeration APIs expect. Mirrors what kernelbase's own
// FindFirstFileExA does: copy the fixed metadata verbatim and narrow the two name
// fields via the process ANSI code page.
static void ConvertFindDataWToA(const WIN32_FIND_DATAW& src, WIN32_FIND_DATAA& dst)
{
    dst.dwFileAttributes = src.dwFileAttributes;
    dst.ftCreationTime = src.ftCreationTime;
    dst.ftLastAccessTime = src.ftLastAccessTime;
    dst.ftLastWriteTime = src.ftLastWriteTime;
    dst.nFileSizeHigh = src.nFileSizeHigh;
    dst.nFileSizeLow = src.nFileSizeLow;
    dst.dwReserved0 = src.dwReserved0;
    dst.dwReserved1 = src.dwReserved1;
    WideCharToMultiByte(CP_ACP, 0, src.cFileName, -1, dst.cFileName, sizeof(dst.cFileName), NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, src.cAlternateFileName, -1, dst.cAlternateFileName, sizeof(dst.cAlternateFileName), NULL, NULL);
}

IMPLEMENTED(Detoured_FindFirstFileExA)
HANDLE WINAPI Detoured_FindFirstFileExA(
    _In_       LPCSTR             lpFileName,
    _In_       FINDEX_INFO_LEVELS fInfoLevelId,
    _Out_      LPVOID             lpFindFileData,
    _In_       FINDEX_SEARCH_OPS  fSearchOp,
    __reserved LPVOID             lpSearchFilter,
    _In_       DWORD              dwAdditionalFlags)
{
    // Only the info levels the wide hook models (both return WIN32_FIND_DATAW) can be
    // forwarded; anything else or a filtered search falls back to the untouched ANSI
    // API. We intentionally do NOT open a DetouredScope here: the wide hook owns the
    // single reentrancy scope, so delegating to it lets its IsDisabled() logic (and
    // therefore the enumeration filter + write-overlay splice) engage correctly.
    if (lpFileName == NULL ||
        lpFindFileData == NULL ||
        lpSearchFilter != NULL ||
        (fInfoLevelId != FindExInfoStandard && fInfoLevelId != FindExInfoBasic))
    {
        return Real_FindFirstFileExA(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    }

    // Widen the search path and delegate to the wide hook. The wide hook opens the
    // directory, registers the search handle overlay (which the enumeration filter +
    // write-overlay splice at the Nt/FindNext layer key off) and performs the access
    // check, so ANSI callers get identical virtualization. A Win32 find handle is not
    // A/W-specific, so FindNextFileA can continue enumerating it.
    UnicodeConverter fileName(lpFileName);
    WIN32_FIND_DATAW findDataW = {};
    HANDLE result = Detoured_FindFirstFileExW(fileName, fInfoLevelId, &findDataW, fSearchOp, lpSearchFilter, dwAdditionalFlags);
    if (result != INVALID_HANDLE_VALUE)
    {
        DWORD error = GetLastError();
        ConvertFindDataWToA(findDataW, *reinterpret_cast<LPWIN32_FIND_DATAA>(lpFindFileData));
        SetLastError(error);
    }
    return result;
}
// TryAppendOverlayFindDataW lives in src/overlay_engine.{h,cpp} (project-owned).

IMPLEMENTED(Detoured_FindNextFileW)
BOOL WINAPI Detoured_FindNextFileW(
    _In_  HANDLE             hFindFile,
    _Out_ LPWIN32_FIND_DATAW lpFindFileData)
{
    DetouredScope scope;
    DWORD error = ERROR_SUCCESS;
    BOOL result = Real_FindNextFileW(hFindFile, lpFindFileData);
    error = GetLastError();

    if (scope.Detoured_IsDisabled() || IsNullOrInvalidHandle(hFindFile) || lpFindFileData == nullptr)
    {
        return result;
    }

    if (!result)
    {
        // Real enumeration ended. Model W write-overlay: append process-private
        // overlay entries (backing-store files absent from the real directory) after
        // the real tail, one per FindNextFile call, tracked by the per-handle
        // emit-once cursor so each appears exactly once. Kill-switched by
        // ShouldWriteOverlay(); with the flag off this is the shipped early return.
        if (ShouldWriteOverlay() && error == ERROR_NO_MORE_FILES)
        {
            if (TryAppendOverlayFindDataW(hFindFile, lpFindFileData))
            {
                return TRUE;
            }
        }
        // TODO: This is likely ERROR_NO_MORE_FILES; is there anything more to check or report when enumeration ends?
        return result;
    }

    HandleOverlayRef overlay = TryLookupHandleOverlay(hFindFile);
    if (overlay != nullptr)
    {
        // Bazel input filtering: skip undeclared entries so they are invisible.
        if (ShouldFilterDirectoryEnumeration() || IsMappedBazelOutRoot(overlay->Policy))
        {
            while (!IsEnumChildVisible(overlay->Policy, lpFindFileData->cFileName))
            {
                if (!Real_FindNextFileW(hFindFile, lpFindFileData))
                {
                    // Real enumeration exhausted after filtering out every remaining
                    // undeclared child. Before reporting end-of-enumeration, append
                    // the Model W overlay tail (backing-store-only files); without
                    // this the overlay entries would be lost whenever the last real
                    // entries are all hidden by --filter-inputs.
                    if (GetLastError() == ERROR_NO_MORE_FILES &&
                        TryAppendOverlayFindDataW(hFindFile, lpFindFileData))
                    {
                        return TRUE;
                    }
                    return FALSE; // ERROR_NO_MORE_FILES set by Real_FindNextFileW
                }
            }
            error = ERROR_SUCCESS;
        }

        FileOperationContext fileOperationContext = FileOperationContext::CreateForProbe(L"FindNextFile", overlay->Policy.GetCanonicalizedPath().GetPathString());

        wchar_t const* enumeratedComponent = &lpFindFileData->cFileName[0];
        PolicyResult filePolicyResult = overlay->Policy.GetPolicyForSubpath(enumeratedComponent);

        FileReadContext readContext;
        readContext.Existence = FileExistence::Existent;
        readContext.OpenedDirectory = IsDirectoryFromAttributes(
            lpFindFileData->dwFileAttributes,
            false);
        fileOperationContext.OpenedFileOrDirectoryAttributes = lpFindFileData->dwFileAttributes;

        AccessCheckResult accessCheck = filePolicyResult.CheckReadAccess(RequestedReadAccess::EnumerationProbe, readContext);
        ReportIfNeeded(accessCheck, fileOperationContext, filePolicyResult, GetReportedError(result, error), error);

        // See usage in FindFirstFileExW
        ScrubShortFileName(lpFindFileData);

        // N.B. We do not check ShouldDenyAccess here. It is unusual for FindNextFile to fail. Would the caller clean up the find handle? Etc.
        //      Conveniently, for historical reasons, enumeration-based probes (RequestedReadAccess::EnumerationProbe) always have !ShouldDenyAccess() anyway - see CheckReadAccess.
    }
    else
    {
    }

    SetLastError(error);
    return result;
}

IMPLEMENTED(Detoured_FindNextFileA)
BOOL WINAPI Detoured_FindNextFileA(
    _In_  HANDLE             hFindFile,
    _Out_ LPWIN32_FIND_DATAA lpFindFileData)
{
    if (IsNullOrInvalidHandle(hFindFile) || lpFindFileData == nullptr)
    {
        return Real_FindNextFileA(hFindFile, lpFindFileData);
    }

    // Delegate to the wide hook (which applies the input filter + write-overlay tail)
    // and narrow the resulting record. No DetouredScope here: the wide hook owns the
    // single reentrancy scope. The find handle originates from the wide hook via
    // FindFirstFileExA, so wide continuation is correct.
    WIN32_FIND_DATAW findDataW = {};
    BOOL result = Detoured_FindNextFileW(hFindFile, &findDataW);
    if (result)
    {
        DWORD error = GetLastError();
        ConvertFindDataWToA(findDataW, *lpFindFileData);
        SetLastError(error);
    }
    return result;
}

// Resolves or lazily registers a directory HandleOverlay for `hFile` so directory
// handles created via DuplicateHandle (or inherited from a parent) still undergo
// Bazel enumeration filtering and write-overlay entry splicing.
static HandleOverlayRef TryResolveOrRegisterDirectoryOverlay(HANDLE hFile)
{
    HandleOverlayRef overlay = TryLookupHandleOverlay(hFile);
    if (overlay != nullptr)
    {
        return overlay;
    }
    if ((!ShouldFilterDirectoryEnumeration() && !ShouldWriteOverlay()) || IsNullOrInvalidHandle(hFile))
    {
        return nullptr;
    }

    DWORD savedErr = GetLastError();
    BY_HANDLE_FILE_INFORMATION bhfi{};
    if (!Real_GetFileInformationByHandle(hFile, &bhfi) ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        SetLastError(savedErr);
        return nullptr;
    }

    wstring dirPath;
    if (DetourGetFinalPathByHandle(hFile, dirPath) != ERROR_SUCCESS ||
        IsNullOrEmptyW(dirPath.c_str()) ||
        IsSpecialDeviceName(dirPath.c_str()))
    {
        SetLastError(savedErr);
        return nullptr;
    }

    const bool openedFromBacking = IsPathInWriteOverlayBacking(dirPath);
    wstring virtualDirPath;
    if (CanonicalizeVirtualHandleFinalPath(dirPath, virtualDirPath))
    {
        dirPath = std::move(virtualDirPath);
    }

    PolicyResult dirPolicy;
    if (!dirPolicy.Initialize(dirPath.c_str()))
    {
        SetLastError(savedErr);
        return nullptr;
    }

    AccessCheckResult allowCheck(RequestedAccess::Enumerate, ResultAction::Allow, ReportLevel::Ignore);
    overlay = RegisterOrGetHandleOverlayIfAbsent(
        hFile, allowCheck, dirPolicy, HandleType::Directory, openedFromBacking);
    SetLastError(savedErr);
    return overlay;
}

struct OptionalHandleOverlayEnumLock
{
    HandleOverlay* Target = nullptr;
    explicit OptionalHandleOverlayEnumLock(HandleOverlay* target) : Target(target)
    {
        if (Target != nullptr)
        {
            AcquireSRWLockExclusive(&Target->EnumLock);
        }
    }
    ~OptionalHandleOverlayEnumLock()
    {
        if (Target != nullptr)
        {
            ReleaseSRWLockExclusive(&Target->EnumLock);
        }
    }
    OptionalHandleOverlayEnumLock(const OptionalHandleOverlayEnumLock&) = delete;
    OptionalHandleOverlayEnumLock& operator=(const OptionalHandleOverlayEnumLock&) = delete;
};

IMPLEMENTED(Detoured_GetFileInformationByHandleEx)
BOOL WINAPI Detoured_GetFileInformationByHandleEx(
    _In_  HANDLE                    hFile,
    _In_  FILE_INFO_BY_HANDLE_CLASS fileInformationClass,
    _Out_ LPVOID                    lpFileInformation,
    _In_  DWORD                     dwBufferSize)
{
    DetouredScope scope;

    const bool scopeDisabled = scope.Detoured_IsDisabled();
    const bool filterCfg = ShouldFilterDirectoryEnumeration();
    const bool doOverlay = ShouldWriteOverlay();
    ULONG ntInfoClass = 0;
    FILE_INFO_BY_HANDLE_CLASS continueClass = fileInformationClass;
    HandleOverlayRef dirOverlay = nullptr;
    const bool isDirEnumClass =
        !scopeDisabled &&
        !IsNullOrInvalidHandle(hFile) &&
        lpFileInformation != nullptr &&
        (filterCfg || doOverlay) &&
        TryMapHandleDirInfoClass(fileInformationClass, ntInfoClass, continueClass);
    if (isDirEnumClass)
    {
        dirOverlay = TryResolveOrRegisterDirectoryOverlay(hFile);
    }

    // Hold EnumLock across the real OS directory query, any subtractive-filter
    // refills, and overlay tail insertion so concurrent shared-handle callers
    // (including RestartScan classes) cannot interleave OS and overlay cursors.
    OptionalHandleOverlayEnumLock enumGuard(
        (dirOverlay != nullptr && dirOverlay->Type == HandleType::Directory)
            ? dirOverlay.get()
            : nullptr);

    DWORD error = ERROR_SUCCESS;
    BOOL result = Real_GetFileInformationByHandleEx(
        hFile,
        fileInformationClass,
        lpFileInformation,
        dwBufferSize);
    error = GetLastError();

    if (scopeDisabled || IsNullOrInvalidHandle(hFile) || lpFileInformation == nullptr)
    {
        return result;
    }

    // Bazel input filtering: hide undeclared entries from directory enumerations
    // performed via GetFileInformationByHandleEx (e.g. the .NET Directory APIs and
    // some CRTs). This wrapper establishes its own DetouredScope before calling the
    // real API, which shields the inner NtQueryDirectoryFile call from our Nt-level
    // enumeration filter AND overlay insertion (they observe a disabled/nested
    // scope). So we apply both directly here for the directory-enumeration info
    // classes, operating on the identical packed NT record buffer.
    if (isDirEnumClass && dirOverlay != nullptr && dirOverlay->Type == HandleType::Directory)
    {
        PolicyResult directoryPolicyResult = dirOverlay->Policy;
        const bool doFilter = result && (filterCfg || IsMappedBazelOutRoot(directoryPolicyResult));

        // Bazel input filtering: drop undeclared entries, advancing across a
        // fully-hidden batch so the caller never sees success-with-zero-visible.
        if (doFilter)
        {
            for (;;)
            {
                size_t kept = FilterDirectoryInformation(
                    lpFileInformation, ntInfoClass, dwBufferSize, directoryPolicyResult);
                if (kept == SIZE_MAX || kept > 0)
                {
                    break;
                }
                result = Real_GetFileInformationByHandleEx(
                    hFile, continueClass, lpFileInformation, dwBufferSize);
                error = GetLastError();
                if (!result)
                {
                    break;
                }
            }
        }

        // Model W write-overlay: splice process-private overlay entries into
        // the packed buffer on exhaustion. The Win32 BOOL/last-error protocol
        // is translated to the NTSTATUS InsertOverlayEntries expects: a failed
        // call with ERROR_NO_MORE_FILES is the exhaustion signal, and a
        // fabricated success is translated back to TRUE. RestartScan is true
        // only for the *Restart* info classes (11/15).
        if (doOverlay)
        {
            const NTSTATUS kSuccess     = (NTSTATUS)0x00000000;
            const NTSTATUS kNoMoreFiles = (NTSTATUS)0x80000006;
            NTSTATUS st = result
                ? kSuccess
                : ((error == ERROR_NO_MORE_FILES || error == ERROR_FILE_NOT_FOUND)
                       ? kNoMoreFiles
                       : (NTSTATUS)0xC0000001 /* generic */);
            const bool restart =
                (int)fileInformationClass == 11 ||
                (int)fileInformationClass == 15 ||
                (int)fileInformationClass == 20 ||
                (int)fileInformationClass == 23;
            IO_STATUS_BLOCK iosb; iosb.Status = st; iosb.Information = 0;
            InsertOverlayEntries(
                lpFileInformation, dwBufferSize, &iosb, ntInfoClass,
                /*ReturnSingleEntry*/ FALSE, (BOOLEAN)restart,
                std::wstring(directoryPolicyResult.GetTranslatedPathWithoutTypePrefix()),
                dirOverlay, st);
            if (NT_SUCCESS(st) && !result)
            {
                result = TRUE;   // synthetic entries were emitted into the buffer
                error = ERROR_SUCCESS;
            }
        }

        SetLastError(error);
        return result;
    }

    SetLastError(error);
    return result;
}

IMPLEMENTED(Detoured_FindClose)
BOOL WINAPI Detoured_FindClose(_In_ HANDLE handle)
{
    DetouredScope scope;

    DWORD error = ERROR_SUCCESS;

    // Make sure the handle is closed after the object is removed from the map.
    // This way the handle will never be assigned to a another object before removed from the table.
    CloseHandleOverlay(handle);

    BOOL result = Real_FindClose(handle);
    error = GetLastError();

    if (scope.Detoured_IsDisabled() || IsNullOrInvalidHandle(handle))
    {
        return result;
    }

    SetLastError(error);
    return result;
}


// Detoured_NtQueryDirectoryFile
//
// FileHandle            - a handle for the file object that represents the directory for which information is being requested.
// Event                 - an optional handle for a caller-created event.
// ApcRoutine            - an address of an optional, caller-supplied APC routine to be called when the requested operation completes.
// ApcContext            - an optional pointer to a caller-determined context area to be passed to APC routine, if one was specified,
//                         or to be posted to the associated I / O completion object.
// IoStatusBlock         - A pointer to an IO_STATUS_BLOCK structure that receives the final completion status and information about the operation.
// FileInformation       - A pointer to a buffer that receives the desired information about the file
//                         The structure of the information returned in the buffer is defined by the FileInformationClass parameter.
// Length                - The size, in bytes, of the buffer pointed to by FileInformation.
// FileInformationClass  - The type of information to be returned about files in the directory.One of the following.
//                             FileBothDirectoryInformation     - FILE_BOTH_DIR_INFORMATION is returned
//                             FileDirectoryInformation         - FILE_DIRECTORY_INFORMATION is returned
//                             FileFullDirectoryInformation     - FILE_FULL_DIR_INFORMATION is returned
//                             FileIdBothDirectoryInformation   - FILE_ID_BOTH_DIR_INFORMATION is returned
//                             FileIdFullDirectoryInformation   - FILE_ID_FULL_DIR_INFORMATION is returned
//                             FileNamesInformation             - FILE_NAMES_INFORMATION is returned
//                             FileObjectIdInformation          - FILE_OBJECTID_INFORMATION is returned
//                             FileReparsePointInformation      - FILE_REPARSE_POINT_INFORMATION is returned
// ReturnSingleEntry     - Set to TRUE if only a single entry should be returned, FALSE otherwise.
// FileName              - An optional pointer to a caller-allocated Unicode string containing the name of a file (or multiple files, if wildcards are used)
//                         within the directory specified by FileHandle.This parameter is optional and can be NULL, in which case all files in the directory
//                         are returned.
// RestartScan           - Set to TRUE if the scan is to start at the first entry in the directory.Set to FALSE if resuming the scan from a previous call.
IMPLEMENTED(Detoured_NtQueryDirectoryFile)
NTSTATUS NTAPI Detoured_NtQueryDirectoryFile(
    _In_     HANDLE                 FileHandle,
    _In_opt_ HANDLE                 Event,
    _In_opt_ PIO_APC_ROUTINE        ApcRoutine,
    _In_opt_ PVOID                  ApcContext,
    _Out_    PIO_STATUS_BLOCK       IoStatusBlock,
    _Out_    PVOID                  FileInformation,
    _In_     ULONG                  Length,
    _In_     FILE_INFORMATION_CLASS FileInformationClass,
    _In_     BOOLEAN                ReturnSingleEntry,
    _In_opt_ PUNICODE_STRING        FileName,
    _In_     BOOLEAN                RestartScan)
{
    DetouredScope scope;
    LPCWSTR directoryName = nullptr;
    wstring filter;
    bool isEnumeration = true;
    CanonicalizedPath canonicalizedDirectoryPath;
    HandleOverlayRef overlay = nullptr;

    bool noDetour = scope.Detoured_IsDisabled();

    if (!noDetour)
    {
        // Check for enumeration. The default for us is true,
        // but if the FileName parameter is present and is not
        // a wild card, we'll set it to false.
        if (FileName != nullptr)
        {
            filter.assign(FileName->Buffer, (size_t)(FileName->Length / sizeof(wchar_t)));
            isEnumeration = PathContainsWildcard(filter.c_str());
        }

        // See if the handle is known (or lazily resolve duplicated directory handles).
        overlay = TryResolveOrRegisterDirectoryOverlay(FileHandle);

        if (overlay == nullptr)
        {
            noDetour = true;
        }
        else if (overlay->EnumerationHasBeenReported &&
                 !ShouldFilterDirectoryEnumeration() &&
                 !ShouldWriteOverlay())
        {
            noDetour = true;
        }
        else
        {
            canonicalizedDirectoryPath = overlay->Policy.GetCanonicalizedPath();
            directoryName = canonicalizedDirectoryPath.GetPathString();

            if (_wcsicmp(directoryName, L"\\\\.\\MountPointManager") == 0 ||
                IsSpecialDeviceName(directoryName))
            {
                noDetour = true;
            }
        }
    }

    const NTSTATUS kStatusPending = static_cast<NTSTATUS>(0x00000103L);
    OptionalHandleOverlayEnumLock enumGuard(
        (!noDetour && overlay != nullptr && overlay->Type == HandleType::Directory)
            ? overlay.get()
            : nullptr);

    PVOID buffer = FileInformation;
    ULONG bufferSize = Length;
    NTSTATUS result = Real_NtQueryDirectoryFile(
        FileHandle,
        Event,
        ApcRoutine,
        ApcContext,
        IoStatusBlock,
        buffer,
        bufferSize,
        FileInformationClass,
        ReturnSingleEntry,
        FileName,
        RestartScan);
    DWORD reportedError = RtlNtStatusToDosError(result);
    DWORD lastError = GetLastError();

    if (buffer != FileInformation && NT_SUCCESS(result) && result != kStatusPending)
    {
        memcpy_s(FileInformation, Length, buffer, Length);
    }

    if (noDetour || result == kStatusPending)
    {
        return result;
    }

    // We should avoid doing anything interesting for non-directory handles.
    // What happens in practice is this:
    //   HANDLE h = NtCreateFile("\\?\C:\someDir\file")
    //   <access checked in NtCreateFile; maybe reported>
    //   NtQueryDirectoryFile(h)
    //   <fails somehow; h is not a directory handle>
    // If we instead went ahead and tried to report an enumeration in that case, we run into problems in report processing;
    // statically declared file dependencies have {Read} policy with {Report} actually masked out, and report
    // processing in fact assumes that the set of explicit reports do *not* contain such dependencies (i.e.
    // an access check is not repeated, so it is not discovered that read/probe is actually allowed).
    //
    // FindFirstFileEx handles this too, and performs a read-level access check if one tries to enumerate a file.
    // We don't have to worry about that at all here, since any necessary access check / report already happened
    // in CreateFile or NtCreateFile in order to get the (non)directory handle.
    if (overlay->Type == HandleType::Directory)
    {
        // TODO: Perhaps should have a specific access check for enumeration.
        //       For now, we always allow enumeration and report it.
        //       Since enumeration has historically not been understood or reported at all, this is a fine incremental move -
        //       given a policy flag for allowing enumeration, we'd apply it globally anyway.
        // TODO: Should include the wildcard in enumeration reports, so that directory enumeration assertions can be more precise.

        PolicyResult directoryPolicyResult = overlay->Policy;
        FileOperationContext fileOperationContext = isEnumeration
            ? FileOperationContext::CreateForRead(L"NtQueryDirectoryFile", directoryName)
            : FileOperationContext::CreateForProbe(L"NtQueryDirectoryFile", directoryName);
        fileOperationContext.OpenedFileOrDirectoryAttributes = FILE_ATTRIBUTE_DIRECTORY;

        // Bazel input filtering: hide undeclared entries from the returned buffer.
        if (ShouldFilterDirectoryEnumeration() || IsMappedBazelOutRoot(directoryPolicyResult))
        {
            ApplyEnumerationFilterNt(
                Real_NtQueryDirectoryFile,
                FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                FileInformation, Length, FileInformationClass, ReturnSingleEntry, FileName,
                buffer, bufferSize, directoryPolicyResult,
                result, reportedError, lastError);
        }

        // Model W write-overlay (experimental): splice in process-private overlay
        // entries after the subtractive filter. Kill-switched by ShouldWriteOverlay().
        if (ShouldWriteOverlay() && result != kStatusPending)
        {
            CaptureOverlayEnumFilter(overlay, FileName, RestartScan != FALSE);
            InsertOverlayEntries(
                FileInformation, Length, IoStatusBlock,
                (ULONG)FileInformationClass, ReturnSingleEntry, RestartScan,
                std::wstring(directoryPolicyResult.GetTranslatedPathWithoutTypePrefix()),
                overlay, result);
            reportedError = RtlNtStatusToDosError(result);
            lastError = GetLastError();
        }

        // ReportDirectoryEnumerationAccess is never set by this launcher, so directory
        // enumeration is never explicitly reported by policy.
        const bool explicitlyReportDirectoryEnumeration = false;

        AccessCheckResult directoryAccessCheck(
            isEnumeration ? RequestedAccess::Enumerate : RequestedAccess::Probe,
            ResultAction::Allow,
            explicitlyReportDirectoryEnumeration ? ReportLevel::ReportExplicit : ReportLevel::Ignore);

        if (!explicitlyReportDirectoryEnumeration && ReportAnyAccess(false))
        {
            // Ensure access is reported (not explicit) when report all accesses is specified
            directoryAccessCheck.Level = ReportLevel::Report;
        }

        if (!overlay->EnumerationHasBeenReported)
        {
            // Remember that we already enumerated this directory if successful
            overlay->EnumerationHasBeenReported = NT_SUCCESS(result) && directoryAccessCheck.ShouldReport();

            // We can report the status for directory now.
            ReportIfNeeded(directoryAccessCheck, fileOperationContext, directoryPolicyResult, reportedError, lastError, filter.c_str());
        }
    }

    return result;
}

// Detoured_NtQueryDirectoryFileEx
//
// The modern successor to NtQueryDirectoryFile: FindFirstFileEx and
// GetFileInformationByHandleEx are serviced by this on Windows 8+. It differs from
// NtQueryDirectoryFile only in that the ReturnSingleEntry and RestartScan booleans
// are folded into a single QueryFlags mask (SL_RETURN_SINGLE_ENTRY / SL_RESTART_SCAN).
// We hook it so the Bazel enumeration filter applies to tools that call it directly,
// bypassing both the Win32 FindFirstFileEx hook and the legacy NtQueryDirectoryFile.
IMPLEMENTED(Detoured_NtQueryDirectoryFileEx)
NTSTATUS NTAPI Detoured_NtQueryDirectoryFileEx(
    _In_     HANDLE                 FileHandle,
    _In_opt_ HANDLE                 Event,
    _In_opt_ PIO_APC_ROUTINE        ApcRoutine,
    _In_opt_ PVOID                  ApcContext,
    _Out_    PIO_STATUS_BLOCK       IoStatusBlock,
    _Out_    PVOID                  FileInformation,
    _In_     ULONG                  Length,
    _In_     FILE_INFORMATION_CLASS FileInformationClass,
    _In_     ULONG                  QueryFlags,
    _In_opt_ PUNICODE_STRING        FileName)
{
    DetouredScope scope;
    LPCWSTR directoryName = nullptr;
    wstring filter;
    bool isEnumeration = true;
    CanonicalizedPath canonicalizedDirectoryPath;
    HandleOverlayRef overlay = nullptr;

    bool noDetour = scope.Detoured_IsDisabled();

    if (!noDetour)
    {
        // Check for enumeration. The default for us is true, but if the FileName
        // parameter is present and is not a wild card, we'll set it to false.
        if (FileName != nullptr)
        {
            filter.assign(FileName->Buffer, (size_t)(FileName->Length / sizeof(wchar_t)));
            isEnumeration = PathContainsWildcard(filter.c_str());
        }

        overlay = TryResolveOrRegisterDirectoryOverlay(FileHandle);

        if (overlay == nullptr)
        {
            noDetour = true;
        }
        else if (overlay->EnumerationHasBeenReported &&
                 !ShouldFilterDirectoryEnumeration() &&
                 !ShouldWriteOverlay())
        {
            noDetour = true;
        }
        else
        {
            canonicalizedDirectoryPath = overlay->Policy.GetCanonicalizedPath();
            directoryName = canonicalizedDirectoryPath.GetPathString();

            if (_wcsicmp(directoryName, L"\\\\.\\MountPointManager") == 0 ||
                IsSpecialDeviceName(directoryName))
            {
                noDetour = true;
            }
        }
    }

    const NTSTATUS kStatusPending = static_cast<NTSTATUS>(0x00000103L);
    OptionalHandleOverlayEnumLock enumGuard(
        (!noDetour && overlay != nullptr && overlay->Type == HandleType::Directory)
            ? overlay.get()
            : nullptr);

    PVOID buffer = FileInformation;
    ULONG bufferSize = Length;
    NTSTATUS result = Real_NtQueryDirectoryFileEx(
        FileHandle,
        Event,
        ApcRoutine,
        ApcContext,
        IoStatusBlock,
        buffer,
        bufferSize,
        FileInformationClass,
        QueryFlags,
        FileName);
    DWORD reportedError = RtlNtStatusToDosError(result);
    DWORD lastError = GetLastError();

    if (buffer != FileInformation && NT_SUCCESS(result) && result != kStatusPending)
    {
        memcpy_s(FileInformation, Length, buffer, Length);
    }

    if (noDetour || result == kStatusPending)
    {
        return result;
    }

    if (overlay->Type == HandleType::Directory)
    {
        PolicyResult directoryPolicyResult = overlay->Policy;
        FileOperationContext fileOperationContext = isEnumeration
            ? FileOperationContext::CreateForRead(L"NtQueryDirectoryFileEx", directoryName)
            : FileOperationContext::CreateForProbe(L"NtQueryDirectoryFileEx", directoryName);
        fileOperationContext.OpenedFileOrDirectoryAttributes = FILE_ATTRIBUTE_DIRECTORY;

        // Bazel input filtering: hide undeclared entries from the returned buffer.
        if (ShouldFilterDirectoryEnumeration() || IsMappedBazelOutRoot(directoryPolicyResult))
        {
            ApplyEnumerationFilterNtEx(
                Real_NtQueryDirectoryFileEx,
                FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
                FileInformation, Length, FileInformationClass, QueryFlags, FileName,
                buffer, bufferSize, directoryPolicyResult,
                result, reportedError, lastError);
        }

        // Model W write-overlay (experimental): splice in process-private overlay
        // entries after the subtractive filter. Kill-switched by ShouldWriteOverlay().
        // The Ex signature folds RestartScan/ReturnSingleEntry into QueryFlags
        // (SL_RESTART_SCAN=0x01, SL_RETURN_SINGLE_ENTRY=0x02).
        if (ShouldWriteOverlay() && result != kStatusPending)
        {
            CaptureOverlayEnumFilter(overlay, FileName, (QueryFlags & 0x01) != 0);
            InsertOverlayEntries(
                FileInformation, Length, IoStatusBlock,
                (ULONG)FileInformationClass,
                (BOOLEAN)((QueryFlags & 0x02) != 0),
                (BOOLEAN)((QueryFlags & 0x01) != 0),
                std::wstring(directoryPolicyResult.GetTranslatedPathWithoutTypePrefix()),
                overlay, result);
            reportedError = RtlNtStatusToDosError(result);
            lastError = GetLastError();
        }

        // ReportDirectoryEnumerationAccess is never set by this launcher, so directory
        // enumeration is never explicitly reported by policy.
        const bool explicitlyReportDirectoryEnumeration = false;

        AccessCheckResult directoryAccessCheck(
            isEnumeration ? RequestedAccess::Enumerate : RequestedAccess::Probe,
            ResultAction::Allow,
            explicitlyReportDirectoryEnumeration ? ReportLevel::ReportExplicit : ReportLevel::Ignore);

        if (!explicitlyReportDirectoryEnumeration && ReportAnyAccess(false))
        {
            directoryAccessCheck.Level = ReportLevel::Report;
        }

        if (!overlay->EnumerationHasBeenReported)
        {
            overlay->EnumerationHasBeenReported = NT_SUCCESS(result) && directoryAccessCheck.ShouldReport();

            ReportIfNeeded(directoryAccessCheck, fileOperationContext, directoryPolicyResult, reportedError, lastError, filter.c_str());
        }
    }

    return result;
}
