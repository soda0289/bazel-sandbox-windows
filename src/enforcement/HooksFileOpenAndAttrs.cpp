// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

// If we are not attached this is not App use of RAM but the OS proess startup side of the world.
extern bool g_isAttached;

// Model W write-overlay redirect + input-filter helpers (ShouldRedirectToOverlay,
// OverlayBackingPath, ResolveOverlayOpenPath/Delete/RenameDest/ProbePath,
// ListBackingChildren, OverlayBackingExists, ...) live in src/overlay_engine.{h,cpp}
// (project-owned; declared in overlay_engine.h).

IMPLEMENTED(Detoured_CreateFileW)
HANDLE WINAPI Detoured_CreateFileW(
    _In_     LPCWSTR               lpFileName,
    _In_     DWORD                 dwDesiredAccess,
    _In_     DWORD                 dwShareMode,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    _In_     DWORD                 dwCreationDisposition,
    _In_     DWORD                 dwFlagsAndAttributes,
    _In_opt_ HANDLE                hTemplateFile)
{
    DetouredScope scope;
    // The are potential complication here: How to handle a call to CreateFile with the FILE_FLAG_OPEN_REPARSE_POINT?
    // Is it a real file access. Some code in Windows (urlmon.dll) inspects reparse points when mapping a path to a particular security "Zone".
    if (scope.Detoured_IsDisabled() || IsNullOrEmptyW(lpFileName) || IsSpecialDeviceName(lpFileName))
    {
        return Real_CreateFileW(
            lpFileName,
            dwDesiredAccess,
            dwShareMode,
            lpSecurityAttributes,
            dwCreationDisposition,
            dwFlagsAndAttributes,
            hTemplateFile);
    }

    // BazelSandbox write-overlay: reverse-map an overlay-only-cwd RELATIVE name (or an
    // absolute backing path) to its virtual execroot path before policy/redirect run.
    // See ReverseMapWin32Path (overlay_engine.h).
    std::wstring revCreateFileW;
    if (ReverseMapWin32Path(lpFileName, revCreateFileW))
    {
        lpFileName = revCreateFileW.c_str();
    }

    DWORD error = ERROR_SUCCESS;

    FileOperationContext opContext(
        L"CreateFile",
        dwDesiredAccess,
        dwShareMode,
        dwCreationDisposition,
        dwFlagsAndAttributes,
        lpFileName);

    PolicyResult policyResult;
    if (!policyResult.Initialize(lpFileName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return INVALID_HANDLE_VALUE;
    }

    // We start with allow / ignore (no access requested) and then restrict based on read / write (maybe both, maybe neither!)
    AccessCheckResult accessCheck(RequestedAccess::None, ResultAction::Allow, ReportLevel::Ignore);
    bool openAlwaysTargetVisible = false;
    if (dwCreationDisposition == OPEN_ALWAYS)
    {
        if (ShouldWriteOverlay() &&
            (policyResult.HasOverlayBackingShadow() ||
             OverlayVisibleLowerExists(policyResult)))
        {
            openAlwaysTargetVisible = true;
        }
        else
        {
            openAlwaysTargetVisible =
                GetFileAttributesW(lpFileName) != INVALID_FILE_ATTRIBUTES &&
                !OverlayRealFileHiddenByFilter(policyResult);
        }
    }
    const bool createFileImpliesCreateOrTruncate =
        dwCreationDisposition == CREATE_NEW ||
        dwCreationDisposition == CREATE_ALWAYS ||
        dwCreationDisposition == TRUNCATE_EXISTING ||
        (dwCreationDisposition == OPEN_ALWAYS && !openAlwaysTargetVisible);
    const bool createFileDeleteOnClose = (dwFlagsAndAttributes & FILE_FLAG_DELETE_ON_CLOSE) != 0;
    if (WantsWriteAccess(dwDesiredAccess) || createFileImpliesCreateOrTruncate || createFileDeleteOnClose)
    {
        error = GetLastError();
        accessCheck = policyResult.CheckWriteAccess();

        if (accessCheck.ShouldDenyAccess())
        {
            const bool maskRead = ShouldDeniedReadsAsNotFound();
            DWORD denyError = accessCheck.DenialError(maskRead);
            ReportIfNeeded(accessCheck, opContext, policyResult, denyError); // We won't make it to the post-read-check report below.
            accessCheck.SetLastErrorToDenialError(maskRead);
            return INVALID_HANDLE_VALUE;
        }

        SetLastError(error);
    }

    if (createFileDeleteOnClose && ShouldWriteOverlay())
    {
        std::wstring delBacking;
        OverlayDeleteAction delAction = ResolveOverlayDelete(policyResult, delBacking);
        if (delAction == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, opContext, policyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
        if (delAction == OverlayDeleteAction::NotFound &&
            (dwCreationDisposition == OPEN_EXISTING || dwCreationDisposition == TRUNCATE_EXISTING))
        {
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }

    // At this point and beyond, we know we are either dealing with a write request that has been approved, or a
    // read request which may or may not have been approved (due to special exceptions for directories and non-existent files).
    // It is safe to go ahead and perform the real CreateFile() call, and then to reason about the results after the fact.

    // Note that we need to add FILE_SHARE_DELETE to dwShareMode to leverage NTFS hardlinks to avoid copying cache
    // content, i.e., we need to be able to delete one of many links to a file. Unfortunately, share-mode is aggregated only per file
    // rather than per-link, so in order to keep unused links delete-able, we should ensure in-use links are delete-able as well.
    // However, adding FILE_SHARE_DELETE may be unexpected, for example, some unit tests may test for sharing violation. Thus,
    // we only add FILE_SHARE_DELETE if the file is tracked.

    // We also add FILE_SHARE_READ when it is safe to do so, since some tools accidentally ask for exclusive access on their inputs.

    DWORD desiredAccess = dwDesiredAccess;
    DWORD sharedAccess = dwShareMode;

    if (!policyResult.IndicateUntracked())
    {
        DWORD readSharingIfNeeded = policyResult.ShouldForceReadSharing(accessCheck) ? FILE_SHARE_READ : 0UL;
        sharedAccess = sharedAccess | readSharingIfNeeded;

        sharedAccess |= FILE_SHARE_DELETE;
    }

    // Model W write-overlay: resolve open routing before calling the OS.
    std::wstring overlayOpenPath;
    DWORD overlayFailError = ERROR_SUCCESS;
    bool overlayConstrainMaxAllowed = false;
    const OverlayOpenAction overlayAction =
        ResolveOverlayOpen(
            policyResult,
            dwDesiredAccess,
            dwCreationDisposition,
            overlayOpenPath,
            &overlayFailError,
            &overlayConstrainMaxAllowed);
    if (overlayAction == OverlayOpenAction::FailAccessDenied)
    {
        AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
        ReportIfNeeded(overlayDeny, opContext, policyResult, ERROR_ACCESS_DENIED);
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    const bool overlayHandled = (overlayAction != OverlayOpenAction::PassThrough);
    HANDLE handle = INVALID_HANDLE_VALUE;
    bool downgradedOpenAlways = false;
    if (overlayAction == OverlayOpenAction::FailFileNotFound ||
        overlayAction == OverlayOpenAction::FailPathNotFound ||
        overlayAction == OverlayOpenAction::FailWithError)
    {
        if (overlayAction == OverlayOpenAction::FailWithError)
        {
            error = (overlayFailError != ERROR_SUCCESS)
                ? overlayFailError
                : static_cast<DWORD>(ERROR_ACCESS_DENIED);
        }
        else
        {
            error = (overlayAction == OverlayOpenAction::FailFileNotFound)
                ? static_cast<DWORD>(ERROR_FILE_NOT_FOUND)
                : static_cast<DWORD>(ERROR_PATH_NOT_FOUND);
        }
    }
    else
    {
        LPCWSTR realOpenPath = (overlayAction == OverlayOpenAction::Redirect)
            ? overlayOpenPath.c_str()
            : lpFileName;

        if ((desiredAccess & MAXIMUM_ALLOWED) != 0)
        {
            const bool targetInWritableBacking =
                !overlayConstrainMaxAllowed &&
                (overlayAction == OverlayOpenAction::Redirect) &&
                IsPathInWriteOverlayBacking(overlayOpenPath);
            if (!targetInWritableBacking)
            {
                DWORD savedErr = GetLastError();
                const bool mustConstrain =
                    overlayConstrainMaxAllowed ||
                    (overlayAction == OverlayOpenAction::Redirect) ||
                    (overlayAction == OverlayOpenAction::PassThrough && ShouldRedirectToOverlay(policyResult)) ||
                    policyResult.CheckWriteAccess().ShouldDenyAccess();
                SetLastError(savedErr);
                if (mustConstrain)
                {
                    desiredAccess = ConstrainMaximumAllowedForReadOnlyOpen(desiredAccess);
                }
            }
        }

        // Close TOCTOU on read-only paths: if OPEN_ALWAYS skipped CheckWriteAccess()
        // solely because the target existed at probe time, pass OPEN_EXISTING to the
        // kernel so concurrent deletion cannot create an unauthorized file.
        DWORD effectiveDisposition = dwCreationDisposition;
        if (dwCreationDisposition == OPEN_ALWAYS &&
            !WantsWriteAccess(dwDesiredAccess))
        {
            DWORD savedErr = GetLastError();
            if (policyResult.CheckWriteAccess().ShouldDenyAccess())
            {
                effectiveDisposition = OPEN_EXISTING;
                downgradedOpenAlways = true;
            }
            SetLastError(savedErr);
        }

        handle = Real_CreateFileW(
            realOpenPath,
            desiredAccess,
            sharedAccess,
            lpSecurityAttributes,
            effectiveDisposition,
            dwFlagsAndAttributes,
            hTemplateFile);

        error = GetLastError();
    }
    if (downgradedOpenAlways)
    {
        if (handle != INVALID_HANDLE_VALUE)
        {
            error = ERROR_ALREADY_EXISTS;
        }
        else if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
        {
            accessCheck = policyResult.CheckWriteAccess();
            if (accessCheck.ShouldDenyAccess())
            {
                const bool maskRead = ShouldDeniedReadsAsNotFound();
                DWORD denyError = accessCheck.DenialError(maskRead);
                ReportIfNeeded(accessCheck, opContext, policyResult, denyError);
                accessCheck.SetLastErrorToDenialError(maskRead);
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    DWORD reportedError = GetReportedError(handle != INVALID_HANDLE_VALUE, error);
    FileReadContext readContext;
    readContext.InferExistenceFromError(reportedError);
    readContext.OpenedDirectory = IsHandleOrPathToDirectory(
        handle,
        lpFileName, /*treatReparsePointAsFile*/ false,
        /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

    if (WantsReadAccess(dwDesiredAccess))
    {
        // If write was already allowed (e.g. redirected via --write-overlay) and only
        // the read check denies, keep `Read` rather than bit-ORing `Write` onto the denial.
        AccessCheckResult readCheck = policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext);
        accessCheck = (!accessCheck.ShouldDenyAccess() && readCheck.ShouldDenyAccess())
                          ? readCheck
                          : AccessCheckResult::Combine(accessCheck, readCheck);
    }
    else if (WantsProbeOnlyAccess(dwDesiredAccess))
    {
        AccessCheckResult probeCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext);
        accessCheck = (!accessCheck.ShouldDenyAccess() && probeCheck.ShouldDenyAccess())
                          ? probeCheck
                          : AccessCheckResult::Combine(accessCheck, probeCheck);
    }

    bool isHandleToReparsePoint = (dwFlagsAndAttributes & FILE_FLAG_OPEN_REPARSE_POINT) != 0;
    bool shouldReportAccessCheck = true;
    // Handle-resolution read fallback (bazel-sandbox-windows).
    //
    // The bazel windows-sandbox runs in place in the execroot, which is denied by default; declared
    // inputs are re-granted read. But rulesets wire inputs together with symlinks/junctions (runfiles
    // forests, the aspect_rules_js pnpm node_modules store), and a tool frequently opens the file
    // through a link path that is NOT itself a declared input - only the link's real target is. The
    // literal-path policy check above then denies, even though the real file being read is a granted
    // input. (linux-sandbox never hits this: it makes the whole filesystem readable and enforces
    // hermeticity via a curated symlink-forest execroot, so any symlink to a readable target works.)
    //
    // Since Real_CreateFileW already followed the reparse chain and handed us a handle to the *real*
    // file, resolve that handle to its final path and re-check policy there. If the resolved real path
    // is allowed to read, honor the resolved-path policy instead of denying the literal path. This is
    // name-agnostic (no node_modules/.runfiles heuristics) and strictly no less hermetic than the
    // literal check: a link whose real target is undeclared still resolves to a non-granted path and
    // stays denied. Reads only - write/create opens are never rescued.
    if (accessCheck.ShouldDenyAccess()
        && !policyResult.IsExplicitlyBlocked()
        && handle != INVALID_HANDLE_VALUE
        && !WantsWriteAccess(dwDesiredAccess)
        && (WantsReadAccess(dwDesiredAccess) || WantsProbeOnlyAccess(dwDesiredAccess))
        && !isHandleToReparsePoint)
    {
        wstring resolvedPath;
        if (DetourGetFinalPathByHandle(handle, resolvedPath) == ERROR_SUCCESS && !resolvedPath.empty())
        {
            PolicyResult resolvedPolicy;
            if (resolvedPolicy.Initialize(resolvedPath.c_str()))
            {
                RequestedReadAccess requested =
                    WantsReadAccess(dwDesiredAccess) ? RequestedReadAccess::Read : RequestedReadAccess::Probe;
                AccessCheckResult resolvedCheck = resolvedPolicy.CheckReadAccess(requested, readContext);
                // Only rescue when the resolved real target is a DECLARED input (carries the
                // FileAccessPolicy_DeclaredInput marker set on -r/-w/-d/tool grants and
                // inherited by granted-directory descendants), not merely readable via the
                // whole-filesystem root scope. The bazel execroot itself is a symlink to the real
                // source tree (execroot/_main -> the workspace), so an undeclared in-execroot path
                // like _main/package.json resolves to a source-tree file that the root AllowRead
                // baseline would otherwise permit - leaking undeclared inputs and breaking
                // hermetic/RBE parity.
                if (!resolvedCheck.ShouldDenyAccess() && resolvedPolicy.IsDeclaredInput())
                {
                    Dbg(L"Handle-resolution read fallback: allowing '%s' via resolved target '%s'.",
                        policyResult.GetCanonicalizedPath().GetPathString(),
                        resolvedPolicy.GetCanonicalizedPath().GetPathString());
                    accessCheck = resolvedCheck;
                }
            }
        }
    }

    // It is possible that we only reached a deny action under some access check combinations above (rather than a direct check),
    // so log and maybe break here as well now that it is final.
    if (accessCheck.Result != ResultAction::Allow)
    {
        WriteWarningOrErrorF(L"Access to file path '%s' is denied.  Requested access: 0x%08x, policy allows: 0x%08x.",
            policyResult.GetCanonicalizedPath().GetPathString(), dwDesiredAccess, policyResult.GetPolicy());
    }

    const DWORD rawError = reportedError;
    if (accessCheck.ShouldDenyAccess())
    {
        // When write access was allowed and redirected to an absent overlay backing
        // path (e.g. OPEN_EXISTING + GENERIC_READ|GENERIC_WRITE on a hidden or
        // non-existent file under --filter-inputs --write-overlay), Real_CreateFileW
        // already failed authentically with FILE_NOT_FOUND / PATH_NOT_FOUND. Preserve
        // that authentic not-found error (matching Detoured_ZwCreateFile) instead of
        // letting the combined write+read Access bitmask turn it into ACCESS_DENIED.
        if (!(overlayHandled &&
              handle == INVALID_HANDLE_VALUE &&
              (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)))
        {
            error = accessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        }
        reportedError = error;

        if (handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(handle);
        }

        handle = INVALID_HANDLE_VALUE;
    }
    else if (handle != INVALID_HANDLE_VALUE)
    {
        HandleType handleType = readContext.OpenedDirectory ? HandleType::Directory : HandleType::File;
        const bool openedFromBacking =
            (overlayAction == OverlayOpenAction::Redirect) && IsPathInWriteOverlayBacking(overlayOpenPath);
        RegisterHandleOverlay(handle, accessCheck, policyResult, handleType, openedFromBacking);
    }

    if (shouldReportAccessCheck)
    {
        ReportIfNeeded(accessCheck, opContext, policyResult, reportedError,
                       !overlayHandled ? rawError : kUnknownRawError);
    }

    // Propagate the correct error code to the caller.
    SetLastError(error);
    return handle;
}

IMPLEMENTED(Detoured_CreateFileA)
HANDLE WINAPI Detoured_CreateFileA(
    _In_     LPCSTR                lpFileName,
    _In_     DWORD                 dwDesiredAccess,
    _In_     DWORD                 dwShareMode,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    _In_     DWORD                 dwCreationDisposition,
    _In_     DWORD                 dwFlagsAndAttributes,
    _In_opt_ HANDLE                hTemplateFile)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
            return Real_CreateFileA(
                lpFileName,
                dwDesiredAccess,
                dwShareMode,
                lpSecurityAttributes,
                dwCreationDisposition,
                dwFlagsAndAttributes,
                hTemplateFile);
        }
    }

    UnicodeConverter fileName(lpFileName);
    return Detoured_CreateFileW(
        fileName,
        dwDesiredAccess,
        dwShareMode,
        lpSecurityAttributes,
        dwCreationDisposition,
        dwFlagsAndAttributes,
        hTemplateFile);
}

IMPLEMENTED(Detoured_GetFileAttributesW)
DWORD WINAPI Detoured_GetFileAttributesW(_In_  LPCWSTR lpFileName)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || IsNullOrEmptyW(lpFileName) || IsSpecialDeviceName(lpFileName))
    {
#pragma warning(suppress: 6387)
        return Real_GetFileAttributesW(lpFileName);
    }

    std::wstring revGetAttrW;
    if (ReverseMapWin32Path(lpFileName, revGetAttrW))
    {
        lpFileName = revGetAttrW.c_str();
    }

    FileOperationContext fileOperationContext = FileOperationContext::CreateForProbe(L"GetFileAttributes", lpFileName);

    PolicyResult policyResult;
    if (!policyResult.Initialize(lpFileName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(fileOperationContext);
        return INVALID_FILE_ATTRIBUTES;
    }

    // Model W (write-overlay): a metadata probe of a path the action wrote into the
    // overlay must observe the backing file (the real execroot has no such path).
    std::wstring overlayProbe = ResolveOverlayProbePath(policyResult);
    LPCWSTR attrTarget = overlayProbe.empty() ? lpFileName : overlayProbe.c_str();

    DWORD attributes = Real_GetFileAttributesW(attrTarget);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(attributes != INVALID_FILE_ATTRIBUTES, error);

    // Now we can make decisions based on the file's existence and type.
    FileReadContext fileReadContext;
    fileReadContext.InferExistenceFromError(reportedError);
    fileReadContext.OpenedDirectory = IsDirectoryFromAttributes(
        attributes,
        false);
    fileOperationContext.OpenedFileOrDirectoryAttributes = attributes;

    AccessCheckResult accessCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, fileReadContext);
    if (attributes != INVALID_FILE_ATTRIBUTES && accessCheck.ShouldDenyAccess())
    {
        TryRescueProbeViaDeclaredTarget(attrTarget, policyResult, fileReadContext, accessCheck);
    }

    const DWORD rawError = reportedError;
    if (accessCheck.ShouldDenyAccess())
    {
        error = accessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
        attributes = INVALID_FILE_ATTRIBUTES;
    }

    ReportIfNeeded(accessCheck, fileOperationContext, policyResult, reportedError, rawError);

    SetLastError(error);
    return attributes;
}

IMPLEMENTED(Detoured_GetFileAttributesA)
DWORD WINAPI Detoured_GetFileAttributesA(_In_  LPCSTR lpFileName)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
#pragma warning(suppress: 6387)
            return Real_GetFileAttributesA(lpFileName);
        }
    }

    UnicodeConverter unicodePath(lpFileName);
    return Detoured_GetFileAttributesW(unicodePath);
}

IMPLEMENTED(Detoured_GetFileAttributesExW)
BOOL WINAPI Detoured_GetFileAttributesExW(
    _In_  LPCWSTR                lpFileName,
    _In_  GET_FILEEX_INFO_LEVELS fInfoLevelId,
    _Out_ LPVOID                 lpFileInformation)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || IsNullOrEmptyW(lpFileName) || IsSpecialDeviceName(lpFileName))
    {
        return Real_GetFileAttributesExW(lpFileName, fInfoLevelId, lpFileInformation);
    }

    std::wstring revGetAttrExW;
    if (ReverseMapWin32Path(lpFileName, revGetAttrExW))
    {
        lpFileName = revGetAttrExW.c_str();
    }

    FileOperationContext fileOperationContext = FileOperationContext::CreateForProbe(L"GetFileAttributesEx", lpFileName);

    PolicyResult policyResult;
    if (!policyResult.Initialize(lpFileName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(fileOperationContext);

        lpFileInformation = nullptr;
        return FALSE;
    }

    // We could be clever and avoid calling this when already doomed to failure. However:
    // - Unlike CreateFile, this query can't interfere with other processes
    // - We want lpFileInformation to be zeroed according to whatever policy GetFileAttributesEx has.
    BOOL querySucceeded = Real_GetFileAttributesExW(lpFileName, fInfoLevelId, lpFileInformation);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(querySucceeded, error);

    WIN32_FILE_ATTRIBUTE_DATA* fileStandardInfo = (fInfoLevelId == GetFileExInfoStandard && lpFileInformation != nullptr)
        ? (WIN32_FILE_ATTRIBUTE_DATA*)lpFileInformation
        : nullptr;

    // Model W (write-overlay): a metadata probe of a path the action wrote into the
    // overlay must observe the backing file. Re-issue the query against the backing
    // path so the returned attributes/size/timestamps reflect the scratch file.
    std::wstring overlayProbe = ResolveOverlayProbePath(policyResult);
    if (!overlayProbe.empty())
    {
        querySucceeded = Real_GetFileAttributesExW(overlayProbe.c_str(), fInfoLevelId, lpFileInformation);
        error = GetLastError();
        reportedError = GetReportedError(querySucceeded, error);
    }

    // Now we can make decisions based on existence and type.
    FileReadContext fileReadContext;
    fileReadContext.InferExistenceFromError(reportedError);
    fileReadContext.OpenedDirectory =
        querySucceeded
        && fileStandardInfo != nullptr
        && IsDirectoryFromAttributes(
            fileStandardInfo->dwFileAttributes,
            false);
    fileOperationContext.OpenedFileOrDirectoryAttributes = querySucceeded && fileStandardInfo != nullptr
        ? fileStandardInfo->dwFileAttributes
        : INVALID_FILE_ATTRIBUTES;

    AccessCheckResult accessCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, fileReadContext);
    if (querySucceeded && accessCheck.ShouldDenyAccess())
    {
        TryRescueProbeViaDeclaredTarget(
            overlayProbe.empty() ? lpFileName : overlayProbe.c_str(),
            policyResult,
            fileReadContext,
            accessCheck);
    }

    // No need to enforce chain of reparse point accesess because if the path points to a symbolic link,
    // then GetFileAttributes returns attributes for the symbolic link.
    const DWORD rawError = reportedError;
    if (accessCheck.ShouldDenyAccess())
    {
        // Mask denied read/probes as NOT_FOUND under --filter-inputs, matching
        // Detoured_GetFileAttributesW / Detoured_GetFileInformationByName. Without this
        // an undeclared/hidden probe returns ACCESS_DENIED, which breaks tools that
        // treat access-denied (but not not-found) as fatal - e.g. Java's
        // Files.createDirectories -> WindowsFileSystemProvider.checkAccess (which uses
        // GetFileAttributesEx) throws AccessDeniedException instead of catching
        // NoSuchFileException when probing a not-yet-existent scratch dir (_javac/...).
        error = accessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
        querySucceeded = FALSE;
    }

    ReportIfNeeded(accessCheck, fileOperationContext, policyResult, reportedError, rawError);

    SetLastError(error);
    return querySucceeded;
}

IMPLEMENTED(Detoured_GetFileAttributesExA)
BOOL WINAPI Detoured_GetFileAttributesExA(
    _In_  LPCSTR                 lpFileName,
    _In_  GET_FILEEX_INFO_LEVELS fInfoLevelId,
    _Out_ LPVOID                 lpFileInformation)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
            return Real_GetFileAttributesExA(
                lpFileName,
                fInfoLevelId,
                lpFileInformation);
        }
    }

    UnicodeConverter unicodePath(lpFileName);
    return Detoured_GetFileAttributesExW(
        unicodePath,
        fInfoLevelId,
        lpFileInformation);
}

// FileAttributes offset within FILE_STAT_BASIC_INFORMATION (the record returned for
// FileStatBasicByNameInfo): FileId + 6 timestamp/size LARGE_INTEGERs precede it. We only read
// FileAttributes (to detect directories) and avoid pulling in the full SDK struct definition.
typedef struct _BXL_FILE_STAT_BASIC_INFORMATION {
    LARGE_INTEGER FileId;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG         FileAttributes;
    // ... trailing fields (ReparseTag, NumberOfLinks, DeviceType, ...) intentionally omitted.
} BXL_FILE_STAT_BASIC_INFORMATION;

// Detoured_GetFileInformationByName: mask undeclared-input probes for modern libuv's fast
// fs.stat path (GetFileInformationByName + FileStatBasicByNameInfo). Without this, an
// undeclared existing file would remain visible to stat() even though CreateFile/read of the
// same file are masked to NOT_FOUND, breaking parity with linux-sandbox (where an undeclared
// input is simply absent from the symlink forest, so BOTH stat and read observe ENOENT).
// Mirrors the Detoured_GetFileAttributesExW probe-masking logic.
IMPLEMENTED(Detoured_GetFileInformationByName)
BOOL WINAPI Detoured_GetFileInformationByName(
    _In_  PCWSTR FileName,
    _In_  BXL_FILE_INFO_BY_NAME_CLASS FileInformationClass,
    _Out_ PVOID  FileInfoBuffer,
    _In_  ULONG  FileInfoBufferSize)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || IsNullOrEmptyW(FileName) || IsSpecialDeviceName(FileName))
    {
        return Real_GetFileInformationByName(FileName, FileInformationClass, FileInfoBuffer, FileInfoBufferSize);
    }

    std::wstring revInfoByNameW;
    if (ReverseMapWin32Path(FileName, revInfoByNameW))
    {
        FileName = revInfoByNameW.c_str();
    }

    FileOperationContext fileOperationContext = FileOperationContext::CreateForProbe(L"GetFileInformationByName", FileName);

    PolicyResult policyResult;
    if (!policyResult.Initialize(FileName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(fileOperationContext);
        return FALSE;
    }

    BOOL querySucceeded = Real_GetFileInformationByName(FileName, FileInformationClass, FileInfoBuffer, FileInfoBufferSize);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(querySucceeded, error);

    // Model W (write-overlay): a metadata probe of a path the action wrote into the
    // overlay must observe the backing file. Re-issue the query against the backing path.
    std::wstring overlayProbe = ResolveOverlayProbePath(policyResult);
    if (!overlayProbe.empty())
    {
        querySucceeded = Real_GetFileInformationByName(overlayProbe.c_str(), FileInformationClass, FileInfoBuffer, FileInfoBufferSize);
        error = GetLastError();
        reportedError = GetReportedError(querySucceeded, error);
    }

    // We can extract file attributes (to detect directories) only for the layout we understand
    // (FileStatBasicByNameInfo). For other classes we conservatively treat the type as unknown;
    // that only matters for directories, whose accesses BuildXL always allows via policy anyway.
    DWORD attributes = INVALID_FILE_ATTRIBUTES;
    if (querySucceeded
        && FileInformationClass == BxlFileStatBasicByNameInfo
        && FileInfoBuffer != nullptr
        && FileInfoBufferSize >= sizeof(BXL_FILE_STAT_BASIC_INFORMATION))
    {
        attributes = ((BXL_FILE_STAT_BASIC_INFORMATION*)FileInfoBuffer)->FileAttributes;
    }

    FileReadContext fileReadContext;
    fileReadContext.InferExistenceFromError(reportedError);
    fileReadContext.OpenedDirectory =
        attributes != INVALID_FILE_ATTRIBUTES
        && IsDirectoryFromAttributes(
            attributes,
            false);
    fileOperationContext.OpenedFileOrDirectoryAttributes = attributes;

    AccessCheckResult accessCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, fileReadContext);

    // Handle-resolution probe fallback (bazel-sandbox-windows).
    //
    // GetFileInformationByName is handle-less: it queries by path. When the queried path traverses
    // an UNDECLARED reparse point mid-path (e.g. the aspect_rules_js pnpm store's intra-store package
    // junctions, @a+cli@v/node_modules/@scope/b -> @scope+b@v/...), the literal-path policy check
    // above denies even though the junction's real target IS a granted input. The CreateFile read
    // fallback (see Detoured_CreateFileW) cannot apply here because there is no handle to resolve, and
    // BuildXL's fast path only resolves a reparse point when it is the LAST path component - not a
    // middle-of-path junction. Node/libuv stat the target before opening it, so a masked stat here
    // yields ERR_MODULE_NOT_FOUND before the (rescuable) CreateFile read is ever attempted, breaking
    // parity with linux-sandbox (whose symlink forest lets stat follow the link to the readable
    // target). Mirror the read fallback: open a transient read handle that FOLLOWS the reparse chain
    // (no FILE_FLAG_OPEN_REPARSE_POINT), resolve its final path, and honor that path's read policy.
    // Reads/probes only; a link whose real target is undeclared still resolves to a non-granted path
    // and stays denied, so hermeticity is preserved.
    if (accessCheck.ShouldDenyAccess() && querySucceeded)
    {
        const wchar_t* rescuePath = !overlayProbe.empty() ? overlayProbe.c_str() : FileName;
        TryRescueProbeViaDeclaredTarget(rescuePath, policyResult, fileReadContext, accessCheck);
    }

    const DWORD rawError = reportedError;
    if (accessCheck.ShouldDenyAccess())
    {
        error = accessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
        querySucceeded = FALSE;
    }

    ReportIfNeeded(accessCheck, fileOperationContext, policyResult, reportedError, rawError);

    SetLastError(error);
    return querySucceeded;
}

