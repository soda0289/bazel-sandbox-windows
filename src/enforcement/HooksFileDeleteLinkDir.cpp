// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

/// </remarks>
static AccessCheckResult DeleteFileAsSafeProbe(FileOperationContext& opContext, const PolicyResult& policyResult, const AccessCheckResult& writeAccessCheck)
{
    DWORD attributes = GetFileAttributesW(opContext.NoncanonicalPath);
    DWORD probeError = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;

    FileReadContext probeContext;
    probeContext.OpenedDirectory = IsDirectoryFromAttributes(
        attributes,
        false);
    probeContext.InferExistenceFromError(probeError);

    opContext.OpenedFileOrDirectoryAttributes = attributes;

    AccessCheckResult probeAccessCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, probeContext);

    if (probeContext.Existence == FileExistence::Existent)
    {
        // The path exists, but this can be a directory or a file. Anyway, preserve the deletion's error code.
        if (!probeContext.OpenedDirectory)
        {
            // This would be the deleted file or the file to be deleted, so we fail it.
            probeAccessCheck = AccessCheckResult::Combine(writeAccessCheck, AccessCheckResult::DenyOrWarn(RequestedAccess::Write));
        }
    }

    return probeAccessCheck;
}

/// <summary>
/// Detours the DeleteFileW API.
/// </summary>
/// <param name="lpFileName">The file to be deleted.</param>
/// <returns>TRUE if the file is successfully deleted; otherwise, FALSE.</returns>
/// <remarks>
/// The DeleteFile API will return ERROR_ACCESS_DENIED when lpFileName is a directory or a directory symlink.
/// The DeleteFile API does not follow symlinks, so when lpFileName is a file symlink, only the symlink is deleted, and the target file is not deleted.
///
/// In conjunction with <see cref="DeleteFileAsSafeProbe"/>, this function exhibits the following weird behavior regarding reported access:
///
///             ExistAsFile    ExistsAsDirectory/DirSymlink    DoesNotExist
///   Allow       Write               Write                       Write
///   Deny        Write               Probe                       Probe
///   Warn        Write               Probe                       Probe
///
/// This behavior is inconsistent with CreateFileW in particular when the path exists as a directory (or a directory symlink) or non-existent. For those
/// cases, CreateFileW will report Write access.
/// 
/// TODO: Revisit this behavior and make it consistent with CreateFileW.
/// </remarks>
IMPLEMENTED(Detoured_DeleteFileW)
BOOL WINAPI Detoured_DeleteFileW(_In_ LPCWSTR lpFileName)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(lpFileName) ||
        IsSpecialDeviceName(lpFileName))
    {
        return Real_DeleteFileW(lpFileName);
    }

    std::wstring revDeleteW;
    if (ReverseMapWin32Path(lpFileName, revDeleteW))
    {
        lpFileName = revDeleteW.c_str();
    }

    FileOperationContext opContext = FileOperationContext(
        L"DeleteFile",
        DELETE,
        FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
        TRUNCATE_EXISTING,
        FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
        lpFileName);

    // On failure, opContext can be modified by DeleteFileAsSafeProbe.
    opContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);

    PolicyResult policyResult;
    if (!policyResult.Initialize(lpFileName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return FALSE;
    }


    DWORD error = ERROR_SUCCESS;
    AccessCheckResult accessCheck = policyResult.CheckWriteAccess();

    if (accessCheck.ShouldDenyAccess())
    {
        error = accessCheck.DenialError();
        accessCheck = DeleteFileAsSafeProbe(opContext, policyResult, accessCheck);
        ReportIfNeeded(accessCheck, opContext, policyResult, error);
        SetLastError(error);
        return FALSE;
    }

    // Model W (write-overlay): redirect the unlink so the real execroot is never
    // mutated. The access check above allowed the write (a pre-existing lower file
    // is allowed under --write-overlay expecting redirection), so without this block
    // the Real_DeleteFileW below would delete the real undeclared file. See §6.3.1.
    LPCWSTR deleteTarget = lpFileName;
    std::wstring overlayBacking;
    if (ShouldRedirectToOverlay(policyResult))
    {
        switch (ResolveOverlayDelete(policyResult, overlayBacking))
        {
        case OverlayDeleteAction::DenyAccess:
            error = ERROR_ACCESS_DENIED;
            accessCheck = DeleteFileAsSafeProbe(opContext, policyResult, accessCheck);
            ReportIfNeeded(accessCheck, opContext, policyResult, error);
            SetLastError(error);
            return FALSE;
        case OverlayDeleteAction::NotFound:
            SetLastError(ERROR_FILE_NOT_FOUND);
            return FALSE;
        case OverlayDeleteAction::RedirectToBacking:
            deleteTarget = overlayBacking.c_str();
            break;
        case OverlayDeleteAction::PassThrough:
            break;
        }
    }

    BOOL result = Real_DeleteFileW(deleteTarget);
    error = GetLastError();
    DWORD reportedError = GetReportedError(result, error);

    if (!result && accessCheck.Result != ResultAction::Allow)
    {
        // There was no deletion, but we need to ensure ResultAction::Warn acts like ResultAction::Deny.
        accessCheck = DeleteFileAsSafeProbe(opContext, policyResult, accessCheck);
    }

    ReportIfNeeded(accessCheck, opContext, policyResult, reportedError, error);
    SetLastError(error);

    return result;
}

IMPLEMENTED(Detoured_DeleteFileA)
BOOL WINAPI Detoured_DeleteFileA(_In_ LPCSTR lpFileName)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
            return Real_DeleteFileA(lpFileName);
        }
    }

    UnicodeConverter fileName(lpFileName);
    return Detoured_DeleteFileW(fileName);
}

IMPLEMENTED(Detoured_CreateHardLinkW)
BOOL WINAPI Detoured_CreateHardLinkW(
    _In_       LPCWSTR               lpFileName,
    _In_       LPCWSTR               lpExistingFileName,
    __reserved LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(lpFileName) ||
        IsNullOrEmptyW(lpExistingFileName) ||
        IsSpecialDeviceName(lpFileName) ||
        IsSpecialDeviceName(lpExistingFileName))
    {
        return Real_CreateHardLinkW(
            lpFileName,
            lpExistingFileName,
            lpSecurityAttributes);
    }

    std::wstring revHlDest, revHlSrc;
    if (ReverseMapWin32Path(lpFileName, revHlDest)) lpFileName = revHlDest.c_str();
    if (ReverseMapWin32Path(lpExistingFileName, revHlSrc)) lpExistingFileName = revHlSrc.c_str();

    FileOperationContext sourceOpContext = FileOperationContext::CreateForRead(L"CreateHardLink_Source", lpExistingFileName);
    PolicyResult sourcePolicyResult;
    if (!sourcePolicyResult.Initialize(lpExistingFileName))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return FALSE;
    }

    FileOperationContext destinationOpContext = FileOperationContext(
        L"CreateHardLink_Dest",
        GENERIC_WRITE,
        0,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
        lpFileName);
    destinationOpContext.Correlate(sourceOpContext);

    PolicyResult destPolicyResult;
    if (!destPolicyResult.Initialize(lpFileName))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return FALSE;
    }

    sourceOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);
    destinationOpContext.OpenedFileOrDirectoryAttributes = sourceOpContext.OpenedFileOrDirectoryAttributes;

    // Only attempt the call if the write is allowed (prevent sneaky side effects).
    AccessCheckResult destAccessCheck = destPolicyResult.CheckWriteAccess();
    if (destAccessCheck.ShouldDenyAccess())
    {
        DWORD denyError = destAccessCheck.DenialError();
        ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
        destAccessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    // Now we can safely try to hardlink, but note that the corresponding read of the source file may end up disallowed
    // (maybe the source file exists, as CreateHardLink requires, but we only allow non-existence probes).
    // Recall that failure of CreateHardLink is orthogonal to access-check failure.

    // Model W (write-overlay): CreateHardLink is a self-contained kernel op, so the
    // per-open overlay redirect never fires on its inner opens. Left alone the new
    // link (dest) would be created on the REAL execroot (confirmed leak) and a source
    // that lives only in the backing store would not be found. Swap in overlay paths:
    //   source -> backing copy when one exists (ResolveOverlayProbePath);
    //   dest   -> backing store inside the redirect cone (ResolveOverlayRenameDest).
    LPCWSTR effExistingFileName = lpExistingFileName;
    LPCWSTR effFileName = lpFileName;
    std::wstring overlayLinkSource;
    std::wstring overlayLinkDest;
    if (ShouldWriteOverlay())
    {
        overlayLinkSource = ResolveOverlayProbePath(sourcePolicyResult);
        if (!overlayLinkSource.empty())
        {
            effExistingFileName = overlayLinkSource.c_str();
        }
    }

    // Enforce source read policy PRE-OPERATION so a denied source never creates a hardlink
    // on disk (previously Real_CreateHardLinkW executed first and left a live link behind!).
    FileReadContext preHlReadContext;
    bool hlRescuedByTarget = false;
    AccessCheckResult preHlSourceCheck = CheckCompoundSourceReadPreOp(
        effExistingFileName, sourcePolicyResult, true, preHlReadContext, &hlRescuedByTarget);
    if (preHlSourceCheck.ShouldDenyAccess())
    {
        DWORD denyError = preHlSourceCheck.DenialError(ShouldDeniedReadsAsNotFound());
        DWORD rawError = (preHlReadContext.Existence == FileExistence::Existent) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        ReportIfNeeded(preHlSourceCheck, sourceOpContext, sourcePolicyResult, denyError, rawError);
        SetLastError(denyError);
        return FALSE;
    }

    if (ShouldWriteOverlay())
    {
        overlayLinkDest = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayLinkDest.empty())
        {
            effFileName = overlayLinkDest.c_str();
        }
    }

    BOOL result = FALSE;
    DWORD error = ERROR_SUCCESS;
    const bool sourceAlreadyInOverlay =
        !overlayLinkSource.empty() && IsPathInWriteOverlayBacking(overlayLinkSource);
    if (!overlayLinkDest.empty() && !sourceAlreadyInOverlay)
    {
        // Source is a real lower file while destination is redirected into `\overlay`:
        // stage an independent copy so writes to the scratch link never mutate the real file.
        if (OverlayPathExists(overlayLinkDest))
        {
            result = FALSE;
            error = ERROR_ALREADY_EXISTS;
        }
        else
        {
            result = StageOverlayCopyFromReal(
                effExistingFileName,
                overlayLinkDest,
                /*allowReplace=*/false,
                /*acceptExistingWinner=*/false) ? TRUE : FALSE;
            error = result ? ERROR_SUCCESS : GetLastError();
        }
    }
    else
    {
        result = Real_CreateHardLinkW(
            effFileName,
            effExistingFileName,
            lpSecurityAttributes);
        error = GetLastError();
    }
    DWORD reportedError = GetReportedError(result, error);

    FileReadContext sourceReadContext;
    sourceReadContext.OpenedDirectory = false; // TODO: Perhaps CreateHardLink fails with a nice error code in this case.
    sourceReadContext.InferExistenceFromError(result ? ERROR_SUCCESS : error);

    AccessCheckResult sourceAccessCheck = hlRescuedByTarget
        ? preHlSourceCheck
        : sourcePolicyResult.CheckReadAccess(RequestedReadAccess::Read, sourceReadContext);

    const DWORD rawSourceError = reportedError;
    if (sourceAccessCheck.ShouldDenyAccess())
    {
        result = FALSE;
        // Mask a denied source read as NOT_FOUND under --filter-inputs, consistent with
        // the probe hooks: an undeclared/hidden hardlink source is absent, not
        // permission-denied. DenialError() only masks read-only Valid denials.
        error = sourceAccessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
    }

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, reportedError, rawSourceError);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, reportedError, error);

    SetLastError(error);

    return result;
}

IMPLEMENTED(Detoured_CreateHardLinkA)
BOOL WINAPI Detoured_CreateHardLinkA(
    _In_       LPCSTR                lpFileName,
    _In_       LPCSTR                lpExistingFileName,
    __reserved LPSECURITY_ATTRIBUTES lpSecurityAttributes
)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName) || IsNullOrEmptyA(lpExistingFileName))
        {
            return Real_CreateHardLinkA(
                lpFileName,
                lpExistingFileName,
                lpSecurityAttributes);
        }
    }

    UnicodeConverter fileName(lpFileName);
    UnicodeConverter existingFileName(lpExistingFileName);
    return Detoured_CreateHardLinkW(
        fileName,
        existingFileName,
        lpSecurityAttributes);
}

IMPLEMENTED(Detoured_CreateSymbolicLinkW)
BOOLEAN WINAPI Detoured_CreateSymbolicLinkW(
    _In_ LPCWSTR lpSymlinkFileName,
    _In_ LPCWSTR lpTargetFileName,
    _In_ DWORD   dwFlags)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(lpSymlinkFileName) ||
        IsNullOrEmptyW(lpTargetFileName) ||
        IsSpecialDeviceName(lpSymlinkFileName) ||
        IsSpecialDeviceName(lpTargetFileName))
    {
        return Real_CreateSymbolicLinkW(
            lpSymlinkFileName,
            lpTargetFileName,
            dwFlags);
    }

    std::wstring revSymDest;
    if (ReverseMapWin32Path(lpSymlinkFileName, revSymDest))
    {
        lpSymlinkFileName = revSymDest.c_str();
    }

    FileOperationContext symOpContext(
        L"CreateSymbolicLinkW",
        GENERIC_WRITE,
        0,
        CREATE_NEW,
        (dwFlags & SYMBOLIC_LINK_FLAG_DIRECTORY) != 0 ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL,
        lpSymlinkFileName);

    PolicyResult pr;
    if (!pr.Initialize(lpSymlinkFileName))
    {
        pr.ReportIndeterminatePolicyAndSetLastError(symOpContext);
        return FALSE;
    }

    AccessCheckResult writeCheck = pr.CheckWriteAccess();
    if (writeCheck.ShouldDenyAccess())
    {
        DWORD denyError = writeCheck.DenialError();
        ReportIfNeeded(writeCheck, symOpContext, pr, denyError);
        writeCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    std::wstring ovDest;
    if (ShouldWriteOverlay())
    {
        ovDest = ResolveOverlayRenameDest(pr);
    }
    BOOLEAN created = Real_CreateSymbolicLinkW(
        ovDest.empty() ? lpSymlinkFileName : ovDest.c_str(),
        lpTargetFileName,
        dwFlags);
    DWORD err = GetLastError();
    ReportIfNeeded(writeCheck, symOpContext, pr, GetReportedError(created != 0, err), err);
    SetLastError(err);
    return created;
}

IMPLEMENTED(Detoured_CreateSymbolicLinkA)
BOOLEAN WINAPI Detoured_CreateSymbolicLinkA(
    _In_ LPCSTR lpSymlinkFileName,
    _In_ LPCSTR lpTargetFileName,
    _In_ DWORD  dwFlags)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpSymlinkFileName) || IsNullOrEmptyA(lpTargetFileName))
        {
            return Real_CreateSymbolicLinkA(
                lpSymlinkFileName,
                lpTargetFileName,
                dwFlags);
        }
    }

    UnicodeConverter symlinkFileName(lpSymlinkFileName);
    UnicodeConverter targetFileName(lpTargetFileName);
    return Detoured_CreateSymbolicLinkW(
        symlinkFileName,
        targetFileName,
        dwFlags);
}


/// <summary>
/// CreateDirectoryW detour.
/// </summary>
/// <remarks>
/// CODESYNC: keep this weird logic in sync with
//   - IOHandler::HandleCreate in IOHandler.cpp, and
//   - TrustedBsdHandler::HandleVNodeCreateEvent in TrustedBsdHandler.cpp
/// </remarks>
IMPLEMENTED(Detoured_CreateDirectoryW)
BOOL WINAPI Detoured_CreateDirectoryW(
    _In_     LPCWSTR               lpPathName,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled()
        || IsNullOrEmptyW(lpPathName)
        || IsSpecialDeviceName(lpPathName))
    {
        return Real_CreateDirectoryW(lpPathName, lpSecurityAttributes);
    }

    std::wstring revCreateDirW;
    if (ReverseMapWin32Path(lpPathName, revCreateDirW))
    {
        lpPathName = revCreateDirW.c_str();
    }

    FileOperationContext opContext(
        L"CreateDirectory",
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        CREATE_NEW,
        FILE_ATTRIBUTE_DIRECTORY,
        lpPathName);

    // On failure, opContext can be modified by CreateDirectoryAsSafeProbe.
    opContext.OpenedFileOrDirectoryAttributes = FILE_ATTRIBUTE_DIRECTORY;

    PolicyResult policyResult;
    if (!policyResult.Initialize(lpPathName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return FALSE;
    }

    DWORD error = ERROR_SUCCESS;
    AccessCheckResult accessCheck = policyResult.CheckCreateDirectoryAccess();

    if (accessCheck.ShouldDenyAccess())
    {
        // We can't create the directory. It turns out that there are tons of calls to CreateDirectory just to 'ensure' all path components exist,
        // and many times those directories already do exist (C:\users for example, or even an output directory for a tool). So, one last chance, perhaps we
        // can rephrase this as a probe.
        error = accessCheck.DenialError();
        AccessCheckResult asProbeAccessCheck = CreateDirectoryAsSafeProbe(
            opContext,
            policyResult,
            accessCheck);
        ReportIfNeeded(asProbeAccessCheck, opContext, policyResult, error);
        accessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    // Model W write-overlay: redirect the creation into the backing store (see the
    // note below). Falls back to the real path when the overlay is inactive/out-of-cone.
    std::wstring overlayDirBacking;
    if (ShouldRedirectToOverlay(policyResult))
    {
        overlayDirBacking = OverlayBackingPath(policyResult.GetTranslatedPathWithoutTypePrefix());
    }
    BOOL result;
    if (!overlayDirBacking.empty())
    {
        if (!OverlayPathExists(overlayDirBacking) && OverlayVisibleLowerExists(policyResult))
        {
            result = FALSE;
            error = ERROR_ALREADY_EXISTS;
        }
        else
        {
            EnsureBackingParentDirs(overlayDirBacking);  // create backing ancestors first
            result = Real_CreateDirectoryW(overlayDirBacking.c_str(), lpSecurityAttributes);
            error = GetLastError();
        }
    }
    else
    {
        result = Real_CreateDirectoryW(lpPathName, lpSecurityAttributes);
        error = GetLastError();
    }
    // Model W: when the overlay is active, an explicitly-created directory in the
    // redirect cone is created in the BACKING STORE (not the real execroot), mirroring
    // how redirected file writes work (see the redirect above). The backing-only
    // directory then splices into a parent enumeration through every enum layer
    // (Nt/Zw/Ex, GetFileInformationByHandleEx, and the Win32 FindFirstFile family -
    // all insertion-capable, see InsertOverlayEntries / NextOverlayFindDataW, sourced
    // from ListBackingChildren) and is itself openable/enumerable via the
    // overlay-only-directory branch of ResolveOverlayOpenPath. This keeps the real
    // execroot untouched for scratch directory trees, matching the file path. No extra
    // bookkeeping is needed: the backing directory's on-disk existence is the record.
    if (!result && accessCheck.Result != ResultAction::Allow)
    {
        // On error, no directory creation happened, but we need to ensure that ResultAction::Warn acts like ResultAction::Deny.
        accessCheck = CreateDirectoryAsSafeProbe(
            opContext,
            policyResult,
            accessCheck);
    }

    ReportIfNeeded(accessCheck, opContext, policyResult, GetReportedError(result, error), error);
    SetLastError(error);

    return result;
}

BOOL WINAPI Detoured_CreateDirectoryA(
    _In_     LPCSTR                lpPathName,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpPathName))
        {
            return Real_CreateDirectoryA(
                lpPathName,
                lpSecurityAttributes);
        }
    }

    UnicodeConverter pathName(lpPathName);
    return Detoured_CreateDirectoryW(
        pathName,
        lpSecurityAttributes);
}

BOOL WINAPI Detoured_CreateDirectoryExW(
    _In_     LPCWSTR               lpTemplateDirectory,
    _In_     LPCWSTR               lpNewDirectory,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    // TODO:implement detours logic
    return Real_CreateDirectoryExW(
        lpTemplateDirectory,
        lpNewDirectory,
        lpSecurityAttributes);
}

BOOL WINAPI Detoured_CreateDirectoryExA(
    _In_     LPCSTR                lpTemplateDirectory,
    _In_     LPCSTR                lpNewDirectory,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() ||
            IsNullOrEmptyA(lpTemplateDirectory))
        {
            return Real_CreateDirectoryExA(
                lpTemplateDirectory,
                lpNewDirectory,
                lpSecurityAttributes);
        }
    }

    UnicodeConverter templateDir(lpTemplateDirectory);
    UnicodeConverter newDir(lpNewDirectory);
    return Detoured_CreateDirectoryExW(
        templateDir,
        newDir,
        lpSecurityAttributes);
}

IMPLEMENTED(Detoured_RemoveDirectoryW)
BOOL WINAPI Detoured_RemoveDirectoryW(_In_ LPCWSTR lpPathName)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(lpPathName) ||
        IsSpecialDeviceName(lpPathName))
    {
        return Real_RemoveDirectoryW(lpPathName);
    }

    std::wstring revRemoveDirW;
    if (ReverseMapWin32Path(lpPathName, revRemoveDirW))
    {
        lpPathName = revRemoveDirW.c_str();
    }

    FileOperationContext opContext(
        L"RemoveDirectory",
        DELETE,
        0,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_DIRECTORY,
        lpPathName);

    PolicyResult policyResult;
    if (!policyResult.Initialize(lpPathName))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return FALSE;
    }

    AccessCheckResult accessCheck = policyResult.CheckWriteAccess();
    opContext.OpenedFileOrDirectoryAttributes = FILE_ATTRIBUTE_DIRECTORY;

    if (accessCheck.ShouldDenyAccess())
    {
        DWORD denyError = accessCheck.DenialError();
        ReportIfNeeded(accessCheck, opContext, policyResult, denyError);
        accessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    if (!ValidateMoveDirectory(
        L"RemoveDirectory_Source",
        nullptr,
        policyResult.GetCanonicalizedPath().GetPathString(),
        nullptr))
    {
        return FALSE;
    }

    // Model W (write-overlay): mirror DeleteFileW. Without this the real execroot
    // would be mutated - an overlay-only scratch dir (created via CreateDirectoryW,
    // which Model W redirects into the backing store) has no real directory, so
    // Real_RemoveDirectoryW on the virtual path would fail NOT_FOUND; and a real
    // in-cone directory would be deleted from disk. Redirect the removal to the
    // backing store (overlay-only dir) or deny/no-op it (real in-cone dir) so the
    // real tree is never touched. See §6.3.1 (symmetric with CreateDirectoryW).
    LPCWSTR removeTarget = lpPathName;
    std::wstring overlayBacking;
    if (ShouldRedirectToOverlay(policyResult))
    {
        switch (ResolveOverlayDelete(policyResult, overlayBacking))
        {
        case OverlayDeleteAction::DenyAccess:
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, opContext, policyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        case OverlayDeleteAction::NotFound:
            SetLastError(ERROR_FILE_NOT_FOUND);
            return FALSE;
        case OverlayDeleteAction::RedirectToBacking:
            removeTarget = overlayBacking.c_str();
            break;
        case OverlayDeleteAction::PassThrough:
            break;
        }
    }

    BOOL result = Real_RemoveDirectoryW(removeTarget);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(result, error);

    ReportIfNeeded(accessCheck, opContext, policyResult, reportedError, error);

    return result;
}

IMPLEMENTED(Detoured_RemoveDirectoryA)
BOOL WINAPI Detoured_RemoveDirectoryA(_In_ LPCSTR lpPathName)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpPathName))
        {
            return Real_RemoveDirectoryA(lpPathName);
        }
    }

    UnicodeConverter pathName(lpPathName);
    return Detoured_RemoveDirectoryW(pathName);
}

