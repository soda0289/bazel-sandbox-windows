// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

// Detoured_CopyFileW
//
// lpExistingFileName is the source file. We require read access to this location.
// lpNewFileName is the destination file. We require write access to this location (as we create it).
//
// Don't worry about bFailIfExists, that will all be handled by the actual API and doesn't affect
// our policy.
//
// Note: Does NOT operate on directories.
IMPLEMENTED(Detoured_CopyFileW)
BOOL WINAPI Detoured_CopyFileW(
    _In_ LPCWSTR lpExistingFileName,
    _In_ LPCWSTR lpNewFileName,
    _In_ BOOL bFailIfExists
)
{
    // Don't duplicate complex access-policy logic between CopyFileEx and CopyFile.
    // This forwarder is identical to the internal implementation of CopyFileExW
    // so it should be safe to always forward at our level.
    return Detoured_CopyFileExW(
        lpExistingFileName,
        lpNewFileName,
        (LPPROGRESS_ROUTINE)NULL,
        (LPVOID)NULL,
        (LPBOOL)NULL,
        bFailIfExists ? (DWORD)COPY_FILE_FAIL_IF_EXISTS : 0);
}

IMPLEMENTED(Detoured_CopyFileA)
BOOL WINAPI Detoured_CopyFileA(
    _In_ LPCSTR lpExistingFileName,
    _In_ LPCSTR lpNewFileName,
    _In_ BOOL   bFailIfExists)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName) || IsNullOrEmptyA(lpNewFileName))
        {
            return Real_CopyFileA(
                lpExistingFileName,
                lpNewFileName,
                bFailIfExists);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);
    return Detoured_CopyFileW(
        existingFileName,
        newFileName,
        bFailIfExists);
}

static BOOL WINAPI DetoursCopyFileEx(
    _In_     bool               transacted,
    _In_     LPCWSTR            lpExistingFileName,
    _In_     LPCWSTR            lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_opt_ LPBOOL             pbCancel,
    _In_     DWORD              dwCopyFlags,
    _In_     HANDLE             hTransaction)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(lpExistingFileName) ||
        IsNullOrEmptyW(lpNewFileName) ||
        IsSpecialDeviceName(lpExistingFileName) ||
        IsSpecialDeviceName(lpNewFileName))
    {
        return transacted
            ? Real_CopyFileTransactedW(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                pbCancel,
                dwCopyFlags,
                hTransaction)
            : Real_CopyFileExW(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                pbCancel,
                dwCopyFlags);
    }

    // Reverse-map an overlay-only-cwd relative/backing source or destination to the
    // virtual execroot path (both operands may be relative to the scratch cwd).
    std::wstring revCopySrc, revCopyDst;
    if (ReverseMapWin32Path(lpExistingFileName, revCopySrc)) lpExistingFileName = revCopySrc.c_str();
    if (ReverseMapWin32Path(lpNewFileName, revCopyDst)) lpNewFileName = revCopyDst.c_str();

    FileOperationContext sourceOpContext = FileOperationContext::CreateForRead(L"CopyFile_Source", lpExistingFileName);
    PolicyResult sourcePolicyResult;
    if (!sourcePolicyResult.Initialize(lpExistingFileName))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return FALSE;
    }

    bool copySymlink = (dwCopyFlags & COPY_FILE_COPY_SYMLINK) != 0;

    FileOperationContext destinationOpContext = FileOperationContext(
        L"CopyFile_Dest",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        lpNewFileName);
    destinationOpContext.Correlate(sourceOpContext);

    PolicyResult destPolicyResult;
    if (!destPolicyResult.Initialize(lpNewFileName))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return FALSE;
    }

    // When COPY_FILE_COPY_SYMLINK is specified, then no need to enforce chain of symlink accesses.
    if (copySymlink)
    {
        // Invalidate cache entries because we are about to replace the destination with a symbolic link
    }

    // Writes are destructive, before doing a copy we ensure that write access is definitely allowed.

    AccessCheckResult destAccessCheck = destPolicyResult.CheckWriteAccess();
    if (destAccessCheck.ShouldDenyAccess())
    {
        DWORD denyError = destAccessCheck.DenialError();
        ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
        destAccessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    if ((!copySymlink || !IsReparsePoint(lpExistingFileName, INVALID_HANDLE_VALUE)) && IsReparsePoint(lpNewFileName, INVALID_HANDLE_VALUE))
    {
        // If not copying symlink or the source of copy is not a symlink
        // but the destination of the copy is a symlink, then enforce chain of reparse point.
        // For example, if we copy a concrete file f to an existing symlink s pointing to g, then
        // if g exists, then g will be modified, but if g doesn't exist, then g will be created.
    }

    // Now we can safely try to copy, but note that the corresponding read of the source file may end up disallowed
    // (maybe the source file exists, as CopyFileW requires, but we only allow non-existence probes for this path).

    // Model W (write-overlay): CopyFile(Ex) is a self-contained kernel copy - it
    // opens the source and destination itself, so unlike the CreateFile paths the
    // overlay redirect never gets a chance to fire on those inner opens. Left alone
    // it would (a) fail to find a source that lives only in the backing store (a
    // file this action wrote via the overlay - Rust std::fs::copy / uutils cp hit
    // this), and (b) write the DESTINATION straight to the real execroot, leaking a
    // scratch output onto disk. Swap in the overlay paths before the real call:
    //   source -> backing copy when one exists (ResolveOverlayProbePath: overlay-only
    //             or overlay-written source; a real in-cone source stays as-is);
    //   dest   -> backing store when inside the redirect cone (ResolveOverlayRenameDest
    //             ensures parent dirs + marks the virtual path created; a declared -w
    //             output stays on the real path).
    LPCWSTR effExistingFileName = lpExistingFileName;
    LPCWSTR effNewFileName = lpNewFileName;
    std::wstring overlayCopySource;
    std::wstring overlayCopyDest;
    if (ShouldWriteOverlay())
    {
        overlayCopySource = ResolveOverlayProbePath(sourcePolicyResult);
        if (!overlayCopySource.empty())
        {
            effExistingFileName = overlayCopySource.c_str();
        }
    }

    // Enforce source read policy PRE-OPERATION so a denied source never truncates or
    // writes bytes to the destination (or creates overlay backing directories).
    FileReadContext preSourceReadContext;
    bool copyRescuedByTarget = false;
    AccessCheckResult preSourceCheck = CheckCompoundSourceReadPreOp(
        effExistingFileName, sourcePolicyResult, !copySymlink, preSourceReadContext, &copyRescuedByTarget);
    if (preSourceCheck.ShouldDenyAccess())
    {
        sourceOpContext.OpenedFileOrDirectoryAttributes =
            GetAttributesForFileOrDirectory(preSourceReadContext.OpenedDirectory);
        DWORD denyError = preSourceCheck.DenialError(ShouldDeniedReadsAsNotFound());
        DWORD rawError = (preSourceReadContext.Existence == FileExistence::Existent) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        ReportIfNeeded(preSourceCheck, sourceOpContext, sourcePolicyResult, denyError, rawError);
        SetLastError(denyError);
        return FALSE;
    }

    if (ShouldWriteOverlay())
    {
        overlayCopyDest = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayCopyDest.empty())
        {
            if ((dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) != 0 &&
                !OverlayPathExists(overlayCopyDest.c_str()) &&
                OverlayVisibleLowerExists(destPolicyResult))
            {
                ReportIfNeeded(preSourceCheck, sourceOpContext, sourcePolicyResult, ERROR_FILE_EXISTS, ERROR_FILE_EXISTS);
                ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, ERROR_FILE_EXISTS, ERROR_FILE_EXISTS);
                SetLastError(ERROR_FILE_EXISTS);
                return FALSE;
            }
            effNewFileName = overlayCopyDest.c_str();
        }
    }

    BOOL result = transacted
        ? Real_CopyFileTransactedW(
            effExistingFileName,
            effNewFileName,
            lpProgressRoutine,
            lpData,
            pbCancel,
            dwCopyFlags,
            hTransaction)
        : Real_CopyFileExW(
            effExistingFileName,
            effNewFileName,
            lpProgressRoutine,
            lpData,
            pbCancel,
            dwCopyFlags);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(result, error);

    FileReadContext sourceReadContext;
    sourceReadContext.OpenedDirectory = false; // TODO: Perhaps CopyFile fails with a nice error code in this case.
    sourceReadContext.InferExistenceFromError(reportedError);

    sourceOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);
    destinationOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);

    AccessCheckResult sourceAccessCheck = copyRescuedByTarget
        ? preSourceCheck
        : sourcePolicyResult.CheckReadAccess(RequestedReadAccess::Read, sourceReadContext);

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, reportedError, error);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, reportedError, error);

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        result = FALSE;
        // Mask a denied source read as NOT_FOUND under --filter-inputs, consistent with
        // the probe hooks (GetFileAttributes[Ex]W etc.): an undeclared/hidden source is
        // absent, not permission-denied. DenialError() only masks read-only Valid denials.
        error = sourceAccessCheck.DenialError(ShouldDeniedReadsAsNotFound());
    }

    SetLastError(error);
    return result;
}

IMPLEMENTED(Detoured_CopyFileExW)
BOOL WINAPI Detoured_CopyFileExW(
    _In_     LPCWSTR            lpExistingFileName,
    _In_     LPCWSTR            lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_opt_ LPBOOL             pbCancel,
    _In_     DWORD              dwCopyFlags)
{
    return DetoursCopyFileEx(
        false,
        lpExistingFileName,
        lpNewFileName,
        lpProgressRoutine,
        lpData,
        pbCancel,
        dwCopyFlags,
        INVALID_HANDLE_VALUE);
}

IMPLEMENTED(Detoured_CopyFileExA)
BOOL WINAPI Detoured_CopyFileExA(
    _In_     LPCSTR             lpExistingFileName,
    _In_     LPCSTR             lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_opt_ LPBOOL             pbCancel,
    _In_     DWORD              dwCopyFlags)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName) || IsNullOrEmptyA(lpNewFileName))
        {
            return Real_CopyFileExA(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                pbCancel,
                dwCopyFlags);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);
    return Detoured_CopyFileExW(
        existingFileName,
        newFileName,
        lpProgressRoutine,
        lpData,
        pbCancel,
        dwCopyFlags);
}

IMPLEMENTED(Detoured_CopyFileTransactedW)
BOOL WINAPI Detoured_CopyFileTransactedW(
    _In_     LPCWSTR            lpExistingFileName,
    _In_     LPCWSTR            lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_opt_ LPBOOL             pbCancel,
    _In_     DWORD              dwCopyFlags,
    _In_     HANDLE             hTransaction)
{
    return DetoursCopyFileEx(
        true,
        lpExistingFileName,
        lpNewFileName,
        lpProgressRoutine,
        lpData,
        pbCancel,
        dwCopyFlags,
        hTransaction);
}

IMPLEMENTED(Detoured_CopyFileTransactedA)
BOOL WINAPI Detoured_CopyFileTransactedA(
    _In_     LPCSTR             lpExistingFileName,
    _In_     LPCSTR             lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_opt_ LPBOOL             pbCancel,
    _In_     DWORD              dwCopyFlags,
    _In_     HANDLE             hTransaction)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName) || IsNullOrEmptyA(lpNewFileName))
        {
            return Real_CopyFileTransactedA(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                pbCancel,
                dwCopyFlags,
                hTransaction);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);
    return Detoured_CopyFileTransactedW(
        existingFileName,
        newFileName,
        lpProgressRoutine,
        lpData,
        pbCancel,
        dwCopyFlags,
        hTransaction);
}

// CopyFile2 (Win8+) is a self-contained kernel copy like CopyFileEx, but unlike
// CreateFile2 it is NOT backstopped by the NtCreateFile hook (its inner opens do not
// route through our detours). Without an explicit hook a Model W action's CopyFile2
// would leak the destination onto the real execroot and fail to find an overlay-only
// source. Hook it and apply the same overlay redirect + read/write policy as
// DetoursCopyFileEx. Returns HRESULT (S_OK on success).
IMPLEMENTED(Detoured_CopyFile2)
HRESULT WINAPI Detoured_CopyFile2(
    _In_     PCWSTR                        pwszExistingFileName,
    _In_     PCWSTR                        pwszNewFileName,
    _In_opt_ COPYFILE2_EXTENDED_PARAMETERS* pExtendedParameters)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() ||
        IsNullOrEmptyW(pwszExistingFileName) ||
        IsNullOrEmptyW(pwszNewFileName) ||
        IsSpecialDeviceName(pwszExistingFileName) ||
        IsSpecialDeviceName(pwszNewFileName))
    {
        return Real_CopyFile2(pwszExistingFileName, pwszNewFileName, pExtendedParameters);
    }

    std::wstring revCopy2Src, revCopy2Dst;
    if (ReverseMapWin32Path(pwszExistingFileName, revCopy2Src)) pwszExistingFileName = revCopy2Src.c_str();
    if (ReverseMapWin32Path(pwszNewFileName, revCopy2Dst)) pwszNewFileName = revCopy2Dst.c_str();

    FileOperationContext sourceOpContext = FileOperationContext::CreateForRead(L"CopyFile2_Source", pwszExistingFileName);
    PolicyResult sourcePolicyResult;
    if (!sourcePolicyResult.Initialize(pwszExistingFileName))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return HRESULT_FROM_WIN32(GetLastError());
    }

    FileOperationContext destinationOpContext = FileOperationContext(
        L"CopyFile2_Dest",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        pwszNewFileName);
    destinationOpContext.Correlate(sourceOpContext);

    PolicyResult destPolicyResult;
    if (!destPolicyResult.Initialize(pwszNewFileName))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return HRESULT_FROM_WIN32(GetLastError());
    }

    AccessCheckResult destAccessCheck = destPolicyResult.CheckWriteAccess();
    if (destAccessCheck.ShouldDenyAccess())
    {
        DWORD denyError = destAccessCheck.DenialError();
        ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
        destAccessCheck.SetLastErrorToDenialError();
        return HRESULT_FROM_WIN32(denyError);
    }

    // Overlay redirect (see DetoursCopyFileEx / FIX #4 for the rationale).
    PCWSTR effExistingFileName = pwszExistingFileName;
    PCWSTR effNewFileName = pwszNewFileName;
    std::wstring overlayCopySource;
    std::wstring overlayCopyDest;
    if (ShouldWriteOverlay())
    {
        overlayCopySource = ResolveOverlayProbePath(sourcePolicyResult);
        if (!overlayCopySource.empty())
        {
            effExistingFileName = overlayCopySource.c_str();
        }
    }

    const bool copy2Symlink = pExtendedParameters != nullptr &&
                              (pExtendedParameters->dwCopyFlags & COPY_FILE_COPY_SYMLINK) != 0;
    FileReadContext preCopy2ReadCtx;
    bool copy2RescuedByTarget = false;
    AccessCheckResult preCopy2Check = CheckCompoundSourceReadPreOp(
        effExistingFileName, sourcePolicyResult, !copy2Symlink, preCopy2ReadCtx, &copy2RescuedByTarget);
    if (preCopy2Check.ShouldDenyAccess())
    {
        sourceOpContext.OpenedFileOrDirectoryAttributes =
            GetAttributesForFileOrDirectory(preCopy2ReadCtx.OpenedDirectory);
        DWORD denied = preCopy2Check.DenialError(ShouldDeniedReadsAsNotFound());
        DWORD rawError = (preCopy2ReadCtx.Existence == FileExistence::Existent) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        ReportIfNeeded(preCopy2Check, sourceOpContext, sourcePolicyResult, denied, rawError);
        SetLastError(denied);
        return HRESULT_FROM_WIN32(denied);
    }

    if (ShouldWriteOverlay())
    {
        overlayCopyDest = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayCopyDest.empty())
        {
            const bool copy2FailIfExists = pExtendedParameters != nullptr &&
                                           (pExtendedParameters->dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) != 0;
            if (copy2FailIfExists &&
                !OverlayPathExists(overlayCopyDest.c_str()) &&
                OverlayVisibleLowerExists(destPolicyResult))
            {
                ReportIfNeeded(preCopy2Check, sourceOpContext, sourcePolicyResult, ERROR_FILE_EXISTS, ERROR_FILE_EXISTS);
                ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, ERROR_FILE_EXISTS, ERROR_FILE_EXISTS);
                SetLastError(ERROR_FILE_EXISTS);
                return HRESULT_FROM_WIN32(ERROR_FILE_EXISTS);
            }
            effNewFileName = overlayCopyDest.c_str();
        }
    }

    HRESULT hr = Real_CopyFile2(effExistingFileName, effNewFileName, pExtendedParameters);
    DWORD error = SUCCEEDED(hr) ? ERROR_SUCCESS : (HRESULT_FACILITY(hr) == FACILITY_WIN32 ? HRESULT_CODE(hr) : (DWORD)hr);
    DWORD reportedError = GetReportedError(SUCCEEDED(hr), error);

    FileReadContext sourceReadContext;
    sourceReadContext.OpenedDirectory = false;
    sourceReadContext.InferExistenceFromError(reportedError);

    sourceOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);
    destinationOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);

    AccessCheckResult sourceAccessCheck = copy2RescuedByTarget
        ? preCopy2Check
        : sourcePolicyResult.CheckReadAccess(RequestedReadAccess::Read, sourceReadContext);

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, reportedError, error);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, reportedError, error);

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        DWORD denied = sourceAccessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        return HRESULT_FROM_WIN32(denied);
    }

    return hr;
}

// Below are detours of various Move functions. Looking up the actual
// implementation of these functions, one finds that they are all wrappers
// around the MoveFileWithProgress.
//
// MoveFile(a, b) => MoveFileWithProgress(a, b, NULL, NULL, MOVEFILE_COPY_ALLOWED)
// MoveFileEx(a, b, flags) => MoveFileWithProgress(a, b, NULL, NULL, flags)
//
IMPLEMENTED(Detoured_MoveFileW)
BOOL WINAPI Detoured_MoveFileW(
    _In_ LPCWSTR lpExistingFileName,
    _In_ LPCWSTR lpNewFileName)
{
    return Detoured_MoveFileWithProgressW(
        lpExistingFileName,
        lpNewFileName,
        (LPPROGRESS_ROUTINE)NULL,
        NULL,
        MOVEFILE_COPY_ALLOWED);
}

IMPLEMENTED(Detoured_MoveFileA)
BOOL WINAPI Detoured_MoveFileA(
    _In_ LPCSTR lpExistingFileName,
    _In_ LPCSTR lpNewFileName)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName) || IsNullOrEmptyA(lpNewFileName))
        {
            return Real_MoveFileA(
                lpExistingFileName,
                lpNewFileName);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);

    return Detoured_MoveFileWithProgressW(
        existingFileName,
        newFileName,
        (LPPROGRESS_ROUTINE)NULL,
        NULL,
        MOVEFILE_COPY_ALLOWED);
}

IMPLEMENTED(Detoured_MoveFileExW)
BOOL WINAPI Detoured_MoveFileExW(
    _In_     LPCWSTR lpExistingFileName,
    _In_opt_ LPCWSTR lpNewFileName,
    _In_     DWORD   dwFlags)
{
    return Detoured_MoveFileWithProgressW(
        lpExistingFileName,
        lpNewFileName,
        (LPPROGRESS_ROUTINE)NULL,
        NULL,
        dwFlags);
}

IMPLEMENTED(Detoured_MoveFileExA)
BOOL WINAPI Detoured_MoveFileExA(
    _In_      LPCSTR lpExistingFileName,
    _In_opt_  LPCSTR lpNewFileName,
    _In_      DWORD  dwFlags)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName) || IsNullOrEmptyA(lpNewFileName))
        {
            return Real_MoveFileExA(
                lpExistingFileName,
                lpNewFileName,
                dwFlags);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);

    return Detoured_MoveFileWithProgressW(
        existingFileName,
        newFileName,
        (LPPROGRESS_ROUTINE)NULL,
        NULL,
        dwFlags);
}

BOOL WINAPI DetoursMoveFileWithProgress(
    _In_      bool               transacted,
    _In_      LPCWSTR            lpExistingFileName,
    _In_opt_  LPCWSTR            lpNewFileName,
    _In_opt_  LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_  LPVOID             lpData,
    _In_      DWORD              dwFlags,
    _In_      HANDLE             hTransaction)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled()
        || IsNullOrEmptyW(lpExistingFileName)
        || IsNullOrEmptyW(lpNewFileName)
        || IsSpecialDeviceName(lpExistingFileName)
        || IsSpecialDeviceName(lpNewFileName))
    {
        return transacted
            ? Real_MoveFileTransactedW(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                dwFlags,
                hTransaction)
            : Real_MoveFileWithProgressW(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                dwFlags);
    }

    // Reverse-map an overlay-only-cwd relative/backing source or destination to the
    // virtual execroot path (both operands may be relative to the scratch cwd).
    std::wstring revMoveSrc, revMoveDst;
    if (ReverseMapWin32Path(lpExistingFileName, revMoveSrc)) lpExistingFileName = revMoveSrc.c_str();
    if (lpNewFileName != nullptr && ReverseMapWin32Path(lpNewFileName, revMoveDst)) lpNewFileName = revMoveDst.c_str();

    bool moveDirectory = false;
    DWORD flagsAndAttributes = FILE_ATTRIBUTE_NORMAL;
    DWORD existingFileOrDirectoryAttribute = INVALID_FILE_ATTRIBUTES;

    PolicyResult probeSourcePolicy;
    std::wstring probeSourceOverlay;
    LPCWSTR probeSourcePath = lpExistingFileName;
    if (ShouldWriteOverlay() && probeSourcePolicy.Initialize(lpExistingFileName))
    {
        probeSourceOverlay = ResolveOverlayProbePath(probeSourcePolicy);
        if (!probeSourceOverlay.empty())
        {
            probeSourcePath = probeSourceOverlay.c_str();
        }
    }
    if (IsHandleOrPathToDirectory(INVALID_HANDLE_VALUE, probeSourcePath, /*treatReparsePointAsFile*/ true, /*ref*/ existingFileOrDirectoryAttribute))
    {
        moveDirectory = true;
        flagsAndAttributes |= FILE_ATTRIBUTE_DIRECTORY;
    }

    FileOperationContext sourceOpContext = FileOperationContext(
        L"MoveFileWithProgress_Source",
        GENERIC_READ | DELETE,
        0,
        OPEN_EXISTING,
        flagsAndAttributes,
        lpExistingFileName);
    sourceOpContext.OpenedFileOrDirectoryAttributes = existingFileOrDirectoryAttribute;

    PolicyResult sourcePolicyResult;
    if (!sourcePolicyResult.Initialize(lpExistingFileName))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return FALSE;
    }


    // When MOVEFILE_COPY_ALLOWED is set, If the file is to be moved to a different volume, then the function simulates
    // the move by using the CopyFile and DeleteFile functions. In moving symlink using MOVEFILE_COPY_ALLOWED flag,
    // the call to CopyFile function passes COPY_FILE_SYMLINK, which makes the CopyFile function copies the symlink itself
    // instead of the (final) target of the symlink.

    FileOperationContext destinationOpContext = FileOperationContext(
        L"MoveFileWithProgress_Dest",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        flagsAndAttributes,
        lpNewFileName);
    destinationOpContext.Correlate(sourceOpContext);
    destinationOpContext.OpenedFileOrDirectoryAttributes = existingFileOrDirectoryAttribute;

    PolicyResult destPolicyResult;

    if (!destPolicyResult.Initialize(lpNewFileName))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return FALSE;
    }

    // Writes are destructive. Before doing a move we ensure that write access is definitely allowed to the source (read and delete) and destination (write).

    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        // We report the source access here since we are returning early. Otherwise it is deferred until post-read.
        DWORD denyError = sourceAccessCheck.DenialError();
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, denyError);
        sourceAccessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    AccessCheckResult destAccessCheck(RequestedAccess::Write, ResultAction::Allow, ReportLevel::Ignore);

    if (!destPolicyResult.IsIndeterminate())
    {
        // PolicyResult::CheckWriteAccess gives the same result for writing a file or creating a directory.
        // Thus, we don't need to call PolicyResult::CheckCreateDirectoryAccess.
        destAccessCheck = destPolicyResult.CheckWriteAccess();

        if (destAccessCheck.ShouldDenyAccess())
        {
            // We report the destination access here since we are returning early. Otherwise it is deferred until post-read.
            DWORD denyError = destAccessCheck.DenialError();
            ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
            destAccessCheck.SetLastErrorToDenialError();
            return FALSE;
        }
    }

    if (moveDirectory)
    {
        // Verify move directory.
        // The destination of move directory must be on the same drive.
        if (!ValidateMoveDirectory(
            L"MoveFileWithProgress_Source",
            L"MoveFileWithProgress_Dest",
            sourcePolicyResult.GetCanonicalizedPath().GetPathString(),
            destPolicyResult.GetCanonicalizedPath().GetPathString()))
        {
            return FALSE;
        }
    }
    else if ((dwFlags & MOVEFILE_COPY_ALLOWED) != 0)
    {
        // Copy can be performed, and thus file will be read, but copy cannot be moving directory.
        sourceAccessCheck = AccessCheckResult::Combine(
            sourceAccessCheck,
            sourcePolicyResult.CheckReadAccess(RequestedReadAccess::Read, FileReadContext(FileExistence::Existent, false)));

        if (sourceAccessCheck.ShouldDenyAccess())
        {
            DWORD denyError = sourceAccessCheck.DenialError();
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, denyError);
            sourceAccessCheck.SetLastErrorToDenialError();
            return FALSE;
        }
    }

    // Model W (write-overlay): keep both file and directory moves inside the backing
    // store so the real execroot is never mutated. Pure-upper overlay directories
    // move cleanly within <overlayRoot>; lower-backed directories return DenyAccess
    // from ResolveOverlayDelete so they fail closed without mutating lower state.
    LPCWSTR moveSource = lpExistingFileName;
    LPCWSTR moveDest = lpNewFileName;
    std::wstring overlaySourceBacking;
    std::wstring overlayDestBacking;
    if (ShouldRedirectToOverlay(sourcePolicyResult))
    {
        switch (ResolveOverlayDelete(sourcePolicyResult, overlaySourceBacking))
        {
        case OverlayDeleteAction::DenyAccess:
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        case OverlayDeleteAction::NotFound:
            SetLastError(ERROR_FILE_NOT_FOUND);
            return FALSE;
        case OverlayDeleteAction::RedirectToBacking:
            moveSource = overlaySourceBacking.c_str();
            break;
        case OverlayDeleteAction::PassThrough:
            break;
        }
    }
    if (lpNewFileName != nullptr)
    {
        overlayDestBacking = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayDestBacking.empty())
        {
            bool lowerDestIsDir = false;
            if (!OverlayPathExists(overlayDestBacking.c_str()) &&
                OverlayVisibleLowerExists(destPolicyResult, &lowerDestIsDir))
            {
                const DWORD collErr = ((dwFlags & MOVEFILE_REPLACE_EXISTING) == 0)
                    ? ERROR_ALREADY_EXISTS
                    : ((moveDirectory || lowerDestIsDir) ? ERROR_ACCESS_DENIED : ERROR_SUCCESS);
                if (collErr != ERROR_SUCCESS)
                {
                    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, collErr, collErr);
                    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, collErr, collErr);
                    SetLastError(collErr);
                    return FALSE;
                }
            }
            moveDest = overlayDestBacking.c_str();
        }
    }

    // It's now safe to perform the move, which should tell us the existence of the source side (and so, if it may be read or not).

    BOOL result = transacted
        ? Real_MoveFileTransactedW(
            moveSource,
            moveDest,
            lpProgressRoutine,
            lpData,
            dwFlags,
            hTransaction)
        : Real_MoveFileWithProgressW(
            moveSource,
            moveDest,
            lpProgressRoutine,
            lpData,
            dwFlags);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(result, error);

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, reportedError, error);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, reportedError, error);

    SetLastError(error);

    return result;
}

// Detoured_MoveFileWithProgressW
//
// lpExistingFileName is the source file. We require write access to this location (as we effectively delete it).
// lpNewFileName is the destination file. We require write access to this location (as we create it).
//
// lpNewFileName is optional in this API but if is NULL then this API allows the file to be deleted
// (following a reboot). See the excerpt from the documentation below:
//
// "If dwFlags specifies MOVEFILE_DELAY_UNTIL_REBOOT and lpNewFileName is NULL,
// MoveFileEx registers the lpExistingFileName file to be deleted when the
// system restarts."
IMPLEMENTED(Detoured_MoveFileWithProgressW)
BOOL WINAPI Detoured_MoveFileWithProgressW(
    _In_      LPCWSTR            lpExistingFileName,
    _In_opt_  LPCWSTR            lpNewFileName,
    _In_opt_  LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_  LPVOID             lpData,
    _In_      DWORD              dwFlags)
{
    return DetoursMoveFileWithProgress(
        false,
        lpExistingFileName,
        lpNewFileName,
        lpProgressRoutine,
        lpData,
        dwFlags,
        INVALID_HANDLE_VALUE);
}

IMPLEMENTED(Detoured_MoveFileWithProgressA)
BOOL WINAPI Detoured_MoveFileWithProgressA(
    _In_     LPCSTR             lpExistingFileName,
    _In_opt_ LPCSTR             lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_     DWORD              dwFlags)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName))
        {
            return Real_MoveFileWithProgressA(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                dwFlags);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);
    return Detoured_MoveFileWithProgressW(
        existingFileName,
        newFileName,
        lpProgressRoutine,
        lpData,
        dwFlags);
}

IMPLEMENTED(Detoured_MoveFileTransactedW)
BOOL WINAPI Detoured_MoveFileTransactedW(
    _In_     LPCWSTR            lpExistingFileName,
    _In_opt_ LPCWSTR            lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_     DWORD              dwFlags,
    _In_     HANDLE             hTransaction)
{
    return DetoursMoveFileWithProgress(
        true,
        lpExistingFileName,
        lpNewFileName,
        lpProgressRoutine,
        lpData,
        dwFlags,
        hTransaction);
}

IMPLEMENTED(Detoured_MoveFileTransactedA)
BOOL WINAPI Detoured_MoveFileTransactedA(
    _In_     LPCSTR             lpExistingFileName,
    _In_opt_ LPCSTR             lpNewFileName,
    _In_opt_ LPPROGRESS_ROUTINE lpProgressRoutine,
    _In_opt_ LPVOID             lpData,
    _In_     DWORD              dwFlags,
    _In_     HANDLE             hTransaction)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpExistingFileName))
        {
            return Real_MoveFileTransactedA(
                lpExistingFileName,
                lpNewFileName,
                lpProgressRoutine,
                lpData,
                dwFlags,
                hTransaction);
        }
    }

    UnicodeConverter existingFileName(lpExistingFileName);
    UnicodeConverter newFileName(lpNewFileName);
    return Detoured_MoveFileTransactedW(
        existingFileName,
        newFileName,
        lpProgressRoutine,
        lpData,
        dwFlags,
        hTransaction);
}

BOOL WINAPI Detoured_ReplaceFileW(
    _In_       LPCWSTR lpReplacedFileName,
    _In_       LPCWSTR lpReplacementFileName,
    _In_opt_   LPCWSTR lpBackupFileName,
    _In_       DWORD   dwReplaceFlags,
    __reserved LPVOID  lpExclude,
    __reserved LPVOID  lpReserved)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled()
        || IsNullOrEmptyW(lpReplacedFileName)
        || IsNullOrEmptyW(lpReplacementFileName)
        || IsSpecialDeviceName(lpReplacedFileName)
        || IsSpecialDeviceName(lpReplacementFileName)
        || (!IsNullOrEmptyW(lpBackupFileName) && IsSpecialDeviceName(lpBackupFileName)))
    {
        return Real_ReplaceFileW(
            lpReplacedFileName,
            lpReplacementFileName,
            lpBackupFileName,
            dwReplaceFlags,
            lpExclude,
            lpReserved);
    }

    std::wstring revReplaced, revReplacement, revBackup;
    if (ReverseMapWin32Path(lpReplacedFileName, revReplaced)) lpReplacedFileName = revReplaced.c_str();
    if (ReverseMapWin32Path(lpReplacementFileName, revReplacement)) lpReplacementFileName = revReplacement.c_str();
    if (!IsNullOrEmptyW(lpBackupFileName) && ReverseMapWin32Path(lpBackupFileName, revBackup))
    {
        lpBackupFileName = revBackup.c_str();
    }

    // ReplaceFile atomically overwrites lpReplacedFileName with the contents of
    // lpReplacementFileName (preserving the replaced file's metadata), optionally
    // saving the old contents to lpBackupFileName. It is the canonical atomic-save
    // primitive, so getting it right matters for many editors/tools.
    FileOperationContext replacedOpContext = FileOperationContext(
        L"ReplaceFile_Replaced",
        GENERIC_WRITE,
        0,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        lpReplacedFileName);
    PolicyResult replacedPolicy;
    if (!replacedPolicy.Initialize(lpReplacedFileName))
    {
        replacedPolicy.ReportIndeterminatePolicyAndSetLastError(replacedOpContext);
        return FALSE;
    }

    FileOperationContext replacementOpContext = FileOperationContext(
        L"ReplaceFile_Replacement",
        GENERIC_READ | DELETE,
        0,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        lpReplacementFileName);
    PolicyResult replacementPolicy;
    if (!replacementPolicy.Initialize(lpReplacementFileName))
    {
        replacementPolicy.ReportIndeterminatePolicyAndSetLastError(replacementOpContext);
        return FALSE;
    }

    const bool hasBackup = !IsNullOrEmptyW(lpBackupFileName);
    FileOperationContext backupOpContext = FileOperationContext(
        L"ReplaceFile_Backup",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        hasBackup ? lpBackupFileName : L"");
    PolicyResult backupPolicy;
    if (hasBackup && !backupPolicy.Initialize(lpBackupFileName))
    {
        backupPolicy.ReportIndeterminatePolicyAndSetLastError(backupOpContext);
        return FALSE;
    }

    // Check write permission on replaced target, replacement source (consumed/renamed by
    // ReplaceFileW), and optional backup destination BEFORE touching disk.
    AccessCheckResult replacedAccess = replacedPolicy.CheckWriteAccess();
    if (replacedAccess.ShouldDenyAccess())
    {
        DWORD denyError = replacedAccess.DenialError();
        ReportIfNeeded(replacedAccess, replacedOpContext, replacedPolicy, denyError);
        replacedAccess.SetLastErrorToDenialError();
        return FALSE;
    }

    AccessCheckResult replacementWriteAccess = replacementPolicy.CheckWriteAccess();
    if (replacementWriteAccess.ShouldDenyAccess())
    {
        DWORD denyError = replacementWriteAccess.DenialError();
        ReportIfNeeded(replacementWriteAccess, replacementOpContext, replacementPolicy, denyError);
        replacementWriteAccess.SetLastErrorToDenialError();
        return FALSE;
    }

    if (ShouldWriteOverlay())
    {
        std::wstring replDelBacking;
        if (ResolveOverlayDelete(replacementPolicy, replDelBacking) == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, replacementOpContext, replacementPolicy, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }

    if (hasBackup)
    {
        AccessCheckResult backupAccess = backupPolicy.CheckWriteAccess();
        if (backupAccess.ShouldDenyAccess())
        {
            DWORD denyError = backupAccess.DenialError();
            ReportIfNeeded(backupAccess, backupOpContext, backupPolicy, denyError);
            backupAccess.SetLastErrorToDenialError();
            return FALSE;
        }
    }

    LPCWSTR effReplaced = lpReplacedFileName;
    LPCWSTR effReplacement = lpReplacementFileName;
    LPCWSTR effBackup = lpBackupFileName;
    std::wstring ovReplaced, ovReplacement, ovBackup;
    if (ShouldWriteOverlay())
    {
        ovReplacement = ResolveOverlayProbePath(replacementPolicy);
        if (!ovReplacement.empty())
        {
            effReplacement = ovReplacement.c_str();
        }
    }

    FileReadContext replacementReadCtx;
    AccessCheckResult replacementReadAccess = CheckCompoundSourceReadPreOp(
        effReplacement, replacementPolicy, true, replacementReadCtx);
    if (replacementReadAccess.ShouldDenyAccess())
    {
        DWORD denyError = replacementReadAccess.DenialError(ShouldDeniedReadsAsNotFound());
        DWORD rawError = (replacementReadCtx.Existence == FileExistence::Existent) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
        ReportIfNeeded(replacementReadAccess, replacementOpContext, replacementPolicy, denyError, rawError);
        SetLastError(denyError);
        return FALSE;
    }

    if (ShouldWriteOverlay())
    {
        if (ShouldRedirectToOverlay(replacedPolicy))
        {
            ovReplaced = ResolveOverlayRenameDest(replacedPolicy);
            if (!ovReplaced.empty())
            {
                if (!OverlayPathExists(ovReplaced.c_str()))
                {
                    const std::wstring vpath(replacedPolicy.GetTranslatedPathWithoutTypePrefix());
                    std::wstring realWide;
                    bool lowerIsDir = false;
                    if (IsBazelCfgVirtualPath(vpath))
                    {
                        std::wstring lowerExt;
                        if (ResolveLowerMappedPath(vpath, lowerExt, &lowerIsDir) && !lowerIsDir)
                        {
                            realWide = std::move(lowerExt);
                        }
                    }
                    else if (!OverlayRealFileHiddenByFilter(replacedPolicy))
                    {
                        realWide = (vpath.compare(0, 2, L"\\\\") == 0)
                            ? (L"\\\\?\\UNC\\" + vpath.substr(2))
                            : (L"\\\\?\\" + vpath);
                    }
                    if (!realWide.empty() && OverlayPathExists(realWide.c_str()))
                    {
                        if (!StageOverlayCopyFromReal(realWide, ovReplaced, false, true))
                        {
                            DWORD stageErr = GetLastError();
                            if (stageErr == ERROR_SHARING_VIOLATION ||
                                stageErr == ERROR_LOCK_VIOLATION ||
                                stageErr == ERROR_ACCESS_DENIED)
                            {
                                stageErr = ERROR_UNABLE_TO_REMOVE_REPLACED;
                            }
                            else if (stageErr == ERROR_SUCCESS)
                            {
                                stageErr = ERROR_UNABLE_TO_REMOVE_REPLACED;
                            }
                            ReportIfNeeded(replacedAccess, replacedOpContext, replacedPolicy, stageErr, stageErr);
                            SetLastError(stageErr);
                            return FALSE;
                        }
                    }
                }
                effReplaced = ovReplaced.c_str();
            }
        }

        if (hasBackup && ShouldRedirectToOverlay(backupPolicy))
        {
            ovBackup = ResolveOverlayRenameDest(backupPolicy);
            if (!ovBackup.empty())
            {
                effBackup = ovBackup.c_str();
            }
        }
    }

    BOOL result = Real_ReplaceFileW(
        effReplaced,
        effReplacement,
        effBackup,
        dwReplaceFlags,
        lpExclude,
        lpReserved);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(result, error);

    ReportIfNeeded(replacedAccess, replacedOpContext, replacedPolicy, reportedError, error);

    SetLastError(error);
    return result;
}

BOOL WINAPI Detoured_ReplaceFileA(
    _In_        LPCSTR lpReplacedFileName,
    _In_        LPCSTR lpReplacementFileName,
    _In_opt_    LPCSTR lpBackupFileName,
    _In_        DWORD dwReplaceFlags,
    __reserved  LPVOID lpExclude,
    __reserved  LPVOID lpReserved)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled()
            || IsNullOrEmptyA(lpReplacedFileName)
            || IsNullOrEmptyA(lpReplacementFileName))
        {
            return Real_ReplaceFileA(
                lpReplacedFileName,
                lpReplacementFileName,
                lpBackupFileName,
                dwReplaceFlags,
                lpExclude,
                lpReserved);
        }
    }

    UnicodeConverter replacedFileName(lpReplacedFileName);
    UnicodeConverter replacementFileName(lpReplacementFileName);
    UnicodeConverter backupFileName(lpBackupFileName);

    return Detoured_ReplaceFileW(
        replacedFileName,
        replacementFileName,
        backupFileName,
        dwReplaceFlags,
        lpExclude,
        lpReserved);
}

/// <summary>
/// Treats DeleteFile as a probe if the target path does not exist as a file.
/// </summary>
/// <remarks>
/// If the probe indicates that DeleteFile would have attempted to write, then a write access is returned. This can happen
/// if the target path of DeleteFile is an existing file. Otherwise, a probe access check is returned. This probe access may or may not be
/// permitted based on the policy.
/// 
/// Note that this function is only called when DeleteFile is not allowed by the policy.
///
/// In other words, the treatment of DeleteFile can be written in the following pseudocode:
/// <code>
/// atomic
/// {
///   if (Probe(path) == Exists) { Write() } else { fail }
/// }
/// </code>
/// However, only one access is reported, i.e., the Write if it happens otherwise the probe.
