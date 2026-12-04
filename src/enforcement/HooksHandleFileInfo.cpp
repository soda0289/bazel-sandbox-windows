// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

NTSTATUS HandleFileRenameInformation(
    _In_  HANDLE                 FileHandle,
    _Out_ PIO_STATUS_BLOCK       IoStatusBlock,
    _In_  PVOID                  FileInformation,
    _In_  ULONG                  Length,
    _In_  FILE_INFORMATION_CLASS FileInformationClass)
{
    FILE_INFORMATION_CLASS_EXTRA fiExtra = (FILE_INFORMATION_CLASS_EXTRA)FileInformationClass;

    assert(fiExtra == FILE_INFORMATION_CLASS_EXTRA::FileRenameInformation
        || fiExtra == FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationEx
        || fiExtra == FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationBypassAccessCheck
        || fiExtra == FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationExBypassAccessCheck);

    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD lastError = GetLastError();
    wstring sourcePath;

    DWORD getFinalPathByHandle = DetourGetFinalPathByHandle(FileHandle, sourcePath);
    if ((getFinalPathByHandle != ERROR_SUCCESS) || IsSpecialDeviceName(sourcePath.c_str()) || IsNullOrEmptyW(sourcePath.c_str()))
    {
        if (getFinalPathByHandle != ERROR_SUCCESS)
        {
            Dbg(L"HandleFileRenameInformation: DetourGetFinalPathByHandle: %d", getFinalPathByHandle);
        }

        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    PFILE_RENAME_INFO pRenameInfo = (PFILE_RENAME_INFO)FileInformation;

    wstring targetPath;

    if (!TryGetFileNameFromFileInformation(
        pRenameInfo->FileName,
        pRenameInfo->FileNameLength,
        pRenameInfo->RootDirectory,
        true,
        targetPath)
        || targetPath.empty())
    {
        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD fileOrDirectoryAttribute;
    bool renameDirectory = IsHandleOrPathToDirectory(FileHandle, targetPath.c_str(), /*treatReparsePointAsFile*/ true, /*ref*/ fileOrDirectoryAttribute);
    DWORD flagsAndAttributes = GetAttributesForFileOrDirectory(renameDirectory);

    FileOperationContext sourceOpContext = FileOperationContext(
        L"ZwSetRenameInformationFile_Source",
        DELETE,
        0,
        OPEN_EXISTING,
        flagsAndAttributes,
        sourcePath.c_str());

    PolicyResult sourcePolicyResult;

    if (!sourcePolicyResult.Initialize(sourcePath.c_str()))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    FileOperationContext destinationOpContext = FileOperationContext(
        L"ZwSetRenameInformationFile_Dest",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        flagsAndAttributes,
        targetPath.c_str());
    destinationOpContext.Correlate(sourceOpContext);

    PolicyResult destPolicyResult;

    if (!destPolicyResult.Initialize(targetPath.c_str()))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    // Writes are destructive. Before doing a move we ensure that write access is definitely allowed to the source (delete) and destination (write).
    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();
    sourceOpContext.OpenedFileOrDirectoryAttributes = fileOrDirectoryAttribute;

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, sourceAccessCheck.DenialError());
        sourceAccessCheck.SetLastErrorToDenialError();
        return sourceAccessCheck.DenialNtStatus();
    }

    AccessCheckResult destAccessCheck = destPolicyResult.CheckWriteAccess();
    destinationOpContext.OpenedFileOrDirectoryAttributes = fileOrDirectoryAttribute;

    if (destAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, destAccessCheck.DenialError());
        destAccessCheck.SetLastErrorToDenialError();
        return destAccessCheck.DenialNtStatus();
    }

    // Model W (write-overlay): a real, visible in-cone input must never be renamed/
    // moved - that would mutate the real execroot. Mirror the path-based MoveFile
    // source resolution (ResolveOverlayDelete): deny such a source outright. This is
    // defence-in-depth on top of the source CheckWriteAccess above: a declared -r
    // input carries a read-only scope that already denies the DELETE open, but a path
    // that also inherits the writable overlay cone's OverrideAllowWriteForExistingFiles
    // bit would otherwise slip through. Overlay-created files resolve to
    // RedirectToBacking/PassThrough (the handle already points at the backing copy),
    // so only genuine real inputs are denied here (design doc §6.3.1).
    if (ShouldWriteOverlay())
    {
        std::wstring srcBacking;
        if (ResolveOverlayDelete(sourcePolicyResult, srcBacking) == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return DETOURS_STATUS_ACCESS_DENIED;
        }
    }

    if (renameDirectory)
    {
        if (!ValidateMoveDirectory(
            L"ZwSetRenameInformationFile_Source",
            L"ZwSetRenameInformationFile_Dest",
            sourcePolicyResult.GetCanonicalizedPath().GetPathString(),
            destPolicyResult.GetCanonicalizedPath().GetPathString()))
        {
            return DETOURS_STATUS_ACCESS_DENIED;
        }
    }

    SetLastError(lastError);

    // Model W (write-overlay): redirect the rename DESTINATION name into the backing
    // store so an in-cone rename/move never lands on the real execroot. cmd's `ren`
    // (and other tools) open the existing file and set FileRenameInformation naming
    // the new path, bypassing the MoveFileEx hook (DetoursMoveFileWithProgress). The
    // source is the already-open FileHandle (redirected to its backing copy at open
    // time when it is an overlay file), so only the destination name needs rewriting.
    // Rebuild the info buffer with RootDirectory=NULL and an NT-form (\??\) backing
    // path. A real read-only (-r) input is already rejected above by the source
    // CheckWriteAccess deny, so a genuine input can never be renamed/moved; only a
    // writable file created in the overlay reaches here (design doc §6.3.1).
    PVOID effInfo = FileInformation;
    ULONG effLen = Length;
    std::vector<BYTE> redirectedRenameBuf;
    if (ShouldWriteOverlay())
    {
        std::wstring backing = ResolveOverlayRenameDest(destPolicyResult);
        if (!backing.empty())
        {
            const bool isExRename =
                fiExtra == FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationEx ||
                fiExtra == FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationExBypassAccessCheck;
            const bool replaceIfExists = isExRename
                ? ((pRenameInfo->Flags & 0x00000001u) != 0)
                : (pRenameInfo->ReplaceIfExists != FALSE);
            bool lowerDestIsDir = false;
            if (!OverlayPathExists(backing) &&
                OverlayVisibleLowerExists(destPolicyResult, &lowerDestIsDir))
            {
                if (!replaceIfExists)
                {
                    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ALREADY_EXISTS, lastError);
                    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, ERROR_ALREADY_EXISTS, lastError);
                    SetLastError(ERROR_ALREADY_EXISTS);
                    return static_cast<NTSTATUS>(0xC0000035L); // STATUS_OBJECT_NAME_COLLISION
                }
                if (renameDirectory || lowerDestIsDir)
                {
                    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED, lastError);
                    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, ERROR_ACCESS_DENIED, lastError);
                    SetLastError(ERROR_ACCESS_DENIED);
                    return DETOURS_STATUS_ACCESS_DENIED;
                }
            }
            std::wstring nt = (backing.rfind(L"\\\\?\\", 0) == 0)
                ? (L"\\??\\" + backing.substr(4))
                : backing;
            const ULONG nameBytes = (ULONG)(nt.size() * sizeof(wchar_t));
            const size_t hdr = FIELD_OFFSET(FILE_RENAME_INFO, FileName);
            redirectedRenameBuf.assign(hdr + nameBytes + sizeof(wchar_t), 0);
            memcpy(redirectedRenameBuf.data(), FileInformation, hdr);
            auto* ni = (PFILE_RENAME_INFO)redirectedRenameBuf.data();
            ni->RootDirectory = NULL;
            ni->FileNameLength = nameBytes;
            memcpy(ni->FileName, nt.c_str(), nameBytes);
            effInfo = redirectedRenameBuf.data();
            effLen = (ULONG)redirectedRenameBuf.size();
        }
    }

    NTSTATUS result = Real_ZwSetInformationFile(
        FileHandle,
        IoStatusBlock,
        effInfo,
        effLen,
        FileInformationClass);
    lastError = GetLastError();

    DWORD ntError = RtlNtStatusToDosError(result);

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ntError, lastError);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, ntError, lastError);

    SetLastError(lastError);

    return result;
}

NTSTATUS HandleFileLinkInformation(
    _In_  HANDLE                 FileHandle,
    _Out_ PIO_STATUS_BLOCK       IoStatusBlock,
    _In_  PVOID                  FileInformation,
    _In_  ULONG                  Length,
    _In_  FILE_INFORMATION_CLASS FileInformationClass,
    _In_  BOOL                   IsExtendedFileInformation)
{
    assert((!IsExtendedFileInformation && (FILE_INFORMATION_CLASS_EXTRA)FileInformationClass == FILE_INFORMATION_CLASS_EXTRA::FileLinkInformation)
        || (IsExtendedFileInformation && (FILE_INFORMATION_CLASS_EXTRA)FileInformationClass == FILE_INFORMATION_CLASS_EXTRA::FileLinkInformationEx));

    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD lastError = GetLastError();

    PWCHAR fileName;
    ULONG fileNameLength;
    HANDLE rootDirectory;
    if (!IsExtendedFileInformation) {
        PFILE_LINK_INFORMATION pLinkInfo = (PFILE_LINK_INFORMATION)FileInformation;
        fileName = pLinkInfo->FileName;
        fileNameLength = pLinkInfo->FileNameLength;
        rootDirectory = pLinkInfo->RootDirectory;
    }
    else {
        PFILE_LINK_INFORMATION_EX pLinkInfoEx = (PFILE_LINK_INFORMATION_EX)FileInformation;
        fileName = pLinkInfoEx->FileName;
        fileNameLength = pLinkInfoEx->FileNameLength;
        rootDirectory = pLinkInfoEx->RootDirectory;
    }

    wstring targetPath;

    if (!TryGetFileNameFromFileInformation(
        fileName,
        fileNameLength,
        rootDirectory,
        true,
        targetPath)
        || targetPath.empty())
    {
        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    FileOperationContext targetOpContext = FileOperationContext(
        L"ZwSetLinkInformationFile",
        DELETE,
        0,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        targetPath.c_str());

    PolicyResult targetPolicyResult;

    if (!targetPolicyResult.Initialize(targetPath.c_str()))
    {
        targetPolicyResult.ReportIndeterminatePolicyAndSetLastError(targetOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    // Verify read permission on the link source handle as well before creating any hardlink.
    bool sourceAlreadyInOverlay = false;
    wstring linkSourcePath;
    if (DetourGetFinalPathByHandle(FileHandle, linkSourcePath) == ERROR_SUCCESS &&
        !IsNullOrEmptyW(linkSourcePath.c_str()) &&
        !IsSpecialDeviceName(linkSourcePath.c_str()))
    {
        wstring virtualSrc;
        if (ReverseOverlayFinalPath(linkSourcePath, virtualSrc))
        {
            sourceAlreadyInOverlay = true;
            linkSourcePath = std::move(virtualSrc);
        }
        PolicyResult linkSourcePolicy;
        if (linkSourcePolicy.Initialize(linkSourcePath.c_str()))
        {
            FileReadContext linkSrcCtx;
            linkSrcCtx.OpenedDirectory = false;
            linkSrcCtx.Existence = FileExistence::Existent;
            AccessCheckResult srcCheck = linkSourcePolicy.CheckReadAccess(RequestedReadAccess::Read, linkSrcCtx);
            if (srcCheck.ShouldDenyAccess())
            {
                FileOperationContext srcOpCtx = FileOperationContext::CreateForRead(L"ZwSetLinkInformationFile_Source", linkSourcePath.c_str());
                DWORD denyErr = srcCheck.DenialError(ShouldDeniedReadsAsNotFound());
                ReportIfNeeded(srcCheck, srcOpCtx, linkSourcePolicy, denyErr, static_cast<DWORD>(ERROR_SUCCESS));
                SetLastError(denyErr);
                return srcCheck.DenialNtStatus(ShouldDeniedReadsAsNotFound());
            }
        }
    }

    AccessCheckResult targetAccessCheck = targetPolicyResult.CheckWriteAccess();
    // Hard links can only be created on files
    targetOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);

    if (targetAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, targetAccessCheck.DenialError());
        targetAccessCheck.SetLastErrorToDenialError();
        return targetAccessCheck.DenialNtStatus();
    }

    SetLastError(lastError);

    // Model W (write-overlay): redirect the NEW hard-link NAME into the backing store
    // so an in-cone hardlink never lands on the real execroot. This is the path cmd's
    // `mklink /H` (and other tools) actually take - they open the existing file and set
    // FileLinkInformation naming the new link, bypassing the CreateHardLinkW hook. The
    // source is the already-open FileHandle (redirected at open time when it is an
    // overlay file), so only the destination name needs rewriting. We rebuild the info
    // buffer with RootDirectory=NULL and an NT-form backing path (\??\ + backing).
    PVOID effInfo = FileInformation;
    ULONG effLen = Length;
    std::vector<BYTE> redirectedLinkBuf;
    if (ShouldWriteOverlay())
    {
        std::wstring backing = ResolveOverlayRenameDest(targetPolicyResult);
        if (!backing.empty())
        {
            // If the source handle points to a REAL lower file (outside the overlay),
            // never create an NTFS hardlink in `\overlay` sharing the real file's inode
            // (subsequent writes to the overlay file would mutate the real lower file!).
            // Stage an independent copy into `\overlay` instead.
            if (!sourceAlreadyInOverlay && !linkSourcePath.empty())
            {
                const NTSTATUS kNtStatusSuccess = (NTSTATUS)0x00000000L;
                const NTSTATUS kNtStatusCollision = (NTSTATUS)0xC0000035L;
                const bool replaceIfExists = IsExtendedFileInformation
                    ? ((((const FILE_LINK_INFORMATION_EX*)FileInformation)->Flags & 0x00000001u) != 0)
                    : (((const FILE_LINK_INFORMATION*)FileInformation)->ReplaceIfExists != FALSE);
                if (!replaceIfExists &&
                    (OverlayPathExists(backing) || OverlayVisibleLowerExists(targetPolicyResult)))
                {
                    ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, ERROR_ALREADY_EXISTS, ERROR_ALREADY_EXISTS);
                    SetLastError(ERROR_ALREADY_EXISTS);
                    return kNtStatusCollision;
                }
                if (StageOverlayCopyFromReal(
                        linkSourcePath,
                        backing,
                        replaceIfExists,
                        /*acceptExistingWinner=*/false))
                {
                    if (IoStatusBlock != nullptr)
                    {
                        IoStatusBlock->Status = kNtStatusSuccess;
                        IoStatusBlock->Information = 0;
                    }
                    ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, ERROR_SUCCESS, lastError);
                    SetLastError(lastError);
                    return kNtStatusSuccess;
                }
                DWORD copyErr = GetLastError();
                ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, copyErr, copyErr);
                SetLastError(copyErr);
                switch (copyErr)
                {
                case ERROR_ALREADY_EXISTS:
                case ERROR_FILE_EXISTS:
                    return kNtStatusCollision;
                case ERROR_SHARING_VIOLATION:
                    return static_cast<NTSTATUS>(0xC0000043L); // STATUS_SHARING_VIOLATION
                case ERROR_LOCK_VIOLATION:
                    return static_cast<NTSTATUS>(0xC0000054L); // STATUS_FILE_LOCK_CONFLICT
                case ERROR_FILE_NOT_FOUND:
                    return static_cast<NTSTATUS>(0xC0000034L); // STATUS_OBJECT_NAME_NOT_FOUND
                case ERROR_PATH_NOT_FOUND:
                    return static_cast<NTSTATUS>(0xC000003AL); // STATUS_OBJECT_PATH_NOT_FOUND
                case ERROR_DISK_FULL:
                case ERROR_HANDLE_DISK_FULL:
                    return static_cast<NTSTATUS>(0xC000007FL); // STATUS_DISK_FULL
                case ERROR_NOT_ENOUGH_MEMORY:
                case ERROR_OUTOFMEMORY:
                case ERROR_NO_SYSTEM_RESOURCES:
                    return static_cast<NTSTATUS>(0xC000009AL); // STATUS_INSUFFICIENT_RESOURCES
                default:
                    return DETOURS_STATUS_ACCESS_DENIED;
                }
            }

            const bool replaceIfExists = IsExtendedFileInformation
                ? ((((const FILE_LINK_INFORMATION_EX*)FileInformation)->Flags & 0x00000001u) != 0)
                : (((const FILE_LINK_INFORMATION*)FileInformation)->ReplaceIfExists != FALSE);
            if (!replaceIfExists &&
                !OverlayPathExists(backing) &&
                OverlayVisibleLowerExists(targetPolicyResult))
            {
                ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, ERROR_ALREADY_EXISTS, lastError);
                SetLastError(ERROR_ALREADY_EXISTS);
                return static_cast<NTSTATUS>(0xC0000035L); // STATUS_OBJECT_NAME_COLLISION
            }

            std::wstring nt = (backing.rfind(L"\\\\?\\", 0) == 0)
                ? (L"\\??\\" + backing.substr(4))
                : backing;
            const ULONG nameBytes = (ULONG)(nt.size() * sizeof(wchar_t));
            const size_t hdr = FIELD_OFFSET(FILE_LINK_INFORMATION, FileName);
            redirectedLinkBuf.assign(hdr + nameBytes + sizeof(wchar_t), 0);
            memcpy(redirectedLinkBuf.data(), FileInformation, hdr);
            auto* ni = (PFILE_LINK_INFORMATION)redirectedLinkBuf.data();
            ni->RootDirectory = NULL;
            ni->FileNameLength = nameBytes;
            memcpy(ni->FileName, nt.c_str(), nameBytes);
            effInfo = redirectedLinkBuf.data();
            effLen = (ULONG)redirectedLinkBuf.size();
        }
    }

    NTSTATUS result = Real_ZwSetInformationFile(
        FileHandle,
        IoStatusBlock,
        effInfo,
        effLen,
        FileInformationClass);
    lastError = GetLastError();

    ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, RtlNtStatusToDosError(result), lastError);

    SetLastError(lastError);

    return result;
}

NTSTATUS HandleFileDispositionInformation(
    _In_  HANDLE                 FileHandle,
    _Out_ PIO_STATUS_BLOCK       IoStatusBlock,
    _In_  PVOID                  FileInformation,
    _In_  ULONG                  Length,
    _In_  FILE_INFORMATION_CLASS FileInformationClass)
{
    FILE_INFORMATION_CLASS_EXTRA fiClass = (FILE_INFORMATION_CLASS_EXTRA)FileInformationClass;

    bool isDeleteOperation = false;

    if (fiClass == FILE_INFORMATION_CLASS_EXTRA::FileDispositionInformation)
    {
        PFILE_DISPOSITION_INFO pDispositionInfo = (PFILE_DISPOSITION_INFO)FileInformation;
        isDeleteOperation = pDispositionInfo->DeleteFile;
    }
    else
    {
        assert(fiClass == FILE_INFORMATION_CLASS_EXTRA::FileDispositionInformationEx);

        PFILE_DISPOSITION_INFO_EX pDispositionInfo = (PFILE_DISPOSITION_INFO_EX)FileInformation;
        isDeleteOperation = (pDispositionInfo->Flags & FILE_DISPOSITION_FLAG_DELETE) != 0;
    }

    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || !isDeleteOperation)
    {
        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD lastError = GetLastError();
    wstring sourcePath;

    DWORD getFinalPathByHandle = DetourGetFinalPathByHandle(FileHandle, sourcePath);
    if ((getFinalPathByHandle != ERROR_SUCCESS) || IsSpecialDeviceName(sourcePath.c_str()) || IsNullOrEmptyW(sourcePath.c_str()))
    {
        if (getFinalPathByHandle != ERROR_SUCCESS)
        {
            Dbg(L"HandleFileDispositionInformation: DetourGetFinalPathByHandle: %d", getFinalPathByHandle);
        }

        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    FileOperationContext sourceOpContext = FileOperationContext(
        L"ZwSetDispositionInformationFile",
        DELETE,
        0,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        sourcePath.c_str());

    PolicyResult sourcePolicyResult;

    if (!sourcePolicyResult.Initialize(sourcePath.c_str()))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();
    sourceOpContext.OpenedFileOrDirectoryAttributes = GetAttributesForFileOrDirectory(false);

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, sourceAccessCheck.DenialError());
        sourceAccessCheck.SetLastErrorToDenialError();
        return sourceAccessCheck.DenialNtStatus();
    }

    // Model W (write-overlay): deny deleting a real, visible in-cone input that only
    // inherits the writable overlay cone's OverrideAllowWriteForExistingFiles bit, so
    // this NT disposition path matches the path-based DeleteFileW (ResolveOverlayDelete)
    // and never mutates the real execroot. Overlay-created files (RedirectToBacking/
    // PassThrough) delete their backing copy through the already-redirected handle.
    if (ShouldWriteOverlay())
    {
        std::wstring srcBacking;
        if (ResolveOverlayDelete(sourcePolicyResult, srcBacking) == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return DETOURS_STATUS_ACCESS_DENIED;
        }
    }

    SetLastError(lastError);

    NTSTATUS result = Real_ZwSetInformationFile(
        FileHandle,
        IoStatusBlock,
        FileInformation,
        Length,
        FileInformationClass);
    lastError = GetLastError();

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, RtlNtStatusToDosError(result), lastError);

    SetLastError(lastError);

    return result;
}

NTSTATUS HandleFileModeInformation(
    _In_  HANDLE                 FileHandle,
    _Out_ PIO_STATUS_BLOCK       IoStatusBlock,
    _In_  PVOID                  FileInformation,
    _In_  ULONG                  Length,
    _In_  FILE_INFORMATION_CLASS FileInformationClass)
{
    assert((FILE_INFORMATION_CLASS_EXTRA)FileInformationClass == FILE_INFORMATION_CLASS_EXTRA::FileModeInformation);

    PFILE_MODE_INFORMATION pModeInfo = (PFILE_MODE_INFORMATION)FileInformation;

    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || ((pModeInfo->Mode & FILE_DELETE_ON_CLOSE) == 0))
    {
        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD lastError = GetLastError();
    wstring sourcePath;

    DWORD getFinalPathByHandle = DetourGetFinalPathByHandle(FileHandle, sourcePath);
    if ((getFinalPathByHandle != ERROR_SUCCESS) || IsSpecialDeviceName(sourcePath.c_str()) || IsNullOrEmptyW(sourcePath.c_str()))
    {
        if (getFinalPathByHandle != ERROR_SUCCESS)
        {
            Dbg(L"HandleFileModeInformation: DetourGetFinalPathByHandle: %d", getFinalPathByHandle);
        }

        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    FileOperationContext sourceOpContext = FileOperationContext(
        L"ZwSetModeInformationFile",
        DELETE,
        0,
        OPEN_EXISTING,
        FILE_FLAG_DELETE_ON_CLOSE,
        sourcePath.c_str());

    PolicyResult sourcePolicyResult;

    if (!sourcePolicyResult.Initialize(sourcePath.c_str()))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();
    IsHandleOrPathToDirectory(FileHandle, sourcePath.c_str(), /*treatReparsePointAsFile*/ true, /*ref*/ sourceOpContext.OpenedFileOrDirectoryAttributes);

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, sourceAccessCheck.DenialError());
        sourceAccessCheck.SetLastErrorToDenialError();
        return sourceAccessCheck.DenialNtStatus();
    }

    SetLastError(lastError);

    NTSTATUS result = Real_ZwSetInformationFile(
        FileHandle,
        IoStatusBlock,
        FileInformation,
        Length,
        FileInformationClass);
    lastError = GetLastError();

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, RtlNtStatusToDosError(result), lastError);

    SetLastError(lastError);

    return result;
}

NTSTATUS HandleFileNameInformation(
    _In_  HANDLE                 FileHandle,
    _Out_ PIO_STATUS_BLOCK       IoStatusBlock,
    _In_  PVOID                  FileInformation,
    _In_  ULONG                  Length,
    _In_  FILE_INFORMATION_CLASS FileInformationClass)
{
    assert((FILE_INFORMATION_CLASS_EXTRA)FileInformationClass == FILE_INFORMATION_CLASS_EXTRA::FileNameInformation);

    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD lastError = GetLastError();
    wstring sourcePath;

    DWORD getFinalPathByHandle = DetourGetFinalPathByHandle(FileHandle, sourcePath);
    if ((getFinalPathByHandle != ERROR_SUCCESS) || IsSpecialDeviceName(sourcePath.c_str()) || IsNullOrEmptyW(sourcePath.c_str()))
    {
        if (getFinalPathByHandle != ERROR_SUCCESS)
        {
            Dbg(L"HandleFileNameInformation: DetourGetFinalPathByHandle: %d", getFinalPathByHandle);
        }

        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    PFILE_NAME_INFORMATION pNameInfo = (PFILE_NAME_INFORMATION)FileInformation;

    wstring targetPath;

    if (!TryGetFileNameFromFileInformation(
        pNameInfo->FileName,
        pNameInfo->FileNameLength,
        nullptr,
        true,
        targetPath)
        || targetPath.empty())
    {
        SetLastError(lastError);

        return Real_ZwSetInformationFile(
            FileHandle,
            IoStatusBlock,
            FileInformation,
            Length,
            FileInformationClass);
    }

    DWORD fileOrDirectoryAttribute;
    bool renameDirectory = IsHandleOrPathToDirectory(FileHandle, sourcePath.c_str(), /*treatReparsePointAsFile*/ true, /*ref*/ fileOrDirectoryAttribute);
    DWORD flagsAndAttributes = GetAttributesForFileOrDirectory(renameDirectory);

    FileOperationContext sourceOpContext = FileOperationContext(
        L"ZwSetFileNameInformationFile_Source",
        DELETE,
        0,
        OPEN_EXISTING,
        flagsAndAttributes,
        sourcePath.c_str());
    sourceOpContext.OpenedFileOrDirectoryAttributes = fileOrDirectoryAttribute;

    PolicyResult sourcePolicyResult;

    if (!sourcePolicyResult.Initialize(sourcePath.c_str()))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    FileOperationContext destinationOpContext = FileOperationContext(
        L"ZwSetFileNameInformationFile_Dest",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        flagsAndAttributes,
        targetPath.c_str());
    destinationOpContext.Correlate(sourceOpContext);
    destinationOpContext.OpenedFileOrDirectoryAttributes = fileOrDirectoryAttribute;

    PolicyResult destPolicyResult;

    if (!destPolicyResult.Initialize(targetPath.c_str()))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    // Writes are destructive. Before doing a move we ensure that write access is definitely allowed to the source (delete) and destination (write).
    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, sourceAccessCheck.DenialError());
        sourceAccessCheck.SetLastErrorToDenialError();
        return sourceAccessCheck.DenialNtStatus();
    }

    AccessCheckResult destAccessCheck = destPolicyResult.CheckWriteAccess();

    if (destAccessCheck.ShouldDenyAccess())
    {
        ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, destAccessCheck.DenialError());
        destAccessCheck.SetLastErrorToDenialError();
        return destAccessCheck.DenialNtStatus();
    }

    if (renameDirectory)
    {
        if (!ValidateMoveDirectory(
            L"ZwSetFileNameInformationFile_Source",
            L"ZwSetFileNameInformationFile_Dest",
            sourcePath.c_str(),
            targetPath.c_str()))
        {
            return DETOURS_STATUS_ACCESS_DENIED;
        }
    }

    SetLastError(lastError);

    NTSTATUS result = Real_ZwSetInformationFile(
        FileHandle,
        IoStatusBlock,
        FileInformation,
        Length,
        FileInformationClass);
    lastError = GetLastError();

    DWORD ntError = RtlNtStatusToDosError(result);

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ntError, lastError);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, ntError, lastError);

    SetLastError(lastError);

    return result;
}

IMPLEMENTED(Detoured_ZwSetInformationFile)
NTSTATUS NTAPI Detoured_ZwSetInformationFile(
    _In_  HANDLE                 FileHandle,
    _Out_ PIO_STATUS_BLOCK       IoStatusBlock,
    _In_  PVOID                  FileInformation,
    _In_  ULONG                  Length,
    _In_  FILE_INFORMATION_CLASS FileInformationClass)
{
    // if this is not an enabled case that we are covering, just call the Real_Function.
    FILE_INFORMATION_CLASS_EXTRA fileInformationClassExtra = (FILE_INFORMATION_CLASS_EXTRA)FileInformationClass;

    switch (fileInformationClassExtra)
    {
    case FILE_INFORMATION_CLASS_EXTRA::FileRenameInformation:
    case FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationEx:
    case FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationBypassAccessCheck:
    case FILE_INFORMATION_CLASS_EXTRA::FileRenameInformationExBypassAccessCheck:
        return HandleFileRenameInformation(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    case FILE_INFORMATION_CLASS_EXTRA::FileLinkInformation:
    case FILE_INFORMATION_CLASS_EXTRA::FileLinkInformationEx:
        return HandleFileLinkInformation(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass, fileInformationClassExtra == FILE_INFORMATION_CLASS_EXTRA::FileLinkInformationEx);
    case FILE_INFORMATION_CLASS_EXTRA::FileDispositionInformation:
    case FILE_INFORMATION_CLASS_EXTRA::FileDispositionInformationEx:
        return HandleFileDispositionInformation(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    case FILE_INFORMATION_CLASS_EXTRA::FileModeInformation:
        return HandleFileModeInformation(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    case FILE_INFORMATION_CLASS_EXTRA::FileNameInformation:
        return HandleFileNameInformation(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    default:
        break;
        // Without the warning suppression below, some compilation flag can produce a warning because the cases aboe are not
        // exhaustive with respect to the FILE_INFORMATION_CLASS_EXTRA enums.
#pragma warning(suppress: 4061)
    }

    return Real_ZwSetInformationFile(
        FileHandle,
        IoStatusBlock,
        FileInformation,
        Length,
        FileInformationClass);
}

IMPLEMENTED(Detoured_GetFileInformationByHandle)
BOOL WINAPI Detoured_GetFileInformationByHandle(
    _In_  HANDLE                       hFile,
    _Out_ LPBY_HANDLE_FILE_INFORMATION lpFileInformation)
{
    DetouredScope scope;

    BOOL result = Real_GetFileInformationByHandle(hFile, lpFileInformation);
    DWORD error = GetLastError();

    if (scope.Detoured_IsDisabled() || IsNullOrInvalidHandle(hFile) || lpFileInformation == nullptr)
    {
        return result;
    }

    SetLastError(error);
    return result;
}

static BOOL DeleteUsingSetFileInformationByHandle(
    _In_ HANDLE                    hFile,
    _In_ FILE_INFO_BY_HANDLE_CLASS FileInformationClass,
    _In_ LPVOID                    lpFileInformation,
    _In_ DWORD                     dwBufferSize,
    _In_ const wstring&            fullPath)
{
    FileOperationContext sourceOpContext = FileOperationContext(
        L"SetFileInformationByHandle_Source",
        DELETE,
        0,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        fullPath.c_str());

    PolicyResult sourcePolicyResult;

    if (!sourcePolicyResult.Initialize(fullPath.c_str()))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return FALSE;
    }

    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();
    IsHandleOrPathToDirectory(hFile, fullPath.c_str(), /*treatReparsePointAsFile*/ true, /*ref*/ sourceOpContext.OpenedFileOrDirectoryAttributes);

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        DWORD denyError = sourceAccessCheck.DenialError();
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, denyError);
        sourceAccessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    // Model W (write-overlay): a real, visible in-cone input must never be deleted -
    // that would mutate the real execroot. Mirror the path-based DeleteFileW source
    // resolution (ResolveOverlayDelete) so a source that inherits the writable overlay
    // cone's OverrideAllowWriteForExistingFiles bit is still denied. Overlay-created
    // files resolve to RedirectToBacking/PassThrough (the handle already points at the
    // backing copy the disposition deletes), so only genuine real inputs are denied.
    if (ShouldWriteOverlay())
    {
        std::wstring srcBacking;
        if (ResolveOverlayDelete(sourcePolicyResult, srcBacking) == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }

    BOOL result = Real_SetFileInformationByHandle(
        hFile,
        FileInformationClass,
        lpFileInformation,
        dwBufferSize);
    DWORD error = GetLastError();

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, GetReportedError(result, error), error);

    SetLastError(error);

    return result;
}

static BOOL RenameUsingSetFileInformationByHandle(
    _In_ HANDLE                    hFile,
    _In_ FILE_INFO_BY_HANDLE_CLASS FileInformationClass,
    _In_ LPVOID                    lpFileInformation,
    _In_ DWORD                     dwBufferSize,
    _In_ const wstring&            fullPath)
{
    DWORD openedFileOrDirectoryAttribute;
    bool renameDirectory = IsHandleOrPathToDirectory(hFile, fullPath.c_str(), /*treatReparsePointAsFile*/  true, /*ref*/ openedFileOrDirectoryAttribute);
    DWORD flagsAndAttributes = GetAttributesForFileOrDirectory(renameDirectory);

    FileOperationContext sourceOpContext = FileOperationContext(
        L"SetFileInformationByHandle_Source",
        DELETE,
        0,
        OPEN_EXISTING,
        flagsAndAttributes,
        fullPath.c_str());
    sourceOpContext.OpenedFileOrDirectoryAttributes = openedFileOrDirectoryAttribute;

    PolicyResult sourcePolicyResult;

    if (!sourcePolicyResult.Initialize(fullPath.c_str()))
    {
        sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
        return FALSE;
    }

    AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        DWORD denyError = sourceAccessCheck.DenialError();
        ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, denyError);
        sourceAccessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    wstring targetFileName;

    DWORD lastError = GetLastError();

    PFILE_RENAME_INFO pRenameInfo = (PFILE_RENAME_INFO)lpFileInformation;

    if (!TryGetFileNameFromFileInformation(
        pRenameInfo->FileName,
        pRenameInfo->FileNameLength,
        pRenameInfo->RootDirectory,
        false,
        targetFileName)
        || targetFileName.empty())
    {
        SetLastError(lastError);

        return Real_SetFileInformationByHandle(
            hFile,
            FileInformationClass,
            lpFileInformation,
            dwBufferSize);
    }

    // Contrary to the documentation, pRenameInfo->RootDirectory for renaming using SetFileInformationByHandle
    // should always be NULL.

    FileOperationContext destinationOpContext = FileOperationContext(
        L"SetFileInformationByHandle_Dest",
        GENERIC_WRITE,
        0,
        CREATE_ALWAYS,
        flagsAndAttributes,
        targetFileName.c_str());
    destinationOpContext.Correlate(sourceOpContext);
    destinationOpContext.OpenedFileOrDirectoryAttributes = openedFileOrDirectoryAttribute;

    PolicyResult destPolicyResult;

    if (!destPolicyResult.Initialize(targetFileName.c_str()))
    {
        destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
        return FALSE;
    }

    AccessCheckResult destAccessCheck = destPolicyResult.CheckWriteAccess();

    if (destAccessCheck.ShouldDenyAccess())
    {
        // We report the destination access here since we are returning early. Otherwise it is deferred until post-read.
        DWORD denyError = destAccessCheck.DenialError();
        ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
        destAccessCheck.SetLastErrorToDenialError();
        return FALSE;
    }

    // Model W (write-overlay): a real, visible in-cone input must never be renamed/
    // moved - that would mutate the real execroot. Mirror the path-based MoveFile
    // source resolution (ResolveOverlayDelete) so a source that inherits the writable
    // overlay cone's OverrideAllowWriteForExistingFiles bit is still denied. Overlay-
    // created files resolve to RedirectToBacking/PassThrough (the handle already points
    // at the backing copy), so only genuine real inputs are denied here (§6.3.1).
    if (ShouldWriteOverlay())
    {
        std::wstring srcBacking;
        if (ResolveOverlayDelete(sourcePolicyResult, srcBacking) == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }

    if (renameDirectory)
    {
        if (!ValidateMoveDirectory(
            L"SetFileInformationByHandle_Source",
            L"SetFileInformationByHandle_Dest",
            sourcePolicyResult.GetCanonicalizedPath().GetPathString(),
            destPolicyResult.GetCanonicalizedPath().GetPathString()))
        {
            return FALSE;
        }
    }

    // Model W (write-overlay): redirect the rename DESTINATION name into the backing
    // store so an in-cone rename/move never lands on the real execroot. This is the
    // SetFileInformationByHandle(FileRenameInfo) sibling of HandleFileRenameInformation
    // above; the source handle was already redirected to its backing copy at open
    // time. The Win32 API accepts a \\?\-prefixed full path with RootDirectory=NULL,
    // so (unlike the NT ZwSetInformationFile path) no \??\ conversion is needed. A real
    // read-only (-r) input was already denied by the source CheckWriteAccess above.
    LPVOID effInfo = lpFileInformation;
    DWORD effLen = dwBufferSize;
    std::vector<BYTE> redirectedRenameBuf;
    if (ShouldWriteOverlay())
    {
        std::wstring backing = ResolveOverlayRenameDest(destPolicyResult);
        if (!backing.empty())
        {
            const bool isExRename = (FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileRenameInfoEx);
            const bool replaceIfExists = isExRename
                ? ((pRenameInfo->Flags & 0x00000001u) != 0)
                : (pRenameInfo->ReplaceIfExists != FALSE);
            bool lowerDestIsDir = false;
            if (!OverlayPathExists(backing) &&
                OverlayVisibleLowerExists(destPolicyResult, &lowerDestIsDir))
            {
                const DWORD collErr = !replaceIfExists
                    ? ERROR_ALREADY_EXISTS
                    : ((renameDirectory || lowerDestIsDir) ? ERROR_ACCESS_DENIED : ERROR_SUCCESS);
                if (collErr != ERROR_SUCCESS)
                {
                    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, collErr, collErr);
                    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, collErr, collErr);
                    SetLastError(collErr);
                    return FALSE;
                }
            }
            const ULONG nameBytes = (ULONG)(backing.size() * sizeof(wchar_t));
            const size_t hdr = FIELD_OFFSET(FILE_RENAME_INFO, FileName);
            redirectedRenameBuf.assign(hdr + nameBytes + sizeof(wchar_t), 0);
            memcpy(redirectedRenameBuf.data(), lpFileInformation, hdr);
            auto* ni = (PFILE_RENAME_INFO)redirectedRenameBuf.data();
            ni->RootDirectory = NULL;
            ni->FileNameLength = nameBytes;
            memcpy(ni->FileName, backing.c_str(), nameBytes);
            effInfo = redirectedRenameBuf.data();
            effLen = (DWORD)redirectedRenameBuf.size();
        }
    }

    BOOL result = Real_SetFileInformationByHandle(
        hFile,
        FileInformationClass,
        effInfo,
        effLen);
    DWORD error = GetLastError();
    DWORD reportedError = GetReportedError(result, error);

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, reportedError, error);
    ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, reportedError, error);

    SetLastError(error);

    return result;
}

IMPLEMENTED(Detoured_SetFileInformationByHandle)
BOOL WINAPI Detoured_SetFileInformationByHandle(
    _In_ HANDLE                    hFile,
    _In_ FILE_INFO_BY_HANDLE_CLASS FileInformationClass,
    _In_ LPVOID                    lpFileInformation,
    _In_ DWORD                     dwBufferSize)
{
    bool isDisposition =
        FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileDispositionInfo
        || FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileDispositionInfoEx;

    bool isRename =
        FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileRenameInfo
        || FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileRenameInfoEx;

    if (!isDisposition && !isRename)
    {

        // We ignore the use of SetFileInformationByHandle when it is not file renaming or file deletion.
        // However, since SetInformationByHandle may call other APIs, and those APIs may be detoured,
        // we don't check for DetouredScope yet.
        return Real_SetFileInformationByHandle(
            hFile,
            FileInformationClass,
            lpFileInformation,
            dwBufferSize);
    }

    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        return Real_SetFileInformationByHandle(
            hFile,
            FileInformationClass,
            lpFileInformation,
            dwBufferSize);
    }

    if (isDisposition)
    {
        bool isDeletion = false;
        if (FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileDispositionInfo)
        {
            PFILE_DISPOSITION_INFO pDispStruct = (PFILE_DISPOSITION_INFO)lpFileInformation;
            if (pDispStruct->DeleteFile)
            {
                isDeletion = true;
            }
        }
        else if (FileInformationClass == FILE_INFO_BY_HANDLE_CLASS::FileDispositionInfoEx)
        {
            PFILE_DISPOSITION_INFO_EX pDispStructEx = (PFILE_DISPOSITION_INFO_EX)lpFileInformation;
            if ((pDispStructEx->Flags & FILE_DISPOSITION_FLAG_DELETE) != 0)
            {
                isDeletion = true;
            }
        }

        if (!isDeletion)
        {
            // Not a deletion, don't detour.
            return Real_SetFileInformationByHandle(
                hFile,
                FileInformationClass,
                lpFileInformation,
                dwBufferSize);
        }
    }

    DWORD lastError = GetLastError();

    wstring srcPath;

    DWORD getFinalPathByHandle = DetourGetFinalPathByHandle(hFile, srcPath);
    if ((getFinalPathByHandle != ERROR_SUCCESS) || IsSpecialDeviceName(srcPath.c_str()) || IsNullOrEmptyW(srcPath.c_str()))
    {
        if (getFinalPathByHandle != ERROR_SUCCESS)
        {
            Dbg(L"Detoured_SetFileInformationByHandle: DetourGetFinalPathByHandle: %d", getFinalPathByHandle);
        }

        SetLastError(lastError);

        return Real_SetFileInformationByHandle(
            hFile,
            FileInformationClass,
            lpFileInformation,
            dwBufferSize);
    }

    return isDisposition
        ? DeleteUsingSetFileInformationByHandle(
            hFile,
            FileInformationClass,
            lpFileInformation,
            dwBufferSize,
            srcPath)
        : RenameUsingSetFileInformationByHandle(
            hFile,
            FileInformationClass,
            lpFileInformation,
            dwBufferSize,
            srcPath);
}

