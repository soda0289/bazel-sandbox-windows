// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "stdafx.h"

#include "DetouredFunctions.h"
#include "DetouredScope.h"
#include "HandleOverlay.h"
#include "MetadataOverrides.h"
#include "SendReport.h"
#include "StringOperations.h"
#include "UnicodeConverter.h"

// BazelSandbox: -n network hardening at the syscall layer (deny \Device\Afd).
#include "network_detours.h"

// BazelSandbox: project-owned write-overlay redirect + input-filter helpers.
#include "overlay_engine.h"

#include <Pathcch.h>
#include <algorithm>

using std::vector;
using std::wstring;

#if _MSC_VER >= 1200
#pragma warning(disable:26812) // Disable: The enum type ‘X’ is unscoped warnings originating from the WinSDK
#endif

// ----------------------------------------------------------------------------
// FUNCTION DEFINITIONS
// ----------------------------------------------------------------------------

#define IMPLEMENTED(x) // bookeeping to remember which functions have been fully implemented and which still need to be done
#define RETRY_DETOURING_PROCESS_COUNT 5 // How many times to retry detouring a process.
#define RETRY_DETOURING_PROCESS_SLEEP_MS 1000 // How long to sleep between retries.
#define DETOURS_STATUS_ACCESS_DENIED (NTSTATUS)0xC0000022L;
#define INITIAL_REPARSE_DATA_BUILDXL_DETOURS_BUFFER_SIZE_FOR_FILE_NAMES 1024
#define SYMLINK_FLAG_RELATIVE 0x00000001

#define _MAX_EXTENDED_PATH_LENGTH 32768 // see https://docs.microsoft.com/en-us/cpp/c-runtime-library/path-field-limits?view=vs-2019
#define _MAX_EXTENDED_DIR_LENGTH (_MAX_EXTENDED_PATH_LENGTH - _MAX_DRIVE - _MAX_FNAME - _MAX_EXT - 4)

#define NTQUERYDIRECTORYFILE_MIN_BUFFER_SIZE 4096

/// <summary>
/// Checks if a file is a reparse point by calling <code>GetFileAttributesW</code>.
/// </summary>
static bool IsReparsePoint(_In_ LPCWSTR lpFileName, _In_ HANDLE hFile)
{
    DWORD lastError = GetLastError();
    if (hFile != INVALID_HANDLE_VALUE)
    {
        BY_HANDLE_FILE_INFORMATION fileInfo;
        BOOL result = GetFileInformationByHandle(hFile, &fileInfo);
        if (result)
        {
            SetLastError(lastError);
            return (fileInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        }
    }

    DWORD attributes;
    bool result = lpFileName != nullptr
        && ((attributes = GetFileAttributesW(lpFileName)) != INVALID_FILE_ATTRIBUTES)
        && ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0);

    SetLastError(lastError);

    return result;
}

/// <summary>
/// Gets the final full path by handle.
/// </summary>
/// <remarks>
/// This function encapsulates calls to <code>GetFinalPathNameByHandleW</code> and allocates memory as needed.
/// </remarks>
static DWORD DetourGetFinalPathByHandle(_In_ HANDLE hFile, _Inout_ wstring& fullPath)
{
    // First, try with a fixed-sized buffer which should be good enough for all practical cases.
    wchar_t wszBuffer[MAX_PATH];
    DWORD nBufferLength = std::extent<decltype(wszBuffer)>::value;

    DWORD result = GetFinalPathNameByHandleW(hFile, wszBuffer, nBufferLength, FILE_NAME_NORMALIZED);
    if (result == 0)
    {
        DWORD ret = GetLastError();
        return ret;
    }

    if (result < nBufferLength)
    {
        // The buffer was big enough. The return value indicates the length of the full path, NOT INCLUDING the terminating null character.
        // https://msdn.microsoft.com/en-us/library/windows/desktop/aa364962(v=vs.85).aspx
        fullPath.assign(wszBuffer, static_cast<size_t>(result));
    }
    else
    {
        // Second, if that buffer wasn't big enough, we try again with a dynamically allocated buffer with sufficient size.
        // Note that in this case, the return value indicates the required buffer length, INCLUDING the terminating null character.
        // https://msdn.microsoft.com/en-us/library/windows/desktop/aa364962(v=vs.85).aspx
        unique_ptr<wchar_t[]> buffer(new wchar_t[result]);
        assert(buffer.get());

        DWORD next_result = GetFinalPathNameByHandleW(hFile, buffer.get(), result, FILE_NAME_NORMALIZED);
        if (next_result == 0)
        {
            DWORD ret = GetLastError();
            return ret;
        }

        if (next_result < result)
        {
            fullPath.assign(buffer.get(), next_result);
        }
        else
        {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    return ERROR_SUCCESS;
}

/// <summary>
/// Gets the file attributes for a given path. Returns false if no valid attributes were found or if a NULL path is provided.
/// </summary>
static bool GetFileAttributesByPath(_In_ LPCWSTR lpFileName, _Out_ DWORD& attributes)
{
    DWORD lastError = GetLastError();
    if (lpFileName == NULL)
    {
        attributes = INVALID_FILE_ATTRIBUTES;
    }
    else
    {
        attributes = GetFileAttributesW(lpFileName);
    }

    SetLastError(lastError);

    return INVALID_FILE_ATTRIBUTES != attributes;
}

/// <summary>
/// Gets the file attributes for a given handle. Returns false if the GetFileInformationCall fails.
/// </summary>
static bool GetFileAttributesByHandle(_In_ HANDLE hFile, _Out_ DWORD& attributes)
{
    DWORD lastError = GetLastError();
    BY_HANDLE_FILE_INFORMATION fileInfo;
    BOOL res = GetFileInformationByHandle(hFile, &fileInfo);
    SetLastError(lastError);

    attributes = res ? fileInfo.dwFileAttributes : INVALID_FILE_ATTRIBUTES;

    return res;
}

/// <summary>
/// Checks if a path is a directory given a set of attributes. Note that fileOrDirectoryAttribute is not affected by treatReparsePointAsFile.
/// </summary>
static bool IsDirectoryFromAttributes(_In_ DWORD attributes, _In_ bool treatReparsePointAsFile)
{
    bool isDirectory = attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return isDirectory && (!treatReparsePointAsFile || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0);
}

/// <summary>
/// Returns file attributes for a file or directory based on the isDirectory condition.
/// </summary>
static DWORD GetAttributesForFileOrDirectory(bool isDirectory)
{
    return FILE_ATTRIBUTE_NORMAL | (isDirectory ? FILE_ATTRIBUTE_DIRECTORY : 0UL);
}

/// <summary>
/// Checks if a path or handle is a directory given a set of attributes. Note that fileOrDirectoryAttribute is not affected by treatReparsePointAsFile.
/// </summary>
static bool IsHandleOrPathToDirectory(
    _In_     HANDLE                hFile,
    _In_     LPCWSTR               lpFileName,
    _In_     bool                  treatReparsePointAsFile,
    _Out_    DWORD&                fileOrDirectoryAttribute)
{
    fileOrDirectoryAttribute = INVALID_FILE_ATTRIBUTES;
    bool attributesFromHandleResult = false;

    if (INVALID_HANDLE_VALUE != hFile)
    {
        attributesFromHandleResult = GetFileAttributesByHandle(hFile, /*ref*/ fileOrDirectoryAttribute);
    }

    if (!attributesFromHandleResult)
    {
        GetFileAttributesByPath(lpFileName, /*ref*/ fileOrDirectoryAttribute);
    }

    return IsDirectoryFromAttributes(fileOrDirectoryAttribute, treatReparsePointAsFile);
}

/// <summary>
/// Validates move directory by validating proper deletion for all source files and proper creation for all target files.
/// </summary>
static bool ValidateMoveDirectory(
    _In_      LPCWSTR                  sourceContext,
    _In_      LPCWSTR                  destinationContext,
    _In_      LPCWSTR                  lpExistingFileName,
    _In_opt_  LPCWSTR                  lpNewFileName,
    _Out_     vector<ReportData>&      filesAndDirectoriesToReport)
{
    DWORD error = GetLastError();

    vector<std::pair<wstring, DWORD>> filesAndDirectories;

    DWORD directoryAttributes = GetFileAttributesW(lpExistingFileName);
    bool isDirectory = (directoryAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && (directoryAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;

    if (!isDirectory)
    {
        SetLastError(error);
        return true;
    }

    if (!EnumerateDirectory(lpExistingFileName, L"*", true, true, filesAndDirectories))
    {
        SetLastError(error);
        return false;
    }

    wstring sourceDirectory(lpExistingFileName);

    if (sourceDirectory.back() != L'\\')
    {
        sourceDirectory.push_back(L'\\');
    }

    wstring targetDirectory;

    if (lpNewFileName != NULL)
    {
        targetDirectory.assign(lpNewFileName);

        if (targetDirectory.back() != L'\\')
        {
            targetDirectory.push_back(L'\\');
        }
    }

    PolicyResult policyResult;
    policyResult.Initialize(lpExistingFileName);

    for (auto entry : filesAndDirectories)
    {
        const std::pair<wstring, DWORD>& elem = entry;
        wstring file = elem.first;
        const DWORD& fileAttributes = elem.second;

        // Validate deletion of source.
        wstring normalizedSourceFile = NormalizePath(file);
        FileOperationContext sourceOpContext = FileOperationContext(
            sourceContext,
            DELETE,
            0,
            OPEN_EXISTING,
            // We are interested in knowing whether the source path is a directory, so make sure
            // we reflect that in the report
            FILE_ATTRIBUTE_NORMAL | (fileAttributes & FILE_ATTRIBUTE_DIRECTORY),
            normalizedSourceFile.c_str());

        PolicyResult sourcePolicyResult;
        if (!sourcePolicyResult.Initialize(normalizedSourceFile.c_str()))
        {
            sourcePolicyResult.ReportIndeterminatePolicyAndSetLastError(sourceOpContext);
            return false;
        }

        AccessCheckResult sourceAccessCheck = sourcePolicyResult.CheckWriteAccess();

        if (sourceAccessCheck.ShouldDenyAccess())
        {
            DWORD denyError = sourceAccessCheck.DenialError();
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, denyError);
            sourceAccessCheck.SetLastErrorToDenialError();
            return false;
        }


        filesAndDirectoriesToReport.push_back(ReportData(sourceAccessCheck, sourceOpContext, sourcePolicyResult));

        // Validate creation of target.

        if (lpNewFileName != NULL)
        {
            file.replace(0, sourceDirectory.length(), targetDirectory);

            wstring normalizedTargetFile = NormalizePath(file);

            FileOperationContext destinationOpContext = FileOperationContext(
                destinationContext,
                GENERIC_WRITE,
                0,
                CREATE_ALWAYS,
                // We are interested in knowing whether the source path is a directory, so make sure
                // we reflect that in the report
                FILE_ATTRIBUTE_NORMAL | (fileAttributes & FILE_ATTRIBUTE_DIRECTORY),
                normalizedTargetFile.c_str());
            destinationOpContext.Correlate(sourceOpContext);

            PolicyResult destPolicyResult;

            if (!destPolicyResult.Initialize(normalizedTargetFile.c_str()))
            {
                destPolicyResult.ReportIndeterminatePolicyAndSetLastError(destinationOpContext);
                return false;
            }

            AccessCheckResult destAccessCheck = (fileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                ? destPolicyResult.CheckCreateDirectoryAccess()
                : destPolicyResult.CheckWriteAccess();

            if (destAccessCheck.ShouldDenyAccess())
            {
                // We report the destination access here since we are returning early. Otherwise it is deferred until post-read.
                DWORD denyError = destAccessCheck.DenialError();
                ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
                destAccessCheck.SetLastErrorToDenialError();
                return false;
            }

            filesAndDirectoriesToReport.push_back(ReportData(destAccessCheck, destinationOpContext, destPolicyResult));
        }
    }

    SetLastError(error);

    return true;
}

typedef enum _FILE_INFORMATION_CLASS_EXTRA {
    FileFullDirectoryInformation = 2,
    FileBothDirectoryInformation,
    FileBasicInformation,
    FileStandardInformation,
    FileInternalInformation,
    FileEaInformation,
    FileAccessInformation,
    FileNameInformation,
    FileRenameInformation,
    FileLinkInformation,
    FileNamesInformation,
    FileDispositionInformation,
    FilePositionInformation,
    FileFullEaInformation,
    FileModeInformation,
    FileAlignmentInformation,
    FileAllInformation,
    FileAllocationInformation,
    FileEndOfFileInformation,
    FileAlternateNameInformation,
    FileStreamInformation,
    FilePipeInformation,
    FilePipeLocalInformation,
    FilePipeRemoteInformation,
    FileMailslotQueryInformation,
    FileMailslotSetInformation,
    FileCompressionInformation,
    FileObjectIdInformation,
    FileCompletionInformation,
    FileMoveClusterInformation,
    FileQuotaInformation,
    FileReparsePointInformation,
    FileNetworkOpenInformation,
    FileAttributeTagInformation,
    FileTrackingInformation,
    FileIdBothDirectoryInformation,
    FileIdFullDirectoryInformation,
    FileValidDataLengthInformation,
    FileShortNameInformation,
    FileIoCompletionNotificationInformation,
    FileIoStatusBlockRangeInformation,
    FileIoPriorityHintInformation,
    FileSfioReserveInformation,
    FileSfioVolumeInformation,
    FileHardLinkInformation,
    FileProcessIdsUsingFileInformation,
    FileNormalizedNameInformation,
    FileNetworkPhysicalNameInformation,
    FileIdGlobalTxDirectoryInformation,
    FileIsRemoteDeviceInformation,
    FileUnusedInformation,
    FileNumaNodeInformation,
    FileStandardLinkInformation,
    FileRemoteProtocolInformation,
    FileRenameInformationBypassAccessCheck,
    FileLinkInformationBypassAccessCheck,
    FileVolumeNameInformation,
    FileIdInformation,
    FileIdExtdDirectoryInformation,
    FileReplaceCompletionInformation,
    FileHardLinkFullIdInformation,
    FileIdExtdBothDirectoryInformation,
    FileDispositionInformationEx,
    FileRenameInformationEx,
    FileRenameInformationExBypassAccessCheck,
    FileDesiredStorageClassInformation,
    FileStatInformation,
    FileMemoryPartitionInformation,
    FileStatLxInformation,
    FileCaseSensitiveInformation,
    FileLinkInformationEx,
    FileLinkInformationExBypassAccessCheck,
    FileStorageReserveIdInformation,
    FileCaseSensitiveInformationForceAccessCheck,
    FileMaximumInformation
} FILE_INFORMATION_CLASS_EXTRA, *PFILE_INFORMATION_CLASS_EXTRA;

typedef struct _FILE_LINK_INFORMATION {
    BOOLEAN ReplaceIfExists;
    HANDLE  RootDirectory;
    ULONG   FileNameLength;
    WCHAR   FileName[1];
} FILE_LINK_INFORMATION, *PFILE_LINK_INFORMATION;

// This struct is very similar to _FILE_LINK_INFORMATION. If ULONG is 4 bytes long,
// these two structs even have the same layout:
//   a) BOOLEAN is 1 byte long, but in this struct a compiler, by default, will pad it to 4 bytes
//   b) union is as long as it's biggest member (i.e., ULONG in this case)
// However, there is no guarantee that ULONG is 4 bytes long (in some scenarios, it can be 8 bytes long).
// This structure has been introduced, so we wouldn't depend on the ULONG's length when casting/dereferencing   PVOID.
typedef struct _FILE_LINK_INFORMATION_EX {
    union {
        BOOLEAN ReplaceIfExists;
        ULONG Flags;
    };
    HANDLE  RootDirectory;
    ULONG   FileNameLength;
    WCHAR   FileName[1];
} FILE_LINK_INFORMATION_EX, *PFILE_LINK_INFORMATION_EX;

typedef struct _FILE_NAME_INFORMATION {
    ULONG FileNameLength;
    WCHAR FileName[1];
} FILE_NAME_INFORMATION, *PFILE_NAME_INFORMATION;

typedef struct _FILE_MODE_INFORMATION {
    ULONG Mode;
} FILE_MODE_INFORMATION, *PFILE_MODE_INFORMATION;

static bool TryGetFileNameFromFileInformation(
    _In_  PWCHAR   fileName,
    _In_  ULONG    fileNameLength,
    _In_  HANDLE   rootDirectory,
    _In_  bool     isNtApi,
    _Out_ wstring& result)
{
    size_t length = (size_t)(fileNameLength / sizeof(WCHAR));

    // The rename target is specified in FILE_RENAME_INFORMATION structure, in FileName field. The structure also has the filename length info 
    // in FileNameLength field. However, in some tools, like clang, LLVM, Hermes, the length info does not correspond to the real length of the filename.
    // Thus, on extracting the filename we get incorrect (mostly truncated) filename.
    // 
    // The API implementation of SetFileNameInformationByHandle drops the length info in determining the filename target.
    // SetFileNameInformationByHandle relies on RtlInitUnicodeStringEx to extract the filename target.
    // The latter in turn calls wcslen, which scans the pointer until NULL terminating character
    // 
    // NTFS API (Zw*) would not handle incorrect filename length, the string will be whatever the length says it is.

    if (!isNtApi)
    {
        size_t actualLength = wcslen(fileName);

        // RtlInitUnicodeStringEx limits to 32765 characters.

        if (actualLength > (UNICODE_STRING_MAX_CHARS - 1))
        {
            actualLength = length;
        }

        if (actualLength != length)
        {
            // Prefer calculated length when there is a mismatch.
            length = actualLength;
        }
    }

    result.assign(fileName, length);

    DWORD lastError = GetLastError();

    // See https://msdn.microsoft.com/en-us/library/windows/hardware/ff540344(v=vs.85).aspx
    // See https://msdn.microsoft.com/en-us/library/windows/hardware/ff540324(v=vs.85).aspx
    // RootDirectory:
    //      If the file is not being moved to a different directory, or if the FileName member contains the full pathname, this member is NULL.
    //      Otherwise, it is a handle for the root directory under which the file will reside after it is renamed.
    // FileName:
    //      The first character of a wide - character string containing the new name for the file. This is followed in memory by the remainder of the string.
    //      If the RootDirectory member is NULL, and the file is being moved/linked to a different directory, this member specifies the full pathname
    //      to be assigned to the file. Otherwise, it specifies only the file name or a relative pathname.
    if (rootDirectory != nullptr)
    {
        wstring dirPath;

        if (DetourGetFinalPathByHandle(rootDirectory, dirPath) != ERROR_SUCCESS)
        {
            Dbg(L"TryGetFileNameFromFileInformation: DetourGetFinalPathByHandle: %d", GetLastError());
            SetLastError(lastError);
            return false;
        }

        wstring virtualDirPath;
        if (ReverseOverlayFinalPath(dirPath, virtualDirPath))
        {
            dirPath = std::move(virtualDirPath);
        }

        CanonicalizedPath dirPathCan = CanonicalizedPath::Canonicalize(dirPath.c_str());
        CanonicalizedPath dirPathExtended = dirPathCan.Extend(result.c_str());

        result.assign(dirPathExtended.GetPathString());
    }

    SetLastError(lastError);
    return true;
}

// The Model W overlay resolvers (ResolveOverlay*, OverlayDeleteAction) are declared
// in overlay_engine.h (project-owned; defined in src/overlay_engine.cpp).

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
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return DETOURS_STATUS_ACCESS_DENIED;
        }
    }

    vector<ReportData> filesAndDirectoriesToReport;
    if (renameDirectory)
    {
        if (!ValidateMoveDirectory(
            L"ZwSetRenameInformationFile_Source",
            L"ZwSetRenameInformationFile_Dest",
            sourcePath.c_str(),
            targetPath.c_str(),
            filesAndDirectoriesToReport))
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

    if (renameDirectory)
    {
        for (auto& entry : filesAndDirectoriesToReport)
        {
            ReportIfNeeded(entry.GetAccessCheckResult(), entry.GetFileOperationContext(), entry.GetPolicyResult(), ntError, lastError);
        }
    }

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
                ReportIfNeeded(srcCheck, srcOpCtx, linkSourcePolicy, denyErr);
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
                if (!replaceIfExists && OverlayPathExists(backing))
                {
                    ReportIfNeeded(targetAccessCheck, targetOpContext, targetPolicyResult, ERROR_ALREADY_EXISTS, ERROR_ALREADY_EXISTS);
                    SetLastError(ERROR_ALREADY_EXISTS);
                    return kNtStatusCollision;
                }
                if (StageOverlayCopyFromReal(linkSourcePath, backing, replaceIfExists))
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
                if (copyErr == ERROR_ALREADY_EXISTS)
                {
                    return kNtStatusCollision;
                }
                return DETOURS_STATUS_ACCESS_DENIED;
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
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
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

    vector<ReportData> filesAndDirectoriesToReport;
    if (renameDirectory)
    {
        if (!ValidateMoveDirectory(
            L"ZwSetFileNameInformationFile_Source",
            L"ZwSetFileNameInformationFile_Dest",
            sourcePath.c_str(),
            targetPath.c_str(),
            filesAndDirectoriesToReport))
        {
            return FALSE;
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

    if (renameDirectory)
    {
        for (auto entry : filesAndDirectoriesToReport)
        {
            ReportIfNeeded(entry.GetAccessCheckResult(), entry.GetFileOperationContext(), entry.GetPolicyResult(), ntError, lastError);
        }
    }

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

BOOL WINAPI Detoured_CreateProcessCommonW(
    _In_opt_      HANDLE                hToken,
    _In_opt_      LPCWSTR               lpApplicationName,
    _Inout_opt_   LPWSTR                lpCommandLine,
    _In_opt_      LPSECURITY_ATTRIBUTES lpProcessAttributes,
    _In_opt_      LPSECURITY_ATTRIBUTES lpThreadAttributes,
    _In_          BOOL                  bInheritHandles,
    _In_          DWORD                 dwCreationFlags,
    _In_opt_      LPVOID                lpEnvironment,
    _In_opt_      LPCWSTR               lpCurrentDirectory,
    _In_          LPSTARTUPINFOW        lpStartupInfo,
    _Out_         LPPROCESS_INFORMATION lpProcessInformation)
{
    DetouredScope scope;

    if (scope.Detoured_IsDisabled())
    {
        return hToken == nullptr
            ? Real_CreateProcessW(
                lpApplicationName,
                lpCommandLine,
                lpProcessAttributes,
                lpThreadAttributes,
                bInheritHandles,
                dwCreationFlags,
                lpEnvironment,
                lpCurrentDirectory,
                lpStartupInfo,
                lpProcessInformation)
            : Real_CreateProcessAsUserW(
                hToken,
                lpApplicationName,
                lpCommandLine,
                lpProcessAttributes,
                lpThreadAttributes,
                bInheritHandles,
                dwCreationFlags,
                lpEnvironment,
                lpCurrentDirectory,
                lpStartupInfo,
                lpProcessInformation);
    }

    CanonicalizedPath imagePath = GetImagePath(lpApplicationName, lpCommandLine);

    FileOperationContext operationContext = FileOperationContext::CreateForRead(L"CreateProcess", !imagePath.IsNull() ? imagePath.GetPathString() : L"");
    operationContext.OpenedFileOrDirectoryAttributes = FILE_ATTRIBUTE_NORMAL; // Create process image should be a file
    FileReadContext readContext;
    AccessCheckResult readCheck(RequestedAccess::None, ResultAction::Allow, ReportLevel::Ignore);
    PolicyResult policyResult;

    // Model W (write-overlay): if the image to launch lives only in this action's
    // process-private overlay backing store - an undeclared write-then-execute, e.g.
    // rules_go's builder copying itself to builder_reset\builder.exe and re-exec'ing
    // it - the real execroot path does not exist (the write was redirected into the
    // backing store), so the OS image load fails with "cannot find the file" / "the
    // directory name is invalid". Redirect the loaded image to the backing copy,
    // mirroring the CreateFileW/NtCreateFile open redirect. Only lpApplicationName
    // (the module the OS loads) is swapped; lpCommandLine is left untouched so the
    // child still observes its normal argv (including argv0). The nested image open
    // inside Real_CreateProcess runs in this detour's active DetouredScope, so the
    // NtCreateFile-layer redirect is suppressed there - the swap has to happen at this
    // Win32 layer.
    LPCWSTR effectiveApplicationName = lpApplicationName;
    std::wstring overlayImagePath;

    if (!imagePath.IsNull())
    {
        if (!policyResult.Initialize(imagePath.GetPathString()))
        {
            policyResult.ReportIndeterminatePolicyAndSetLastError(operationContext);
            return FALSE;
        }

        // Resolve the overlay redirect BEFORE the read-access check. Under
        // --filter-inputs an undeclared execroot path is masked to NOT_FOUND, so a
        // read of the image would be DENIED here - returning before the launch, which
        // is exactly the write-then-execute failure. When the image exists in this
        // action's overlay backing store the file legitimately exists for this action
        // (it just wrote it), so the read is allowed and the OS loads the backing copy.
        overlayImagePath = ResolveOverlayOpenPath(policyResult, GENERIC_READ, OPEN_EXISTING);
        const bool imageInOverlay = !overlayImagePath.empty();
        if (imageInOverlay)
        {
            // De-prefix the \\?\ backing path before handing it to the child as its
            // image. Left prefixed, a launched JVM derives application.home=\\?\... and
            // crashes building <home>/lib/modules ("jimage file name is null"), because
            // the \\?\ form disables the path normalization the JVM relies on. Mirrors
            // the child working-directory handling below.
            overlayImagePath = PlainOverlayChildPath(overlayImagePath);
            effectiveApplicationName = overlayImagePath.c_str();
        }

        if (ExistsAsFile(imagePath.GetPathString()) || imageInOverlay)
        {
            readContext.Existence = FileExistence::Existent;
        }

        readCheck = policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext);

        if (readCheck.ShouldDenyAccess() && !imageInOverlay)
        {
            const bool maskRead = ShouldDeniedReadsAsNotFound();
            DWORD denyError = readCheck.DenialError(maskRead);
            ReportIfNeeded(readCheck, operationContext, policyResult, denyError);
            readCheck.SetLastErrorToDenialError(maskRead);
            return FALSE;
        }

    }

    // Model W (write-overlay): resolve the child's working directory through the
    // write-overlay. If it names a scratch directory this action created only in its
    // process-private overlay backing store (e.g. rules_go's GoStdlib builder creates
    // per-package output dirs under bazel-out and runs the compiler with its cwd set
    // there), the real execroot path does not exist, so CreateProcess cannot set the
    // current directory and fails with ERROR_DIRECTORY (267); redirect it to the concrete
    // backing directory. If lpCurrentDirectory is NULL, the child inherits this process's
    // current directory - when this action has cd'd into an overlay-only scratch dir that
    // is the \\?\-prefixed backing path, which a cmd.exe child rejects (degrading to
    // C:\Windows); pass the de-prefixed backing path explicitly. Returns "" (leaving
    // lpCurrentDirectory untouched) when the directory exists on the real disk, is outside
    // the overlay, or the overlay is disabled.
    LPCWSTR effectiveWorkingDirectory = lpCurrentDirectory;
    std::wstring overlayWorkingDir = ResolveOverlayWorkingDirectory(lpCurrentDirectory);
    if (!overlayWorkingDir.empty())
    {
        effectiveWorkingDirectory = overlayWorkingDir.c_str();
    }

    bool retryCreateProcess = true;
    unsigned retryCount = 0;

    while (retryCreateProcess)
    {
        retryCreateProcess = false;
        // Make sure we pass the Real_CreateProcessW such that it calls into the prior entry point
        CreateDetouredProcessStatus status = InternalCreateDetouredProcess(
            hToken,
            effectiveApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            dwCreationFlags,
            lpEnvironment,
            effectiveWorkingDirectory,
            lpStartupInfo,
            (HANDLE)0,
            g_pDetouredProcessInjector,
            lpProcessInformation,
            Real_CreateProcessW,
            Real_CreateProcessAsUserW,
            // If enabled in the manifest, hard exit on Detours error on the final retry.
            retryCount == RETRY_DETOURING_PROCESS_COUNT);

        DWORD lastError = GetLastError();

        if (status == CreateDetouredProcessStatus::Succeeded)
        {
            if (!imagePath.IsNull())
            {
                ReportIfNeeded(readCheck, operationContext, policyResult, ERROR_SUCCESS);
            }

            return TRUE;
        }
        else if (status == CreateDetouredProcessStatus::ProcessCreationFailed)
        {
            // Process creation failure is something normally visible to the caller. Preserve last error information.
            if (!imagePath.IsNull())
            {
                ReportIfNeeded(readCheck, operationContext, policyResult, GetLastError());
            }

            return FALSE;
        }
        else
        {
            // Retry process creation a few times in case of transient errors.
            if ((lastError == ERROR_INVALID_FUNCTION || lastError == WAIT_TIMEOUT // Typically due to failed brokered/remote injection.
                || lastError == ERROR_ACCESS_DENIED
                || lastError == ERROR_PARTIAL_COPY) // Copying payload sometimes failed.
                && retryCount < RETRY_DETOURING_PROCESS_COUNT)
            {
                Sleep(RETRY_DETOURING_PROCESS_SLEEP_MS + (retryCount * RETRY_DETOURING_PROCESS_SLEEP_MS));
                retryCount++;
                Dbg(L"Retrying to start process '%s' for %d time due to detouring failure, last error: 0x%08X", lpCommandLine, retryCount, lastError);
                retryCreateProcess = true;

                // Reset last error to avoid confusing the retry logic.
                SetLastError(ERROR_SUCCESS);
                continue;
            }

            Dbg(L"Failure detouring the process '%s' after %d retries, last error: 0x%08X", lpCommandLine, retryCount, lastError);

            if (!imagePath.IsNull())
            {
                ReportIfNeeded(readCheck, operationContext, policyResult, GetLastError());
            }

            // We've invented a failure other than process creation due to our detours; invent a consistent error
            // rather than leaking whatever error might be set due to our failed efforts.
            // This line of code is only reachable if the hard-exit-on-Detours-error feature is disabled.
            SetLastError(ERROR_ACCESS_DENIED);

            return FALSE;
        }
    }

    return TRUE;
}

IMPLEMENTED(Detoured_CreateProcessW)
BOOL WINAPI Detoured_CreateProcessW(
    _In_opt_    LPCWSTR               lpApplicationName,
    _Inout_opt_ LPWSTR                lpCommandLine,
    _In_opt_    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    _In_opt_    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    _In_        BOOL                  bInheritHandles,
    _In_        DWORD                 dwCreationFlags,
    _In_opt_    LPVOID                lpEnvironment,
    _In_opt_    LPCWSTR               lpCurrentDirectory,
    _In_        LPSTARTUPINFOW        lpStartupInfo,
    _Out_       LPPROCESS_INFORMATION lpProcessInformation)
{
    return Detoured_CreateProcessCommonW(
        nullptr,
        lpApplicationName,
        lpCommandLine,
        lpProcessAttributes,
        lpThreadAttributes,
        bInheritHandles,
        dwCreationFlags,
        lpEnvironment,
        lpCurrentDirectory,
        lpStartupInfo,
        lpProcessInformation);
}

IMPLEMENTED(Detoured_CreateProcessA)
BOOL WINAPI Detoured_CreateProcessA(
    _In_opt_    LPCSTR                lpApplicationName,
    _Inout_opt_ LPSTR                 lpCommandLine,
    _In_opt_    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    _In_opt_    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    _In_        BOOL                  bInheritHandles,
    _In_        DWORD                 dwCreationFlags,
    _In_opt_    LPVOID                lpEnvironment,
    _In_opt_    LPCSTR                lpCurrentDirectory,
    _In_        LPSTARTUPINFOA        lpStartupInfo,
    _Out_       LPPROCESS_INFORMATION lpProcessInformation)
{
    // CreateProcessA always converts to CreateProcessW so child processes are
    // monitored uniformly (MonitorChildProcesses is always enabled).
    UnicodeConverter applicationName(lpApplicationName);
    UnicodeConverter commandLine(lpCommandLine);
    UnicodeConverter currentDirectory(lpCurrentDirectory);

    UnicodeConverter desktop(lpStartupInfo->lpDesktop);
    UnicodeConverter title(lpStartupInfo->lpTitle);

    STARTUPINFOW startupInfo;
    startupInfo.cb = sizeof(STARTUPINFOW);
    startupInfo.lpReserved = NULL;
    startupInfo.lpDesktop = desktop.GetMutableString();
    startupInfo.lpTitle = title.GetMutableString();
    startupInfo.dwX = lpStartupInfo->dwX;
    startupInfo.dwY = lpStartupInfo->dwY;
    startupInfo.dwXSize = lpStartupInfo->dwXSize;
    startupInfo.dwYSize = lpStartupInfo->dwYSize;
    startupInfo.dwXCountChars = lpStartupInfo->dwXCountChars;
    startupInfo.dwYCountChars = lpStartupInfo->dwYCountChars;
    startupInfo.dwFillAttribute = lpStartupInfo->dwFillAttribute;
    startupInfo.dwFlags = lpStartupInfo->dwFlags;
    startupInfo.wShowWindow = lpStartupInfo->wShowWindow;
    startupInfo.cbReserved2 = lpStartupInfo->cbReserved2;
    startupInfo.lpReserved2 = lpStartupInfo->lpReserved2;
    startupInfo.hStdInput = lpStartupInfo->hStdInput;
    startupInfo.hStdOutput = lpStartupInfo->hStdOutput;
    startupInfo.hStdError = lpStartupInfo->hStdError;

    BOOL result = Detoured_CreateProcessW(
        applicationName,
        commandLine.GetMutableString(),
        lpProcessAttributes,
        lpThreadAttributes,
        bInheritHandles,
        dwCreationFlags,
        lpEnvironment,
        currentDirectory,
        &startupInfo,
        lpProcessInformation);

    return result;
}

IMPLEMENTED(Detoured_CreateProcessAsUserW)
BOOL WINAPI Detoured_CreateProcessAsUserW(
    _In_opt_    HANDLE                hToken,
    _In_opt_    LPCWSTR               lpApplicationName,
    _Inout_opt_ LPWSTR                lpCommandLine,
    _In_opt_    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    _In_opt_    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    _In_        BOOL                  bInheritHandles,
    _In_        DWORD                 dwCreationFlags,
    _In_opt_    LPVOID                lpEnvironment,
    _In_opt_    LPCWSTR               lpCurrentDirectory,
    _In_        LPSTARTUPINFOW        lpStartupInfo,
    _Out_       LPPROCESS_INFORMATION lpProcessInformation)
{
    Dbg(L"Detoured_CreateProcessAsUserW called");
    return Real_CreateProcessAsUserW(
        hToken,
        lpApplicationName,
        lpCommandLine,
        lpProcessAttributes,
        lpThreadAttributes,
        bInheritHandles,
        dwCreationFlags,
        lpEnvironment,
        lpCurrentDirectory,
        lpStartupInfo,
        lpProcessInformation);
}

IMPLEMENTED(Detoured_CreateProcessAsUserA)
BOOL WINAPI Detoured_CreateProcessAsUserA(
    _In_opt_    HANDLE                hToken,
    _In_opt_    LPCSTR                lpApplicationName,
    _Inout_opt_ LPSTR                 lpCommandLine,
    _In_opt_    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    _In_opt_    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    _In_        BOOL                  bInheritHandles,
    _In_        DWORD                 dwCreationFlags,
    _In_opt_    LPVOID                lpEnvironment,
    _In_opt_    LPCSTR                lpCurrentDirectory,
    _In_        LPSTARTUPINFOA        lpStartupInfo,
    _Out_       LPPROCESS_INFORMATION lpProcessInformation)
{
    UnicodeConverter applicationName(lpApplicationName);
    UnicodeConverter commandLine(lpCommandLine);
    UnicodeConverter currentDirectory(lpCurrentDirectory);

    UnicodeConverter desktop(lpStartupInfo->lpDesktop);
    UnicodeConverter title(lpStartupInfo->lpTitle);

    STARTUPINFOW startupInfo;
    startupInfo.cb = sizeof(STARTUPINFOW);
    startupInfo.lpReserved = NULL;
    startupInfo.lpDesktop = desktop.GetMutableString();
    startupInfo.lpTitle = title.GetMutableString();
    startupInfo.dwX = lpStartupInfo->dwX;
    startupInfo.dwY = lpStartupInfo->dwY;
    startupInfo.dwXSize = lpStartupInfo->dwXSize;
    startupInfo.dwYSize = lpStartupInfo->dwYSize;
    startupInfo.dwXCountChars = lpStartupInfo->dwXCountChars;
    startupInfo.dwYCountChars = lpStartupInfo->dwYCountChars;
    startupInfo.dwFillAttribute = lpStartupInfo->dwFillAttribute;
    startupInfo.dwFlags = lpStartupInfo->dwFlags;
    startupInfo.wShowWindow = lpStartupInfo->wShowWindow;
    startupInfo.cbReserved2 = lpStartupInfo->cbReserved2;
    startupInfo.lpReserved2 = lpStartupInfo->lpReserved2;
    startupInfo.hStdInput = lpStartupInfo->hStdInput;
    startupInfo.hStdOutput = lpStartupInfo->hStdOutput;
    startupInfo.hStdError = lpStartupInfo->hStdError;

    BOOL result = Detoured_CreateProcessAsUserW(
        hToken,
        applicationName,
        commandLine.GetMutableString(),
        lpProcessAttributes,
        lpThreadAttributes,
        bInheritHandles,
        dwCreationFlags,
        lpEnvironment,
        currentDirectory,
        &startupInfo,
        lpProcessInformation);

    return result;
}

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
    if (WantsWriteAccess(dwDesiredAccess))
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

    // Model W write-overlay: redirect the actual open to the process-private
    // backing store when appropriate. Policy/reporting above ran on the virtual
    // path; only the path handed to the OS is swapped. Empty => open unchanged.
    const std::wstring overlayOpenPath =
        ResolveOverlayOpenPath(policyResult, dwDesiredAccess, dwCreationDisposition);
    LPCWSTR realOpenPath = overlayOpenPath.empty() ? lpFileName : overlayOpenPath.c_str();

    HANDLE handle = Real_CreateFileW(
        realOpenPath,
        desiredAccess,
        sharedAccess,
        lpSecurityAttributes,
        dwCreationDisposition,
        dwFlagsAndAttributes,
        hTemplateFile);

    error = GetLastError();
    DWORD reportedError = GetReportedError(handle != INVALID_HANDLE_VALUE, error);
    FileReadContext readContext;
    readContext.InferExistenceFromError(reportedError);
    readContext.OpenedDirectory = IsHandleOrPathToDirectory(
        handle,
        lpFileName, /*treatReparsePointAsFile*/ false,
        /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

    if (WantsReadAccess(dwDesiredAccess))
    {
        // We've now established all of the read context, which can further inform the access decision.
        // (e.g. maybe we we allow read only if the file doesn't exist).
        accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext));
    }
    else if (WantsProbeOnlyAccess(dwDesiredAccess))
    {
        accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext));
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

    if (accessCheck.ShouldDenyAccess())
    {
        // When write access was allowed and redirected to an absent overlay backing
        // path (e.g. OPEN_EXISTING + GENERIC_READ|GENERIC_WRITE on a hidden or
        // non-existent file under --filter-inputs --write-overlay), Real_CreateFileW
        // already failed authentically with FILE_NOT_FOUND / PATH_NOT_FOUND. Preserve
        // that authentic not-found error (matching Detoured_ZwCreateFile) instead of
        // letting the combined write+read Access bitmask turn it into ACCESS_DENIED.
        if (!(!overlayOpenPath.empty() &&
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
        RegisterHandleOverlay(handle, accessCheck, policyResult, handleType);
    }

    if (shouldReportAccessCheck)
    {
        ReportIfNeeded(accessCheck, opContext, policyResult, reportedError, error);
    }

    // Propagate the correct error code to the caller.
    SetLastError(error);
    return handle;
}

IMPLEMENTED(Detoured_CloseHandle)
BOOL WINAPI Detoured_CloseHandle(_In_ HANDLE handle)
{
    DetouredScope scope;

    if (scope.Detoured_IsDisabled() || IsNullOrInvalidHandle(handle))
    {
        return Real_CloseHandle(handle);
    }

    // Make sure the handle is closed after the object is removed from the map.
    // This way the handle will never be assigned to a another object before removed from the table.
    CloseHandleOverlay(handle, true);

    return Real_CloseHandle(handle);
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

// Detoured_GetVolumePathNameW
//
// There's no need to check lpszFileName for null because we are not applying
// any BuildXL policy in this function. There's no reason to check for whether
// lpszFileName is the empty string because although the function fails,
// the last error is set to ERROR_SUCCESS.
//
// Note: There is no need to detour GetVolumePathNameA because there is no policy to apply.
IMPLEMENTED(Detoured_GetVolumePathNameW)
BOOL WINAPI Detoured_GetVolumePathNameW(
    _In_  LPCWSTR lpszFileName,
    _Out_ LPWSTR  lpszVolumePathName,
    _In_  DWORD   cchBufferLength
)
{
    // The reason for this scope check is that GetVolumePathNameW calls many other detoured APIs.
    // We do not need to have any reports for file accesses from these APIs, because thay are not what the application called.
    // (It was purely inserted by us.)

    DetouredScope scope;
    return Real_GetVolumePathNameW(lpszFileName, lpszVolumePathName, cchBufferLength);
}

IMPLEMENTED(Detoured_GetCurrentDirectoryW)
DWORD WINAPI Detoured_GetCurrentDirectoryW(
    _In_  DWORD  nBufferLength,
    _Out_writes_opt_(nBufferLength) LPWSTR lpBuffer)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        // Nested inside another detour (e.g. our own overlay helpers): report the
        // real backing current directory unchanged - the engine relies on that.
        return Real_GetCurrentDirectoryW(nBufferLength, lpBuffer);
    }

    // Query the real (possibly overlay-backing) current directory into our own buffer.
    const DWORD realNeeded = Real_GetCurrentDirectoryW(0, nullptr);  // size incl null
    if (realNeeded == 0)
    {
        return 0;  // preserve GetLastError from the real API
    }
    std::wstring real(realNeeded, L'\0');
    const DWORD got = Real_GetCurrentDirectoryW(realNeeded, &real[0]);
    if (got == 0 || got >= realNeeded)
    {
        // Raced/unexpected: defer to the real API's own semantics.
        return Real_GetCurrentDirectoryW(nBufferLength, lpBuffer);
    }
    real.resize(got);

    // If the current directory lives in this action's overlay backing store, report the
    // logical execroot (virtual) path instead, so raw Win32 cwd reads (GetCurrentDirectory,
    // Go's os.Getwd, Rust's current_dir, the CRT's _wgetcwd, ...) are hermetic. Paths not
    // under the backing store are reported verbatim - identical to the real API.
    std::wstring report;
    if (ReverseOverlayFinalPath(real, report))
    {
        // ReverseOverlayFinalPath preserves any \\?\ prefix; strip it so callers observe a
        // plain drive-letter path (the virtual execroot is never an extended-length path).
        if (report.rfind(L"\\\\?\\", 0) == 0)
        {
            report.erase(0, 4);
        }
    }
    else
    {
        report = real;
    }

    // Honor the GetCurrentDirectory buffer-size contract for the reported string:
    //   - buffer too small / NULL: return required size INCLUDING the null terminator.
    //   - success: return the length EXCLUDING the null terminator.
    const DWORD needed = static_cast<DWORD>(report.size());
    if (lpBuffer == nullptr || nBufferLength <= needed)
    {
        return needed + 1;
    }
    memcpy(lpBuffer, report.c_str(), (static_cast<size_t>(needed) + 1) * sizeof(wchar_t));
    return needed;
}

IMPLEMENTED(Detoured_GetCurrentDirectoryA)
DWORD WINAPI Detoured_GetCurrentDirectoryA(
    _In_  DWORD  nBufferLength,
    _Out_writes_opt_(nBufferLength) LPSTR lpBuffer)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled())
        {
            return Real_GetCurrentDirectoryA(nBufferLength, lpBuffer);
        }
    }

    if (!ShouldWriteOverlay())
    {
        // Write-overlay is the only reason to detour the ANSI variant: when it is off
        // the real API already reports the correct current directory, so just forward.
        return Real_GetCurrentDirectoryA(nBufferLength, lpBuffer);
    }

    // Delegate to the wide hook so the overlay backing->virtual reverse-mapping in
    // Detoured_GetCurrentDirectoryW is applied, then convert the result back to ANSI.
    unique_ptr<wchar_t[]> wideBuffer(new wchar_t[nBufferLength == 0 ? 1 : nBufferLength]);
    DWORD wideLength = Detoured_GetCurrentDirectoryW(nBufferLength, wideBuffer.get());

    if (wideLength == 0)
    {
        // Failure: preserve the wide hook's GetLastError.
        return 0;
    }

    if (wideLength >= nBufferLength)
    {
        // Buffer too small (or query-only): the wide hook did not fill wideBuffer and
        // returned the required size INCLUDING the null terminator. The ANSI required
        // size matches for path strings; return it so the caller can resize.
        return wideLength;
    }

    // wideBuffer holds the reported directory (wideLength chars, excluding null).
    int numCharsRequiredIncTerminatingNull = WideCharToMultiByte(
        CP_ACP,
        0,
        wideBuffer.get(),
        // Includes the terminating null character in the count.
        -1,
        NULL,
        0,
        NULL,
        NULL);

    if ((unsigned)numCharsRequiredIncTerminatingNull <= nBufferLength)
    {
        int numCharsWritten = WideCharToMultiByte(
            CP_ACP,
            0,
            wideBuffer.get(),
            -1,
            lpBuffer,
            (int)nBufferLength,
            NULL,
            NULL);

        if (numCharsWritten == 0)
        {
            return 0;
        }

        // On success GetCurrentDirectory returns the length EXCLUDING the null.
        return (DWORD)(numCharsWritten - 1);
    }

    // Buffer too small for the ANSI form: return required size INCLUDING the null.
    return (DWORD)numCharsRequiredIncTerminatingNull;
}

// Shared handle-resolution probe fallback: when a path-based probe (GetFileAttributesW,
// GetFileAttributesExW, exact FindFirstFileExW, or GetFileInformationByName) traverses
// an un-granted junction or symlink, check whether the final target is an explicitly
// declared input (-r/-w). Matches Detoured_CreateFileW and CheckCompoundSourceReadPreOp.
static void TryRescueProbeViaDeclaredTarget(
    LPCWSTR path,
    const PolicyResult& literalPolicy,
    const FileReadContext& fileReadContext,
    AccessCheckResult& inOutCheck)
{
    if (!inOutCheck.ShouldDenyAccess() ||
        literalPolicy.IsExplicitlyBlocked() ||
        path == nullptr || path[0] == L'\0')
    {
        return;
    }
    DWORD savedErr = GetLastError();
    HANDLE probeHandle = Real_CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (probeHandle != INVALID_HANDLE_VALUE)
    {
        wstring resolvedPath;
        if (DetourGetFinalPathByHandle(probeHandle, resolvedPath) == ERROR_SUCCESS && !resolvedPath.empty())
        {
            PolicyResult resolvedPolicy;
            if (resolvedPolicy.Initialize(resolvedPath.c_str()))
            {
                AccessCheckResult resolvedCheck =
                    resolvedPolicy.CheckReadAccess(RequestedReadAccess::Probe, fileReadContext);
                if (!resolvedCheck.ShouldDenyAccess() && resolvedPolicy.IsDeclaredInput())
                {
                    inOutCheck = resolvedCheck;
                }
            }
        }
        CloseHandle(probeHandle);
    }
    SetLastError(savedErr);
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

    if (accessCheck.ShouldDenyAccess())
    {
        error = accessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
        attributes = INVALID_FILE_ATTRIBUTES;
    }

    ReportIfNeeded(accessCheck, fileOperationContext, policyResult, reportedError, error);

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

    ReportIfNeeded(accessCheck, fileOperationContext, policyResult, reportedError, error);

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

// Evaluates pre-operation read access on a compound Win32 operation's source path
// (CopyFileExW, CopyFile2, CreateHardLinkW, ReplaceFileW) BEFORE mutating or creating
// any destination path, preserving CreateFileW's DeclaredInput reparse-target fallback.
static AccessCheckResult CheckCompoundSourceReadPreOp(
    LPCWSTR effectiveSourcePath,
    const PolicyResult& sourcePolicyResult,
    bool followReparse,
    FileReadContext& outReadContext,
    bool* outRescuedByDeclaredTarget = nullptr)
{
    if (outRescuedByDeclaredTarget != nullptr)
    {
        *outRescuedByDeclaredTarget = false;
    }
    DWORD lastErrSaved = GetLastError();
    DWORD attrs = Real_GetFileAttributesW(effectiveSourcePath);
    DWORD attrErr = (attrs == INVALID_FILE_ATTRIBUTES) ? GetLastError() : ERROR_SUCCESS;
    SetLastError(lastErrSaved);

    outReadContext.OpenedDirectory =
        (attrs != INVALID_FILE_ATTRIBUTES) && IsDirectoryFromAttributes(attrs, !followReparse);
    outReadContext.InferExistenceFromError(attrErr);

    AccessCheckResult check = sourcePolicyResult.CheckReadAccess(RequestedReadAccess::Read, outReadContext);
    if (check.ShouldDenyAccess() &&
        !sourcePolicyResult.IsExplicitlyBlocked() &&
        attrs != INVALID_FILE_ATTRIBUTES &&
        followReparse)
    {
        HANDLE hProbe = Real_CreateFileW(
            effectiveSourcePath,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr);
        if (hProbe != INVALID_HANDLE_VALUE)
        {
            wstring resolvedPath;
            if (DetourGetFinalPathByHandle(hProbe, resolvedPath) == ERROR_SUCCESS && !resolvedPath.empty())
            {
                PolicyResult resolvedPolicy;
                if (resolvedPolicy.Initialize(resolvedPath.c_str()))
                {
                    AccessCheckResult resolvedCheck =
                        resolvedPolicy.CheckReadAccess(RequestedReadAccess::Read, outReadContext);
                    if (!resolvedCheck.ShouldDenyAccess() && resolvedPolicy.IsDeclaredInput())
                    {
                        check = resolvedCheck;
                        if (outRescuedByDeclaredTarget != nullptr)
                        {
                            *outRescuedByDeclaredTarget = true;
                        }
                    }
                }
            }
            CloseHandle(hProbe);
        }
        SetLastError(lastErrSaved);
    }
    return check;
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
        ReportIfNeeded(preSourceCheck, sourceOpContext, sourcePolicyResult, denyError, denyError);
        SetLastError(denyError);
        return FALSE;
    }

    if (ShouldWriteOverlay())
    {
        overlayCopyDest = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayCopyDest.empty())
        {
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
        ReportIfNeeded(preCopy2Check, sourceOpContext, sourcePolicyResult, denied, denied);
        SetLastError(denied);
        return HRESULT_FROM_WIN32(denied);
    }

    if (ShouldWriteOverlay())
    {
        overlayCopyDest = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayCopyDest.empty())
        {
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
    DWORD existingFileOrDirectoryAttribute;

    if (IsHandleOrPathToDirectory(INVALID_HANDLE_VALUE, lpExistingFileName, /*treatReparsePointAsFile*/ true, /*ref*/ existingFileOrDirectoryAttribute))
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

    vector<ReportData> filesAndDirectoriesToReport;
    if (moveDirectory)
    {
        // Verify move directory.
        // The destination of move directory must be on the same drive.
        if (!ValidateMoveDirectory(
            L"MoveFileWithProgress_Source",
            L"MoveFileWithProgress_Dest",
            sourcePolicyResult.GetCanonicalizedPath().GetPathString(),
            destPolicyResult.GetCanonicalizedPath().GetPathString(),
            filesAndDirectoriesToReport))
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

    // Model W (write-overlay): keep the move inside the backing store so the real
    // execroot is never mutated. Resolve the source (delete-half, §6.3.1) and the
    // destination (filter-aware create-half, §5.6.2) to their backing paths. Directory
    // moves are deferred to the enum-classes phase and pass through unchanged.
    LPCWSTR moveSource = lpExistingFileName;
    LPCWSTR moveDest = lpNewFileName;
    std::wstring overlaySourceBacking;
    std::wstring overlayDestBacking;
    if (!moveDirectory && ShouldRedirectToOverlay(sourcePolicyResult))
    {
        switch (ResolveOverlayDelete(sourcePolicyResult, overlaySourceBacking))
        {
        case OverlayDeleteAction::DenyAccess:
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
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
    if (!moveDirectory && lpNewFileName != nullptr)
    {
        overlayDestBacking = ResolveOverlayRenameDest(destPolicyResult);
        if (!overlayDestBacking.empty())
        {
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

    if (moveDirectory)
    {
        for (auto& entry : filesAndDirectoriesToReport)
        {
            ReportIfNeeded(entry.GetAccessCheckResult(), entry.GetFileOperationContext(), entry.GetPolicyResult(), reportedError, error);
        }
    }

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
            ReportIfNeeded(replacementWriteAccess, replacementOpContext, replacementPolicy, ERROR_ACCESS_DENIED);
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
        ReportIfNeeded(replacementReadAccess, replacementOpContext, replacementPolicy, denyError, denyError);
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
                if (!OverlayPathExists(ovReplaced.c_str()) &&
                    !OverlayRealFileHiddenByFilter(replacedPolicy))
                {
                    const std::wstring vpath(replacedPolicy.GetTranslatedPathWithoutTypePrefix());
                    const std::wstring realWide = (vpath.compare(0, 2, L"\\\\") == 0)
                        ? (L"\\\\?\\UNC\\" + vpath.substr(2))
                        : (L"\\\\?\\" + vpath);
                    if (OverlayPathExists(realWide.c_str()))
                    {
                        StageOverlayCopyFromReal(realWide, ovReplaced, false);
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
        ReportIfNeeded(preHlSourceCheck, sourceOpContext, sourcePolicyResult, denyError, denyError);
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
    if (!overlayLinkDest.empty() && overlayLinkSource.empty())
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
            result = StageOverlayCopyFromReal(effExistingFileName, overlayLinkDest, false) ? TRUE : FALSE;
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

    if (sourceAccessCheck.ShouldDenyAccess())
    {
        result = FALSE;
        // Mask a denied source read as NOT_FOUND under --filter-inputs, consistent with
        // the probe hooks: an undeclared/hidden hardlink source is absent, not
        // permission-denied. DenialError() only masks read-only Valid denials.
        error = sourceAccessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
    }

    ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, reportedError, error);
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
    if (ShouldWriteOverlay() && findTarget == lpFileName)
    {
        const std::wstring dirVirtual(directoryPolicyResult.GetTranslatedPathWithoutTypePrefix());
        if (!dirVirtual.empty())
        {
            const std::wstring realWideDir = L"\\\\?\\" + dirVirtual;
            const std::wstring backingDir = OverlayBackingPath(dirVirtual);
            if (!backingDir.empty() && !OverlayIsDirectory(realWideDir) && OverlayIsDirectory(backingDir))
            {
                wchar_t const* lastComp = canonicalizedPathIncludingFilter.GetLastComponent();
                overlayDirSearch = JoinDirAndName(backingDir, (lastComp != nullptr && *lastComp) ? lastComp : L"*");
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
    if (ShouldFilterDirectoryEnumeration() && success && isEnumeration)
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
            RegisterHandleOverlay(searchHandle, directoryAccessCheck, directoryPolicyResult, HandleType::Find);

            // Model W write-overlay (gap #1): remember the caller's wildcard on the Find
            // handle so the overlay tail appended at FindNextFile exhaustion is filtered
            // by the same pattern the OS applied to the real entries.
            if (ShouldWriteOverlay())
            {
                HandleOverlayRef ov = TryLookupHandleOverlay(searchHandle);
                if (ov != nullptr && filter != nullptr)
                {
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

        ReportIfNeeded(fileAccessCheck, fileOperationContext, filePolicyResult, reportedError, error);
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
        if (ShouldFilterDirectoryEnumeration())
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

    wstring virtualDirPath;
    if (ReverseOverlayFinalPath(dirPath, virtualDirPath))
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
    RegisterHandleOverlay(hFile, allowCheck, dirPolicy, HandleType::Directory);
    overlay = TryLookupHandleOverlay(hFile);
    SetLastError(savedErr);
    return overlay;
}

IMPLEMENTED(Detoured_GetFileInformationByHandleEx)
BOOL WINAPI Detoured_GetFileInformationByHandleEx(
    _In_  HANDLE                    hFile,
    _In_  FILE_INFO_BY_HANDLE_CLASS fileInformationClass,
    _Out_ LPVOID                    lpFileInformation,
    _In_  DWORD                     dwBufferSize)
{
    DetouredScope scope;

    DWORD error = ERROR_SUCCESS;
    BOOL result = Real_GetFileInformationByHandleEx(
        hFile,
        fileInformationClass,
        lpFileInformation,
        dwBufferSize);
    error = GetLastError();

    if (scope.Detoured_IsDisabled() || IsNullOrInvalidHandle(hFile) || lpFileInformation == nullptr)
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
    {
        const bool doFilter = result && ShouldFilterDirectoryEnumeration();
        const bool doOverlay = ShouldWriteOverlay();
        ULONG ntInfoClass = 0;
        FILE_INFO_BY_HANDLE_CLASS continueClass = fileInformationClass;
        if ((doFilter || doOverlay) &&
            TryMapHandleDirInfoClass(fileInformationClass, ntInfoClass, continueClass))
        {
            HandleOverlayRef dirOverlay = TryResolveOrRegisterDirectoryOverlay(hFile);
            if (dirOverlay != nullptr && dirOverlay->Type == HandleType::Directory)
            {
                PolicyResult directoryPolicyResult = dirOverlay->Policy;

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
                        : (error == ERROR_NO_MORE_FILES ? kNoMoreFiles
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
        }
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
    CloseHandleOverlay(handle, true);

    BOOL result = Real_FindClose(handle);
    error = GetLastError();

    if (scope.Detoured_IsDisabled() || IsNullOrInvalidHandle(handle))
    {
        return result;
    }

    SetLastError(error);
    return result;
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
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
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
            ReportIfNeeded(sourceAccessCheck, sourceOpContext, sourcePolicyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }

    vector<ReportData> filesAndDirectoriesToReport;
    if (renameDirectory)
    {
        if (!ValidateMoveDirectory(
            L"SetFileInformationByHandle_Source",
            L"SetFileInformationByHandle_Dest",
            fullPath.c_str(),
            targetFileName.c_str(),
            filesAndDirectoriesToReport))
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

    if (renameDirectory)
    {
        for (auto& entry : filesAndDirectoriesToReport)
        {
            ReportIfNeeded(entry.GetAccessCheckResult(), entry.GetFileOperationContext(), entry.GetPolicyResult(), reportedError, error);
        }
    }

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

HANDLE WINAPI Detoured_OpenFileMappingW(
    _In_ DWORD   dwDesiredAccess,
    _In_ BOOL    bInheritHandle,
    _In_ LPCWSTR lpName)
{
    // TODO:implement detours logic
    return Real_OpenFileMappingW(
        dwDesiredAccess,
        bInheritHandle,
        lpName);
}

HANDLE WINAPI Detoured_OpenFileMappingA(
    _In_  DWORD  dwDesiredAccess,
    _In_  BOOL   bInheritHandle,
    _In_  LPCSTR lpName)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpName))
        {
            return Real_OpenFileMappingA(
                dwDesiredAccess,
                bInheritHandle,
                lpName);
        }
    }

    UnicodeConverter name(lpName);
    return Detoured_OpenFileMappingW(
        dwDesiredAccess,
        bInheritHandle,
        name);
}

// Detoured_GetTempFileNameW
//
// lpPathName is typically "." or result of GetTempPath (which doesn't need to be detoured, itself)
// lpPrefixString is allowed to be empty.
UINT WINAPI Detoured_GetTempFileNameW(
    _In_  LPCWSTR lpPathName,
    _In_  LPCWSTR lpPrefixString,
    _In_  UINT    uUnique,
    _Out_ LPTSTR  lpTempFileName)
{
    // TODO:implement detours logic
    return Real_GetTempFileNameW(
        lpPathName,
        lpPrefixString,
        uUnique,
        lpTempFileName);
}

UINT WINAPI Detoured_GetTempFileNameA(
    _In_  LPCSTR lpPathName,
    _In_  LPCSTR lpPrefixString,
    _In_  UINT   uUnique,
    _Out_ LPSTR  lpTempFileName)
{
    // TODO:implement detours logic
    return Real_GetTempFileNameA(
        lpPathName,
        lpPrefixString,
        uUnique,
        lpTempFileName);
}

/// <summary>
/// Treats CreateDirectory as a probe if the target name exists already.
/// </summary>
/// <remarks>
/// If the probe indicates that CreateDirectory would have attempted to write, then a write access is returned. Otherwise,
/// a probe access check is returned. This probe access may or may not be permitted based on the policy.
/// 
/// Note that this function is only called when CreateDirectory is not allowed by the policy.
///
/// In other words, the treatment of CreateDirectory can be written in the following pseudocode:
/// <code>
/// <code>
/// atomic
/// {
///   if (Probe(path) == FinalComponentDoesNotExist) { Write() } else { fail }
/// }
/// </code>
/// However, only one access is reported, i.e., the Write if it happens otherwise the probe.
/// </remarks>
static AccessCheckResult CreateDirectoryAsSafeProbe(FileOperationContext& opContext, const PolicyResult& policyResult, const AccessCheckResult& writeAccessCheck)
{
    DWORD attributes = GetFileAttributesW(opContext.NoncanonicalPath);
    DWORD probeError = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;

    opContext.OpenedFileOrDirectoryAttributes = attributes;

    FileReadContext probeContext;
    probeContext.InferExistenceFromError(probeError);
    probeContext.OpenedDirectory = IsDirectoryFromAttributes(
        attributes,
        false);

    // If we are checking all CreateDirectory calls, just reuse the writeAccessCheck we already have.
    // This will result in blocking CreateDirectory (i.e., returning ERROR_ACCESS_DENIED) if a directory already exists
    // and writeAccessCheck.ResultAction == ResultAction::Deny.
    AccessCheckResult probeAccessCheck =
        // read-only probe
        policyResult.CheckReadAccess(RequestedReadAccess::Probe, probeContext);

    if (probeContext.Existence != FileExistence::Existent && probeError == ERROR_FILE_NOT_FOUND)
    {
        probeAccessCheck = AccessCheckResult::Combine(writeAccessCheck, AccessCheckResult::DenyOrWarn(RequestedAccess::Write));
    }

    return probeAccessCheck;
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
        EnsureBackingParentDirs(overlayDirBacking);  // create backing ancestors first
        result = Real_CreateDirectoryW(overlayDirBacking.c_str(), lpSecurityAttributes);
    }
    else
    {
        result = Real_CreateDirectoryW(lpPathName, lpSecurityAttributes);
    }
    error = GetLastError();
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

    vector<ReportData> filesAndDirectoriesToReport;

    if (!ValidateMoveDirectory(
        L"RemoveDirectory_Source",
        nullptr,
        policyResult.GetCanonicalizedPath().GetPathString(),
        nullptr,
        filesAndDirectoriesToReport))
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
            ReportIfNeeded(accessCheck, opContext, policyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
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

    for (auto& entry : filesAndDirectoriesToReport)
    {
        ReportIfNeeded(entry.GetAccessCheckResult(), entry.GetFileOperationContext(), entry.GetPolicyResult(), reportedError, error);
    }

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

BOOL WINAPI Detoured_DecryptFileW(
    _In_       LPCWSTR lpFileName,
    __reserved DWORD dwReserved)
{
    // TODO:implement detours logic
    return Real_DecryptFileW(
        lpFileName,
        dwReserved);
}

BOOL WINAPI Detoured_DecryptFileA(
    _In_       LPCSTR lpFileName,
    __reserved DWORD dwReserved)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
            return Real_DecryptFileA(
                lpFileName,
                dwReserved);
        }
    }

    UnicodeConverter fileName(lpFileName);
    return Detoured_DecryptFileW(
        fileName,
        dwReserved);
}

BOOL WINAPI Detoured_EncryptFileW(_In_ LPCWSTR lpFileName)
{
    // TODO:implement detours logic
    return Real_EncryptFileW(lpFileName);
}

BOOL WINAPI Detoured_EncryptFileA(_In_ LPCSTR lpFileName)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
            return Real_EncryptFileA(lpFileName);
        }
    }

    UnicodeConverter fileName(lpFileName);
    return Detoured_EncryptFileW(fileName);
}

DWORD WINAPI Detoured_OpenEncryptedFileRawW(
    _In_  LPCWSTR lpFileName,
    _In_  ULONG   ulFlags,
    _Out_ PVOID*  pvContext)
{
    // TODO:implement detours logic
    return Real_OpenEncryptedFileRawW(
        lpFileName,
        ulFlags,
        pvContext);
}

DWORD WINAPI Detoured_OpenEncryptedFileRawA(
    _In_  LPCSTR lpFileName,
    _In_  ULONG  ulFlags,
    _Out_ PVOID* pvContext)
{
    {
        DetouredScope scope;
        if (scope.Detoured_IsDisabled() || IsNullOrEmptyA(lpFileName))
        {
            return Real_OpenEncryptedFileRawA(
                lpFileName,
                ulFlags,
                pvContext);
        }
    }

    UnicodeConverter fileName(lpFileName);
    return Detoured_OpenEncryptedFileRawW(
        fileName,
        ulFlags,
        pvContext);
}

// Detoured_OpenFileById
//
// hFile is needed to get access to the drive or volume. It doesn't matter what
//      file is requested, but it cannot be NULL or INVALID.
// lpFileID must not be null because it contains the ID of the file to open.
HANDLE WINAPI Detoured_OpenFileById(
    _In_     HANDLE                hFile,
    _In_     LPFILE_ID_DESCRIPTOR  lpFileID,
    _In_     DWORD                 dwDesiredAccess,
    _In_     DWORD                 dwShareMode,
    _In_opt_ LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    _In_     DWORD                 dwFlags)
{
    // TODO:implement detours logic
    return Real_OpenFileById(
        hFile,
        lpFileID,
        dwDesiredAccess,
        dwShareMode,
        lpSecurityAttributes,
        dwFlags);
}

IMPLEMENTED(Detoured_GetFinalPathNameByHandleA)
DWORD WINAPI Detoured_GetFinalPathNameByHandleA(
    _In_  HANDLE hFile,
    _Out_ LPSTR lpszFilePath,
    _In_  DWORD cchFilePath,
    _In_  DWORD dwFlags)
{
    {
        DetouredScope scope;

        if (scope.Detoured_IsDisabled())
        {
            return Real_GetFinalPathNameByHandleA(hFile, lpszFilePath, cchFilePath, dwFlags);
        }
    }

    if (!ShouldWriteOverlay())
    {
        // Write-overlay is the only reason to detour the ANSI variant: when it is off
        // the real API already reports the correct final path, so just forward.
        return Real_GetFinalPathNameByHandleA(hFile, lpszFilePath, cchFilePath, dwFlags);
    }

    // Delegate to the wide hook so the overlay backing->virtual reverse-mapping in
    // Detoured_GetFinalPathNameByHandleW is applied, then convert the result back to
    // ANSI for the caller.
    unique_ptr<wchar_t[]> wideFilePathBuffer(new wchar_t[cchFilePath]);
    DWORD length = Detoured_GetFinalPathNameByHandleW(hFile, wideFilePathBuffer.get(), cchFilePath, dwFlags);

    if (length == 0 || length > cchFilePath)
    {
        return length;
    }

    int numCharsRequiredIncTerminatingNull = WideCharToMultiByte(
        CP_ACP,
        0,
        wideFilePathBuffer.get(),
        // Processes the entire input string, including the terminating null character.
        // The resulting character string has a terminating null character, and the length returned by the function includes this character.
        -1,
        // Only check for required buffer size.
        NULL,
        0,
        NULL,
        NULL);

    if ((unsigned)numCharsRequiredIncTerminatingNull <= cchFilePath)
    {
        int numCharsWritten = WideCharToMultiByte(
            CP_ACP,
            0,
            wideFilePathBuffer.get(),
            -1,
            lpszFilePath,
            (int)cchFilePath,
            NULL,
            NULL);

        if (numCharsWritten == 0)
        {
            return (DWORD)numCharsWritten;
        }
    }

    // Substract -1 since the \0 char is included.
    return (DWORD)(numCharsRequiredIncTerminatingNull - 1);
}

IMPLEMENTED(Detoured_GetFinalPathNameByHandleW)
DWORD WINAPI Detoured_GetFinalPathNameByHandleW(
    _In_  HANDLE hFile,
    _Out_ LPTSTR lpszFilePath,
    _In_  DWORD  cchFilePath,
    _In_  DWORD  dwFlags)
{
    DetouredScope scope;

    if (scope.Detoured_IsDisabled())
    {
        return Real_GetFinalPathNameByHandleW(hFile, lpszFilePath, cchFilePath, dwFlags);
    }

    DWORD length = Real_GetFinalPathNameByHandleW(hFile, lpszFilePath, cchFilePath, dwFlags);

    if (length == 0)
    {
        // If the function fails for reason other than buffer size, the return value is zero. To get extended error information, call GetLastError.
        return length;
    }

    // Materialize the full final path (handling the buffer-too-small case where
    // lpszFilePath was not filled and `length` is the required size).
    wstring nonNormalizedPath;
    if (length < cchFilePath)
    {
        // Buffer is large enough to hold the final path
        nonNormalizedPath.assign(lpszFilePath);
    }
    else
    {
        // Buffer is too small to hold the final path, but length contains the required buffer size including the terminating null character.
        unique_ptr<wchar_t[]> buffer(new wchar_t[length]);
        DWORD newLength = Real_GetFinalPathNameByHandleW(hFile, buffer.get(), length, dwFlags);

        if (newLength == 0)
        {
            // If the function fails for reason other than buffer size, the return value is zero. To get extended error information, call GetLastError.
            return newLength;
        }

        nonNormalizedPath.assign(buffer.get());
    }

    // Model W (write-overlay): if this handle was redirected into the backing store,
    // GetFinalPathNameByHandle honestly reports the physical backing path. Map it back
    // to the virtual (real cone) path so canonicalization-based tools (e.g. the JVM's
    // class loader) see the logical execroot location. Done before path-translation
    // tuples and independent of them.
    wstring overlayVirtual;
    if (ReverseOverlayFinalPath(nonNormalizedPath, overlayVirtual))
    {
        nonNormalizedPath.swap(overlayVirtual);
    }
    else if (length < cchFilePath)
    {
        // No overlay rewrite: the caller's buffer already holds the correct result,
        // so return it unchanged (shipped fast path).
        return length;
    }

    wstring normalizedPath(nonNormalizedPath);

    DWORD copyPathLength = (DWORD)normalizedPath.length() + 1; // wcscpy_s expects the destination buffer to account for the null terminator
    if (copyPathLength <= cchFilePath)
    {
        wcscpy_s(lpszFilePath, cchFilePath, normalizedPath.c_str());
        // When GetFinalPathNameByHandleW succeeds the return value does not include the terminating null character
        return (DWORD)normalizedPath.length();
    }

    SetLastError(ERROR_INSUFFICIENT_BUFFER);

    // This value includes the size of the terminating null character.
    return copyPathLength;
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

    if (buffer != FileInformation)
    {
        memcpy_s(FileInformation, Length, buffer, Length);
    }

    if (noDetour)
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
        if (ShouldFilterDirectoryEnumeration())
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
        if (ShouldWriteOverlay())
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

// Detoured_ZwQueryDirectoryFile
// See comments for Detoured_NtQueryDirectoryFile
IMPLEMENTED(Detoured_ZwQueryDirectoryFile)
NTSTATUS NTAPI Detoured_ZwQueryDirectoryFile(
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
    // ZwQueryDirectoryFile is a pass-through: MonitorZwCreateOpenQueryFile is always
    // enabled, which disables detouring of this Zw alias. Enumeration filtering and
    // enforcement are handled by the Nt* directory-query variants instead.
    return Real_ZwQueryDirectoryFile(
        FileHandle,
        Event,
        ApcRoutine,
        ApcContext,
        IoStatusBlock,
        FileInformation,
        Length,
        FileInformationClass,
        ReturnSingleEntry,
        FileName,
        RestartScan);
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

    if (buffer != FileInformation)
    {
        memcpy_s(FileInformation, Length, buffer, Length);
    }

    if (noDetour)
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
        if (ShouldFilterDirectoryEnumeration())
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
        if (ShouldWriteOverlay())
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

static bool PathFromObjectAttributesViaId(POBJECT_ATTRIBUTES objectAttributes, ULONG fileAttributes, CanonicalizedPath& path)
{
    DetouredScope scope;

    // Ensure Detours is disabled at this point.
    assert(scope.Detoured_IsDisabled());

    DWORD lastError = GetLastError();

    // Tool wants to open file by id, then that file is assumed to exist.
    // Unfortunately, we need to open a handle to get the file path.
    // Try open a handle with Read access.
    HANDLE hFile;
    IO_STATUS_BLOCK ioStatusBlock;

    NTSTATUS status = NtCreateFile(
        &hFile,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        objectAttributes,
        &ioStatusBlock,
        nullptr,
        fileAttributes,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_OPEN_BY_FILE_ID,
        nullptr,
        0);

    if (!NT_SUCCESS(status))
    {
        SetLastError(lastError);
        return false;
    }

    wstring fullPath;
    DWORD finalPathErr = DetourGetFinalPathByHandle(hFile, fullPath);
    NtClose(hFile);

    if (finalPathErr != ERROR_SUCCESS)
    {
        SetLastError(lastError);
        return false;
    }

    wstring virtualFullPath;
    if (ReverseOverlayFinalPath(fullPath, virtualFullPath))
    {
        fullPath = std::move(virtualFullPath);
    }
    path = CanonicalizedPath::Canonicalize(fullPath.c_str());

    SetLastError(lastError);

    return true;
}

static bool IsBlockedAfdObjectAttributes(POBJECT_ATTRIBUTES objectAttributes)
{
    if (!bazelsandbox::IsAllNetworkBlocked() ||
        objectAttributes == nullptr ||
        objectAttributes->ObjectName == nullptr ||
        objectAttributes->ObjectName->Buffer == nullptr ||
        objectAttributes->ObjectName->Length == 0)
    {
        return false;
    }
    wstring rawName(
        objectAttributes->ObjectName->Buffer,
        (size_t)(objectAttributes->ObjectName->Length / sizeof(wchar_t)));
    if (bazelsandbox::IsAfdDeviceName(rawName.c_str()))
    {
        return true;
    }
    if (objectAttributes->RootDirectory != nullptr)
    {
        wstring rootName;
        if (DetourGetFinalPathByHandle(objectAttributes->RootDirectory, rootName) == ERROR_SUCCESS &&
            bazelsandbox::IsAfdDeviceName(rootName.c_str()))
        {
            return true;
        }
        // Also resolve NT object-directory handles (e.g. NtOpenDirectoryObject("\Device")
        // + relative ObjectName = "Afd\Endpoint"), where GetFinalPathNameByHandle fails.
        using NtQueryObjectFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        static NtQueryObjectFn s_ntQueryObject = reinterpret_cast<NtQueryObjectFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
        if (s_ntQueryObject != nullptr)
        {
            alignas(void*) BYTE objBuf[1024]{};
            ULONG retLen = 0;
            // ObjectNameInformation == 1; begins with a UNICODE_STRING.
            if (NT_SUCCESS(s_ntQueryObject(objectAttributes->RootDirectory, 1,
                                           objBuf, sizeof(objBuf), &retLen)))
            {
                const auto* us = reinterpret_cast<const UNICODE_STRING*>(objBuf);
                if (us->Buffer != nullptr && us->Length > 0)
                {
                    wstring combined(us->Buffer, us->Length / sizeof(wchar_t));
                    if (!combined.empty() && combined.back() != L'\\' &&
                        !rawName.empty() && rawName.front() != L'\\')
                    {
                        combined += L'\\';
                    }
                    combined += rawName;
                    if (bazelsandbox::IsAfdDeviceName(combined.c_str()))
                    {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

// Helper function converts OBJECT_ATTRIBUTES into CanonicalizedPath
static bool PathFromObjectAttributes(POBJECT_ATTRIBUTES objectAttributes, ULONG fileAttributes, ULONG createOptions, CanonicalizedPath& path)
{
    if ((createOptions & FILE_OPEN_BY_FILE_ID) != 0)
    {
        return PathFromObjectAttributesViaId(objectAttributes, fileAttributes, path);
    }

    if (objectAttributes->ObjectName == nullptr)
    {
        return false;
    }

    CanonicalizedPath rootCanonical;
    bool hasRootPath = false;

    // Check for the root directory (also resolving duplicated/inherited directory handles
    // not yet present in the HandleOverlay table so RootDirectory-relative NtCreateFile
    // opens cannot bypass policy).
    if (objectAttributes->RootDirectory != nullptr)
    {
        HandleOverlayRef overlay = TryLookupHandleOverlay(objectAttributes->RootDirectory);
        if (overlay != nullptr && !overlay->Policy.GetCanonicalizedPath().IsNull())
        {
            rootCanonical = overlay->Policy.GetCanonicalizedPath();
            hasRootPath = true;
        }
        else
        {
            DWORD savedErr = GetLastError();
            wstring rootPath;
            if (DetourGetFinalPathByHandle(objectAttributes->RootDirectory, rootPath) == ERROR_SUCCESS &&
                !rootPath.empty())
            {
                wstring virtualRoot;
                if (ReverseOverlayFinalPath(rootPath, virtualRoot))
                {
                    rootPath = std::move(virtualRoot);
                }
                rootCanonical = CanonicalizedPath::Canonicalize(rootPath.c_str());
                hasRootPath = !rootCanonical.IsNull();
            }
            SetLastError(savedErr);
            if (!hasRootPath)
            {
                return false;
            }
        }
    }

    // Convert the ObjectName (buffer with a size) to be null-terminated.
    wstring name(objectAttributes->ObjectName->Buffer, (size_t)(objectAttributes->ObjectName->Length / sizeof(wchar_t)));

    if (hasRootPath)
    {
        path = name.empty() ? rootCanonical : rootCanonical.Extend(name.c_str());
    }
    else
    {
        path = CanonicalizedPath::Canonicalize(name.c_str());
    }

    return !path.IsNull() && (hasRootPath || path.Type == PathType::Win32Nt);
}

static DWORD MapNtCreateOptionsToWin32FileFlags(ULONG createOptions)
{
    DWORD flags = 0;

    // We ignore most create options here, emphasizing just those that significantly affect semantics.
    flags |= (((createOptions & FILE_OPEN_FOR_BACKUP_INTENT) && !(createOptions & FILE_NON_DIRECTORY_FILE)) ? FILE_FLAG_BACKUP_SEMANTICS : 0);
    flags |= (createOptions & FILE_DELETE_ON_CLOSE ? FILE_FLAG_DELETE_ON_CLOSE : 0);
    flags |= (createOptions & FILE_OPEN_REPARSE_POINT ? FILE_FLAG_OPEN_REPARSE_POINT : 0);

    return flags;
}

static DWORD MapNtCreateDispositionToWin32Disposition(ULONG ntDisposition)
{
    switch (ntDisposition)
    {
    case FILE_CREATE:
        return CREATE_NEW;
    case FILE_OVERWRITE_IF:
        return CREATE_ALWAYS;
    case FILE_OPEN:
        return OPEN_EXISTING;
    case FILE_OPEN_IF:
        return OPEN_ALWAYS;
    case FILE_OVERWRITE: // Fails if absent (like Win32 TRUNCATE_EXISTING).
        return TRUNCATE_EXISTING;
    case FILE_SUPERSEDE: // Replaces if present or creates if absent.
        return CREATE_ALWAYS;
    default:
        return 0;
    }
}

static bool CheckIfNtCreateMayDeleteFile(ULONG createOptions, ULONG access)
{
    return (createOptions & FILE_DELETE_ON_CLOSE) != 0 || (access & DELETE) != 0;
}

// Some dispositions implicitly perform a write (truncate) or delete (supersede) inline;
// the write or delete is not required as part of the DesiredAccess mask though the filesystem will still (conditionally?) perform an access check anyway.
static bool CheckIfNtCreateDispositionImpliesWriteOrDelete(ULONG ntDisposition)
{
    switch (ntDisposition)
    {
    case FILE_OVERWRITE_IF:
    case FILE_OVERWRITE:
    case FILE_SUPERSEDE:
        return true;
    default:
        return false;
    }
}

// If FILE_DIRECTORY_FILE is specified, then only a directory will be opened / created (not a file).
static bool CheckIfNtCreateFileOptionsExcludeOpeningFiles(ULONG createOptions)
{
    return (createOptions & FILE_DIRECTORY_FILE) != 0;
}

IMPLEMENTED(Detoured_ZwCreateFile)
NTSTATUS NTAPI Detoured_ZwCreateFile(
    _Out_    PHANDLE            FileHandle,
    _In_     ACCESS_MASK        DesiredAccess,
    _In_     POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_    PIO_STATUS_BLOCK   IoStatusBlock,
    _In_opt_ PLARGE_INTEGER     AllocationSize,
    _In_     ULONG              FileAttributes,
    _In_     ULONG              ShareAccess,
    _In_     ULONG              CreateDisposition,
    _In_     ULONG              CreateOptions,
    _In_opt_ PVOID              EaBuffer,
    _In_     ULONG              EaLength)
{
    DetouredScope scope;

    // As a performance workaround, neuter the FILE_RANDOM_ACCESS hint (even if Detoured_IsDisabled() and there's another detoured API higher on the stack).
    // Prior investigations have shown that some tools do mention this hint, and as a result the cache manager holds on to pages more aggressively than
    // expected, even in very low memory conditions.
    CreateOptions &= ~FILE_RANDOM_ACCESS;

    if (!scope.Detoured_IsDisabled() && IsBlockedAfdObjectAttributes(ObjectAttributes))
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    CanonicalizedPath path;

    if (scope.Detoured_IsDisabled() ||
        ObjectAttributes == nullptr ||
        !PathFromObjectAttributes(ObjectAttributes, FileAttributes, CreateOptions, path) ||
        IsSpecialDeviceName(path.GetPathString()))
    {
        return Real_ZwCreateFile(
            FileHandle,
            DesiredAccess,
            ObjectAttributes,
            IoStatusBlock,
            AllocationSize,
            FileAttributes,
            ShareAccess,
            CreateDisposition,
            CreateOptions,
            EaBuffer,
            EaLength);
    }

    // BazelSandbox write-overlay: reverse-map a top-level backing-rooted open back to
    // its virtual execroot path (see Detoured_NtCreateFile for the full rationale).
    UNICODE_STRING revNtName;
    OBJECT_ATTRIBUTES revObjectAttributes;
    std::wstring revVirtualNt;
    if (ReverseMapOverlayBackingOpen(path.GetPathStringWithoutTypePrefix(), revVirtualNt))
    {
        revNtName.Buffer = (PWSTR)revVirtualNt.c_str();
        revNtName.Length = (USHORT)(revVirtualNt.size() * sizeof(wchar_t));
        revNtName.MaximumLength = (USHORT)((revVirtualNt.size() + 1) * sizeof(wchar_t));
        revObjectAttributes = *ObjectAttributes;
        revObjectAttributes.RootDirectory = nullptr;  // virtual path is absolute
        revObjectAttributes.ObjectName = &revNtName;
        ObjectAttributes = &revObjectAttributes;
        path = CanonicalizedPath::Canonicalize(revVirtualNt.c_str());
    }

    DWORD win32Disposition = MapNtCreateDispositionToWin32Disposition(CreateDisposition);
    DWORD win32Options = MapNtCreateOptionsToWin32FileFlags(CreateOptions);

    FileOperationContext opContext(
        L"ZwCreateFile",
        DesiredAccess,
        ShareAccess,
        win32Disposition,
        win32Options,
        path.GetPathString());

    // BazelSandbox: under -n (all network blocked) deny socket creation via the
    // AFD device (see the matching check in Detoured_NtCreateFile).
    if (bazelsandbox::IsAllNetworkBlocked() && bazelsandbox::IsAfdDeviceName(path.GetPathString()))
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    PolicyResult policyResult;
    if (!policyResult.Initialize(path.GetPathString()))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    bool isDirectoryCreation = CheckIfNtCreateFileOptionsExcludeOpeningFiles(CreateOptions);

    // We start with allow / ignore (no access requested) and then restrict based on read / write (maybe both, maybe neither!)
    AccessCheckResult accessCheck(RequestedAccess::None, ResultAction::Allow, ReportLevel::Ignore);
    DWORD error = ERROR_SUCCESS;

    // Note that write operations are quite sneaky, and can perhaps be implied by any of options, dispositions, or desired access.
    // (consider FILE_DELETE_ON_CLOSE and FILE_OVERWRITE).
    // If we are operating on a directory, allow access - BuildXL allows accesses to directories (creation/deletion/etc.) always, as long as they are on a readable mount (at lease).
    if ((WantsWriteAccess(opContext.DesiredAccess) ||
        CheckIfNtCreateDispositionImpliesWriteOrDelete(CreateDisposition) ||
        CheckIfNtCreateMayDeleteFile(CreateOptions, DesiredAccess)) &&
        // Force directory checking using path, instead of handle, because the value of *FileHandle is still undefined, i.e., neither valid nor not valid.
        !IsHandleOrPathToDirectory(INVALID_HANDLE_VALUE, path.GetPathString(), /*treatReparsePointAsFile*/ false, /*ref*/opContext.OpenedFileOrDirectoryAttributes))
    {
        error = GetLastError();
        accessCheck = policyResult.CheckWriteAccess();

        if (accessCheck.ShouldDenyAccess())
        {
            const bool maskRead = ShouldDeniedReadsAsNotFound();
            ReportIfNeeded(accessCheck, opContext, policyResult, accessCheck.DenialError(maskRead));
            accessCheck.SetLastErrorToDenialError(maskRead);
            return accessCheck.DenialNtStatus(maskRead);
        }

        SetLastError(error);
    }

    // At this point and beyond, we know we are either dealing with a write request that has been approved, or a
    // read request which may or may not have been approved (due to special exceptions for directories and non-existent files).
    // It is safe to go ahead and perform the real NtCreateFile() call, and then to reason about the results after the fact.

    // Note that we need to add FILE_SHARE_DELETE to dwShareMode to leverage NTFS hardlinks to avoid copying cache
    // content, i.e., we need to be able to delete one of many links to a file. Unfortunately, share-mode is aggregated only per file
    // rather than per-link, so in order to keep unused links delete-able, we should ensure in-use links are delete-able as well.
    // However, adding FILE_SHARE_DELETE may be unexpected, for example, some unit tests may test for sharing violation. Thus,
    // we only add FILE_SHARE_DELETE if the file is tracked.

    // We also add FILE_SHARE_READ when it is safe to do so, since some tools accidentally ask for exclusive access on their inputs.

    DWORD desiredAccess = DesiredAccess;
    DWORD sharedAccess = ShareAccess;

    if (!policyResult.IndicateUntracked())
    {
        DWORD readSharingIfNeeded = policyResult.ShouldForceReadSharing(accessCheck) ? FILE_SHARE_READ : 0UL;
        sharedAccess = sharedAccess | readSharingIfNeeded | FILE_SHARE_DELETE;
    }

    // Model W (write-overlay): redirect the open to the process-private backing store
    // by rewriting ObjectAttributes to an absolute NT-form backing path (\??\...), as
    // in Detoured_NtCreateFile. Only reached for direct ZwCreateFile callers; Win32
    // opens are redirected one layer up and suppressed here by the DetouredScope.
    POBJECT_ATTRIBUTES effectiveObjectAttributes = ObjectAttributes;
    UNICODE_STRING overlayNtName;
    OBJECT_ATTRIBUTES overlayObjectAttributes;
    std::wstring overlayBackingNt = ResolveOverlayOpenPath(policyResult, DesiredAccess, win32Disposition);
    if (!overlayBackingNt.empty())
    {
        if (overlayBackingNt.compare(0, 4, L"\\\\?\\") == 0)
        {
            overlayBackingNt.replace(0, 4, L"\\??\\");
        }
        overlayNtName.Buffer = (PWSTR)overlayBackingNt.c_str();
        overlayNtName.Length = (USHORT)(overlayBackingNt.size() * sizeof(wchar_t));
        overlayNtName.MaximumLength = (USHORT)((overlayBackingNt.size() + 1) * sizeof(wchar_t));
        overlayObjectAttributes = *ObjectAttributes;
        overlayObjectAttributes.RootDirectory = nullptr; // backing path is absolute
        overlayObjectAttributes.ObjectName = &overlayNtName;
        effectiveObjectAttributes = &overlayObjectAttributes;
    }

    NTSTATUS result = Real_ZwCreateFile(
        FileHandle,
        desiredAccess,
        effectiveObjectAttributes,
        IoStatusBlock,
        AllocationSize,
        FileAttributes,
        sharedAccess,
        CreateDisposition,
        CreateOptions,
        EaBuffer,
        EaLength);

    error = GetLastError();

    if (!NT_SUCCESS(result))
    {
        // If we failed, just report. No need to execute anything below.
        FileReadContext readContext;
        readContext.InferExistenceFromNtStatus(result);
        readContext.OpenedDirectory = IsHandleOrPathToDirectory(
            INVALID_HANDLE_VALUE, // Do not use *FileHandle because even though it is not NT_SUCCESS, *FileHandle can be different from INVALID_HANDLE_VALUE
            path.GetPathString(),
            /*treatReparsePointAsFile*/ false,
            /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

        {
            if (WantsReadAccess(opContext.DesiredAccess))
            {
                // We've now established all of the read context, which can further inform the access decision.
                // (e.g. maybe we we allow read only if the file doesn't exist).
                accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext));
            }
            else if (WantsProbeOnlyAccess(opContext.DesiredAccess))
            {
                accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext));
            }
        }

        ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result), error);

        SetLastError(error);
        return result;
    }

    FileReadContext readContext;
    readContext.InferExistenceFromNtStatus(result);
    readContext.OpenedDirectory = IsHandleOrPathToDirectory(*FileHandle, path.GetPathString(), /*treatReparsePointAsFile*/ false, /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

    {
        if (WantsReadAccess(opContext.DesiredAccess))
        {
            // We've now established all of the read context, which can further inform the access decision.
            // (e.g. maybe we we allow read only if the file doesn't exist).
            accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext));
        }
        else if (WantsProbeOnlyAccess(opContext.DesiredAccess))
        {
            accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext));
        }
    }

    bool isHandleToReparsePoint = (CreateOptions & FILE_OPEN_REPARSE_POINT) != 0;
    bool shouldReportAccessCheck = true;
    bool hasValidHandle = NT_SUCCESS(result) && !IsNullOrInvalidHandle(*FileHandle);

    // Handle-resolution read fallback (bazel-sandbox-windows). See Detoured_CreateFileW for the full
    // rationale: honor the resolved-target policy for a denied read when the real file behind the
    // reparse chain is a granted input. Reads only; name-agnostic; no less hermetic than the literal
    // check. Only DECLARED inputs (carrying the DeclaredInput marker) are rescued.
    if (accessCheck.ShouldDenyAccess()
        && !policyResult.IsExplicitlyBlocked()
        && hasValidHandle
        && !WantsWriteAccess(opContext.DesiredAccess)
        && (WantsReadAccess(opContext.DesiredAccess) || WantsProbeOnlyAccess(opContext.DesiredAccess))
        && !isHandleToReparsePoint)
    {
        wstring resolvedPath;
        if (DetourGetFinalPathByHandle(*FileHandle, resolvedPath) == ERROR_SUCCESS && !resolvedPath.empty())
        {
            PolicyResult resolvedPolicy;
            if (resolvedPolicy.Initialize(resolvedPath.c_str()))
            {
                RequestedReadAccess requested =
                    WantsReadAccess(opContext.DesiredAccess) ? RequestedReadAccess::Read : RequestedReadAccess::Probe;
                AccessCheckResult resolvedCheck = resolvedPolicy.CheckReadAccess(requested, readContext);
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

    if (accessCheck.ShouldDenyAccess())
    {
        const bool maskRead = ShouldDeniedReadsAsNotFound();
        error = accessCheck.DenialError(maskRead);

        if (hasValidHandle)
        {
            NtClose(*FileHandle);
        }

        *FileHandle = INVALID_HANDLE_VALUE;
        result = accessCheck.DenialNtStatus(maskRead);
    }
    else if (hasValidHandle)
    {
        HandleType handleType = readContext.OpenedDirectory ? HandleType::Directory : HandleType::File;
        RegisterHandleOverlay(*FileHandle, accessCheck, policyResult, handleType);
    }

    if (shouldReportAccessCheck)
    {
        ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result), error);
    }

    SetLastError(error);
    return result;
}

// Shared implementation for the two handle-less metadata probes NtQueryAttributesFile
// (FILE_BASIC_INFORMATION) and NtQueryFullAttributesFile (FILE_NETWORK_OPEN_INFORMATION).
// These are used by the image loader (LoadLibrary) and other callers to check a file's
// existence/attributes WITHOUT opening a handle, so they never route through
// NtCreateFile/CreateFileW. Left unhooked, a relative-path probe resolves against the
// physical (backing) OS cwd and bypasses input-filtering policy. Hooking them runs the
// same overlay reverse-map + read-filtering (mask denied reads as NOT_FOUND) as the
// CreateFile/GetFileAttributes read paths. FileInformation is opaque here; attrOffset is
// the byte offset of the ULONG FileAttributes field within the caller's info struct.
static NTSTATUS DetoursNtQueryAttributesCommon(
    POBJECT_ATTRIBUTES ObjectAttributes,
    PVOID FileInformation,
    LPCWSTR operationName,
    size_t attrOffset,
    NtQueryFullAttributesFile_t realFn)
{
    DetouredScope scope;
    CanonicalizedPath path;

    if (scope.Detoured_IsDisabled() ||
        ObjectAttributes == nullptr ||
        !PathFromObjectAttributes(ObjectAttributes, 0, 0, path) ||
        IsSpecialDeviceName(path.GetPathString()))
    {
        return realFn(ObjectAttributes, FileInformation);
    }

    // BazelSandbox write-overlay: reverse-map a TOP-LEVEL backing-rooted probe (produced
    // by ntdll pre-joining a RELATIVE path against an overlay-only cwd) back to its
    // virtual execroot path, mirroring Detoured_NtCreateFile. Both policy and the real
    // probe then run on the logical path.
    UNICODE_STRING revNtName;
    OBJECT_ATTRIBUTES revObjectAttributes;
    std::wstring revVirtualNt;
    if (ReverseMapOverlayBackingOpen(path.GetPathStringWithoutTypePrefix(), revVirtualNt))
    {
        revNtName.Buffer = (PWSTR)revVirtualNt.c_str();
        revNtName.Length = (USHORT)(revVirtualNt.size() * sizeof(wchar_t));
        revNtName.MaximumLength = (USHORT)((revVirtualNt.size() + 1) * sizeof(wchar_t));
        revObjectAttributes = *ObjectAttributes;
        revObjectAttributes.RootDirectory = nullptr;  // virtual path is absolute
        revObjectAttributes.ObjectName = &revNtName;
        ObjectAttributes = &revObjectAttributes;
        path = CanonicalizedPath::Canonicalize(revVirtualNt.c_str());
    }

    FileOperationContext opContext = FileOperationContext::CreateForProbe(operationName, path.GetPathString());

    PolicyResult policyResult;
    if (!policyResult.Initialize(path.GetPathString()))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return realFn(ObjectAttributes, FileInformation);
    }

    // Model W (write-overlay): a metadata probe of a path the action wrote into the
    // overlay must observe the backing file. Re-issue the probe against the backing path.
    POBJECT_ATTRIBUTES effectiveObjectAttributes = ObjectAttributes;
    UNICODE_STRING ovlNtName;
    OBJECT_ATTRIBUTES ovlObjectAttributes;
    std::wstring overlayProbe = ResolveOverlayProbePath(policyResult);
    if (!overlayProbe.empty())
    {
        // ResolveOverlayProbePath returns a Win32 \\?\ path; convert to the NT \??\ form.
        if (overlayProbe.compare(0, 4, L"\\\\?\\") == 0)
        {
            overlayProbe.replace(0, 4, L"\\??\\");
        }
        ovlNtName.Buffer = (PWSTR)overlayProbe.c_str();
        ovlNtName.Length = (USHORT)(overlayProbe.size() * sizeof(wchar_t));
        ovlNtName.MaximumLength = (USHORT)((overlayProbe.size() + 1) * sizeof(wchar_t));
        ovlObjectAttributes = *ObjectAttributes;
        ovlObjectAttributes.RootDirectory = nullptr;
        ovlObjectAttributes.ObjectName = &ovlNtName;
        effectiveObjectAttributes = &ovlObjectAttributes;
    }

    NTSTATUS result = realFn(effectiveObjectAttributes, FileInformation);

    FileReadContext readContext;
    readContext.InferExistenceFromNtStatus(result);
    readContext.OpenedDirectory = false;
    if (result >= 0 && FileInformation != nullptr)
    {
        DWORD fileAttributes = *(const DWORD*)((const BYTE*)FileInformation + attrOffset);
        readContext.OpenedDirectory = IsDirectoryFromAttributes(
            fileAttributes,
            false);
        opContext.OpenedFileOrDirectoryAttributes = fileAttributes;
    }

    AccessCheckResult accessCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext);

    if (accessCheck.ShouldDenyAccess())
    {
        // Mask denied read/probes as NOT_FOUND under --filter-inputs, matching the
        // CreateFile/GetFileAttributes read paths, so a hidden undeclared input is
        // consistently absent to existence probes as well.
        result = accessCheck.DenialNtStatus(ShouldDeniedReadsAsNotFound());
    }

    ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result));

    return result;
}

IMPLEMENTED(Detoured_NtQueryAttributesFile)
NTSTATUS NTAPI Detoured_NtQueryAttributesFile(
    _In_  POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PVOID              FileInformation)
{
    // FILE_BASIC_INFORMATION: 4 x LARGE_INTEGER (32 bytes) then ULONG FileAttributes.
    return DetoursNtQueryAttributesCommon(
        ObjectAttributes, FileInformation, L"NtQueryAttributesFile", 32, Real_NtQueryAttributesFile);
}

IMPLEMENTED(Detoured_NtQueryFullAttributesFile)
NTSTATUS NTAPI Detoured_NtQueryFullAttributesFile(
    _In_  POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PVOID              FileInformation)
{
    // FILE_NETWORK_OPEN_INFORMATION: 6 x LARGE_INTEGER (48 bytes) then ULONG FileAttributes.
    return DetoursNtQueryAttributesCommon(
        ObjectAttributes, FileInformation, L"NtQueryFullAttributesFile", 48, Real_NtQueryFullAttributesFile);
}

IMPLEMENTED(Detoured_NtCreateFile)
NTSTATUS NTAPI Detoured_NtCreateFile(
    _Out_    PHANDLE            FileHandle,
    _In_     ACCESS_MASK        DesiredAccess,
    _In_     POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_    PIO_STATUS_BLOCK   IoStatusBlock,
    _In_opt_ PLARGE_INTEGER     AllocationSize,
    _In_     ULONG              FileAttributes,
    _In_     ULONG              ShareAccess,
    _In_     ULONG              CreateDisposition,
    _In_     ULONG              CreateOptions,
    _In_opt_ PVOID              EaBuffer,
    _In_     ULONG              EaLength)
{
    DetouredScope scope;

    // As a performance workaround, neuter the FILE_RANDOM_ACCESS hint (even if Detoured_IsDisabled() and there's another detoured API higher on the stack).
    // Prior investigations have shown that some tools do mention this hint, and as a result the cache manager holds on to pages more aggressively than
    // expected, even in very low memory conditions.
    CreateOptions &= ~FILE_RANDOM_ACCESS;

    if (!scope.Detoured_IsDisabled() && IsBlockedAfdObjectAttributes(ObjectAttributes))
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    CanonicalizedPath path;

    if (scope.Detoured_IsDisabled() ||
        ObjectAttributes == nullptr ||
        !PathFromObjectAttributes(ObjectAttributes, FileAttributes, CreateOptions, path) ||
        IsSpecialDeviceName(path.GetPathString()))
    {
        return Real_NtCreateFile(
            FileHandle,
            DesiredAccess,
            ObjectAttributes,
            IoStatusBlock,
            AllocationSize,
            FileAttributes,
            ShareAccess,
            CreateDisposition,
            CreateOptions,
            EaBuffer,
            EaLength);
    }

    // BazelSandbox write-overlay: reverse-map a TOP-LEVEL backing-rooted open (produced
    // by ntdll pre-joining a RELATIVE path against an overlay-only cwd) back to its
    // virtual execroot path, so policy + overlay resolution run on the logical path.
    // See ReverseMapOverlayBackingOpen (overlay_engine.h). The rewritten ObjectAttributes
    // becomes the base for the rest of this call, so both the overlay redirect and the
    // real-fallback open target the virtual namespace. Our own nested redirects call
    // Real_ with DetouredScope disabled, so they never re-enter here (top-level only).
    UNICODE_STRING revNtName;
    OBJECT_ATTRIBUTES revObjectAttributes;
    std::wstring revVirtualNt;
    if (ReverseMapOverlayBackingOpen(path.GetPathStringWithoutTypePrefix(), revVirtualNt))
    {
        revNtName.Buffer = (PWSTR)revVirtualNt.c_str();
        revNtName.Length = (USHORT)(revVirtualNt.size() * sizeof(wchar_t));
        revNtName.MaximumLength = (USHORT)((revVirtualNt.size() + 1) * sizeof(wchar_t));
        revObjectAttributes = *ObjectAttributes;
        revObjectAttributes.RootDirectory = nullptr;  // virtual path is absolute
        revObjectAttributes.ObjectName = &revNtName;
        ObjectAttributes = &revObjectAttributes;
        path = CanonicalizedPath::Canonicalize(revVirtualNt.c_str());
    }

    DWORD error = ERROR_SUCCESS;

    // BazelSandbox: under -n (all network blocked) deny socket creation at the
    // syscall layer. Winsock opens the AFD device to create a socket, so
    // blocking \Device\Afd here stops even code that bypasses ws2_32 and talks
    // to AFD directly. Under -N sockets must still be creatable (loopback), so
    // this hard block is limited to the all-blocked policy.
    if (bazelsandbox::IsAllNetworkBlocked() && bazelsandbox::IsAfdDeviceName(path.GetPathString()))
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    DWORD win32Disposition = MapNtCreateDispositionToWin32Disposition(CreateDisposition);
    DWORD win32Options = MapNtCreateOptionsToWin32FileFlags(CreateOptions);

    FileOperationContext opContext(
        L"NtCreateFile",
        DesiredAccess,
        ShareAccess,
        win32Disposition,
        win32Options,
        path.GetPathString());

    PolicyResult policyResult;
    if (!policyResult.Initialize(path.GetPathString()))
    {
        policyResult.ReportIndeterminatePolicyAndSetLastError(opContext);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    bool isDirectoryCreation = CheckIfNtCreateFileOptionsExcludeOpeningFiles(CreateOptions);

    // We start with allow / ignore (no access requested) and then restrict based on read / write (maybe both, maybe neither!)
    AccessCheckResult accessCheck(RequestedAccess::None, ResultAction::Allow, ReportLevel::Ignore);

    // Note that write operations are quite sneaky, and can perhaps be implied by any of options, dispositions, or desired access.
    // (consider FILE_DELETE_ON_CLOSE and FILE_OVERWRITE).
    // If we are operating on a directory, allow access - BuildXL allows accesses to directories (creation/deletion/etc.) always, as long as they are on a readable mount (at least).
    // TODO: Directory operation through NtCreateFile needs to be reviewed based on olkonone's work.
    //  - Users can call NtCreateFile directly to create directory.
    //  - Commit 86e8274b by olkonone changes the way Detours validates directory creation. But the new validation is only applied to CreateDirectoryW.
    //  - Perhaps the validation should be done in NtCreateFile instead of in CreateDirectoryW.
    if ((WantsWriteAccess(opContext.DesiredAccess) ||
        CheckIfNtCreateDispositionImpliesWriteOrDelete(CreateDisposition) ||
        CheckIfNtCreateMayDeleteFile(CreateOptions, DesiredAccess)) &&
        // Force directory checking using path, instead of handle, because the value of *FileHandle is still undefined, i.e., neither valid nor not valid.
        !IsHandleOrPathToDirectory(INVALID_HANDLE_VALUE, path.GetPathString(), /*treatReparsePointAsFile*/ false, /*ref*/opContext.OpenedFileOrDirectoryAttributes))
    {
        error = GetLastError();
        accessCheck = policyResult.CheckWriteAccess();

        if (accessCheck.ShouldDenyAccess())
        {
            const bool maskRead = ShouldDeniedReadsAsNotFound();
            ReportIfNeeded(accessCheck, opContext, policyResult, accessCheck.DenialError(maskRead));
            accessCheck.SetLastErrorToDenialError(maskRead);
            return accessCheck.DenialNtStatus(maskRead);
        }

        SetLastError(error);
    }

    // At this point and beyond, we know we are either dealing with a write request that has been approved, or a
    // read request which may or may not have been approved (due to special exceptions for directories and non-existent files).
    // It is safe to go ahead and perform the real NtCreateFile() call, and then to reason about the results after the fact.

    // Note that we need to add FILE_SHARE_DELETE to dwShareMode to leverage NTFS hardlinks to avoid copying cache
    // content, i.e., we need to be able to delete one of many links to a file. Unfortunately, share-mode is aggregated only per file
    // rather than per-link, so in order to keep unused links delete-able, we should ensure in-use links are delete-able as well.
    // However, adding FILE_SHARE_DELETE may be unexpected, for example, some unit tests may test for sharing violation. Thus,
    // we only add FILE_SHARE_DELETE if the file is tracked.

    // We also add FILE_SHARE_READ when it is safe to do so, since some tools accidentally ask for exclusive access on their inputs.

    DWORD desiredAccess = DesiredAccess;
    DWORD sharedAccess = ShareAccess;

    if (!policyResult.IndicateUntracked())
    {
        DWORD readSharingIfNeeded = policyResult.ShouldForceReadSharing(accessCheck) ? FILE_SHARE_READ : 0UL;
        sharedAccess = sharedAccess | readSharingIfNeeded;

        sharedAccess |= FILE_SHARE_DELETE;
    }

    // Model W (write-overlay): redirect the open to the process-private backing store
    // when this path is in the redirect cone, by rewriting ObjectAttributes to an
    // absolute NT-form backing path (\??\...). Policy/reporting above ran on the
    // virtual path; only the path handed to the OS is swapped, mirroring the Win32
    // CreateFileW redirect. This layer is only reached for tools that call NtCreateFile
    // directly - Win32 opens are redirected one layer up and suppressed here by the
    // DetouredScope. Empty => open unchanged.
    POBJECT_ATTRIBUTES effectiveObjectAttributes = ObjectAttributes;
    UNICODE_STRING overlayNtName;
    OBJECT_ATTRIBUTES overlayObjectAttributes;
    std::wstring overlayBackingNt = ResolveOverlayOpenPath(policyResult, DesiredAccess, win32Disposition);
    if (!overlayBackingNt.empty())
    {
        if (overlayBackingNt.compare(0, 4, L"\\\\?\\") == 0)
        {
            overlayBackingNt.replace(0, 4, L"\\??\\");
        }
        overlayNtName.Buffer = (PWSTR)overlayBackingNt.c_str();
        overlayNtName.Length = (USHORT)(overlayBackingNt.size() * sizeof(wchar_t));
        overlayNtName.MaximumLength = (USHORT)((overlayBackingNt.size() + 1) * sizeof(wchar_t));
        overlayObjectAttributes = *ObjectAttributes;
        overlayObjectAttributes.RootDirectory = nullptr; // backing path is absolute
        overlayObjectAttributes.ObjectName = &overlayNtName;
        effectiveObjectAttributes = &overlayObjectAttributes;
    }

    NTSTATUS result = Real_NtCreateFile(
        FileHandle,
        desiredAccess,
        effectiveObjectAttributes,
        IoStatusBlock,
        AllocationSize,
        FileAttributes,
        sharedAccess,
        CreateDisposition,
        CreateOptions,
        EaBuffer,
        EaLength);

    error = GetLastError();

    if (!NT_SUCCESS(result))
    {
        // If we failed, just report. No need to execute anything below.
        FileReadContext readContext;
        readContext.InferExistenceFromNtStatus(result);
        readContext.OpenedDirectory = IsHandleOrPathToDirectory(
            INVALID_HANDLE_VALUE, // Do not use *FileHandle because even though it is not NT_SUCCESS, *FileHandle can be different from INVALID_HANDLE_VALUE
            path.GetPathString(),
            /*treatReparsePointAsFile*/ false,
            /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

        {
            if (WantsReadAccess(opContext.DesiredAccess))
            {
                // We've now established all of the read context, which can further inform the access decision.
                // (e.g. maybe we we allow read only if the file doesn't exist).
                accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext));
            }
            else if (WantsProbeOnlyAccess(opContext.DesiredAccess))
            {
                accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext));
            }
        }

        ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result));

        SetLastError(error);

        return result;
    }

    FileReadContext readContext;
    readContext.InferExistenceFromNtStatus(result);
    readContext.OpenedDirectory = IsHandleOrPathToDirectory(*FileHandle, path.GetPathString(), /*treatReparsePointAsFile*/ false, /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

    {
        if (WantsReadAccess(opContext.DesiredAccess))
        {
            // We've now established all of the read context, which can further inform the access decision.
            // (e.g. maybe we we allow read only if the file doesn't exist).
            accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext));
        }
        else if (WantsProbeOnlyAccess(opContext.DesiredAccess))
        {
            accessCheck = AccessCheckResult::Combine(accessCheck, policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext));
        }
    }

    bool isHandleToReparsePoint = (CreateOptions & FILE_OPEN_REPARSE_POINT) != 0;
    bool shouldReportAccessCheck = true;

    bool hasValidHandle = NT_SUCCESS(result) && !IsNullOrInvalidHandle(*FileHandle);

    // Handle-resolution read fallback (bazel-sandbox-windows). See the detailed rationale in
    // Detoured_CreateFileW: a denied literal path may be a symlink/junction (or reached through one)
    // whose real target IS a granted input. NtCreateFile already followed the reparse chain, so
    // resolve the handle to its final path and re-check policy there; honor the resolved-path policy
    // if it allows the read. Reads only; name-agnostic; no less hermetic than the literal check.
    // Only DECLARED inputs (carrying the DeclaredInput marker) are rescued.
    if (accessCheck.ShouldDenyAccess()
        && !policyResult.IsExplicitlyBlocked()
        && hasValidHandle
        && !WantsWriteAccess(opContext.DesiredAccess)
        && (WantsReadAccess(opContext.DesiredAccess) || WantsProbeOnlyAccess(opContext.DesiredAccess))
        && !isHandleToReparsePoint)
    {
        wstring resolvedPath;
        if (DetourGetFinalPathByHandle(*FileHandle, resolvedPath) == ERROR_SUCCESS && !resolvedPath.empty())
        {
            PolicyResult resolvedPolicy;
            if (resolvedPolicy.Initialize(resolvedPath.c_str()))
            {
                RequestedReadAccess requested =
                    WantsReadAccess(opContext.DesiredAccess) ? RequestedReadAccess::Read : RequestedReadAccess::Probe;
                AccessCheckResult resolvedCheck = resolvedPolicy.CheckReadAccess(requested, readContext);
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

    if (accessCheck.ShouldDenyAccess())
    {
        const bool maskRead = ShouldDeniedReadsAsNotFound();
        error = accessCheck.DenialError(maskRead);

        if (hasValidHandle)
        {
            NtClose(*FileHandle);
        }

        *FileHandle = INVALID_HANDLE_VALUE;
        result = accessCheck.DenialNtStatus(maskRead);
    }
    else if (hasValidHandle)
    {
        HandleType handleType = readContext.OpenedDirectory ? HandleType::Directory : HandleType::File;
        RegisterHandleOverlay(*FileHandle, accessCheck, policyResult, handleType);
    }

    if (shouldReportAccessCheck)
    {
        ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result), error);
    }

    SetLastError(error);

    return result;
}

IMPLEMENTED(Detoured_ZwOpenFile)
NTSTATUS NTAPI Detoured_ZwOpenFile(
    _Out_ PHANDLE            FileHandle,
    _In_  ACCESS_MASK        DesiredAccess,
    _In_  POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PIO_STATUS_BLOCK   IoStatusBlock,
    _In_  ULONG              ShareAccess,
    _In_  ULONG              OpenOptions)
{
    return Detoured_ZwCreateFile(
        FileHandle,
        DesiredAccess,
        ObjectAttributes,
        IoStatusBlock,
        (PLARGE_INTEGER)NULL, // AllocationSize
        0L, // Attributes
        ShareAccess,
        FILE_OPEN,
        OpenOptions,
        (PVOID)NULL, // EaBuffer,
        0L // EaLength
    );
}

IMPLEMENTED(Detoured_NtOpenFile)
NTSTATUS NTAPI Detoured_NtOpenFile(
    _Out_ PHANDLE            FileHandle,
    _In_  ACCESS_MASK        DesiredAccess,
    _In_  POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PIO_STATUS_BLOCK   IoStatusBlock,
    _In_  ULONG              ShareAccess,
    _In_  ULONG              OpenOptions)
{
    // We don't EnterLoggingScope for NtOpenFile or NtCreateFile for two reasons:
    // - Of course these get called.
    // - It's hard to predict library loads (e.g. even by a statically linked CRT), which complicates testing of other call logging.

    // NtOpenFile is just a handy shortcut for NtCreateFile (with creation-specific parameters omitted).
    // We forward to the NtCreateFile detour here in order to have a single implementation.

    return Detoured_NtCreateFile(
        FileHandle,
        DesiredAccess,
        ObjectAttributes,
        IoStatusBlock,
        (PLARGE_INTEGER)NULL, // AllocationSize
        0L, // Attributes
        ShareAccess,
        FILE_OPEN,
        OpenOptions,
        (PVOID)NULL, // EaBuffer,
        0L // EaLength
    );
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
        TryRescueProbeViaDeclaredTarget(FileName, policyResult, fileReadContext, accessCheck);
    }

    if (accessCheck.ShouldDenyAccess())
    {
        error = accessCheck.DenialError(ShouldDeniedReadsAsNotFound());
        reportedError = error;
        querySucceeded = FALSE;
    }

    ReportIfNeeded(accessCheck, fileOperationContext, policyResult, reportedError, error);

    SetLastError(error);
    return querySucceeded;
}

IMPLEMENTED(Detoured_NtClose)
NTSTATUS NTAPI Detoured_NtClose(_In_ HANDLE handle)
{

    // NtClose can be called in some surprising circumstances.
    // One that has arisen is in some particular exception handling stacks,
    // where KiUserExceptionDispatch is at the bottom; for some reason, the
    // TEB may have a null pointer for TLS, in which case querying Detoured_IsDisabled()
    // would AV. As a workaround, we just don't check it here (there's no harm in
    // dropping a handle overlay when trying to close the handle, anyway).
    //
    // Make sure the handle is closed after the object is marked for removal from the map.
    // This way the handle will never be assigned to a another object before removed from the map
    // (whenever the map is accessed, the closed handle list is drained).

    if (!IsNullOrInvalidHandle(handle))
    {
        // Remove the handle from the table directly (NtCreateFile is always monitored).
        // Pass true for recursiveCall, since we don't have anything in the handle drain list and call to drain it is not needed.
        CloseHandleOverlay(handle, true);
    }

    return Real_NtClose(handle);
}

IMPLEMENTED(Detoured_CreatePipe)
BOOL WINAPI Detoured_CreatePipe(
    _Out_          PHANDLE               hReadPipe,
    _Out_          PHANDLE               hWritePipe,
    _In_opt_       LPSECURITY_ATTRIBUTES lpPipeAttributes,
    _In_           DWORD                 nSize)
{
    // The reason for this scope check is that CreatePipe calls many other detoured APIs, e.g., NtOpenFile, and we do not want to have any reports
    // for file accesses from those APIs (they are not what the application calls).
    DetouredScope scope;
    return Real_CreatePipe(hReadPipe, hWritePipe, lpPipeAttributes, nSize);
}

/// <summary>
/// We are only detouring the FSCTL_GET_REPARSE_POINT control code in order to apply a proper translation if needed. This is in sync
/// with the treatment we give to GetFinalPathNameByHandle, where translations (if defined) are applied to the result.
/// Observe it is not necessary to enforce policies/report accesses for the FSCTL_GET_REPARSE_POINT case: a handle to the reparse point
/// source needs to be provided (which we presumably already detoured and reported) and the call returns a string with the target file path
/// without actually implying a file operation on it.
/// </summary>
IMPLEMENTED(Detoured_DeviceIoControl)
BOOL WINAPI Detoured_DeviceIoControl(
    _In_                HANDLE       hDevice,
    _In_                DWORD        dwIoControlCode,
    _In_opt_            LPVOID       lpInBuffer,
    _In_                DWORD        nInBufferSize,
    _Out_               LPVOID       lpOutBuffer,
    _In_                DWORD        nOutBufferSize,
    _Out_               LPDWORD      lpBytesReturned,
    _Out_               LPOVERLAPPED lpOverlapped
)
{
    DetouredScope scope;
    if (!scope.Detoured_IsDisabled() &&
        !IsNullOrInvalidHandle(hDevice) &&
        (dwIoControlCode == FSCTL_SET_REPARSE_POINT || dwIoControlCode == FSCTL_DELETE_REPARSE_POINT))
    {
        DWORD savedErr = GetLastError();
        wstring rawTargetPath;
        if (DetourGetFinalPathByHandle(hDevice, rawTargetPath) == ERROR_SUCCESS &&
            !IsNullOrEmptyW(rawTargetPath.c_str()) &&
            !IsSpecialDeviceName(rawTargetPath.c_str()))
        {
            wstring virtualTarget;
            const bool isOverlayBackingHandle = ReverseOverlayFinalPath(rawTargetPath, virtualTarget);
            const wstring& policyPath = isOverlayBackingHandle ? virtualTarget : rawTargetPath;

            FileOperationContext ioctlOpCtx(
                L"DeviceIoControl_ReparsePoint",
                GENERIC_WRITE,
                0,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_DIRECTORY,
                policyPath.c_str());

            PolicyResult devPolicy;
            if (!devPolicy.Initialize(policyPath.c_str()))
            {
                devPolicy.ReportIndeterminatePolicyAndSetLastError(ioctlOpCtx);
                return FALSE;
            }

            AccessCheckResult writeCheck = devPolicy.CheckWriteAccess();
            if (writeCheck.ShouldDenyAccess())
            {
                DWORD denyError = writeCheck.DenialError();
                ReportIfNeeded(writeCheck, ioctlOpCtx, devPolicy, denyError);
                writeCheck.SetLastErrorToDenialError();
                return FALSE;
            }

            // Under --write-overlay, disallow planting/removing reparse points directly on
            // a real in-cone handle (would mutate the real execroot rather than backing).
            if (!isOverlayBackingHandle && ShouldRedirectToOverlay(devPolicy))
            {
                ReportIfNeeded(writeCheck, ioctlOpCtx, devPolicy, ERROR_ACCESS_DENIED);
                SetLastError(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
        SetLastError(savedErr);
    }

    return Real_DeviceIoControl(
        hDevice,
        dwIoControlCode,
        lpInBuffer,
        nInBufferSize,
        lpOutBuffer,
        nOutBufferSize,
        lpBytesReturned,
        lpOverlapped);
}

#undef IMPLEMENTED
