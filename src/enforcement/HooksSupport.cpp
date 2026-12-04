// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

/// <summary>
/// Checks if a file is a reparse point by calling <code>GetFileAttributesW</code>.
/// </summary>
bool IsReparsePoint(_In_ LPCWSTR lpFileName, _In_ HANDLE hFile)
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
DWORD DetourGetFinalPathByHandle(_In_ HANDLE hFile, _Inout_ wstring& fullPath)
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
bool GetFileAttributesByPath(_In_ LPCWSTR lpFileName, _Out_ DWORD& attributes)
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
bool GetFileAttributesByHandle(_In_ HANDLE hFile, _Out_ DWORD& attributes)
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
bool IsDirectoryFromAttributes(_In_ DWORD attributes, _In_ bool treatReparsePointAsFile)
{
    bool isDirectory = attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return isDirectory && (!treatReparsePointAsFile || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0);
}

/// <summary>
/// Returns file attributes for a file or directory based on the isDirectory condition.
/// </summary>
DWORD GetAttributesForFileOrDirectory(bool isDirectory)
{
    return FILE_ATTRIBUTE_NORMAL | (isDirectory ? FILE_ATTRIBUTE_DIRECTORY : 0UL);
}

/// <summary>
/// Checks if a path or handle is a directory given a set of attributes. Note that fileOrDirectoryAttribute is not affected by treatReparsePointAsFile.
/// </summary>
bool IsHandleOrPathToDirectory(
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
bool ValidateMoveDirectory(
    _In_      LPCWSTR                  sourceContext,
    _In_      LPCWSTR                  destinationContext,
    _In_      LPCWSTR                  lpExistingFileName,
    _In_opt_  LPCWSTR                  lpNewFileName)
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

    for (const auto& elem : filesAndDirectories)
    {
        wstring file = elem.first;
        const DWORD& fileAttributes = elem.second;

        // Validate deletion of source.
        wstring normalizedSourceFile = NormalizePath(file);
        FileOperationContext sourceOpContext = FileOperationContext(
            sourceContext,
            DELETE,
            0,
            OPEN_EXISTING,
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
                FILE_ATTRIBUTE_NORMAL | (fileAttributes & FILE_ATTRIBUTE_DIRECTORY),
                normalizedTargetFile.c_str());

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
                DWORD denyError = destAccessCheck.DenialError();
                ReportIfNeeded(destAccessCheck, destinationOpContext, destPolicyResult, denyError);
                destAccessCheck.SetLastErrorToDenialError();
                return false;
            }
        }
    }

    SetLastError(error);

    return true;
}

bool TryGetFileNameFromFileInformation(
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
        if (CanonicalizeVirtualHandleFinalPath(dirPath, virtualDirPath))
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

// GetFileAttributesExW, exact FindFirstFileExW, or GetFileInformationByName) traverses
// an un-granted junction or symlink, check whether the final target is an explicitly
// declared input (-r/-w). Matches Detoured_CreateFileW and CheckCompoundSourceReadPreOp.
void TryRescueProbeViaDeclaredTarget(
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

// Evaluates pre-operation read access on a compound Win32 operation's source path
// (CopyFileExW, CopyFile2, CreateHardLinkW, ReplaceFileW) BEFORE mutating or creating
// any destination path, preserving CreateFileW's DeclaredInput reparse-target fallback.
AccessCheckResult CheckCompoundSourceReadPreOp(
    LPCWSTR effectiveSourcePath,
    const PolicyResult& sourcePolicyResult,
    bool followReparse,
    FileReadContext& outReadContext,
    bool* outRescuedByDeclaredTarget)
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
AccessCheckResult CreateDirectoryAsSafeProbe(FileOperationContext& opContext, const PolicyResult& policyResult, const AccessCheckResult& writeAccessCheck)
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

