// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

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
    if (CanonicalizeVirtualHandleFinalPath(fullPath, virtualFullPath))
    {
        fullPath = std::move(virtualFullPath);
    }
    path = CanonicalizedPath::Canonicalize(fullPath.c_str());

    SetLastError(lastError);

    return true;
}

static bool IsBlockedAfdObjectAttributes(POBJECT_ATTRIBUTES objectAttributes, wstring* outTarget = nullptr)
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
        if (outTarget != nullptr) *outTarget = std::move(rawName);
        return true;
    }
    if (objectAttributes->RootDirectory != nullptr)
    {
        wstring rootName;
        if (DetourGetFinalPathByHandle(objectAttributes->RootDirectory, rootName) == ERROR_SUCCESS &&
            bazelsandbox::IsAfdDeviceName(rootName.c_str()))
        {
            if (outTarget != nullptr) *outTarget = std::move(rootName);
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
                        if (outTarget != nullptr) *outTarget = std::move(combined);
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
                if (CanonicalizeVirtualHandleFinalPath(rootPath, virtualRoot))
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

static NTSTATUS DetoursNtCreateFileCommon(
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
    _In_     ULONG              EaLength,
    _In_     LPCWSTR            operationName,
    _In_     NtCreateFile_t     realFn)
{
    DetouredScope scope;

    // As a performance workaround, neuter the FILE_RANDOM_ACCESS hint (even if Detoured_IsDisabled() and there's another detoured API higher on the stack).
    // Prior investigations have shown that some tools do mention this hint, and as a result the cache manager holds on to pages more aggressively than
    // expected, even in very low memory conditions.
    CreateOptions &= ~FILE_RANDOM_ACCESS;

    wstring afdTarget;
    if (!scope.Detoured_IsDisabled() && IsBlockedAfdObjectAttributes(ObjectAttributes, &afdTarget))
    {
        ReportNetworkDenial(operationName, afdTarget.c_str(), ERROR_ACCESS_DENIED);
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    CanonicalizedPath path;

    if (scope.Detoured_IsDisabled() ||
        ObjectAttributes == nullptr ||
        !PathFromObjectAttributes(ObjectAttributes, FileAttributes, CreateOptions, path) ||
        IsSpecialDeviceName(path.GetPathString()))
    {
        return realFn(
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

    // BazelSandbox: under -n (all network blocked) deny socket creation at the
    // syscall layer. Winsock opens the AFD device to create a socket, so
    // blocking \Device\Afd here stops even code that bypasses ws2_32 and talks
    // to AFD directly. Under -N sockets must still be creatable (loopback), so
    // this hard block is limited to the all-blocked policy.
    if (bazelsandbox::IsAllNetworkBlocked() && bazelsandbox::IsAfdDeviceName(path.GetPathString()))
    {
        ReportNetworkDenial(operationName, path.GetPathString(), ERROR_ACCESS_DENIED);
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }

    DWORD win32Disposition = MapNtCreateDispositionToWin32Disposition(CreateDisposition);
    DWORD win32Options = MapNtCreateOptionsToWin32FileFlags(CreateOptions);

    FileOperationContext opContext(
        operationName,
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

    // We start with allow / ignore (no access requested) and then restrict based on read / write (maybe both, maybe neither!)
    AccessCheckResult accessCheck(RequestedAccess::None, ResultAction::Allow, ReportLevel::Ignore);
    DWORD error = ERROR_SUCCESS;

    // Note that write operations are quite sneaky, and can perhaps be implied by any of options, dispositions, or desired access.
    // (consider FILE_DELETE_ON_CLOSE, FILE_CREATE, FILE_OPEN_IF, and FILE_OVERWRITE).
    const bool ntDeleteOnClose = (CreateOptions & FILE_DELETE_ON_CLOSE) != 0;
    const bool ntDirectoryFile = (CreateOptions & FILE_DIRECTORY_FILE) != 0;
    LPCWSTR probeTargetPath = path.GetPathString();
    std::wstring ntProbeBacking;
    if (ShouldWriteOverlay())
    {
        ntProbeBacking = ResolveOverlayProbePath(policyResult);
        if (!ntProbeBacking.empty())
        {
            probeTargetPath = ntProbeBacking.c_str();
        }
    }
    const bool probeTargetInOverlay =
        !ntProbeBacking.empty() && IsPathInWriteOverlayBacking(ntProbeBacking);
    const bool existingDirOnDisk = IsHandleOrPathToDirectory(
        INVALID_HANDLE_VALUE, probeTargetPath, /*treatReparsePointAsFile*/ false,
        /*ref*/ opContext.OpenedFileOrDirectoryAttributes);
    const bool existingAnyOnDisk = opContext.OpenedFileOrDirectoryAttributes != INVALID_FILE_ATTRIBUTES;
    const bool hiddenRealTarget =
        !probeTargetInOverlay &&
        ntProbeBacking.empty() &&
        OverlayRealFileHiddenByFilter(policyResult);
    const bool visibleExistingDir = existingDirOnDisk && !hiddenRealTarget;
    const bool visibleExistingAny = existingAnyOnDisk && !hiddenRealTarget;

    if (ntDirectoryFile && (CreateDisposition == FILE_CREATE || (CreateDisposition == FILE_OPEN_IF && !visibleExistingDir)))
    {
        error = GetLastError();
        accessCheck = policyResult.CheckCreateDirectoryAccess();
        if (accessCheck.ShouldDenyAccess())
        {
            if (CreateDisposition == FILE_CREATE && visibleExistingDir)
            {
                AccessCheckResult asProbe = CreateDirectoryAsSafeProbe(opContext, policyResult, accessCheck);
                ReportIfNeeded(asProbe, opContext, policyResult, ERROR_ALREADY_EXISTS);
                SetLastError(error);
                return static_cast<NTSTATUS>(0xC0000035L); // STATUS_OBJECT_NAME_COLLISION
            }
            const bool maskRead = ShouldDeniedReadsAsNotFound();
            ReportIfNeeded(accessCheck, opContext, policyResult, accessCheck.DenialError(maskRead));
            accessCheck.SetLastErrorToDenialError(maskRead);
            return accessCheck.DenialNtStatus(maskRead);
        }
        SetLastError(error);
    }
    else if (ntDeleteOnClose ||
             WantsWriteAccess(opContext.DesiredAccess) ||
             CheckIfNtCreateDispositionImpliesWriteOrDelete(CreateDisposition) ||
             CheckIfNtCreateMayDeleteFile(CreateOptions, DesiredAccess) ||
             CreateDisposition == FILE_CREATE ||
             (CreateDisposition == FILE_OPEN_IF && !visibleExistingAny))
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

    if (ntDeleteOnClose && ShouldWriteOverlay())
    {
        std::wstring delBacking;
        OverlayDeleteAction delAction = ResolveOverlayDelete(policyResult, delBacking);
        if (delAction == OverlayDeleteAction::DenyAccess)
        {
            AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
            ReportIfNeeded(overlayDeny, opContext, policyResult, ERROR_ACCESS_DENIED);
            SetLastError(ERROR_ACCESS_DENIED);
            return DETOURS_STATUS_ACCESS_DENIED;
        }
        if (delAction == OverlayDeleteAction::NotFound &&
            (CreateDisposition == FILE_OPEN || CreateDisposition == FILE_OVERWRITE))
        {
            return static_cast<NTSTATUS>(0xC0000034L); // STATUS_OBJECT_NAME_NOT_FOUND
        }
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

    // Model W (write-overlay): resolve open routing before calling the OS.
    POBJECT_ATTRIBUTES effectiveObjectAttributes = ObjectAttributes;
    UNICODE_STRING overlayNtName;
    OBJECT_ATTRIBUTES overlayObjectAttributes;
    std::wstring overlayBackingNt;
    DWORD overlayFailError = ERROR_SUCCESS;
    bool overlayConstrainMaxAllowed = false;
    const OverlayOpenAction overlayAction =
        ResolveOverlayOpen(
            policyResult,
            DesiredAccess,
            win32Disposition,
            overlayBackingNt,
            &overlayFailError,
            &overlayConstrainMaxAllowed);
    if (overlayAction == OverlayOpenAction::FailAccessDenied)
    {
        AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
        ReportIfNeeded(overlayDeny, opContext, policyResult, ERROR_ACCESS_DENIED);
        SetLastError(ERROR_ACCESS_DENIED);
        return DETOURS_STATUS_ACCESS_DENIED;
    }
    const bool overlayHandled = (overlayAction != OverlayOpenAction::PassThrough);
    const bool openedFromBacking =
        (overlayAction == OverlayOpenAction::Redirect) && IsPathInWriteOverlayBacking(overlayBackingNt);
    NTSTATUS result = static_cast<NTSTATUS>(0);
    bool downgradedOpenIf = false;
    if (overlayAction == OverlayOpenAction::FailFileNotFound ||
        overlayAction == OverlayOpenAction::FailPathNotFound ||
        overlayAction == OverlayOpenAction::FailWithError)
    {
        if (FileHandle != nullptr) *FileHandle = INVALID_HANDLE_VALUE;
        if (overlayAction == OverlayOpenAction::FailWithError)
        {
            error = (overlayFailError != ERROR_SUCCESS)
                ? overlayFailError
                : static_cast<DWORD>(ERROR_ACCESS_DENIED);
            switch (error)
            {
            case ERROR_SHARING_VIOLATION:
                result = static_cast<NTSTATUS>(0xC0000043L); // STATUS_SHARING_VIOLATION
                break;
            case ERROR_LOCK_VIOLATION:
                result = static_cast<NTSTATUS>(0xC0000054L); // STATUS_FILE_LOCK_CONFLICT
                break;
            case ERROR_FILE_NOT_FOUND:
                result = static_cast<NTSTATUS>(0xC0000034L); // STATUS_OBJECT_NAME_NOT_FOUND
                break;
            case ERROR_PATH_NOT_FOUND:
                result = static_cast<NTSTATUS>(0xC000003AL); // STATUS_OBJECT_PATH_NOT_FOUND
                break;
            case ERROR_ALREADY_EXISTS:
            case ERROR_FILE_EXISTS:
                result = static_cast<NTSTATUS>(0xC0000035L); // STATUS_OBJECT_NAME_COLLISION
                break;
            case ERROR_INVALID_NAME:
            case ERROR_FILENAME_EXCED_RANGE:
                result = static_cast<NTSTATUS>(0xC0000033L); // STATUS_OBJECT_NAME_INVALID
                break;
            case ERROR_DIRECTORY:
                result = static_cast<NTSTATUS>(0xC0000103L); // STATUS_NOT_A_DIRECTORY
                break;
            case ERROR_DISK_FULL:
            case ERROR_HANDLE_DISK_FULL:
                result = static_cast<NTSTATUS>(0xC000007FL); // STATUS_DISK_FULL
                break;
            case ERROR_DISK_QUOTA_EXCEEDED:
                result = static_cast<NTSTATUS>(0xC0000044L); // STATUS_QUOTA_EXCEEDED
                break;
            case ERROR_NOT_ENOUGH_MEMORY:
            case ERROR_OUTOFMEMORY:
            case ERROR_NO_SYSTEM_RESOURCES:
                result = static_cast<NTSTATUS>(0xC000009AL); // STATUS_INSUFFICIENT_RESOURCES
                break;
            default:
                result = DETOURS_STATUS_ACCESS_DENIED;
                break;
            }
        }
        else
        {
            result = (overlayAction == OverlayOpenAction::FailFileNotFound)
                ? static_cast<NTSTATUS>(0xC0000034L)  // STATUS_OBJECT_NAME_NOT_FOUND
                : static_cast<NTSTATUS>(0xC000003AL); // STATUS_OBJECT_PATH_NOT_FOUND
        }
    }
    else
    {
        if (overlayAction == OverlayOpenAction::Redirect)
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

        // Close TOCTOU on read-only paths: if FILE_OPEN_IF bypassed create/write checks
        // solely because the target existed at probe time, pass FILE_OPEN to the kernel.
        if ((desiredAccess & MAXIMUM_ALLOWED) != 0 &&
            (overlayConstrainMaxAllowed || !openedFromBacking))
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

        ULONG effectiveCreateDisposition = CreateDisposition;
        if (CreateDisposition == FILE_OPEN_IF &&
            !WantsWriteAccess(opContext.DesiredAccess))
        {
            DWORD savedErr = GetLastError();
            const bool createDenied = ntDirectoryFile
                ? policyResult.CheckCreateDirectoryAccess().ShouldDenyAccess()
                : policyResult.CheckWriteAccess().ShouldDenyAccess();
            SetLastError(savedErr);
            if (createDenied)
            {
                effectiveCreateDisposition = FILE_OPEN;
                downgradedOpenIf = true;
            }
        }

        result = realFn(
            FileHandle,
            desiredAccess,
            effectiveObjectAttributes,
            IoStatusBlock,
            AllocationSize,
            FileAttributes,
            sharedAccess,
            effectiveCreateDisposition,
            CreateOptions,
            EaBuffer,
            EaLength);

        error = GetLastError();
    }

    if (downgradedOpenIf &&
        (result == static_cast<NTSTATUS>(0xC0000034L) ||
         result == static_cast<NTSTATUS>(0xC000003AL)))
    {
        accessCheck = ntDirectoryFile
            ? policyResult.CheckCreateDirectoryAccess()
            : policyResult.CheckWriteAccess();
        if (accessCheck.ShouldDenyAccess())
        {
            const bool maskRead = ShouldDeniedReadsAsNotFound();
            ReportIfNeeded(accessCheck, opContext, policyResult, accessCheck.DenialError(maskRead));
            accessCheck.SetLastErrorToDenialError(maskRead);
            return accessCheck.DenialNtStatus(maskRead);
        }
    }

    if (!NT_SUCCESS(result))
    {
        FileReadContext readContext;
        readContext.InferExistenceFromNtStatus(result);
        readContext.OpenedDirectory = IsHandleOrPathToDirectory(
            INVALID_HANDLE_VALUE, // Do not use *FileHandle because even though it is not NT_SUCCESS, *FileHandle can be different from INVALID_HANDLE_VALUE
            path.GetPathString(),
            /*treatReparsePointAsFile*/ false,
            /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

        if (WantsReadAccess(opContext.DesiredAccess))
        {
            AccessCheckResult readCheck = policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext);
            accessCheck = (!accessCheck.ShouldDenyAccess() && readCheck.ShouldDenyAccess())
                              ? readCheck
                              : AccessCheckResult::Combine(accessCheck, readCheck);
        }
        else if (WantsProbeOnlyAccess(opContext.DesiredAccess))
        {
            AccessCheckResult probeCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext);
            accessCheck = (!accessCheck.ShouldDenyAccess() && probeCheck.ShouldDenyAccess())
                              ? probeCheck
                              : AccessCheckResult::Combine(accessCheck, probeCheck);
        }

        const DWORD ntDosError = RtlNtStatusToDosError(result);
        ReportIfNeeded(accessCheck, opContext, policyResult, ntDosError,
                       !overlayHandled ? ntDosError : kUnknownRawError);

        SetLastError(error);
        return result;
    }

    FileReadContext readContext;
    readContext.InferExistenceFromNtStatus(result);
    readContext.OpenedDirectory = IsHandleOrPathToDirectory(*FileHandle, path.GetPathString(), /*treatReparsePointAsFile*/ false, /*ref*/ opContext.OpenedFileOrDirectoryAttributes);

    if (WantsReadAccess(opContext.DesiredAccess))
    {
        AccessCheckResult readCheck = policyResult.CheckReadAccess(RequestedReadAccess::Read, readContext);
        accessCheck = (!accessCheck.ShouldDenyAccess() && readCheck.ShouldDenyAccess())
                          ? readCheck
                          : AccessCheckResult::Combine(accessCheck, readCheck);
    }
    else if (WantsProbeOnlyAccess(opContext.DesiredAccess))
    {
        AccessCheckResult probeCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext);
        accessCheck = (!accessCheck.ShouldDenyAccess() && probeCheck.ShouldDenyAccess())
                          ? probeCheck
                          : AccessCheckResult::Combine(accessCheck, probeCheck);
    }

    bool isHandleToReparsePoint = (CreateOptions & FILE_OPEN_REPARSE_POINT) != 0;
    bool hasValidHandle = NT_SUCCESS(result) && !IsNullOrInvalidHandle(*FileHandle);

    // Handle-resolution read fallback (bazel-sandbox-windows). See Detoured_CreateFileW:
    // a denied literal path may be a symlink/junction (or reached through one) whose real
    // target IS a granted input. Only DECLARED inputs (carrying DeclaredInput) are rescued.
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
        RegisterHandleOverlay(*FileHandle, accessCheck, policyResult, handleType, openedFromBacking);
    }

    ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result),
                   !overlayHandled ? static_cast<DWORD>(ERROR_SUCCESS) : kUnknownRawError);

    SetLastError(error);
    return result;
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
    return DetoursNtCreateFileCommon(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
        CreateOptions, EaBuffer, EaLength, L"ZwCreateFile", Real_ZwCreateFile);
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
// Isolated in a C++ destructor-free helper so MSVC /EHsc permits __try/__except
// while replicating the NT kernel's ProbeForWrite alignment and fault status codes.
static NTSTATUS CopyQueryAttributesBufferSafe(
    PVOID callerBuf,
    const void* scratchBuf,
    size_t infoSize)
{
    if ((reinterpret_cast<ULONG_PTR>(callerBuf) & 7u) != 0)
    {
        return static_cast<NTSTATUS>(0x80000002L);  // STATUS_DATATYPE_MISALIGNMENT
    }
    __try
    {
        memcpy(callerBuf, scratchBuf, infoSize);
        return 0;  // STATUS_SUCCESS
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return static_cast<NTSTATUS>(0xC0000005L);  // STATUS_ACCESS_VIOLATION
    }
}

static NTSTATUS DetoursNtQueryAttributesCommon(
    POBJECT_ATTRIBUTES ObjectAttributes,
    PVOID FileInformation,
    LPCWSTR operationName,
    size_t attrOffset,
    size_t infoSize,
    NtQueryFullAttributesFile_t realFn)
{
    DetouredScope scope;
    CanonicalizedPath path;

    if (scope.Detoured_IsDisabled() ||
        ObjectAttributes == nullptr ||
        FileInformation == nullptr ||
        !PathFromObjectAttributes(ObjectAttributes, 0, 0, path) ||
        IsSpecialDeviceName(path.GetPathString()))
    {
        return realFn(ObjectAttributes, FileInformation);
    }

    if ((reinterpret_cast<ULONG_PTR>(FileInformation) & 7u) != 0)
    {
        return static_cast<NTSTATUS>(0x80000002L);  // STATUS_DATATYPE_MISALIGNMENT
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
    const std::wstring win32RescueTarget =
        !overlayProbe.empty() ? overlayProbe : std::wstring(path.GetPathString());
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

    alignas(8) BYTE scratchInfo[64] = {};
    PVOID queryTarget = (FileInformation != nullptr) ? static_cast<PVOID>(scratchInfo) : nullptr;
    NTSTATUS result = realFn(effectiveObjectAttributes, queryTarget);

    FileReadContext readContext;
    readContext.InferExistenceFromNtStatus(result);
    readContext.OpenedDirectory = false;
    if (result >= 0 && queryTarget != nullptr)
    {
        DWORD fileAttributes = *(const DWORD*)((const BYTE*)queryTarget + attrOffset);
        readContext.OpenedDirectory = IsDirectoryFromAttributes(
            fileAttributes,
            false);
        opContext.OpenedFileOrDirectoryAttributes = fileAttributes;
    }

    AccessCheckResult accessCheck = policyResult.CheckReadAccess(RequestedReadAccess::Probe, readContext);
    if (result >= 0 && accessCheck.ShouldDenyAccess())
    {
        TryRescueProbeViaDeclaredTarget(win32RescueTarget.c_str(), policyResult, readContext, accessCheck);
    }

    const DWORD rawError = RtlNtStatusToDosError(result);
    if (accessCheck.ShouldDenyAccess())
    {
        // Mask denied read/probes as NOT_FOUND under --filter-inputs, matching the
        // CreateFile/GetFileAttributes read paths, so a hidden undeclared input is
        // consistently absent to existence probes without touching FileInformation.
        result = accessCheck.DenialNtStatus(ShouldDeniedReadsAsNotFound());
    }
    else if (result >= 0 && FileInformation != nullptr)
    {
        result = CopyQueryAttributesBufferSafe(FileInformation, scratchInfo, infoSize);
    }

    ReportIfNeeded(accessCheck, opContext, policyResult, RtlNtStatusToDosError(result), rawError);

    return result;
}

IMPLEMENTED(Detoured_NtQueryAttributesFile)
NTSTATUS NTAPI Detoured_NtQueryAttributesFile(
    _In_  POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PVOID              FileInformation)
{
    // FILE_BASIC_INFORMATION: 4 x LARGE_INTEGER (32 bytes) + ULONG FileAttributes + pad = 40 bytes.
    return DetoursNtQueryAttributesCommon(
        ObjectAttributes, FileInformation, L"NtQueryAttributesFile", 32, 40, Real_NtQueryAttributesFile);
}

IMPLEMENTED(Detoured_NtQueryFullAttributesFile)
NTSTATUS NTAPI Detoured_NtQueryFullAttributesFile(
    _In_  POBJECT_ATTRIBUTES ObjectAttributes,
    _Out_ PVOID              FileInformation)
{
    // FILE_NETWORK_OPEN_INFORMATION: 6 x LARGE_INTEGER (48 bytes) + 2 x ULONG = 56 bytes.
    return DetoursNtQueryAttributesCommon(
        ObjectAttributes, FileInformation, L"NtQueryFullAttributesFile", 48, 56, Real_NtQueryFullAttributesFile);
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
    return DetoursNtCreateFileCommon(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
        CreateOptions, EaBuffer, EaLength, L"NtCreateFile", Real_NtCreateFile);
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

