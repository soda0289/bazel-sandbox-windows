// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "DetouredInternal.h"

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
            DWORD rawError = (readContext.Existence == FileExistence::Existent) ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
            ReportIfNeeded(readCheck, operationContext, policyResult, denyError, rawError);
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

    // Query the real (possibly overlay-backing) current directory into our own buffer,
    // retrying if another thread switches to a longer path between sizing and read so
    // we never fall back to an unmapped backing path.
    std::wstring real;
    for (int attempt = 0; ; ++attempt)
    {
        const DWORD realNeeded = Real_GetCurrentDirectoryW(0, nullptr);  // size incl null
        if (realNeeded == 0)
        {
            return 0;  // preserve GetLastError from the real API
        }
        real.assign(realNeeded, L'\0');
        const DWORD got = Real_GetCurrentDirectoryW(realNeeded, &real[0]);
        if (got == 0)
        {
            return 0;
        }
        if (got < realNeeded)
        {
            real.resize(got);
            break;
        }
        if (attempt >= 7)
        {
            SetLastError(ERROR_GEN_FAILURE);
            return 0;
        }
    }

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
        CloseHandleOverlay(handle);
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
                AccessCheckResult overlayDeny = AccessCheckResult::DenyOrWarn(RequestedAccess::Write);
                ReportIfNeeded(overlayDeny, ioctlOpCtx, devPolicy, ERROR_ACCESS_DENIED);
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
