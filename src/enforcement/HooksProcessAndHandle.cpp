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
        const bool imageInOverlay =
            !overlayImagePath.empty() && ExistsAsFile(overlayImagePath.c_str());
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

        // Phase 7 sibling DLL staging: if the target PE executable lives inside the
        // sandboxed execroot and either spans mapped configs (`bazel-out\cfg\...`) or
        // shares a directory with undeclared `.dll`s, stage the executable + visible
        // sibling files into `<exeStageDir>\<pid>-<seq>\<relDir>` so ntdll's pre-DllMain
        // static PE import loader finds cross-config `.dll`s and cannot load undeclared
        // `.dll`s.
        bool childStageFailed = false;
        std::wstring stagedChildExe =
            MaybeStageChildExecutableWithSiblings(policyResult, overlayImagePath, &childStageFailed);
        if (childStageFailed)
        {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        if (!stagedChildExe.empty())
        {
            overlayImagePath = std::move(stagedChildExe);
            effectiveApplicationName = overlayImagePath.c_str();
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

static BOOL Detoured_CreateProcessCommonA(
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

    UnicodeConverter desktop(lpStartupInfo != nullptr ? lpStartupInfo->lpDesktop : nullptr);
    UnicodeConverter title(lpStartupInfo != nullptr ? lpStartupInfo->lpTitle : nullptr);

    STARTUPINFOEXW startupInfoEx = {};
    LPSTARTUPINFOW startupInfoPtr = nullptr;
    if (lpStartupInfo != nullptr)
    {
        const bool isExtended =
            (dwCreationFlags & EXTENDED_STARTUPINFO_PRESENT) != 0 &&
            lpStartupInfo->cb >= sizeof(STARTUPINFOEXA);
        startupInfoEx.StartupInfo.cb = isExtended ? sizeof(STARTUPINFOEXW) : sizeof(STARTUPINFOW);
        startupInfoEx.StartupInfo.lpReserved = NULL;
        startupInfoEx.StartupInfo.lpDesktop = desktop.GetMutableString();
        startupInfoEx.StartupInfo.lpTitle = title.GetMutableString();
        startupInfoEx.StartupInfo.dwX = lpStartupInfo->dwX;
        startupInfoEx.StartupInfo.dwY = lpStartupInfo->dwY;
        startupInfoEx.StartupInfo.dwXSize = lpStartupInfo->dwXSize;
        startupInfoEx.StartupInfo.dwYSize = lpStartupInfo->dwYSize;
        startupInfoEx.StartupInfo.dwXCountChars = lpStartupInfo->dwXCountChars;
        startupInfoEx.StartupInfo.dwYCountChars = lpStartupInfo->dwYCountChars;
        startupInfoEx.StartupInfo.dwFillAttribute = lpStartupInfo->dwFillAttribute;
        startupInfoEx.StartupInfo.dwFlags = lpStartupInfo->dwFlags;
        startupInfoEx.StartupInfo.wShowWindow = lpStartupInfo->wShowWindow;
        startupInfoEx.StartupInfo.cbReserved2 = lpStartupInfo->cbReserved2;
        startupInfoEx.StartupInfo.lpReserved2 = lpStartupInfo->lpReserved2;
        startupInfoEx.StartupInfo.hStdInput = lpStartupInfo->hStdInput;
        startupInfoEx.StartupInfo.hStdOutput = lpStartupInfo->hStdOutput;
        startupInfoEx.StartupInfo.hStdError = lpStartupInfo->hStdError;
        if (isExtended)
        {
            startupInfoEx.lpAttributeList =
                reinterpret_cast<const STARTUPINFOEXA*>(lpStartupInfo)->lpAttributeList;
        }
        startupInfoPtr = &startupInfoEx.StartupInfo;
    }

    return Detoured_CreateProcessCommonW(
        hToken,
        applicationName,
        commandLine.GetMutableString(),
        lpProcessAttributes,
        lpThreadAttributes,
        bInheritHandles,
        dwCreationFlags,
        lpEnvironment,
        currentDirectory,
        startupInfoPtr,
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
    return Detoured_CreateProcessCommonA(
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
    return Detoured_CreateProcessCommonW(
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
    return Detoured_CreateProcessCommonA(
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

static bool QueryVirtualCurrentDirectoryW(std::wstring& outReport)
{
    std::wstring real;
    wchar_t stackBuf[MAX_PATH + 1];
    DWORD got = Real_GetCurrentDirectoryW(MAX_PATH + 1, stackBuf);
    if (got == 0)
    {
        return false; // preserve GetLastError from the real API
    }
    if (got <= MAX_PATH)
    {
        real.assign(stackBuf, got);
    }
    else
    {
        DWORD cap = got + 64;
        for (;;)
        {
            real.assign(cap, L'\0');
            got = Real_GetCurrentDirectoryW(cap, &real[0]);
            if (got == 0)
            {
                return false;
            }
            if (got < cap)
            {
                real.resize(got);
                break;
            }
            cap = got + 64;
        }
    }

    // If the current directory lives in this action's overlay backing store, report the
    // logical execroot (virtual) path instead, so raw Win32 cwd reads (GetCurrentDirectory,
    // Go's os.Getwd, Rust's current_dir, the CRT's _wgetcwd, ...) are hermetic. Paths not
    // under the backing store are reported verbatim - identical to the real API.
    if (ReverseOverlayFinalPath(real, outReport))
    {
        // ReverseOverlayFinalPath preserves any \\?\ prefix; strip it so callers observe a
        // plain drive-letter path (the virtual execroot is never an extended-length path).
        if (outReport.rfind(L"\\\\?\\", 0) == 0)
        {
            outReport.erase(0, 4);
        }
    }
    else
    {
        outReport = std::move(real);
    }
    return true;
}

IMPLEMENTED(Detoured_GetCurrentDirectoryW)
DWORD WINAPI Detoured_GetCurrentDirectoryW(
    _In_  DWORD   nBufferLength,
    _Out_writes_opt_(nBufferLength) LPWSTR lpBuffer)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        // Nested inside another detour (e.g. our own overlay helpers): report the
        // real backing current directory unchanged - the engine relies on that.
        return Real_GetCurrentDirectoryW(nBufferLength, lpBuffer);
    }

    std::wstring report;
    if (!QueryVirtualCurrentDirectoryW(report))
    {
        return 0;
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
    DetouredScope scope;
    if (scope.Detoured_IsDisabled())
    {
        return Real_GetCurrentDirectoryA(nBufferLength, lpBuffer);
    }

    if (!ShouldWriteOverlay())
    {
        // Write-overlay is the only reason to detour the ANSI variant: when it is off
        // the real API already reports the correct current directory, so just forward.
        return Real_GetCurrentDirectoryA(nBufferLength, lpBuffer);
    }

    std::wstring report;
    if (!QueryVirtualCurrentDirectoryW(report))
    {
        return 0;
    }

    // Always compute the exact encoded multibyte size (important for UTF-8 ACP and
    // DBCS code pages where byte length exceeds the UTF-16 code-unit count).
    int numCharsRequiredIncTerminatingNull = WideCharToMultiByte(
        CP_ACP,
        0,
        report.c_str(),
        -1,
        NULL,
        0,
        NULL,
        NULL);
    if (numCharsRequiredIncTerminatingNull <= 0)
    {
        return 0;
    }

    if (lpBuffer != nullptr && (unsigned)numCharsRequiredIncTerminatingNull <= nBufferLength)
    {
        int numCharsWritten = WideCharToMultiByte(
            CP_ACP,
            0,
            report.c_str(),
            -1,
            lpBuffer,
            (int)nBufferLength,
            NULL,
            NULL);

        if (numCharsWritten <= 0)
        {
            return 0;
        }

        // On success GetCurrentDirectory returns the length EXCLUDING the null.
        return (DWORD)(numCharsWritten - 1);
    }

    // Buffer too small (or NULL): return required size INCLUDING the null.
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

    // Model W + Path Mapping: canonicalize overlay-backing, exe-stage, and mapped
    // `bazel-out\<C_i>\...` physical paths back to their virtual execroot paths so
    // canonicalization-based tools (JVM classloader, fs.realpathSync, clang `.d`
    // depfiles, std::filesystem::canonical) never leak private overlay or config-hash
    // segments.
    wstring overlayVirtual;
    if (CanonicalizeVirtualHandleFinalPath(nonNormalizedPath, overlayVirtual))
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

static bool QueryCanonicalModuleFileNameW(HMODULE hModule, wstring& outPath, DWORD& outRawErr)
{
    wchar_t stackBuf[MAX_PATH + 1];
    SetLastError(ERROR_SUCCESS);
    DWORD got = Real_GetModuleFileNameW(hModule, stackBuf, ARRAYSIZE(stackBuf));
    DWORD err = GetLastError();
    if (got == 0)
    {
        outRawErr = err;
        return false;
    }
    wstring raw;
    if (got < ARRAYSIZE(stackBuf) && err != ERROR_INSUFFICIENT_BUFFER)
    {
        raw.assign(stackBuf, got);
    }
    else
    {
        DWORD cap = 1024;
        while (cap <= 65536)
        {
            raw.assign(cap, L'\0');
            SetLastError(ERROR_SUCCESS);
            got = Real_GetModuleFileNameW(hModule, &raw[0], cap);
            err = GetLastError();
            if (got == 0)
            {
                outRawErr = err;
                return false;
            }
            if (got < cap && err != ERROR_INSUFFICIENT_BUFFER)
            {
                raw.resize(got);
                break;
            }
            cap *= 2;
        }
        if (got >= raw.size())
        {
            raw.resize(got);
        }
    }

    wstring virt;
    if (CanonicalizeVirtualHandleFinalPath(raw, virt))
    {
        if (raw.rfind(L"\\\\?\\", 0) != 0)
        {
            if (virt.rfind(L"\\\\?\\", 0) == 0)
            {
                virt.erase(0, 4);
            }
        }
        else
        {
            virt = PlainOverlayChildPath(virt);
        }
        outPath = std::move(virt);
    }
    else
    {
        outPath = std::move(raw);
    }
    outRawErr = ERROR_SUCCESS;
    return true;
}

IMPLEMENTED(Detoured_GetModuleFileNameW)
DWORD WINAPI Detoured_GetModuleFileNameW(
    _In_opt_ HMODULE hModule,
    _Out_    LPWSTR  lpFilename,
    _In_     DWORD   nSize)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || !ShouldWriteOverlay())
    {
        return Real_GetModuleFileNameW(hModule, lpFilename, nSize);
    }
    if (nSize == 0 || lpFilename == nullptr)
    {
        return Real_GetModuleFileNameW(hModule, lpFilename, nSize);
    }

    wstring path;
    DWORD rawErr = ERROR_SUCCESS;
    if (!QueryCanonicalModuleFileNameW(hModule, path, rawErr))
    {
        SetLastError(rawErr);
        return 0;
    }

    if (path.size() < nSize)
    {
        memcpy(lpFilename, path.c_str(), (path.size() + 1) * sizeof(wchar_t));
        SetLastError(ERROR_SUCCESS);
        return static_cast<DWORD>(path.size());
    }

    memcpy(lpFilename, path.c_str(), (nSize - 1) * sizeof(wchar_t));
    lpFilename[nSize - 1] = L'\0';
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return nSize;
}

IMPLEMENTED(Detoured_GetModuleFileNameA)
DWORD WINAPI Detoured_GetModuleFileNameA(
    _In_opt_ HMODULE hModule,
    _Out_    LPSTR   lpFilename,
    _In_     DWORD   nSize)
{
    DetouredScope scope;
    if (scope.Detoured_IsDisabled() || !ShouldWriteOverlay())
    {
        return Real_GetModuleFileNameA(hModule, lpFilename, nSize);
    }
    if (nSize == 0 || lpFilename == nullptr)
    {
        return Real_GetModuleFileNameA(hModule, lpFilename, nSize);
    }

    wstring widePath;
    DWORD rawErr = ERROR_SUCCESS;
    if (!QueryCanonicalModuleFileNameW(hModule, widePath, rawErr))
    {
        SetLastError(rawErr);
        return 0;
    }

    int neededWithNull = WideCharToMultiByte(
        CP_ACP, 0, widePath.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (neededWithNull <= 0)
    {
        return Real_GetModuleFileNameA(hModule, lpFilename, nSize);
    }

    if (static_cast<DWORD>(neededWithNull) <= nSize)
    {
        int written = WideCharToMultiByte(
            CP_ACP, 0, widePath.c_str(), -1, lpFilename, static_cast<int>(nSize), nullptr, nullptr);
        if (written <= 0)
        {
            return 0;
        }
        SetLastError(ERROR_SUCCESS);
        return static_cast<DWORD>(written - 1);
    }

    std::string fullAnsi(static_cast<size_t>(neededWithNull), '\0');
    WideCharToMultiByte(
        CP_ACP, 0, widePath.c_str(), -1, &fullAnsi[0], neededWithNull, nullptr, nullptr);
    memcpy(lpFilename, fullAnsi.data(), nSize - 1);
    lpFilename[nSize - 1] = '\0';
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return nSize;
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

#ifndef SYMLINK_FLAG_RELATIVE
#define SYMLINK_FLAG_RELATIVE 0x00000001
#endif

static BOOL MaybeTranslateReparseDataBuffer(
    _Inout_updates_bytes_(nOutBufferSize) LPVOID lpOutBuffer,
    _In_ DWORD nOutBufferSize,
    _Inout_opt_ LPDWORD lpBytesReturned,
    _In_ DWORD rawBytesReturned)
{
    const size_t availBytes = (std::min<size_t>)(rawBytesReturned, nOutBufferSize);
    const size_t genericHdrBytes = FIELD_OFFSET(REPARSE_DATA_BUFFER, GenericReparseBuffer);
    if (availBytes < genericHdrBytes)
    {
        return TRUE;
    }

    auto* rdb = static_cast<PREPARSE_DATA_BUFFER>(lpOutBuffer);
    const ULONG tag = rdb->ReparseTag;
    size_t pathBufOffset = 0;
    USHORT subOff = 0;
    USHORT subLen = 0;
    USHORT printOff = 0;
    USHORT printLen = 0;
    bool includeTerminatingNuls = false;

    if (tag == IO_REPARSE_TAG_MOUNT_POINT)
    {
        pathBufOffset = FIELD_OFFSET(REPARSE_DATA_BUFFER, MountPointReparseBuffer.PathBuffer);
        if (availBytes < pathBufOffset) return TRUE;
        subOff = rdb->MountPointReparseBuffer.SubstituteNameOffset;
        subLen = rdb->MountPointReparseBuffer.SubstituteNameLength;
        printOff = rdb->MountPointReparseBuffer.PrintNameOffset;
        printLen = rdb->MountPointReparseBuffer.PrintNameLength;
        includeTerminatingNuls = true;
    }
    else if (tag == IO_REPARSE_TAG_SYMLINK)
    {
        pathBufOffset = FIELD_OFFSET(REPARSE_DATA_BUFFER, SymbolicLinkReparseBuffer.PathBuffer);
        if (availBytes < pathBufOffset) return TRUE;
        if ((rdb->SymbolicLinkReparseBuffer.Flags & SYMLINK_FLAG_RELATIVE) != 0)
        {
            return TRUE;
        }
        subOff = rdb->SymbolicLinkReparseBuffer.SubstituteNameOffset;
        subLen = rdb->SymbolicLinkReparseBuffer.SubstituteNameLength;
        printOff = rdb->SymbolicLinkReparseBuffer.PrintNameOffset;
        printLen = rdb->SymbolicLinkReparseBuffer.PrintNameLength;
        includeTerminatingNuls = false;
    }
    else
    {
        return TRUE;
    }

    if ((subOff % sizeof(WCHAR)) != 0 || (subLen % sizeof(WCHAR)) != 0 ||
        (printOff % sizeof(WCHAR)) != 0 || (printLen % sizeof(WCHAR)) != 0 ||
        pathBufOffset + subOff + subLen > availBytes ||
        pathBufOffset + printOff + printLen > availBytes)
    {
        return TRUE;
    }

    const auto* pathChars = reinterpret_cast<const WCHAR*>(
        static_cast<const BYTE*>(lpOutBuffer) + pathBufOffset);
    std::wstring subName(pathChars + (subOff / sizeof(WCHAR)), subLen / sizeof(WCHAR));
    std::wstring printName(pathChars + (printOff / sizeof(WCHAR)), printLen / sizeof(WCHAR));

    std::wstring mappedSub;
    std::wstring mappedPrint;
    const bool subChanged = !subName.empty() && CanonicalizeVirtualHandleFinalPath(subName, mappedSub);
    const bool printChanged = !printName.empty() && CanonicalizeVirtualHandleFinalPath(printName, mappedPrint);
    if (!subChanged && !printChanged)
    {
        return TRUE;
    }

    const std::wstring& finalSub = subChanged ? mappedSub : subName;
    const std::wstring& finalPrint = printChanged ? mappedPrint : printName;
    const size_t subBytes = finalSub.size() * sizeof(WCHAR);
    const size_t printBytes = finalPrint.size() * sizeof(WCHAR);
    const size_t nulBytes = includeTerminatingNuls ? sizeof(WCHAR) : 0;
    const size_t newPrintOff = subBytes + nulBytes;
    const size_t payloadBytes = newPrintOff + printBytes + nulBytes;
    const size_t metaBytes = pathBufOffset - genericHdrBytes;
    const size_t newReparseDataLen = metaBytes + payloadBytes;
    const size_t totalBytes = genericHdrBytes + newReparseDataLen;

    constexpr size_t kMaxUshort = 0xFFFFu;
    if (subBytes > kMaxUshort || printBytes > kMaxUshort ||
        newPrintOff > kMaxUshort || newReparseDataLen > kMaxUshort)
    {
        return TRUE;
    }

    if (totalBytes > nOutBufferSize)
    {
        if (lpBytesReturned != nullptr)
        {
            *lpBytesReturned = static_cast<DWORD>(totalBytes);
        }
        SetLastError(ERROR_MORE_DATA);
        return FALSE;
    }

    DWORD savedErr = GetLastError();
    rdb->ReparseDataLength = static_cast<USHORT>(newReparseDataLen);
    auto* outBytes = static_cast<BYTE*>(lpOutBuffer) + pathBufOffset;
    if (tag == IO_REPARSE_TAG_MOUNT_POINT)
    {
        rdb->MountPointReparseBuffer.SubstituteNameOffset = 0;
        rdb->MountPointReparseBuffer.SubstituteNameLength = static_cast<USHORT>(subBytes);
        rdb->MountPointReparseBuffer.PrintNameOffset = static_cast<USHORT>(newPrintOff);
        rdb->MountPointReparseBuffer.PrintNameLength = static_cast<USHORT>(printBytes);
    }
    else
    {
        rdb->SymbolicLinkReparseBuffer.SubstituteNameOffset = 0;
        rdb->SymbolicLinkReparseBuffer.SubstituteNameLength = static_cast<USHORT>(subBytes);
        rdb->SymbolicLinkReparseBuffer.PrintNameOffset = static_cast<USHORT>(newPrintOff);
        rdb->SymbolicLinkReparseBuffer.PrintNameLength = static_cast<USHORT>(printBytes);
    }

    if (subBytes > 0)
    {
        memcpy(outBytes, finalSub.data(), subBytes);
    }
    if (includeTerminatingNuls)
    {
        *reinterpret_cast<WCHAR*>(outBytes + subBytes) = L'\0';
    }
    if (printBytes > 0)
    {
        memcpy(outBytes + newPrintOff, finalPrint.data(), printBytes);
    }
    if (includeTerminatingNuls)
    {
        *reinterpret_cast<WCHAR*>(outBytes + newPrintOff + printBytes) = L'\0';
    }
    if (lpBytesReturned != nullptr)
    {
        *lpBytesReturned = static_cast<DWORD>(totalBytes);
    }
    SetLastError(savedErr);
    return TRUE;
}

/// <summary>
/// Detours FSCTL_SET_REPARSE_POINT / FSCTL_DELETE_REPARSE_POINT for write policy enforcement
/// and FSCTL_GET_REPARSE_POINT to translate physical mapped `<C_k>` / overlay-backing targets
/// back to virtual execroot (`bazel-out\cfg\...`) paths so `readlink` matches `realpath`.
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

    DWORD localBytesReturned = 0;
    const bool translateGetReparse =
        !scope.Detoured_IsDisabled() &&
        dwIoControlCode == FSCTL_GET_REPARSE_POINT &&
        lpOverlapped == nullptr &&
        lpOutBuffer != nullptr &&
        ShouldWriteOverlay();
    LPDWORD effectiveBytesReturned =
        (translateGetReparse && lpBytesReturned == nullptr) ? &localBytesReturned : lpBytesReturned;

    BOOL ok = Real_DeviceIoControl(
        hDevice,
        dwIoControlCode,
        lpInBuffer,
        nInBufferSize,
        lpOutBuffer,
        nOutBufferSize,
        effectiveBytesReturned,
        lpOverlapped);
    if (ok && translateGetReparse)
    {
        return MaybeTranslateReparseDataBuffer(
            lpOutBuffer,
            nOutBufferSize,
            lpBytesReturned,
            *effectiveBytesReturned);
    }
    return ok;
}

#undef IMPLEMENTED
