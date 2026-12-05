// child_launcher.cpp - Detours child injection, Job Object containment & lifecycle.
//
// Licensed under the MIT License (see LICENSE).

#include "child_launcher.h"

#include "denial_summary.h"
#include "launcher_paths.h"
#include "overlay_store.h"
#include "stats_writer.h"

#include <windows.h>
#include <detours.h>

#include <algorithm>
#include <cstdio>
#include <vector>

namespace bazelsandbox {
namespace {

// Same GUID as DetoursServices.h g_manifestGuid / IDetourServicesManifest.
const GUID kManifestGuid = {
    0x7CFDBB96, 0xC3D6, 0x47CD, {0x90, 0x26, 0x8F, 0xA8, 0x63, 0xC5, 0x2F, 0xEC}};

HANDLE OpenOutputFileOrDie(const std::wstring& path) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        LauncherDie(L"cannot open output file: " + path);
    }
    return h;
}

HANDLE PrepareStdHandle(HANDLE h, bool forRead, HANDLE* openedNul) {
    *openedNul = nullptr;
    DWORD type;
    if (h == nullptr || h == INVALID_HANDLE_VALUE) {
        type = FILE_TYPE_UNKNOWN;
        SetLastError(ERROR_INVALID_HANDLE);
    } else {
        SetLastError(NO_ERROR);
        type = GetFileType(h);
    }
    if (type == FILE_TYPE_UNKNOWN && GetLastError() != NO_ERROR) {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE nul = CreateFileW(L"NUL", forRead ? GENERIC_READ : GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                 OPEN_EXISTING, 0, nullptr);
        *openedNul = nul;
        return nul;
    }
    SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    return h;
}

bool IsBatchScriptPath(std::wstring_view path) {
    auto endsWithCI = [&](std::wstring_view suffix) {
        if (path.size() < suffix.size()) return false;
        const size_t off = path.size() - suffix.size();
        for (size_t i = 0; i < suffix.size(); ++i) {
            if (towlower(path[off + i]) != suffix[i]) return false;
        }
        return true;
    };
    return endsWithCI(L".bat") || endsWithCI(L".cmd");
}

}  // namespace

int LaunchAndWaitSandboxedChild(const ChildLaunchSpec& spec) {
    const LauncherOptions& o = *spec.options;
    auto dline = [&](const std::wstring& s) {
        if (spec.dbgFp != nullptr) {
            fputws(s.c_str(), spec.dbgFp);
            fputwc(L'\n', spec.dbgFp);
        }
    };
    auto cleanupOverlayIfNeeded = [&](bool forceDeleteAll = false) {
        if (o.writeOverlay && o.debugPath.empty()) {
            CleanupWriteOverlayStore(spec.overlayStore, !forceDeleteAll && o.keepOverlay);
        }
    };

    if (!SetCurrentDirectoryW(o.workingDir.c_str())) {
        cleanupOverlayIfNeeded(/*forceDeleteAll=*/true);
        LauncherDie(L"cannot enter working directory: " + o.workingDir);
    }

    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hStdErr = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE hStdIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hStdOutFile = nullptr;
    HANDLE hStdErrFile = nullptr;
    if (!o.stdoutPath.empty()) {
        hStdOutFile = OpenOutputFileOrDie(o.stdoutPath);
        hStdOut = hStdOutFile;
    }
    if (!o.stderrPath.empty()) {
        hStdErrFile = OpenOutputFileOrDie(o.stderrPath);
        hStdErr = hStdErrFile;
    }
    HANDLE nulIn = nullptr;
    HANDLE nulOut = nullptr;
    HANDLE nulErr = nullptr;
    hStdIn = PrepareStdHandle(hStdIn, /*forRead=*/true, &nulIn);
    hStdOut = PrepareStdHandle(hStdOut, /*forRead=*/false, &nulOut);
    hStdErr = PrepareStdHandle(hStdErr, /*forRead=*/false, &nulErr);

    auto closeChildSetupHandles = [&]() {
        if (nulIn) { CloseHandle(nulIn); nulIn = nullptr; }
        if (nulOut) { CloseHandle(nulOut); nulOut = nullptr; }
        if (nulErr) { CloseHandle(nulErr); nulErr = nullptr; }
        if (hStdOutFile) { CloseHandle(hStdOutFile); hStdOutFile = nullptr; }
        if (hStdErrFile) { CloseHandle(hStdErrFile); hStdErrFile = nullptr; }
    };

    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (hJob == nullptr) {
        DWORD err = GetLastError();
        closeChildSetupHandles();
        cleanupOverlayIfNeeded();
        LauncherDie(L"CreateJobObjectW failed (gle=" + std::to_wstring(err) + L")");
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli,
                                 sizeof(jeli))) {
        DWORD err = GetLastError();
        CloseHandle(hJob);
        closeChildSetupHandles();
        cleanupOverlayIfNeeded();
        LauncherDie(L"SetInformationJobObject failed (gle=" + std::to_wstring(err) + L")");
    }
    HANDLE hJobIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
    if (hJobIocp != nullptr) {
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT jacp{};
        jacp.CompletionKey = hJob;
        jacp.CompletionPort = hJobIocp;
        if (!SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation,
                                     &jacp, sizeof(jacp))) {
            CloseHandle(hJobIocp);
            hJobIocp = nullptr;
        }
    }

    std::wstring cmdLine = BuildChildCommandLine(o.args);
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    auto isConsoleHandle = [](HANDLE h) -> bool {
        DWORD mode = 0;
        return h != nullptr && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode) != 0;
    };
    std::vector<HANDLE> inheritedHandles;
    if (!isConsoleHandle(hStdIn) && !isConsoleHandle(hStdOut) && !isConsoleHandle(hStdErr)) {
        for (HANDLE h : {hStdIn, hStdOut, hStdErr}) {
            if (h != nullptr && h != INVALID_HANDLE_VALUE &&
                std::find(inheritedHandles.begin(), inheritedHandles.end(), h) ==
                    inheritedHandles.end()) {
                inheritedHandles.push_back(h);
            }
        }
    }

    STARTUPINFOEXW siex{};
    siex.StartupInfo.cb = sizeof(STARTUPINFOW);
    siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    siex.StartupInfo.hStdInput = hStdIn;
    siex.StartupInfo.hStdOutput = hStdOut;
    siex.StartupInfo.hStdError = hStdErr;

    const bool useGraceCtrlBreak =
        (o.timeoutSecs != kInfiniteTime && o.killDelaySecs != kInfiniteTime);

    std::vector<uint8_t> attrBuf;
    bool hasAttrList = false;
    DWORD creationFlags = CREATE_SUSPENDED | (useGraceCtrlBreak ? CREATE_NEW_PROCESS_GROUP : 0);
    if (!inheritedHandles.empty()) {
        SIZE_T attrSize = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
        if (attrSize > 0) {
            attrBuf.resize(attrSize);
            siex.lpAttributeList =
                reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
            if (InitializeProcThreadAttributeList(siex.lpAttributeList, 1, 0, &attrSize)) {
                hasAttrList = true;
                if (UpdateProcThreadAttribute(
                        siex.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        inheritedHandles.data(),
                        inheritedHandles.size() * sizeof(HANDLE),
                        nullptr, nullptr)) {
                    siex.StartupInfo.cb = sizeof(STARTUPINFOEXW);
                    creationFlags |= EXTENDED_STARTUPINFO_PRESENT;
                }
            }
        }
    }

    std::vector<wchar_t> customEnvBlock;
    LPVOID childEnvPtr = nullptr;
    bool restoreParentPath = false;
    bool hadParentPath = false;
    std::wstring savedParentPath;
    if (o.clearEnv || !o.envOverrides.empty()) {
        LPWCH rawParent = o.clearEnv ? nullptr : GetEnvironmentStringsW();
        customEnvBlock = BuildChildEnvironmentBlock(o.clearEnv, o.envOverrides, rawParent);
        if (rawParent != nullptr) {
            FreeEnvironmentStringsW(rawParent);
        }
        childEnvPtr = customEnvBlock.data();
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;

        // Win32 CreateProcessW(nullptr, ...) searches the CALLING process's PATH,
        // not lpEnvironment. Sync PATH across the spawn call so -e / -E PATH=...
        // never falls back to the launcher's parent PATH.
        SetLastError(ERROR_SUCCESS);
        DWORD needPath = GetEnvironmentVariableW(L"PATH", nullptr, 0);
        if (needPath > 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
            hadParentPath = true;
            if (needPath > 0) {
                savedParentPath.resize(needPath);
                DWORD got = GetEnvironmentVariableW(L"PATH", &savedParentPath[0], needPath);
                savedParentPath.resize(got);
            }
        }
        std::wstring effectivePath;
        if (TryGetEffectiveEnvVar(o, L"PATH", effectivePath)) {
            SetEnvironmentVariableW(L"PATH", effectivePath.c_str());
        } else {
            SetEnvironmentVariableW(L"PATH", nullptr);
        }
        restoreParentPath = true;
    }

    const DWORD toolAttrs = spec.toolPath.empty()
                                ? INVALID_FILE_ATTRIBUTES
                                : GetFileAttributesW(spec.toolPath.c_str());
    const bool useExplicitAppName =
        spec.isPeTool ||
        (IsBatchScriptPath(spec.toolPath) &&
         toolAttrs != INVALID_FILE_ATTRIBUTES &&
         (toolAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0);

    PROCESS_INFORMATION pi{};
    BOOL created = DetourCreateProcessWithDllExW(
        /*lpApplicationName=*/useExplicitAppName ? spec.toolPath.c_str() : nullptr,
        cmdBuf.data(),
        /*lpProcessAttributes=*/nullptr,
        /*lpThreadAttributes=*/nullptr,
        /*bInheritHandles=*/TRUE,
        creationFlags,
        childEnvPtr,
        o.workingDir.c_str(),
        &siex.StartupInfo,
        &pi,
        spec.dllAnsi.c_str(),
        /*pfCreateProcessW=*/nullptr);
    const DWORD createErr = created ? NO_ERROR : GetLastError();
    if (restoreParentPath) {
        SetEnvironmentVariableW(L"PATH", hadParentPath ? savedParentPath.c_str() : nullptr);
    }
    if (hasAttrList) {
        DeleteProcThreadAttributeList(siex.lpAttributeList);
    }
    closeChildSetupHandles();

    if (!created) {
        dline(L"CreateProcess failed (gle=" + std::to_wstring(createErr) + L")");
        fwprintf(stderr,
                 L"BazelSandbox: DetourCreateProcessWithDllEx failed (gle=%lu)\n",
                 createErr);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        cleanupOverlayIfNeeded();
        return 2;
    }

    HANDLE hProcess = pi.hProcess;
    HANDLE hThread = pi.hThread;
    dline(L"child started, pid " + std::to_wstring(pi.dwProcessId));

    if (!DetourCopyPayloadToProcess(hProcess, kManifestGuid, spec.payload->data(),
                                    static_cast<DWORD>(spec.payload->size()))) {
        const DWORD err = GetLastError();
        dline(L"payload copy failed (gle=" + std::to_wstring(err) + L")");
        fwprintf(stderr,
                 L"BazelSandbox: DetourCopyPayloadToProcess failed (gle=%lu)\n",
                 err);
        TerminateProcess(hProcess, 1);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        cleanupOverlayIfNeeded();
        return 2;
    }

    if (!AssignProcessToJobObject(hJob, hProcess)) {
        const DWORD err = GetLastError();
        dline(L"AssignProcessToJobObject failed (gle=" + std::to_wstring(err) + L")");
        fwprintf(stderr,
                 L"BazelSandbox: AssignProcessToJobObject failed (gle=%lu)\n",
                 err);
        TerminateProcess(hProcess, 1);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        cleanupOverlayIfNeeded();
        return 2;
    }

    if (ResumeThread(hThread) == static_cast<DWORD>(-1)) {
        const DWORD err = GetLastError();
        dline(L"ResumeThread failed (gle=" + std::to_wstring(err) + L")");
        TerminateJobObject(hJob, 1);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        cleanupOverlayIfNeeded();
        return 2;
    }

    auto waitForJobEmpty = [&](DWORD budgetMs, bool* acctKnownOut, DWORD* remainingOut) -> bool {
        const ULONGLONG deadline = (budgetMs == INFINITE)
                                       ? ~0ULL
                                       : (GetTickCount64() + static_cast<ULONGLONG>(budgetMs));
        while (true) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION basicAcct{};
            if (QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation,
                                          &basicAcct, sizeof(basicAcct), nullptr)) {
                if (acctKnownOut != nullptr) *acctKnownOut = true;
                if (remainingOut != nullptr) *remainingOut = basicAcct.ActiveProcesses;
                if (basicAcct.ActiveProcesses == 0) {
                    return true;
                }
            }
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) return false;
            const DWORD sliceMs = static_cast<DWORD>(
                (deadline - now) < 100ULL ? (deadline - now) : 100ULL);
            if (hJobIocp != nullptr) {
                DWORD bytes = 0;
                ULONG_PTR key = 0;
                LPOVERLAPPED ov = nullptr;
                // Bound each IOCP wait so coalesced/missed job notifications cannot
                // stall for the entire budget before re-querying accounting.
                GetQueuedCompletionStatus(hJobIocp, &bytes, &key, &ov, sliceMs);
            } else {
                Sleep(sliceMs < 10 ? sliceMs : 10);
            }
        }
    };

    DWORD exitCode = 0;
    const DWORD waitMs = ClampSecondsToTimeoutMs(o.timeoutSecs);
    DWORD wr = WaitForSingleObject(hProcess, waitMs);
    if (wr == WAIT_TIMEOUT) {
        dline(L"timeout after " + std::to_wstring(o.timeoutSecs) + L" s");
        fwprintf(stderr, L"BazelSandbox: timeout after %u s, terminating\n",
                 o.timeoutSecs);
        if (useGraceCtrlBreak) {
            if (GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pi.dwProcessId)) {
                dline(L"sent CTRL_BREAK_EVENT to process group " +
                      std::to_wstring(pi.dwProcessId));
            } else {
                dline(L"GenerateConsoleCtrlEvent failed (gle=" +
                      std::to_wstring(GetLastError()) + L")");
            }
            // Wait for the entire job (not just the root wrapper) to drain up to -t
            // so console-attached descendants can finish flushing before force-kill.
            waitForJobEmpty(ClampSecondsToTimeoutMs(o.killDelaySecs), nullptr, nullptr);
        }
        TerminateJobObject(hJob, 1);
        WaitForSingleObject(hProcess, 5000);
        exitCode = 1;
    } else if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(hProcess, &exitCode);
        TerminateJobObject(hJob, 1);
    } else {
        const DWORD err = GetLastError();
        dline(L"WaitForSingleObject failed (gle=" + std::to_wstring(err) + L")");
        fwprintf(stderr, L"BazelSandbox: WaitForSingleObject failed (gle=%lu)\n", err);
        TerminateJobObject(hJob, 1);
        exitCode = 2;
    }

    // Drain any remaining processes in the job BEFORE reading accounting stats
    // or deleting the write-overlay directory.
    bool acctKnown = false;
    DWORD remainingActive = 0;
    const bool jobDrained = waitForJobEmpty(5000, &acctKnown, &remainingActive);
    if (hJobIocp != nullptr) {
        CloseHandle(hJobIocp);
        hJobIocp = nullptr;
    }

    if (spec.dbgFp != nullptr && !spec.reportPath.empty()) {
        AppendDenialSummary(spec.dbgFp, spec.reportPath);
    }
    dline(L"child exit code: " + std::to_wstring(exitCode));

    // Read cumulative Job Object accounting BEFORE closing hJob.
    WriteStats(o.statsPath, hJob);

    if (jobDrained) {
        cleanupOverlayIfNeeded();
    }

    if (hThread) CloseHandle(hThread);
    if (hProcess) CloseHandle(hProcess);
    if (hJob) CloseHandle(hJob);

    if (!jobDrained) {
        const std::wstring activeDesc = acctKnown
            ? (std::to_wstring(remainingActive) + L" active process(es)")
            : L"active process count unavailable";
        const std::wstring probeCleanupDir = !spec.overlayStore.cleanupWrapper.empty()
            ? spec.overlayStore.cleanupWrapper
            : spec.overlayStore.stageDir;
        // Closing `hJob` enforces `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` in the kernel;
        // pause briefly for handle/section rundown and make one final cleanup pass.
        if (o.writeOverlay && o.debugPath.empty() && !probeCleanupDir.empty()) {
            Sleep(100);
            cleanupOverlayIfNeeded();
            const DWORD remAttrs = GetFileAttributesW(probeCleanupDir.c_str());
            if (remAttrs != INVALID_FILE_ATTRIBUTES) {
                dline(L"job drain timed out (" + activeDesc +
                      L"); overlay retained at " + probeCleanupDir);
                fwprintf(stderr,
                         L"BazelSandbox: warning: job drain timed out (%ls); "
                         L"overlay retained at %ls\n",
                         activeDesc.c_str(),
                         probeCleanupDir.c_str());
            } else {
                dline(L"job drain timed out (" + activeDesc +
                      L"); overlay cleaned after job close");
            }
        } else {
            dline(L"job drain timed out (" + activeDesc + L")");
            fwprintf(stderr,
                     L"BazelSandbox: warning: job drain timed out (%ls)\n",
                     activeDesc.c_str());
        }
    }

    return static_cast<int>(exitCode);
}

}  // namespace bazelsandbox
