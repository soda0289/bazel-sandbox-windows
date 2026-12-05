#include "tests/probe/probe_registry.h"

#include <windows.h>

#include <cwchar>
#include <string>
#include <vector>

#include "tests/probe/probe_support.h"

namespace probe {
namespace {

int DoStdio() {
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE handles[] = {in, out, err};
    for (HANDLE h : handles) {
        if (h == nullptr || h == INVALID_HANDLE_VALUE) return kBadStdHandle;
        SetLastError(NO_ERROR);
        DWORD t = GetFileType(h);
        if (t == FILE_TYPE_UNKNOWN && GetLastError() != NO_ERROR) {
            return kBadStdHandle;
        }
    }
    DWORD written = 0;
    if (!WriteFile(out, "o", 1, &written, nullptr)) return kBadStdHandle;
    if (!WriteFile(err, "e", 1, &written, nullptr)) return kBadStdHandle;
    return kOk;
}

int DoWriteSpawnRead(const wchar_t* path, const wchar_t* childExe) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return RunChildOp(childExe, L"read", path);
}

int DoWriteSpawnDelete(const wchar_t* path, const wchar_t* childExe) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return RunChildOp(childExe, L"delete", path);
}

int DoWriteSpawnEnum(const wchar_t* dir, const wchar_t* name, const wchar_t* childExe) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return RunChildOp2(childExe, L"enumfindntdirect", dir, name);
}

int DoSpawn(int argc, wchar_t** argv) {
    std::wstring cmd;
    for (int i = 2; i < argc; ++i) {
        if (i > 2) cmd += L' ';
        cmd += L'"';
        cmd += argv[i];
        cmd += L'"';
    }
    std::wstring mutableCmd = cmd;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE, 0,
                        nullptr, nullptr, &si, &pi)) {
        return kOtherError;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = kOtherError;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

int DoMkdirSpawnCwd(const wchar_t* dir, const wchar_t* childExe) {
    if (!CreateDirectoryW(dir, nullptr)) return MapLastError();
    std::wstring cmd = L"\"";
    cmd += childExe; cmd += L"\" exit 0";
    std::wstring mutableCmd = cmd;
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE, 0,
                        nullptr, dir, &si, &pi)) {
        return kOtherError;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = kOtherError;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

int DoExit(const wchar_t* code) {
    return static_cast<int>(wcstol(code, nullptr, 10));
}

int DoArgCount(int argc, wchar_t** /*argv*/) {
    return argc - 2;
}

int DoEchoArgs(int argc, wchar_t** argv) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    for (int i = 2; i < argc; ++i) {
        int n = WideCharToMultiByte(CP_UTF8, 0, argv[i], -1, nullptr, 0, nullptr, nullptr);
        std::string s(n > 0 ? n - 1 : 0, '\0');
        if (n > 1) {
            WideCharToMultiByte(CP_UTF8, 0, argv[i], -1, s.data(), n, nullptr, nullptr);
        }
        s.push_back('\n');
        DWORD written = 0;
        WriteFile(out, s.data(), static_cast<DWORD>(s.size()), &written, nullptr);
    }
    return kOk;
}

int DoSleep(const wchar_t* ms) {
    Sleep(static_cast<DWORD>(wcstoul(ms, nullptr, 10)));
    return kOk;
}

BOOL WINAPI IgnoreCtrlBreakHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_C_EVENT) {
        return TRUE;
    }
    return FALSE;
}

int DoSleepIgnoreBreak(const wchar_t* ms) {
    SetConsoleCtrlHandler(IgnoreCtrlBreakHandler, TRUE);
    Sleep(static_cast<DWORD>(wcstoul(ms, nullptr, 10)));
    SetConsoleCtrlHandler(IgnoreCtrlBreakHandler, FALSE);
    return kOk;
}

HANDLE g_ctrlBreakEvent = nullptr;
std::wstring g_ctrlBreakMarkerPath;

BOOL WINAPI RecordCtrlBreakHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_BREAK_EVENT) {
        if (!g_ctrlBreakMarkerPath.empty()) {
            HANDLE h = CreateFileW(
                g_ctrlBreakMarkerPath.c_str(), GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                const char kMsg[] = "CTRL_BREAK";
                DWORD written = 0;
                WriteFile(h, kMsg, sizeof(kMsg) - 1, &written, nullptr);
                FlushFileBuffers(h);
                CloseHandle(h);
            }
        }
        if (g_ctrlBreakEvent != nullptr) {
            SetEvent(g_ctrlBreakEvent);
        }
        return TRUE;
    }
    return FALSE;
}

int DoWaitCtrlBreak(const wchar_t* markerPath, const wchar_t* maxWaitMs) {
    g_ctrlBreakMarkerPath = markerPath;
    g_ctrlBreakEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_ctrlBreakEvent == nullptr) return kOtherError;
    SetConsoleCtrlHandler(RecordCtrlBreakHandler, TRUE);
    DWORD wr = WaitForSingleObject(
        g_ctrlBreakEvent, static_cast<DWORD>(wcstoul(maxWaitMs, nullptr, 10)));
    SetConsoleCtrlHandler(RecordCtrlBreakHandler, FALSE);
    CloseHandle(g_ctrlBreakEvent);
    g_ctrlBreakEvent = nullptr;
    return (wr == WAIT_OBJECT_0) ? kOk : kOtherError;
}

DWORD g_delayedFlushMs = 0;

BOOL WINAPI DelayedCtrlBreakHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_BREAK_EVENT) {
        if (g_ctrlBreakEvent != nullptr) {
            SetEvent(g_ctrlBreakEvent);
        }
        return TRUE;
    }
    return FALSE;
}

int DoWaitCtrlBreakDelayed(const wchar_t* markerPath, const wchar_t* flushDelayMs) {
    g_delayedFlushMs = static_cast<DWORD>(wcstoul(flushDelayMs, nullptr, 10));
    g_ctrlBreakEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_ctrlBreakEvent == nullptr) return kOtherError;
    SetConsoleCtrlHandler(DelayedCtrlBreakHandler, TRUE);
    DWORD wr = WaitForSingleObject(g_ctrlBreakEvent, 30000);
    if (wr == WAIT_OBJECT_0) {
        Sleep(g_delayedFlushMs);
        HANDLE h = CreateFileW(
            markerPath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            const char kMsg[] = "CTRL_BREAK_DELAYED";
            DWORD written = 0;
            WriteFile(h, kMsg, sizeof(kMsg) - 1, &written, nullptr);
            FlushFileBuffers(h);
            CloseHandle(h);
        }
    }
    SetConsoleCtrlHandler(DelayedCtrlBreakHandler, FALSE);
    CloseHandle(g_ctrlBreakEvent);
    g_ctrlBreakEvent = nullptr;
    return (wr == WAIT_OBJECT_0) ? kOk : kOtherError;
}

// Root wrapper spawns a same-group child that needs flushDelayMs after CTRL_BREAK,
// while the root wrapper itself exits immediately on CTRL_BREAK without waiting.
int DoWrapperFastExitWithSlowBreakChild(
    const wchar_t* childExe,
    const wchar_t* markerPath,
    const wchar_t* flushDelayMs) {
    g_ctrlBreakEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (g_ctrlBreakEvent == nullptr) return kOtherError;
    SetConsoleCtrlHandler(DelayedCtrlBreakHandler, TRUE);

    std::wstring cmd = L"\"";
    cmd += childExe;
    cmd += L"\" wait_ctrl_break_delayed \"";
    cmd += markerPath;
    cmd += L"\" \"";
    cmd += flushDelayMs;
    cmd += L"\"";
    std::wstring mutableCmd = cmd;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &si, &pi)) {
        SetConsoleCtrlHandler(DelayedCtrlBreakHandler, FALSE);
        CloseHandle(g_ctrlBreakEvent);
        g_ctrlBreakEvent = nullptr;
        return MapLastError();
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Wait for CTRL_BREAK, then exit immediately while child is still sleeping!
    DWORD wr = WaitForSingleObject(g_ctrlBreakEvent, 30000);
    SetConsoleCtrlHandler(DelayedCtrlBreakHandler, FALSE);
    CloseHandle(g_ctrlBreakEvent);
    g_ctrlBreakEvent = nullptr;
    return (wr == WAIT_OBJECT_0) ? kOk : kOtherError;
}

int DoDumpEnv(const wchar_t* outPath) {
    LPWCH raw = GetEnvironmentStringsW();
    if (raw == nullptr) return kOtherError;
    std::string outUtf8;
    const wchar_t* p = raw;
    while (*p != L'\0') {
        const size_t len = wcslen(p);
        if (p[0] != L'=') {
            int n = WideCharToMultiByte(
                CP_UTF8, 0, p, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
            if (n > 0) {
                std::string line(static_cast<size_t>(n), '\0');
                WideCharToMultiByte(
                    CP_UTF8, 0, p, static_cast<int>(len), line.data(), n, nullptr, nullptr);
                outUtf8 += line;
                outUtf8.push_back('\n');
            }
        }
        p += len + 1;
    }
    FreeEnvironmentStringsW(raw);

    HANDLE h = CreateFileW(outPath, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    DWORD written = 0;
    BOOL ok = outUtf8.empty() ||
              WriteFile(h, outUtf8.data(), static_cast<DWORD>(outUtf8.size()), &written, nullptr);
    CloseHandle(h);
    return ok ? kOk : kOtherError;
}

int DoSpawnAsUserW(int argc, wchar_t** argv) {
    // argv[2] = "null" or "self" token mode; argv[3..] = child command & args.
    if (argc < 4) return kBadUsage;
    const bool useSelfToken = (std::wcscmp(argv[2], L"self") == 0);
    HANDLE hTok = nullptr;
    if (useSelfToken) {
        if (!OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
                &hTok)) {
            return kOtherError;
        }
    }
    std::wstring cmd;
    for (int i = 3; i < argc; ++i) {
        if (i > 3) cmd += L' ';
        cmd += L'"';
        cmd += argv[i];
        cmd += L'"';
    }
    std::wstring mutableCmd = cmd;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    BOOL created = CreateProcessAsUserW(
        hTok, argv[3], mutableCmd.data(), nullptr, nullptr, TRUE, 0,
        nullptr, nullptr, &si, &pi);
    DWORD gle = created ? NO_ERROR : GetLastError();
    if (hTok != nullptr) CloseHandle(hTok);
    if (!created) {
        SetLastError(gle);
        return MapLastError();
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = kOtherError;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

int DoSpawnAsUserA(int argc, wchar_t** argv) {
    if (argc < 4) return kBadUsage;
    auto toAnsi = [](const wchar_t* ws) -> std::string {
        int n = WideCharToMultiByte(CP_ACP, 0, ws, -1, nullptr, 0, nullptr, nullptr);
        std::string s(n > 0 ? static_cast<size_t>(n - 1) : 0, '\0');
        if (n > 1) {
            WideCharToMultiByte(CP_ACP, 0, ws, -1, s.data(), n, nullptr, nullptr);
        }
        return s;
    };
    std::string appAnsi = toAnsi(argv[2]);
    std::string cmdAnsi;
    for (int i = 2; i < argc; ++i) {
        if (i > 2) cmdAnsi += ' ';
        cmdAnsi += '"';
        cmdAnsi += toAnsi(argv[i]);
        cmdAnsi += '"';
    }
    std::vector<char> mutableCmd(cmdAnsi.begin(), cmdAnsi.end());
    mutableCmd.push_back('\0');
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessAsUserA(
            nullptr, appAnsi.c_str(), mutableCmd.data(), nullptr, nullptr, TRUE, 0,
            nullptr, nullptr, &si, &pi)) {
        return MapLastError();
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = kOtherError;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

int DoCheckHandleList(
    const wchar_t* allowedDecimal,
    const wchar_t* excludedDecimal,
    const wchar_t* probeReadPath) {
    HANDLE hAllowed = reinterpret_cast<HANDLE>(
        static_cast<ULONG_PTR>(wcstoull(allowedDecimal, nullptr, 10)));
    HANDLE hExcluded = reinterpret_cast<HANDLE>(
        static_cast<ULONG_PTR>(wcstoull(excludedDecimal, nullptr, 10)));

    char buf[16]{};
    DWORD nRead = 0;
    if (!ReadFile(hAllowed, buf, 6, &nRead, nullptr) || nRead != 6 ||
        memcmp(buf, "EXT_OK", 6) != 0) {
        return kOtherError;
    }

    // Because STARTUPINFOEXA restricted handle inheritance to hAllowed,
    // hExcluded MUST NOT have been inherited into this child process!
    SetLastError(NO_ERROR);
    DWORD exType = GetFileType(hExcluded);
    if (exType != FILE_TYPE_UNKNOWN || GetLastError() == NO_ERROR) {
        return kOtherError;
    }

    return DoRead(probeReadPath);
}

// Tests CreateProcessA and CreateProcessAsUserA with EXTENDED_STARTUPINFO_PRESENT
// + PROC_THREAD_ATTRIBUTE_HANDLE_LIST to verify STARTUPINFOEXA -> STARTUPINFOEXW
// forwards lpAttributeList intact while still injecting Detours into the child.
int DoSpawnExtendedAnsi(
    const wchar_t* mode,
    const wchar_t* childExe,
    const wchar_t* probeReadPath) {
    const bool useAsUser = (std::wcscmp(mode, L"as_user") == 0);

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE allowedR = nullptr, allowedW = nullptr;
    HANDLE excludedR = nullptr, excludedW = nullptr;
    if (!CreatePipe(&allowedR, &allowedW, &sa, 0) ||
        !CreatePipe(&excludedR, &excludedW, &sa, 0)) {
        if (allowedR) CloseHandle(allowedR);
        if (allowedW) CloseHandle(allowedW);
        return kOtherError;
    }
    SetHandleInformation(allowedW, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(excludedW, HANDLE_FLAG_INHERIT, 0);

    DWORD written = 0;
    WriteFile(allowedW, "EXT_OK", 6, &written, nullptr);
    WriteFile(excludedW, "LEAKED", 6, &written, nullptr);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<unsigned char> attrBuf(attrSize);
    auto attrList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    if (!InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize)) {
        CloseHandle(allowedR); CloseHandle(allowedW);
        CloseHandle(excludedR); CloseHandle(excludedW);
        return kOtherError;
    }

    HANDLE inheritOnly = allowedR;
    if (!UpdateProcThreadAttribute(
            attrList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            &inheritOnly, sizeof(inheritOnly), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attrList);
        CloseHandle(allowedR); CloseHandle(allowedW);
        CloseHandle(excludedR); CloseHandle(excludedW);
        return kOtherError;
    }

    auto toAnsi = [](const std::wstring& ws) -> std::string {
        int n = WideCharToMultiByte(CP_ACP, 0, ws.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string s(n > 0 ? static_cast<size_t>(n - 1) : 0, '\0');
        if (n > 1) {
            WideCharToMultiByte(CP_ACP, 0, ws.c_str(), -1, s.data(), n, nullptr, nullptr);
        }
        return s;
    };

    std::string appAnsi = toAnsi(childExe);
    std::string cmdAnsi = "\"" + appAnsi + "\" check_handle_list " +
        std::to_string(reinterpret_cast<ULONG_PTR>(allowedR)) + " " +
        std::to_string(reinterpret_cast<ULONG_PTR>(excludedR)) + " \"" +
        toAnsi(probeReadPath) + "\"";
    std::vector<char> mutableCmd(cmdAnsi.begin(), cmdAnsi.end());
    mutableCmd.push_back('\0');

    STARTUPINFOEXA siEx{};
    siEx.StartupInfo.cb = sizeof(siEx);
    siEx.lpAttributeList = attrList;
    PROCESS_INFORMATION pi{};

    BOOL ok = useAsUser
        ? CreateProcessAsUserA(
              nullptr, appAnsi.c_str(), mutableCmd.data(), nullptr, nullptr, TRUE,
              EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &siEx.StartupInfo, &pi)
        : CreateProcessA(
              appAnsi.c_str(), mutableCmd.data(), nullptr, nullptr, TRUE,
              EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &siEx.StartupInfo, &pi);
    DWORD gle = ok ? NO_ERROR : GetLastError();

    DeleteProcThreadAttributeList(attrList);
    CloseHandle(allowedR);
    CloseHandle(allowedW);
    CloseHandle(excludedR);
    CloseHandle(excludedW);

    if (!ok) {
        SetLastError(gle);
        return MapLastError();
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = kOtherError;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

}  // namespace

void RegisterProcessProbes(ProbeRegistry& reg) {
    reg.Register0(L"stdio", DoStdio);
    reg.RegisterRaw(L"spawn", 3, DoSpawn);
    reg.RegisterRaw(L"spawn_as_user_w", 4, DoSpawnAsUserW);
    reg.RegisterRaw(L"spawn_as_user_a", 4, DoSpawnAsUserA);
    reg.Register3(L"spawn_ext_a", DoSpawnExtendedAnsi,
                  L"usage: probe spawn_ext_a <direct|as_user> <childExe> <readPath>");
    reg.Register3(L"check_handle_list", DoCheckHandleList,
                  L"usage: probe check_handle_list <allowedH> <excludedH> <readPath>");
    reg.RegisterRaw(L"echoargs", 3, DoEchoArgs);
    reg.Register1(L"exit", DoExit);
    reg.RegisterRaw(L"argcount", 3, DoArgCount);
    reg.Register1(L"sleep", DoSleep);
    reg.Register1(L"sleep_ignore_break", DoSleepIgnoreBreak);
    reg.Register2(L"wait_ctrl_break", DoWaitCtrlBreak);
    reg.Register2(L"wait_ctrl_break_delayed", DoWaitCtrlBreakDelayed);
    reg.Register3(L"wrapper_fast_exit_slow_child", DoWrapperFastExitWithSlowBreakChild,
                  L"usage: probe wrapper_fast_exit_slow_child <childExe> <marker> <delayMs>");
    reg.Register1(L"dump_env", DoDumpEnv);
    reg.Register2(L"writespawnread", DoWriteSpawnRead);
    reg.Register2(L"writespawndelete", DoWriteSpawnDelete);
    reg.Register3(L"writespawnenum", DoWriteSpawnEnum,
                  L"usage: probe writespawnenum <dir> <name> <childExe>");
    reg.Register2(L"mkdirspawncwd", DoMkdirSpawnCwd,
                  L"usage: probe mkdirspawncwd <dir> <childExe>");
}

}  // namespace probe
