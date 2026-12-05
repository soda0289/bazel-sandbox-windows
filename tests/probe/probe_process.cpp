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

}  // namespace

void RegisterProcessProbes(ProbeRegistry& reg) {
    reg.Register0(L"stdio", DoStdio);
    reg.RegisterRaw(L"spawn", 3, DoSpawn);
    reg.RegisterRaw(L"spawn_as_user_w", 4, DoSpawnAsUserW);
    reg.RegisterRaw(L"spawn_as_user_a", 4, DoSpawnAsUserA);
    reg.RegisterRaw(L"echoargs", 3, DoEchoArgs);
    reg.Register1(L"exit", DoExit);
    reg.RegisterRaw(L"argcount", 3, DoArgCount);
    reg.Register1(L"sleep", DoSleep);
    reg.Register1(L"sleep_ignore_break", DoSleepIgnoreBreak);
    reg.Register2(L"wait_ctrl_break", DoWaitCtrlBreak);
    reg.Register1(L"dump_env", DoDumpEnv);
    reg.Register2(L"writespawnread", DoWriteSpawnRead);
    reg.Register2(L"writespawndelete", DoWriteSpawnDelete);
    reg.Register3(L"writespawnenum", DoWriteSpawnEnum,
                  L"usage: probe writespawnenum <dir> <name> <childExe>");
    reg.Register2(L"mkdirspawncwd", DoMkdirSpawnCwd,
                  L"usage: probe mkdirspawncwd <dir> <childExe>");
}

}  // namespace probe
