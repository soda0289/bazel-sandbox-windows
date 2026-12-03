#include "tests/probe/probe_registry.h"

#include <windows.h>

#include <cwchar>
#include <string>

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

}  // namespace

void RegisterProcessProbes(ProbeRegistry& reg) {
    reg.Register0(L"stdio", DoStdio);
    reg.RegisterRaw(L"spawn", 3, DoSpawn);
    reg.RegisterRaw(L"echoargs", 3, DoEchoArgs);
    reg.Register1(L"exit", DoExit);
    reg.RegisterRaw(L"argcount", 3, DoArgCount);
    reg.Register1(L"sleep", DoSleep);
    reg.Register2(L"writespawnread", DoWriteSpawnRead);
    reg.Register2(L"writespawndelete", DoWriteSpawnDelete);
    reg.Register3(L"writespawnenum", DoWriteSpawnEnum,
                  L"usage: probe writespawnenum <dir> <name> <childExe>");
    reg.Register2(L"mkdirspawncwd", DoMkdirSpawnCwd,
                  L"usage: probe mkdirspawncwd <dir> <childExe>");
}

}  // namespace probe
