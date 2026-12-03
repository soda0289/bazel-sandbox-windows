#include "tests/probe/probe_registry.h"

#include <windows.h>

#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#include "tests/probe/probe_support.h"

namespace probe {
namespace {

int DoCwdIs(const wchar_t* expected) {
    wchar_t buf[MAX_PATH * 4];
    DWORD n = GetCurrentDirectoryW(_countof(buf), buf);
    if (n == 0 || n >= _countof(buf)) return kOtherError;
    return (_wcsicmp(buf, expected) == 0) ? kOk : kOtherError;
}

int DoCwdIsA(const wchar_t* expected) {
    char buf[MAX_PATH * 4];
    DWORD n = GetCurrentDirectoryA(_countof(buf), buf);
    if (n == 0 || n >= _countof(buf)) return kOtherError;
    char expectedA[MAX_PATH * 4];
    int m = WideCharToMultiByte(CP_ACP, 0, expected, -1, expectedA,
                                _countof(expectedA), nullptr, nullptr);
    if (m == 0) return kOtherError;
    return (_stricmp(buf, expectedA) == 0) ? kOk : kOtherError;
}

int DoMkdirSpawnCwdIsImpl(const wchar_t* dir, const wchar_t* childExe,
                          const wchar_t* expected, const wchar_t* childOp) {
    if (!CreateDirectoryW(dir, nullptr)) return MapLastError();
    std::wstring cmd = L"\"";
    cmd += childExe; cmd += L"\" "; cmd += childOp;
    cmd += L" \""; cmd += expected; cmd += L"\"";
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

int DoMkdirSpawnCwdIs(const wchar_t* dir, const wchar_t* childExe,
                      const wchar_t* expected) {
    return DoMkdirSpawnCwdIsImpl(dir, childExe, expected, L"cwdis");
}

int DoMkdirSpawnCwdIsA(const wchar_t* dir, const wchar_t* childExe,
                       const wchar_t* expected) {
    return DoMkdirSpawnCwdIsImpl(dir, childExe, expected, L"cwdisa");
}

int DoRelReadW(const wchar_t* rel) {
    HANDLE h = CreateFileW(rel, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoRelReadA(const wchar_t* rel) {
    char relA[1024];
    WideCharToMultiByte(CP_ACP, 0, rel, -1, relA, sizeof(relA), nullptr, nullptr);
    HANDLE h = CreateFileA(relA, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoRelRead2(const wchar_t* rel) {
    CREATEFILE2_EXTENDED_PARAMETERS ep{};
    ep.dwSize = sizeof(ep);
    ep.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFile2(rel, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, &ep);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoRelStatW(const wchar_t* rel) {
    DWORD attrs = GetFileAttributesW(rel);
    if (attrs == INVALID_FILE_ATTRIBUTES) return MapLastError();
    return kOk;
}

int DoRelStatEx(const wchar_t* rel) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(rel, GetFileExInfoStandard, &data)) return MapLastError();
    return kOk;
}

int DoRelFind(const wchar_t* rel) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW(rel, FindExInfoStandard, &fd, FindExSearchNameMatch,
                                nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FindClose(h);
    return kOk;
}

int DoRelLoadLib(const wchar_t* rel) {
    HMODULE m = LoadLibraryExW(rel, nullptr, LOAD_LIBRARY_AS_DATAFILE);
    if (m == nullptr) return MapLastError();
    FreeLibrary(m);
    return kOk;
}

int DoRelFullPathRead(const wchar_t* rel) {
    wchar_t full[MAX_PATH * 4];
    DWORD n = GetFullPathNameW(rel, _countof(full), full, nullptr);
    if (n == 0 || n >= _countof(full)) return kOtherError;
    HANDLE h = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoRelDelete(const wchar_t* rel) {
    if (DeleteFileW(rel)) return kOk;
    return MapLastError();
}

int DoRelSetAttr(const wchar_t* rel) {
    if (SetFileAttributesW(rel, FILE_ATTRIBUTE_NORMAL)) return kOk;
    return MapLastError();
}

int DoRelCopy(const wchar_t* relSrc, const wchar_t* dst) {
    if (CopyFileW(relSrc, dst, FALSE)) return kOk;
    return MapLastError();
}

int DoRelMove(const wchar_t* relSrc, const wchar_t* dst) {
    if (MoveFileW(relSrc, dst)) return kOk;
    return MapLastError();
}

int DoRelWriteRead(const wchar_t* rel, const wchar_t* content) {
    const DWORD n = static_cast<DWORD>(wcslen(content) * sizeof(wchar_t));
    HANDLE h = CreateFileW(rel, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    DWORD wrote = 0;
    BOOL wok = WriteFile(h, content, n, &wrote, nullptr);
    CloseHandle(h);
    if (!wok || wrote != n) return kOtherError;

    HANDLE r = CreateFileW(rel, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (r == INVALID_HANDLE_VALUE) return MapLastError();
    std::vector<wchar_t> buf(wcslen(content) + 4, L'\0');
    DWORD got = 0;
    BOOL rok = ReadFile(r, buf.data(),
                        static_cast<DWORD>(buf.size() * sizeof(wchar_t)),
                        &got, nullptr);
    CloseHandle(r);
    if (!rok || got != n || memcmp(buf.data(), content, n) != 0) return kOtherError;
    return kOk;
}

int DoRelWriteStat(const wchar_t* rel) {
    const wchar_t* content = L"x";
    const DWORD n = static_cast<DWORD>(wcslen(content) * sizeof(wchar_t));
    HANDLE h = CreateFileW(rel, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    DWORD wrote = 0;
    BOOL wok = WriteFile(h, content, n, &wrote, nullptr);
    CloseHandle(h);
    if (!wok || wrote != n) return kOtherError;

    int rc = DoRelStatW(rel);
    if (rc != kOk) return rc;
    rc = DoRelStatEx(rel);
    if (rc != kOk) return rc;
    rc = DoRelFind(rel);
    if (rc != kOk) return rc;
    return DoRelReadW(rel);
}

int DoMkdirSpawnRel(const wchar_t* dir, const wchar_t* childExe,
                    const wchar_t* childOp, const wchar_t* rel) {
    if (!CreateDirectoryW(dir, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        return MapLastError();
    std::wstring cmd = L"\"";
    cmd += childExe; cmd += L"\" "; cmd += childOp; cmd += L" \"";
    cmd += rel; cmd += L"\"";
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

int DoMkdirSpawnRel2(const wchar_t* dir, const wchar_t* childExe,
                     const wchar_t* childOp, const wchar_t* rel,
                     const wchar_t* dst) {
    if (!CreateDirectoryW(dir, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        return MapLastError();
    std::wstring cmd = L"\"";
    cmd += childExe; cmd += L"\" "; cmd += childOp; cmd += L" \"";
    cmd += rel; cmd += L"\" \""; cmd += dst; cmd += L"\"";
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

}  // namespace

void RegisterCwdProbes(ProbeRegistry& reg) {
    reg.Register1(L"cwdis", DoCwdIs);
    reg.Register1(L"cwdisa", DoCwdIsA);
    reg.Register3(L"mkdirspawncwdis", DoMkdirSpawnCwdIs,
                  L"usage: probe mkdirspawncwdis <dir> <childExe> <expected>");
    reg.Register3(L"mkdirspawncwdisa", DoMkdirSpawnCwdIsA,
                  L"usage: probe mkdirspawncwdisa <dir> <childExe> <expected>");
    reg.Register1(L"relread_w", DoRelReadW);
    reg.Register1(L"relread_a", DoRelReadA);
    reg.Register1(L"relread_2", DoRelRead2);
    reg.Register1(L"relstat_w", DoRelStatW);
    reg.Register1(L"relstat_ex", DoRelStatEx);
    reg.Register1(L"relfind", DoRelFind);
    reg.Register1(L"relwritestat", DoRelWriteStat);
    reg.Register1(L"relloadlib", DoRelLoadLib);
    reg.Register1(L"relfullpathread", DoRelFullPathRead);
    reg.Register1(L"reldelete", DoRelDelete);
    reg.Register1(L"relsetattr", DoRelSetAttr);
    reg.Register2(L"relcopy", DoRelCopy);
    reg.Register2(L"relmove", DoRelMove);
    reg.Register2(L"relwriteread", DoRelWriteRead);
    reg.Register4(L"mkdirspawnrel", DoMkdirSpawnRel,
                  L"usage: probe mkdirspawnrel <dir> <childExe> <childOp> <rel>");
    reg.RegisterRaw(
        L"mkdirspawnrel2", 7,
        [](int, wchar_t** argv) {
            return DoMkdirSpawnRel2(argv[2], argv[3], argv[4], argv[5], argv[6]);
        },
        L"usage: probe mkdirspawnrel2 <dir> <childExe> <childOp> <rel> <dst>");
}

}  // namespace probe
