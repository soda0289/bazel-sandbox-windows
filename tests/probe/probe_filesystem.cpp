#include "tests/probe/probe_registry.h"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#include "tests/probe/probe_support.h"

#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4
#endif

namespace probe {
namespace {

int DoRewrite(const wchar_t* path) {
    int first = DoWrite(path);
    if (first != kOk) return first;
    return DoWrite(path);
}

int DoWriteRead(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return DoRead(path);
}

int DoCreateNew(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_EXISTS || e == ERROR_ALREADY_EXISTS) return kOtherError;
        return MapLastError();
    }
    CloseHandle(h);
    return kOk;
}

int DoWriteDelete(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return DoDelete(path);
}

int DoWriteDeleteRead(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    int d = DoDelete(path);
    if (d != kOk) return d;
    return DoRead(path);
}

int DoWriteRenameAwayRead(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    std::wstring dst = std::wstring(path) + L".moved";
    if (!MoveFileExW(path, dst.c_str(), MOVEFILE_REPLACE_EXISTING)) return MapLastError();
    return DoRead(path);
}

int DoDeleteOnClose(const wchar_t* path) {
    HANDLE h = CreateFileW(path, DELETE, FILE_SHARE_DELETE | FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoStatA(const wchar_t* path) {
    char pathA[1024];
    WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, sizeof(pathA), nullptr, nullptr);
    DWORD attrs = GetFileAttributesA(pathA);
    if (attrs == INVALID_FILE_ATTRIBUTES) return MapLastError();
    return kOk;
}

int DoReadA(const wchar_t* path) {
    char pathA[1024];
    WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, sizeof(pathA), nullptr, nullptr);
    HANDLE h = CreateFileA(pathA, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoFindFileA(const wchar_t* path) {
    char pathA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, _countof(pathA), nullptr, nullptr) == 0)
        return kOtherError;
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileExA(pathA, FindExInfoStandard, &fd, FindExSearchNameMatch,
                                nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FindClose(h);
    return kOk;
}

int DoCopy(const wchar_t* src, const wchar_t* dst) {
    if (CopyFileW(src, dst, FALSE)) return kOk;
    return MapLastError();
}

int DoCopy2(const wchar_t* src, const wchar_t* dst) {
    HRESULT hr = CopyFile2(src, dst, nullptr);
    if (SUCCEEDED(hr)) return kOk;
    DWORD err = (HRESULT_FACILITY(hr) == FACILITY_WIN32)
                    ? HRESULT_CODE(hr)
                    : static_cast<DWORD>(hr);
    if (err == ERROR_ACCESS_DENIED) return kDenied;
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return kNotFound;
    return kOtherError;
}

int DoTempFile(const wchar_t* dir) {
    wchar_t out[MAX_PATH];
    if (GetTempFileNameW(dir, L"prb", 0, out) == 0) return MapLastError();
    return kOk;
}

int DoTempFileA(const wchar_t* dir) {
    char dirA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, dir, -1, dirA, _countof(dirA), nullptr, nullptr) == 0)
        return kOtherError;
    char out[MAX_PATH];
    if (GetTempFileNameA(dirA, "prb", 0, out) == 0) return MapLastError();
    return kOk;
}

int DoVolumePath(const wchar_t* path) {
    wchar_t mount[MAX_PATH];
    if (!GetVolumePathNameW(path, mount, _countof(mount))) return MapLastError();
    return mount[0] != L'\0' ? kOk : kOtherError;
}

int DoSetJunction(const wchar_t* dir, const wchar_t* target) {
    HANDLE h = CreateFileW(
        dir, GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(
            dir, FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return MapLastError();
    }

    std::wstring subst = L"\\??\\";
    subst += target;
    const USHORT substBytes = static_cast<USHORT>(subst.size() * sizeof(wchar_t));
    const USHORT printBytes = 0;
    const DWORD totalSize = 8 + 8 + substBytes + sizeof(wchar_t) + printBytes + sizeof(wchar_t);
    std::vector<uint8_t> rdb(totalSize, 0);
    *reinterpret_cast<ULONG*>(rdb.data() + 0) = IO_REPARSE_TAG_MOUNT_POINT;
    *reinterpret_cast<USHORT*>(rdb.data() + 4) = static_cast<USHORT>(totalSize - 8);
    *reinterpret_cast<USHORT*>(rdb.data() + 8) = 0;
    *reinterpret_cast<USHORT*>(rdb.data() + 10) = substBytes;
    *reinterpret_cast<USHORT*>(rdb.data() + 12) = static_cast<USHORT>(substBytes + sizeof(wchar_t));
    *reinterpret_cast<USHORT*>(rdb.data() + 14) = printBytes;
    memcpy(rdb.data() + 16, subst.data(), substBytes);

    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT,
                              rdb.data(), totalSize, nullptr, 0, &ret, nullptr);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (ok) return kOk;
    SetLastError(err);
    return MapLastError();
}

int DoOpenWriteDac(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path, READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoDirOpenWriteDac(const wchar_t* dir) {
    HANDLE h = CreateFileW(
        dir, READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoDirTouchMtime(const wchar_t* dir) {
    HANDLE h = CreateFileW(
        dir, FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FILETIME ft{};
    ft.dwLowDateTime = 0x12345678;
    ft.dwHighDateTime = 0x01D00000;
    BOOL ok = SetFileTime(h, nullptr, nullptr, &ft);
    DWORD err = GetLastError();
    CloseHandle(h);
    if (!ok) {
        SetLastError(err);
        return MapLastError();
    }
    return kOk;
}

int DoManyDenials(const wchar_t* dir) {
    for (int i = 0; i < 205; ++i) {
        std::wstring p = std::wstring(dir) + L"\\deny_" + std::to_wstring(i) + L".txt";
        (void)DoWrite(p.c_str());
    }
    std::wstring tail = std::wstring(dir) + L"\\deny_204.txt";
    (void)DoWrite(tail.c_str());
    (void)DoWrite(tail.c_str());
    return kOk;
}

}  // namespace

void RegisterFilesystemProbes(ProbeRegistry& reg) {
    reg.Register1(L"read", DoRead);
    reg.Register1(L"write", DoWrite);
    reg.Register1(L"createnew", DoCreateNew);
    reg.Register1(L"rewrite", DoRewrite);
    reg.Register1(L"writeread", DoWriteRead);
    reg.Register1(L"writedelete", DoWriteDelete);
    reg.Register1(L"writedeleteread", DoWriteDeleteRead);
    reg.Register1(L"writerenameawayread", DoWriteRenameAwayRead);
    reg.Register1(L"delete", DoDelete);
    reg.Register1(L"deleteh", DoDeleteByHandle);
    reg.Register1(L"delonclose", DoDeleteOnClose);
    reg.Register1(L"mkdir", DoMkdir);
    reg.Register1(L"rmdir", DoRmdir);
    reg.Register2(L"rename", DoRename, L"usage: probe rename <src> <dst>");
    reg.Register2(L"renameh", DoRenameByHandle, L"usage: probe renameh <src> <dst>");
    reg.Register2(L"replace", DoReplace, L"usage: probe replace <replaced> <replacement>");
    reg.Register1(L"stat", DoStat);
    reg.Register1(L"statex", DoStatEx);
    reg.Register1(L"statbyname", DoStatByName);
    reg.Register1(L"stata", DoStatA);
    reg.Register1(L"reada", DoReadA);
    reg.Register1(L"findfile", DoFindFile);
    reg.Register1(L"findfilea", DoFindFileA);
    reg.Register2(L"copy", DoCopy, L"usage: probe copy <src> <dst>");
    reg.Register2(L"copy2", DoCopy2);
    reg.Register2(L"hardlink", DoHardlink, L"usage: probe hardlink <link> <target>");
    reg.Register2(L"symlink", DoSymlink, L"usage: probe symlink <link> <target>");
    reg.Register1(L"tempfile", DoTempFile);
    reg.Register1(L"tempfilea", DoTempFileA);
    reg.Register1(L"volumepath", DoVolumePath);
    reg.Register2(L"setjunction", DoSetJunction);
    reg.Register1(L"openwritedac", DoOpenWriteDac);
    reg.Register1(L"diropenwritedac", DoDirOpenWriteDac);
    reg.Register1(L"dirtouchmtime", DoDirTouchMtime);
    reg.Register1(L"manydenials", DoManyDenials);
}

}  // namespace probe
