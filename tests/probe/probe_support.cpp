#include "tests/probe/probe_support.h"

#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace probe {

int MapLastError() {
    DWORD e = GetLastError();
    if (e == ERROR_ACCESS_DENIED) return kDenied;
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return kNotFound;
    return kOtherError;
}

int MapNtStatus(NTSTATUS st) {
    if (st == 0) return kOk;
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) {
        return kNotFound;
    }
    return kOtherError;
}

int DoRead(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoWrite(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    const char data[] = "probe";
    DWORD written = 0;
    WriteFile(h, data, sizeof(data) - 1, &written, nullptr);
    CloseHandle(h);
    return kOk;
}

int DoDelete(const wchar_t* path) {
    if (DeleteFileW(path)) return kOk;
    return MapLastError();
}

int DoDeleteByHandle(const wchar_t* path) {
    HANDLE h = CreateFileW(path, DELETE | SYNCHRONIZE, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FILE_DISPOSITION_INFO fdi{};
    fdi.DeleteFile = TRUE;
    BOOL ok = SetFileInformationByHandle(h, FileDispositionInfo, &fdi, sizeof(fdi));
    int rc = ok ? kOk : MapLastError();
    CloseHandle(h);
    return rc;
}

int DoMkdir(const wchar_t* path) {
    if (CreateDirectoryW(path, nullptr)) return kOk;
    return MapLastError();
}

int DoRmdir(const wchar_t* path) {
    if (RemoveDirectoryW(path)) return kOk;
    return MapLastError();
}

int DoRename(const wchar_t* src, const wchar_t* dst) {
    if (MoveFileExW(src, dst, MOVEFILE_REPLACE_EXISTING)) return kOk;
    return MapLastError();
}

int DoRenameByHandle(const wchar_t* src, const wchar_t* dst) {
    HANDLE h = CreateFileW(src, DELETE | SYNCHRONIZE, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    size_t dstLen = wcslen(dst);
    size_t bufSize = sizeof(FILE_RENAME_INFO) + (dstLen + 1) * sizeof(wchar_t);
    std::vector<uint8_t> buf(bufSize, 0);
    auto* fri = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
    fri->ReplaceIfExists = TRUE;
    fri->RootDirectory = nullptr;
    fri->FileNameLength = static_cast<DWORD>(dstLen * sizeof(wchar_t));
    memcpy(fri->FileName, dst, dstLen * sizeof(wchar_t));

    BOOL ok = SetFileInformationByHandle(h, FileRenameInfo, fri,
                                         static_cast<DWORD>(bufSize));
    int rc = ok ? kOk : MapLastError();
    CloseHandle(h);
    return rc;
}

int DoReplace(const wchar_t* replaced, const wchar_t* replacement) {
    if (ReplaceFileW(replaced, replacement, nullptr, 0, nullptr, nullptr)) {
        return kOk;
    }
    return MapLastError();
}

int DoHardlink(const wchar_t* link, const wchar_t* target) {
    if (CreateHardLinkW(link, target, nullptr)) return kOk;
    return MapLastError();
}

int DoSymlink(const wchar_t* link, const wchar_t* target) {
    if (CreateSymbolicLinkW(link, target, 0)) return kOk;
    return MapLastError();
}

int DoStat(const wchar_t* path) {
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return MapLastError();
    return kOk;
}

int DoStatEx(const wchar_t* path) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data)) return MapLastError();
    return kOk;
}

int DoStatByName(const wchar_t* path) {
    typedef enum {
        pFileStatByNameInfo,
        pFileStatLxByNameInfo,
        pFileCaseSensitiveByNameInfo,
        pFileStatBasicByNameInfo
    } P_FILE_INFO_BY_NAME_CLASS;
    typedef struct {
        LARGE_INTEGER FileId;
        LARGE_INTEGER CreationTime;
        LARGE_INTEGER LastAccessTime;
        LARGE_INTEGER LastWriteTime;
        LARGE_INTEGER ChangeTime;
        LARGE_INTEGER AllocationSize;
        LARGE_INTEGER EndOfFile;
        ULONG FileAttributes;
        ULONG ReparseTag;
        ULONG NumberOfLinks;
        ULONG DeviceType;
        ULONG DeviceCharacteristics;
        ULONG Reserved;
        LARGE_INTEGER VolumeSerialNumber;
        struct { BYTE Id[16]; } FileId128;
    } P_FILE_STAT_BASIC_INFORMATION;
    typedef BOOL(WINAPI * GetFileInformationByName_fn)(
        PCWSTR, P_FILE_INFO_BY_NAME_CLASS, PVOID, ULONG);

    static GetFileInformationByName_fn pGetFileInformationByName =
        reinterpret_cast<GetFileInformationByName_fn>(GetProcAddress(
            GetModuleHandleW(L"kernelbase.dll"), "GetFileInformationByName"));
    if (pGetFileInformationByName == nullptr) {
        return kOk;
    }

    P_FILE_STAT_BASIC_INFORMATION info{};
    if (!pGetFileInformationByName(path, pFileStatBasicByNameInfo, &info, sizeof(info))) {
        return MapLastError();
    }
    return kOk;
}

int DoFindFile(const wchar_t* path) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW(path, FindExInfoStandard, &fd, FindExSearchNameMatch,
                                nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FindClose(h);
    return kOk;
}

int DoEnumFind(const wchar_t* dir, const wchar_t* name) {
    std::wstring pattern = std::wstring(dir) + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    bool found = false;
    do {
        if (_wcsicmp(fd.cFileName, name) == 0) { found = true; break; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return found ? kOk : kNotFound;
}

int DoEnumFindA(const wchar_t* dir, const wchar_t* name) {
    std::wstring patternW = std::wstring(dir) + L"\\*";
    char patternA[MAX_PATH * 4];
    char nameA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, patternW.c_str(), -1, patternA, _countof(patternA), nullptr, nullptr) == 0)
        return kOtherError;
    if (WideCharToMultiByte(CP_ACP, 0, name, -1, nameA, _countof(nameA), nullptr, nullptr) == 0)
        return kOtherError;
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA(patternA, &fd);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    bool found = false;
    do {
        if (_stricmp(fd.cFileName, nameA) == 0) { found = true; break; }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return found ? kOk : kNotFound;
}

int DoEnumFindNt(const wchar_t* dir, const wchar_t* name) {
    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    bool found = false;
    std::vector<char> buf(64 * 1024);
    while (!found &&
           GetFileInformationByHandleEx(h, FileIdBothDirectoryInfo, buf.data(),
                                        static_cast<DWORD>(buf.size()))) {
        auto* info = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(buf.data());
        for (;;) {
            std::wstring n(info->FileName, info->FileNameLength / sizeof(wchar_t));
            if (_wcsicmp(n.c_str(), name) == 0) { found = true; break; }
            if (info->NextEntryOffset == 0) break;
            info = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(
                reinterpret_cast<char*>(info) + info->NextEntryOffset);
        }
    }
    CloseHandle(h);
    return found ? kOk : kNotFound;
}

int DoEnumFindNtDirect(const wchar_t* dir, const wchar_t* name) {
    using NtQueryDirectoryFile_fn = NTSTATUS(NTAPI*)(
        HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
        FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    auto pNtQuery = reinterpret_cast<NtQueryDirectoryFile_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFile"));
    if (pNtQuery == nullptr) { CloseHandle(h); return kOtherError; }

    const ULONG FileNamesInformation = 12;
    std::vector<char> buf(64 * 1024);
    bool found = false;
    BOOLEAN restart = TRUE;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = pNtQuery(
            h, nullptr, nullptr, nullptr, &iosb,
            buf.data(), static_cast<ULONG>(buf.size()),
            static_cast<FILE_INFORMATION_CLASS>(FileNamesInformation),
            FALSE, nullptr, restart);
        restart = FALSE;
        if (st != 0) break;
        char* p = buf.data();
        for (;;) {
            ULONG next = *reinterpret_cast<ULONG*>(p + 0);
            ULONG nameLen = *reinterpret_cast<ULONG*>(p + 8);
            const wchar_t* nm = reinterpret_cast<const wchar_t*>(p + 12);
            std::wstring n(nm, nameLen / sizeof(wchar_t));
            if (_wcsicmp(n.c_str(), name) == 0) { found = true; break; }
            if (next == 0) break;
            p += next;
        }
        if (found) break;
    }
    CloseHandle(h);
    return found ? kOk : kNotFound;
}

int RunChildOp(const wchar_t* exe, const wchar_t* op, const wchar_t* path) {
    std::wstring cmd = L"\"";
    cmd += exe;
    cmd += L"\" ";
    cmd += op;
    cmd += L" \"";
    cmd += path;
    cmd += L"\"";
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

int RunChildOp2(const wchar_t* exe, const wchar_t* op,
                const wchar_t* arg1, const wchar_t* arg2) {
    std::wstring cmd = L"\"";
    cmd += exe; cmd += L"\" "; cmd += op;
    cmd += L" \""; cmd += arg1; cmd += L"\"";
    cmd += L" \""; cmd += arg2; cmd += L"\"";
    std::wstring mutableCmd = cmd;
    STARTUPINFOW si{}; si.cb = sizeof(si);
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

}  // namespace probe
