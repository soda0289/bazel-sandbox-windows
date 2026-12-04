#include "tests/probe/probe_registry.h"

#include <windows.h>
#include <winioctl.h>
#include <winternl.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "tests/probe/probe_support.h"

#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif
#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE 0x00000001
#endif
#ifndef FILE_OPEN_IF
#define FILE_OPEN_IF 0x00000003
#endif
#ifndef SL_RESTART_SCAN
#define SL_RESTART_SCAN 0x01
#endif

namespace probe {
namespace {

constexpr int kPathNotFound = 12;
constexpr int kAlreadyExists = 13;

using NtCreateFileFn = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

using NtQueryDirectoryFileFn = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

using NtQueryDirectoryFileExFn = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS, ULONG, PUNICODE_STRING);

#pragma pack(push, 8)
struct FileIdBothDirInfo {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG FileAttributes;
    ULONG FileNameLength;
    ULONG EaSize;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    LARGE_INTEGER FileId;
    WCHAR FileName[1];
};
#pragma pack(pop)

std::string WideToUtf8(const wchar_t* w) {
    if (w == nullptr || *w == L'\0') return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string out(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), n - 1, nullptr, nullptr);
    return out;
}

std::wstring NarrowToWide(const char* s) {
    if (s == nullptr || *s == '\0') return std::wstring();
    int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 1) return std::wstring();
    std::wstring out(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, -1, out.data(), n - 1);
    return out;
}

std::wstring ToLowerCopy(std::wstring s) {
    for (wchar_t& ch : s) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return s;
}

bool EqualsPathCi(std::wstring a, std::wstring b) {
    if (a.rfind(L"\\\\?\\", 0) == 0 && b.rfind(L"\\\\?\\", 0) != 0) a.erase(0, 4);
    if (b.rfind(L"\\\\?\\", 0) == 0 && a.rfind(L"\\\\?\\", 0) != 0) b.erase(0, 4);
    while (a.size() > 3 && (a.back() == L'\\' || a.back() == L'/')) a.pop_back();
    while (b.size() > 3 && (b.back() == L'\\' || b.back() == L'/')) b.pop_back();
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

int DoVfsReadExpect(const wchar_t* path, const wchar_t* expectedWide) {
    HANDLE h = CreateFileW(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    std::string got;
    char buf[1024];
    DWORD n = 0;
    while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n > 0) {
        got.append(buf, n);
    }
    CloseHandle(h);
    return (got == WideToUtf8(expectedWide)) ? kOk : kOtherError;
}

int DoVfsReadErrKind(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return kOk;
    }
    DWORD err = GetLastError();
    if (err == ERROR_ACCESS_DENIED) return kDenied;
    if (err == ERROR_FILE_NOT_FOUND) return kNotFound;
    if (err == ERROR_PATH_NOT_FOUND) return kPathNotFound;
    return kOtherError;
}

int DoVfsOpenAlwaysRo(const wchar_t* path, const wchar_t* expectedWide) {
    HANDLE h = CreateFileW(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    char buf[512] = {};
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &n, nullptr);
    CloseHandle(h);
    if (!ok || std::string(buf, n) != WideToUtf8(expectedWide)) return kOtherError;

    // Also exercise NtCreateFile(FILE_OPEN_IF) with read-only access on the virtual path.
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntCreate = reinterpret_cast<NtCreateFileFn>(GetProcAddress(ntdll, "NtCreateFile"));
    if (ntCreate == nullptr) return kOtherError;

    std::wstring ntPath = std::wstring(L"\\??\\") + path;
    UNICODE_STRING us{};
    us.Buffer = ntPath.data();
    us.Length = static_cast<USHORT>(ntPath.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((ntPath.size() + 1) * sizeof(wchar_t));
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb{};
    HANDLE ntH = nullptr;
    NTSTATUS st = ntCreate(&ntH, FILE_GENERIC_READ | SYNCHRONIZE, &oa, &iosb, nullptr,
                           FILE_ATTRIBUTE_NORMAL,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           FILE_OPEN_IF,
                           FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                           nullptr, 0);
    if (st < 0) return MapNtStatus(st);
    CloseHandle(ntH);
    return kOk;
}

int DoVfsFinalPath(const wchar_t* openPath, const wchar_t* expectedPath) {
    HANDLE h = CreateFileW(openPath, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    wchar_t bufW[2048] = {};
    DWORD gotW = GetFinalPathNameByHandleW(h, bufW, ARRAYSIZE(bufW), VOLUME_NAME_DOS);
    char bufA[2048] = {};
    DWORD gotA = GetFinalPathNameByHandleA(h, bufA, ARRAYSIZE(bufA), VOLUME_NAME_DOS);
    CloseHandle(h);

    if (gotW == 0 || gotW >= ARRAYSIZE(bufW) || gotA == 0 || gotA >= ARRAYSIZE(bufA)) {
        return kOtherError;
    }
    if (!EqualsPathCi(std::wstring(bufW, gotW), expectedPath)) return kOtherError;
    if (!EqualsPathCi(NarrowToWide(bufA), expectedPath)) return kOtherError;
    return kOk;
}

int DoVfsCwdRoundtrip(const wchar_t* targetDir, const wchar_t* relFile, const wchar_t* expectedAscii) {
    if (!SetCurrentDirectoryW(targetDir)) return MapLastError();

    wchar_t cwdW[2048] = {};
    DWORD nW = GetCurrentDirectoryW(ARRAYSIZE(cwdW), cwdW);
    char cwdA[2048] = {};
    DWORD nA = GetCurrentDirectoryA(ARRAYSIZE(cwdA), cwdA);
    if (nW == 0 || nW >= ARRAYSIZE(cwdW) || nA == 0 || nA >= ARRAYSIZE(cwdA)) {
        return kOtherError;
    }
    if (!EqualsPathCi(std::wstring(cwdW, nW), targetDir)) return kOtherError;
    if (!EqualsPathCi(NarrowToWide(cwdA), targetDir)) return kOtherError;

    return DoVfsReadExpect(relFile, expectedAscii);
}

std::vector<std::wstring> SplitExpectedNames(const wchar_t* csv) {
    std::vector<std::wstring> out;
    if (csv == nullptr || *csv == L'\0' || wcscmp(csv, L"<EMPTY>") == 0) return out;
    std::wstring cur;
    for (const wchar_t* p = csv; ; ++p) {
        if (*p == L';' || *p == L'\0') {
            if (!cur.empty()) out.push_back(ToLowerCopy(cur));
            cur.clear();
            if (*p == L'\0') break;
        } else {
            cur.push_back(*p);
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

void PushNonDotEntry(std::vector<std::wstring>& out, const std::wstring& name) {
    if (name == L"." || name == L"..") return;
    out.push_back(ToLowerCopy(name));
}

void DrainPackedFileIdBothDirInfo(const BYTE* buf, std::vector<std::wstring>& out) {
    const BYTE* cur = buf;
    for (;;) {
        const auto* e = reinterpret_cast<const FileIdBothDirInfo*>(cur);
        std::wstring name(e->FileName, e->FileNameLength / sizeof(wchar_t));
        PushNonDotEntry(out, name);
        if (e->NextEntryOffset == 0) break;
        cur += e->NextEntryOffset;
    }
}

bool EnumViaFindFirst(const wchar_t* dir, const wchar_t* pattern, std::vector<std::wstring>& out) {
    out.clear();
    std::wstring search = std::wstring(dir) + L"\\" + pattern;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        return err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES;
    }
    do {
        PushNonDotEntry(out, fd.cFileName);
    } while (FindNextFileW(h, &fd));
    DWORD endErr = GetLastError();
    FindClose(h);
    if (endErr != ERROR_NO_MORE_FILES) return false;
    std::sort(out.begin(), out.end());
    return true;
}

bool EnumViaHandleEx(const wchar_t* dir, std::vector<std::wstring>& out) {
    out.clear();
    HANDLE h = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<BYTE> buf(16384);
    FILE_INFO_BY_HANDLE_CLASS cls = FileIdBothDirectoryRestartInfo;
    for (;;) {
        if (!GetFileInformationByHandleEx(h, cls, buf.data(), static_cast<DWORD>(buf.size()))) {
            DWORD err = GetLastError();
            CloseHandle(h);
            if (err == ERROR_NO_MORE_FILES || err == ERROR_FILE_NOT_FOUND) {
                std::sort(out.begin(), out.end());
                return true;
            }
            return false;
        }
        DrainPackedFileIdBothDirInfo(buf.data(), out);
        cls = FileIdBothDirectoryInfo;
    }
}

bool EnumViaNt(const wchar_t* dir, bool useEx, std::vector<std::wstring>& out) {
    out.clear();
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qdf = reinterpret_cast<NtQueryDirectoryFileFn>(
        GetProcAddress(ntdll, "NtQueryDirectoryFile"));
    auto qdfEx = reinterpret_cast<NtQueryDirectoryFileExFn>(
        GetProcAddress(ntdll, "NtQueryDirectoryFileEx"));
    if (qdf == nullptr || (useEx && qdfEx == nullptr)) return false;

    HANDLE h = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    std::vector<BYTE> buf(16384);
    bool first = true;
    constexpr FILE_INFORMATION_CLASS kFileIdBothDirInfoClass =
        static_cast<FILE_INFORMATION_CLASS>(37);
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = useEx
            ? qdfEx(h, nullptr, nullptr, nullptr, &iosb, buf.data(),
                    static_cast<ULONG>(buf.size()), kFileIdBothDirInfoClass,
                    first ? SL_RESTART_SCAN : 0, nullptr)
            : qdf(h, nullptr, nullptr, nullptr, &iosb, buf.data(),
                  static_cast<ULONG>(buf.size()), kFileIdBothDirInfoClass,
                  FALSE, nullptr, first ? TRUE : FALSE);
        first = false;
        if (st == static_cast<NTSTATUS>(0x80000006L) ||  // STATUS_NO_MORE_FILES
            st == static_cast<NTSTATUS>(0xC000000FL)) {  // STATUS_NO_SUCH_FILE
            CloseHandle(h);
            std::sort(out.begin(), out.end());
            return true;
        }
        if (st < 0) {
            CloseHandle(h);
            return false;
        }
        DrainPackedFileIdBothDirInfo(buf.data(), out);
    }
}

int DoVfsEnumExact(const wchar_t* dir, const wchar_t* pattern, const wchar_t* expectedCsv) {
    const std::vector<std::wstring> expected = SplitExpectedNames(expectedCsv);
    std::vector<std::wstring> gotFind;
    if (!EnumViaFindFirst(dir, pattern, gotFind) || gotFind != expected) {
        return kOtherError;
    }
    if (wcscmp(pattern, L"*") == 0) {
        std::vector<std::wstring> gotHandleEx, gotNt, gotNtEx;
        if (!EnumViaHandleEx(dir, gotHandleEx) || gotHandleEx != expected) return kOtherError;
        if (!EnumViaNt(dir, /*useEx=*/false, gotNt) || gotNt != expected) return kOtherError;
        if (!EnumViaNt(dir, /*useEx=*/true, gotNtEx) || gotNtEx != expected) return kOtherError;
    }
    return kOk;
}

int DoVfsHardlinkCopyup(const wchar_t* lowerSrc, const wchar_t* linkDst, const wchar_t* mutatedAscii) {
    if (!CreateHardLinkW(linkDst, lowerSrc, nullptr)) return MapLastError();
    HANDLE h = CreateFileW(linkDst, GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    const std::string payload = WideToUtf8(mutatedAscii);
    DWORD written = 0;
    BOOL ok = WriteFile(h, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != payload.size()) return kOtherError;
    return DoVfsReadExpect(linkDst, mutatedAscii);
}

int DoVfsMkdir(const wchar_t* dir) {
    if (CreateDirectoryW(dir, nullptr)) return kOk;
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) return kAlreadyExists;
    if (err == ERROR_ACCESS_DENIED) return kDenied;
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return kNotFound;
    return kOtherError;
}

int DoVfsSpawnApp(const wchar_t* exePath, const wchar_t* arg1, const wchar_t* arg2, const wchar_t* arg3) {
    std::wstring cmd = std::wstring(L"\"") + exePath + L"\"";
    if (arg1 != nullptr && *arg1 != L'\0' && wcscmp(arg1, L"-") != 0) {
        cmd += L" \"";
        cmd += arg1;
        cmd += L"\"";
    }
    if (arg2 != nullptr && *arg2 != L'\0' && wcscmp(arg2, L"-") != 0) {
        cmd += L" \"";
        cmd += arg2;
        cmd += L"\"";
    }
    if (arg3 != nullptr && *arg3 != L'\0' && wcscmp(arg3, L"-") != 0) {
        cmd += L" \"";
        cmd += arg3;
        cmd += L"\"";
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exePath, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        return MapLastError();
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 30000);
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return kOtherError;
    }
    DWORD exitCode = 99;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exitCode == 0) return kOk;
    // STATUS_DLL_NOT_FOUND (0xC0000135) when an undeclared static DLL is absent from exe_stage.
    if (exitCode == 0xC0000135u) return kNotFound;
    return static_cast<int>(exitCode);
}

int DoVfsSpawnCmdline(const wchar_t* scriptPath, const wchar_t* arg1, const wchar_t* arg2) {
    auto appendArg = [](std::wstring& out, const wchar_t* a) {
        if (a == nullptr || *a == L'\0' || wcscmp(a, L"-") == 0) return;
        if (!out.empty()) out.push_back(L' ');
        const bool needsQuotes = (wcspbrk(a, L" \t\"") != nullptr);
        if (needsQuotes) out.push_back(L'"');
        out += a;
        if (needsQuotes) out.push_back(L'"');
    };
    std::wstring cmd;
    appendArg(cmd, scriptPath);
    appendArg(cmd, arg1);
    appendArg(cmd, arg2);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        return MapLastError();
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 30000);
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return kOtherError;
    }
    DWORD exitCode = 99;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (exitCode == 0) ? kOk : static_cast<int>(exitCode);
}

int DoVfsChildCwdAndDot(const wchar_t* expectedCwd, const wchar_t* expectedCsv) {
    wchar_t cwdW[2048] = {};
    DWORD nW = GetCurrentDirectoryW(ARRAYSIZE(cwdW), cwdW);
    if (nW == 0 || nW >= ARRAYSIZE(cwdW)) return kOtherError;
    if (!EqualsPathCi(std::wstring(cwdW, nW), expectedCwd)) return kOtherError;
    return DoVfsEnumExact(L".", L"*", expectedCsv);
}

int DoVfsChdirAndSpawn(const wchar_t* targetDir, const wchar_t* exePath,
                       const wchar_t* expectedCwd, const wchar_t* expectedCsv) {
    if (!SetCurrentDirectoryW(targetDir)) return MapLastError();
    std::wstring cmd = std::wstring(L"\"") + exePath + L"\" vfs_child_cwd_and_dot \"" +
                       expectedCwd + L"\" \"" + expectedCsv + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exePath, cmd.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, /*lpCurrentDirectory=*/nullptr, &si, &pi)) {
        return MapLastError();
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 30000);
    if (wr != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return kOtherError;
    }
    DWORD exitCode = 99;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(exitCode);
}

int DoVfsReplaceFile(const wchar_t* replacedPath, const wchar_t* replacementPath,
                     const wchar_t* newAscii) {
    {
        HANDLE h = CreateFileW(replacementPath, GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return MapLastError();
        const std::string payload = WideToUtf8(newAscii);
        DWORD written = 0;
        BOOL ok = WriteFile(h, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
        CloseHandle(h);
        if (!ok || written != payload.size()) return kOtherError;
    }
    if (!ReplaceFileW(replacedPath, replacementPath, nullptr, 0, nullptr, nullptr)) {
        return MapLastError();
    }
    return DoVfsReadExpect(replacedPath, newAscii);
}

int DoVfsMoveNoReplace(const wchar_t* src, const wchar_t* dst) {
    if (MoveFileExW(src, dst, 0)) return kOk;
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) return kAlreadyExists;
    return MapLastError();
}

int DoVfsCopyFailExists(const wchar_t* src, const wchar_t* dst) {
    if (CopyFileExW(src, dst, nullptr, nullptr, nullptr, COPY_FILE_FAIL_IF_EXISTS)) return kOk;
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) return kAlreadyExists;
    return MapLastError();
}

struct MountPointReparseView {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    USHORT SubstituteNameOffset;
    USHORT SubstituteNameLength;
    USHORT PrintNameOffset;
    USHORT PrintNameLength;
    WCHAR PathBuffer[1];
};

int DoVfsCheckReparse(const wchar_t* linkPath, const wchar_t* expectedTarget) {
    HANDLE h = CreateFileW(
        linkPath,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return MapLastError();
    }
    BY_HANDLE_FILE_INFORMATION bhfi{};
    if (!GetFileInformationByHandle(h, &bhfi)) {
        CloseHandle(h);
        return kOtherError;
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        CloseHandle(h);
        return kOtherError;
    }
    alignas(8) BYTE reparseBuf[MAXIMUM_REPARSE_DATA_BUFFER_SIZE] = {};
    DWORD bytesReturned = 0;
    const BOOL ioctlOk = DeviceIoControl(
        h,
        FSCTL_GET_REPARSE_POINT,
        nullptr,
        0,
        reparseBuf,
        sizeof(reparseBuf),
        &bytesReturned,
        nullptr);
    CloseHandle(h);
    if (!ioctlOk || bytesReturned < FIELD_OFFSET(MountPointReparseView, PathBuffer)) {
        return kOtherError;
    }
    const auto* hdr = reinterpret_cast<const MountPointReparseView*>(reparseBuf);
    if (hdr->ReparseTag != IO_REPARSE_TAG_MOUNT_POINT) {
        return kOtherError;
    }
    const size_t pathBytes =
        bytesReturned - static_cast<size_t>(FIELD_OFFSET(MountPointReparseView, PathBuffer));
    if (static_cast<size_t>(hdr->SubstituteNameOffset) + hdr->SubstituteNameLength > pathBytes ||
        static_cast<size_t>(hdr->PrintNameOffset) + hdr->PrintNameLength > pathBytes) {
        return kOtherError;
    }
    std::wstring sub(
        hdr->PathBuffer + (hdr->SubstituteNameOffset / sizeof(wchar_t)),
        hdr->SubstituteNameLength / sizeof(wchar_t));
    std::wstring prt(
        hdr->PathBuffer + (hdr->PrintNameOffset / sizeof(wchar_t)),
        hdr->PrintNameLength / sizeof(wchar_t));
    if (sub.rfind(L"\\??\\", 0) != 0) {
        return kOtherError;
    }
    sub.erase(0, 4);
    if (!EqualsPathCi(sub, expectedTarget)) {
        return kOtherError;
    }
    if (!prt.empty()) {
        if (prt.rfind(L"\\??\\", 0) == 0) prt.erase(0, 4);
        if (!EqualsPathCi(prt, expectedTarget)) {
            return kOtherError;
        }
    }
    return kOk;
}

int DoVfsMaxAllowedRo(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path,
        MAXIMUM_ALLOWED,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return MapLastError();
    }
    const FILETIME ft{1u, 1u};
    const BOOL timeOk = SetFileTime(h, nullptr, nullptr, &ft);
    const DWORD timeErr = GetLastError();
    FILE_DISPOSITION_INFO disp{TRUE};
    const BOOL delOk = SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
    const DWORD delErr = GetLastError();
    CloseHandle(h);
    if (timeOk || timeErr != ERROR_ACCESS_DENIED || delOk || delErr != ERROR_ACCESS_DENIED) {
        return kOtherError;
    }

    // Also verify NtCreateFile(MAXIMUM_ALLOWED | SYNCHRONIZE) constrains write rights.
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntCreate = reinterpret_cast<NtCreateFileFn>(GetProcAddress(ntdll, "NtCreateFile"));
    if (ntCreate == nullptr) return kOtherError;
    std::wstring ntPath = L"\\??\\" + std::wstring(path);
    UNICODE_STRING ustr{};
    ustr.Buffer = ntPath.data();
    ustr.Length = static_cast<USHORT>(ntPath.size() * sizeof(wchar_t));
    ustr.MaximumLength = static_cast<USHORT>((ntPath.size() + 1) * sizeof(wchar_t));
    OBJECT_ATTRIBUTES oa{};
    InitializeObjectAttributes(&oa, &ustr, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb{};
    HANDLE ntH = INVALID_HANDLE_VALUE;
    const NTSTATUS st = ntCreate(
        &ntH,
        MAXIMUM_ALLOWED | SYNCHRONIZE,
        &oa,
        &iosb,
        nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        1 /* FILE_OPEN */,
        FILE_SYNCHRONOUS_IO_NONALERT | 0x00200000 /* FILE_OPEN_REPARSE_POINT */,
        nullptr,
        0);
    if (st < 0 || ntH == INVALID_HANDLE_VALUE) {
        return kOtherError;
    }
    const BOOL ntTimeOk = SetFileTime(ntH, nullptr, nullptr, &ft);
    const DWORD ntTimeErr = GetLastError();
    CloseHandle(ntH);
    if (ntTimeOk || ntTimeErr != ERROR_ACCESS_DENIED) {
        return kOtherError;
    }
    return kOk;
}

int DoVfsSpawnUnquoted(const wchar_t* rawCmdLine) {
    std::wstring cmd(rawCmdLine);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(
            nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        return MapLastError();
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode = kOtherError;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(exitCode);
}

int DoVfsCheckSelfModule(const wchar_t* expectedModulePath) {
    wchar_t modW[2048] = {};
    DWORD nW = GetModuleFileNameW(nullptr, modW, ARRAYSIZE(modW));
    if (nW == 0 || nW >= ARRAYSIZE(modW)) return kOtherError;
    return EqualsPathCi(std::wstring(modW, nW), expectedModulePath) ? kOk : kOtherError;
}

}  // namespace

void RegisterVfsProbes(ProbeRegistry& reg) {
    reg.Register2(L"vfs_read_expect", DoVfsReadExpect, L"vfs_read_expect <path> <expected>");
    reg.Register1(L"vfs_read_errkind", DoVfsReadErrKind);
    reg.Register2(L"vfs_open_always_ro", DoVfsOpenAlwaysRo, L"vfs_open_always_ro <path> <expected>");
    reg.Register2(L"vfs_finalpath", DoVfsFinalPath, L"vfs_finalpath <openPath> <expectedPath>");
    reg.Register3(L"vfs_cwd_roundtrip", DoVfsCwdRoundtrip,
                  L"vfs_cwd_roundtrip <targetDir> <relFile> <expected>");
    reg.Register3(L"vfs_enum_exact", DoVfsEnumExact,
                  L"vfs_enum_exact <dir> <pattern> <semicolon_csv>");
    reg.Register3(L"vfs_hardlink_copyup", DoVfsHardlinkCopyup,
                  L"vfs_hardlink_copyup <lowerSrc> <linkDst> <mutated>");
    reg.Register1(L"vfs_mkdir", DoVfsMkdir);
    reg.Register4(L"vfs_spawn_app", DoVfsSpawnApp,
                  L"vfs_spawn_app <exePath> <arg1|-> <arg2|-> <arg3|->");
    reg.Register3(L"vfs_spawn_cmdline", DoVfsSpawnCmdline,
                  L"vfs_spawn_cmdline <scriptPath> <arg1|-> <arg2|->");
    reg.Register2(L"vfs_child_cwd_and_dot", DoVfsChildCwdAndDot,
                  L"vfs_child_cwd_and_dot <expectedCwd> <semicolon_csv>");
    reg.Register4(L"vfs_chdir_and_spawn", DoVfsChdirAndSpawn,
                  L"vfs_chdir_and_spawn <targetDir> <exePath> <expectedCwd> <semicolon_csv>");
    reg.Register3(L"vfs_replace_file", DoVfsReplaceFile,
                  L"vfs_replace_file <replacedPath> <replacementPath> <newAscii>");
    reg.Register2(L"vfs_move_noreplace", DoVfsMoveNoReplace,
                  L"vfs_move_noreplace <src> <dst>");
    reg.Register2(L"vfs_copy_fail_exists", DoVfsCopyFailExists,
                  L"vfs_copy_fail_exists <src> <dst>");
    reg.Register2(L"vfs_check_reparse", DoVfsCheckReparse,
                  L"vfs_check_reparse <linkPath> <expectedTarget>");
    reg.Register1(L"vfs_max_allowed_ro", DoVfsMaxAllowedRo);
    reg.Register1(L"vfs_spawn_unquoted", DoVfsSpawnUnquoted);
    reg.Register1(L"vfs_check_self_module", DoVfsCheckSelfModule);
}

}  // namespace probe
