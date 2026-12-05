#include "tests/probe/probe_registry.h"

#include <windows.h>
#include <winternl.h>

#include <cwchar>
#include <string>

#include "tests/probe/probe_support.h"

#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE 0x00000001
#endif
#ifndef FILE_OPEN
#define FILE_OPEN 0x00000001
#endif
#ifndef FILE_CREATE
#define FILE_CREATE 0x00000002
#endif
#ifndef FILE_OVERWRITE_IF
#define FILE_OVERWRITE_IF 0x00000005
#endif
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif
#ifndef FILE_DELETE_ON_CLOSE
#define FILE_DELETE_ON_CLOSE 0x00001000
#endif

namespace probe {
namespace {

using NtCreateFileFn = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

int DoNtRead(const wchar_t* path) {
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, nullptr, 0);
    if (st == 0) {
        if (h) CloseHandle(h);
        return kOk;
    }
    return MapNtStatus(st);
}

int DoNtWriteRead(const wchar_t* base) {
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    std::wstring path = std::wstring(base) + L"\\ntov.txt";
    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, FILE_WRITE_DATA | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, nullptr, 0);
    if (st != 0) {
        if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
        return kOtherError;
    }
    DWORD written = 0;
    WriteFile(h, "x", 1, &written, nullptr);
    CloseHandle(h);

    return DoNtRead(path.c_str());
}

int DoNtDevRead(const wchar_t* win32Path) {
    if (win32Path == nullptr || wcslen(win32Path) < 3 || win32Path[1] != L':') {
        return kBadUsage;
    }
    wchar_t drive[3] = {win32Path[0], L':', L'\0'};
    wchar_t devBuf[MAX_PATH * 2]{};
    if (QueryDosDeviceW(drive, devBuf, _countof(devBuf)) == 0) {
        return kOtherError;
    }
    std::wstring ntPath = devBuf;
    ntPath += (win32Path + 2);

    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(ntPath.c_str());
    us.Length = static_cast<USHORT>(ntPath.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((ntPath.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, nullptr, 0);
    if (st == 0) {
        if (h) CloseHandle(h);
        return kOk;
    }
    return MapNtStatus(st);
}

int DoNtRootDupRead(const wchar_t* dir, const wchar_t* relName) {
    HANDLE hOrig = CreateFileW(
        dir, FILE_TRAVERSE | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hOrig == INVALID_HANDLE_VALUE) return MapLastError();

    HANDLE hDup = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), hOrig, GetCurrentProcess(), &hDup,
                         0, FALSE, DUPLICATE_SAME_ACCESS)) {
        CloseHandle(hOrig);
        return kOtherError;
    }
    CloseHandle(hOrig);

    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) { CloseHandle(hDup); return kOtherError; }

    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(relName);
    us.Length = static_cast<USHORT>(wcslen(relName) * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>(us.Length + sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, hDup, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, nullptr, 0);
    CloseHandle(hDup);
    if (st == 0) {
        if (h) CloseHandle(h);
        return kOk;
    }
    return MapNtStatus(st);
}

NTSTATUS RawNtCreateDirectoryNoWriteBits(const wchar_t* win32Path) {
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return static_cast<NTSTATUS>(0xC0000001L);

    std::wstring nt = L"\\??\\";
    nt += win32Path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_CREATE, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st == 0 && h != nullptr) CloseHandle(h);
    return st;
}

int DoNtMkdir(const wchar_t* path) {
    return MapNtStatus(RawNtCreateDirectoryNoWriteBits(path));
}

int DoNtMkdirExists(const wchar_t* path) {
    NTSTATUS st = RawNtCreateDirectoryNoWriteBits(path);
    return (st == static_cast<NTSTATUS>(0xC0000035L)) ? kOk : kOtherError;
}

int DoNtCreateFileNoWriteBits(const wchar_t* path) {
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, READ_CONTROL | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st != 0) return MapNtStatus(st);
    if (h != nullptr) CloseHandle(h);
    return DoRead(path);
}

int DoNtDeleteOnClose(const wchar_t* path) {
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, DELETE | SYNCHRONIZE, &oa, &iosb, nullptr,
        0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_DELETE_ON_CLOSE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st == 0) {
        if (h != nullptr) CloseHandle(h);
        return kOk;
    }
    return MapNtStatus(st);
}

int DoNtMkdirThenEnum(const wchar_t* dir, const wchar_t* name) {
    NTSTATUS st = RawNtCreateDirectoryNoWriteBits(dir);
    if (st != 0) {
        if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
        return kOtherError;
    }
    return DoEnumFind(dir, name);
}

int RawNtOpenDirWithAccess(const wchar_t* dir, ACCESS_MASK accessMask) {
    using NtOpenFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
    auto ntOpenFile = reinterpret_cast<NtOpenFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtOpenFile"));
    if (ntOpenFile == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += dir;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntOpenFile(
        &h, accessMask, &oa, &iosb,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (st == 0) {
        if (h != nullptr) CloseHandle(h);
        return kOk;
    }
    return MapNtStatus(st);
}

int DoNtDirOpenWriteDac(const wchar_t* dir) {
    return RawNtOpenDirWithAccess(dir, READ_CONTROL | WRITE_DAC | SYNCHRONIZE);
}

int DoNtDirOpenDelete(const wchar_t* dir) {
    return RawNtOpenDirWithAccess(dir, DELETE | SYNCHRONIZE);
}

int RawNtQueryAttrs(const wchar_t* path, bool fullAttrs) {
    using NtQueryFn = NTSTATUS(NTAPI*)(POBJECT_ATTRIBUTES, PVOID);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) return kOtherError;
    auto fn = reinterpret_cast<NtQueryFn>(GetProcAddress(
        ntdll, fullAttrs ? "NtQueryFullAttributesFile" : "NtQueryAttributesFile"));
    if (fn == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    const size_t infoSize = fullAttrs ? 56u : 40u;
    const size_t attrOffset = fullAttrs ? 48u : 32u;
    alignas(8) unsigned char buf[64];
    memset(buf, 0xA5, sizeof(buf));

    NTSTATUS st = fn(&oa, buf);
    if (st < 0) {
        // Verify no metadata leaked into caller buffer on denied/masked status!
        for (size_t i = 0; i < sizeof(buf); ++i) {
            if (buf[i] != 0xA5u) {
                return kOtherError;
            }
        }
        return MapNtStatus(st);
    }

    DWORD attrs = 0;
    memcpy(&attrs, buf + attrOffset, sizeof(attrs));
    if (attrs == 0xA5A5A5A5u || attrs == INVALID_FILE_ATTRIBUTES) {
        return kOtherError;
    }
    // Verify trailing guard bytes past infoSize were not touched.
    for (size_t i = infoSize; i < sizeof(buf); ++i) {
        if (buf[i] != 0xA5u) {
            return kOtherError;
        }
    }
    return kOk;
}

int DoNtQueryAttr(const wchar_t* path) {
    return RawNtQueryAttrs(path, /*fullAttrs=*/false);
}

int DoNtQueryFullAttr(const wchar_t* path) {
    return RawNtQueryAttrs(path, /*fullAttrs=*/true);
}

int DoNtQueryAttrBadBuf(const wchar_t* path) {
    using NtQueryFn = NTSTATUS(NTAPI*)(POBJECT_ATTRIBUTES, PVOID);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us{};
    us.Buffer = const_cast<wchar_t*>(nt.c_str());
    us.Length = static_cast<USHORT>(nt.size() * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>((nt.size() + 1) * sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    void* noAccessPage = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (noAccessPage == nullptr) return kOtherError;

    alignas(8) unsigned char alignedBuf[128]{};
    const NTSTATUS kMisaligned = static_cast<NTSTATUS>(0x80000002L);
    const NTSTATUS kAccessViolation = static_cast<NTSTATUS>(0xC0000005L);

    bool allMatched = true;
    for (const char* name : {"NtQueryAttributesFile", "NtQueryFullAttributesFile"}) {
        auto fn = reinterpret_cast<NtQueryFn>(GetProcAddress(ntdll, name));
        if (fn == nullptr) {
            allMatched = false;
            break;
        }
        if (fn(&oa, alignedBuf + 1) != kMisaligned ||
            fn(&oa, alignedBuf + 4) != kMisaligned ||
            fn(&oa, nullptr) != kAccessViolation ||
            fn(&oa, noAccessPage) != kAccessViolation) {
            allMatched = false;
            break;
        }
    }

    VirtualFree(noAccessPage, 0, MEM_RELEASE);
    return allMatched ? kOk : kOtherError;
}

int DoNtMkdirMvRm(const wchar_t* base) {
    std::wstring top = std::wstring(base) + L"\\target_jdk";
    std::wstring sub = top + L"\\sub";
    std::wstring tmp = std::wstring(base) + L"\\target_jdk_tmp";
    std::wstring rel = sub + L"\\release";

    if (RawNtCreateDirectoryNoWriteBits(top.c_str()) != 0) return kOtherError;
    if (RawNtCreateDirectoryNoWriteBits(sub.c_str()) != 0) return kOtherError;
    int rc = DoWrite(rel.c_str());
    if (rc != kOk) return rc;

    rc = DoRenameByHandle(sub.c_str(), tmp.c_str());
    if (rc != kOk) return rc;

    rc = DoRmdir(top.c_str());
    if (rc != kOk) return rc;

    std::wstring missingInDeleted = top + L"\\missing_probe";
    HANDLE hm = CreateFileW(missingInDeleted.c_str(), DELETE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hm != INVALID_HANDLE_VALUE) { CloseHandle(hm); return kOtherError; }
    if (GetLastError() != ERROR_PATH_NOT_FOUND) return kOtherError;

    rc = DoRenameByHandle(tmp.c_str(), top.c_str());
    if (rc != kOk) return rc;

    std::wstring finalRel = top + L"\\release";
    return DoRead(finalRel.c_str());
}

}  // namespace

void RegisterNativeProbes(ProbeRegistry& reg) {
    reg.Register1(L"ntread", DoNtRead);
    reg.Register1(L"ntwriteread", DoNtWriteRead);
    reg.Register1(L"ntdevread", DoNtDevRead);
    reg.Register2(L"ntrootdupread", DoNtRootDupRead);
    reg.Register1(L"ntmkdir", DoNtMkdir);
    reg.Register1(L"ntmkdirexists", DoNtMkdirExists);
    reg.Register1(L"ntmkdirmvrm", DoNtMkdirMvRm);
    reg.Register1(L"ntcreatefilenowrite", DoNtCreateFileNoWriteBits);
    reg.Register1(L"ntdelonclose", DoNtDeleteOnClose);
    reg.Register2(L"ntmkdirthenenum", DoNtMkdirThenEnum);
    reg.Register1(L"ntdiropenwritedac", DoNtDirOpenWriteDac);
    reg.Register1(L"ntdiropendelete", DoNtDirOpenDelete);
    reg.Register1(L"ntqueryattr", DoNtQueryAttr);
    reg.Register1(L"ntqueryfullattr", DoNtQueryFullAttr);
    reg.Register1(L"ntqueryattr_badbuf", DoNtQueryAttrBadBuf);
}

}  // namespace probe
