#include "tests/probe/probe_registry.h"

#include <windows.h>
#include <winternl.h>

#include <cwchar>
#include <string>
#include <vector>

#include "tests/probe/probe_support.h"

namespace probe {
namespace {

using NtQueryDirectoryFile_fn = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

using NtQueryDirectoryFileEx_fn = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, ULONG, PUNICODE_STRING);

int DoEnumerate(const wchar_t* dir) {
    std::wstring pattern = std::wstring(dir) + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    while (FindNextFileW(h, &fd)) {
    }
    FindClose(h);
    return kOk;
}

int DoWriteEnum(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindNtDirect(dir, name);
}

int EnumCountNames(const wchar_t* dir, ULONG bufBytes,
                   const std::vector<std::wstring>& names,
                   std::vector<int>& outCounts) {
    outCounts.assign(names.size(), 0);
    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    auto pNtQuery = reinterpret_cast<NtQueryDirectoryFile_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFile"));
    if (pNtQuery == nullptr) { CloseHandle(h); return kOtherError; }

    const ULONG FileNamesInformation = 12;
    if (bufBytes < 64) bufBytes = 64;
    std::vector<char> buf(bufBytes);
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
            for (size_t i = 0; i < names.size(); ++i) {
                if (_wcsicmp(n.c_str(), names[i].c_str()) == 0) outCounts[i]++;
            }
            if (next == 0) break;
            p += next;
        }
    }
    CloseHandle(h);
    return kOk;
}

int DoWriteEnumMulti(const wchar_t* dir, ULONG bufBytes,
                     const std::vector<std::wstring>& names) {
    for (const std::wstring& nm : names) {
        std::wstring path = std::wstring(dir) + L"\\" + nm;
        int w = DoWrite(path.c_str());
        if (w != kOk) return w;
    }
    std::vector<int> counts;
    int rc = EnumCountNames(dir, bufBytes, names, counts);
    if (rc != kOk) return rc;
    for (int c : counts) {
        if (c == 0) return kNotFound;
        if (c > 1) return kOtherError;
    }
    return kOk;
}

int DoWriteEnumGfibhe(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindNt(dir, name);
}

int DoWriteEnumFind(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFind(dir, name);
}

int DoWriteEnumFindA(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindA(dir, name);
}

int DoEnumFindNtDirectEx(const wchar_t* dir, const wchar_t* name) {
    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    auto pEx = reinterpret_cast<NtQueryDirectoryFileEx_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFileEx"));
    if (pEx == nullptr) { CloseHandle(h); return kOtherError; }

    const ULONG FileNamesInformation = 12;
    const ULONG SL_RESTART_SCAN = 0x01;
    std::vector<char> buf(64 * 1024);
    bool found = false;
    ULONG flags = SL_RESTART_SCAN;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = pEx(
            h, nullptr, nullptr, nullptr, &iosb,
            buf.data(), static_cast<ULONG>(buf.size()),
            static_cast<FILE_INFORMATION_CLASS>(FileNamesInformation), flags, nullptr);
        flags = 0;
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

int DoWriteEnumEx(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindNtDirectEx(dir, name);
}

int EnumFilterFind(const wchar_t* dir, const wchar_t* wildcard,
                   const wchar_t* match, const wchar_t* nomatch) {
    std::wstring pattern = std::wstring(dir) + L"\\" + wildcard;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    bool foundMatch = false, foundNomatch = false;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (_wcsicmp(fd.cFileName, match) == 0) foundMatch = true;
            if (_wcsicmp(fd.cFileName, nomatch) == 0) foundNomatch = true;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (foundNomatch) return kOtherError;
    return foundMatch ? kOk : kNotFound;
}

int EnumFilterNtDirect(const wchar_t* dir, const wchar_t* wildcard,
                       const wchar_t* match, const wchar_t* nomatch) {
    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    auto pNtQuery = reinterpret_cast<NtQueryDirectoryFile_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFile"));
    if (pNtQuery == nullptr) { CloseHandle(h); return kOtherError; }

    UNICODE_STRING us{};
    us.Buffer = const_cast<PWSTR>(wildcard);
    us.Length = static_cast<USHORT>(wcslen(wildcard) * sizeof(wchar_t));
    us.MaximumLength = us.Length;

    const ULONG FileNamesInformation = 12;
    std::vector<char> buf(64 * 1024);
    bool foundMatch = false, foundNomatch = false;
    BOOLEAN restart = TRUE;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = pNtQuery(
            h, nullptr, nullptr, nullptr, &iosb,
            buf.data(), static_cast<ULONG>(buf.size()),
            static_cast<FILE_INFORMATION_CLASS>(FileNamesInformation),
            FALSE, restart ? &us : nullptr, restart);
        restart = FALSE;
        if (st != 0) break;
        char* p = buf.data();
        for (;;) {
            ULONG next = *reinterpret_cast<ULONG*>(p + 0);
            ULONG nameLen = *reinterpret_cast<ULONG*>(p + 8);
            const wchar_t* nm = reinterpret_cast<const wchar_t*>(p + 12);
            std::wstring n(nm, nameLen / sizeof(wchar_t));
            if (_wcsicmp(n.c_str(), match) == 0) foundMatch = true;
            if (_wcsicmp(n.c_str(), nomatch) == 0) foundNomatch = true;
            if (next == 0) break;
            p += next;
        }
    }
    CloseHandle(h);
    if (foundNomatch) return kOtherError;
    return foundMatch ? kOk : kNotFound;
}

int DoWriteEnumFilterFind(const wchar_t* dir, const wchar_t* wildcard,
                          const wchar_t* match, const wchar_t* nomatch) {
    std::wstring p1 = std::wstring(dir) + L"\\" + match;
    std::wstring p2 = std::wstring(dir) + L"\\" + nomatch;
    int w = DoWrite(p1.c_str()); if (w != kOk) return w;
    w = DoWrite(p2.c_str()); if (w != kOk) return w;
    return EnumFilterFind(dir, wildcard, match, nomatch);
}

int DoWriteEnumFilterNt(const wchar_t* dir, const wchar_t* wildcard,
                        const wchar_t* match, const wchar_t* nomatch) {
    std::wstring p1 = std::wstring(dir) + L"\\" + match;
    std::wstring p2 = std::wstring(dir) + L"\\" + nomatch;
    int w = DoWrite(p1.c_str()); if (w != kOk) return w;
    w = DoWrite(p2.c_str()); if (w != kOk) return w;
    return EnumFilterNtDirect(dir, wildcard, match, nomatch);
}

int DoWriteEnumSynth(const wchar_t* dir, const wchar_t* wildcard, const wchar_t* name) {
    std::wstring p = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(p.c_str()); if (w != kOk) return w;
    std::wstring pattern = std::wstring(dir) + L"\\" + wildcard;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    bool firstIsOurs = (_wcsicmp(fd.cFileName, name) == 0);
    FindClose(h);
    return firstIsOurs ? kOk : kOtherError;
}

int DoWriteEnumMeta(const wchar_t* base) {
    const char* content = "hello-overlay";
    const DWORD clen = 13;
    std::wstring file = std::wstring(base) + L"\\meta.txt";
    HANDLE hf = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return MapLastError();
    DWORD wr = 0;
    if (!WriteFile(hf, content, clen, &wr, nullptr)) { CloseHandle(hf); return kOtherError; }
    CloseHandle(hf);

    std::wstring subdir = std::wstring(base) + L"\\metadir";
    if (!CreateDirectoryW(subdir.c_str(), nullptr)) return MapLastError();

    HANDLE h = CreateFileW(
        base, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    bool fileOk = false, dirOk = false;
    std::vector<char> buf(64 * 1024);
    while (GetFileInformationByHandleEx(h, FileIdBothDirectoryInfo, buf.data(),
                                        static_cast<DWORD>(buf.size()))) {
        auto* info = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(buf.data());
        for (;;) {
            std::wstring n(info->FileName, info->FileNameLength / sizeof(wchar_t));
            if (_wcsicmp(n.c_str(), L"meta.txt") == 0) {
                fileOk = (info->EndOfFile.QuadPart == static_cast<LONGLONG>(clen));
            } else if (_wcsicmp(n.c_str(), L"metadir") == 0) {
                dirOk = (info->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            }
            if (info->NextEntryOffset == 0) break;
            info = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(
                reinterpret_cast<char*>(info) + info->NextEntryOffset);
        }
    }
    CloseHandle(h);
    if (!fileOk) return kNotFound;
    if (!dirOk) return kOtherError;
    return kOk;
}

int DoEnumFindNtSingle(const wchar_t* dir, const wchar_t* name) {
    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    auto pNtQuery = reinterpret_cast<NtQueryDirectoryFile_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFile"));
    if (pNtQuery == nullptr) { CloseHandle(h); return kOtherError; }

    const ULONG FileBothDirectoryInformationClass = 3;
    std::vector<char> buf(4096);
    bool found = false;
    BOOLEAN restart = TRUE;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = pNtQuery(
            h, nullptr, nullptr, nullptr, &iosb,
            buf.data(), static_cast<ULONG>(buf.size()),
            static_cast<FILE_INFORMATION_CLASS>(FileBothDirectoryInformationClass),
            TRUE, nullptr, restart);
        restart = FALSE;
        if (st != 0) break;
        ULONG nameLen = *reinterpret_cast<ULONG*>(buf.data() + 60);
        const wchar_t* nm = reinterpret_cast<const wchar_t*>(buf.data() + 94);
        std::wstring entry(nm, nameLen / sizeof(wchar_t));
        if (_wcsicmp(entry.c_str(), name) == 0) {
            found = true;
            break;
        }
    }
    CloseHandle(h);
    return found ? kOk : kNotFound;
}

int DoEnumFindNtDup(const wchar_t* dir, const wchar_t* name) {
    HANDLE hOrig = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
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

    auto pNtQuery = reinterpret_cast<NtQueryDirectoryFile_fn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFile"));
    if (pNtQuery == nullptr) { CloseHandle(hDup); return kOtherError; }

    const ULONG FileIdExtdDirectoryInformationClass = 60;
    std::vector<char> buf(16 * 1024);
    bool found = false;
    BOOLEAN restart = TRUE;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = pNtQuery(
            hDup, nullptr, nullptr, nullptr, &iosb,
            buf.data(), static_cast<ULONG>(buf.size()),
            static_cast<FILE_INFORMATION_CLASS>(FileIdExtdDirectoryInformationClass),
            FALSE, nullptr, restart);
        restart = FALSE;
        if (st != 0) break;
        char* p = buf.data();
        for (;;) {
            ULONG next = *reinterpret_cast<ULONG*>(p + 0);
            ULONG nameLen = *reinterpret_cast<ULONG*>(p + 60);
            const wchar_t* nm = reinterpret_cast<const wchar_t*>(p + 88);
            std::wstring entry(nm, nameLen / sizeof(wchar_t));
            if (_wcsicmp(entry.c_str(), name) == 0) { found = true; break; }
            if (next == 0) break;
            p += next;
        }
        if (found) break;
    }
    CloseHandle(hDup);
    return found ? kOk : kNotFound;
}

int DoQueryCaseSensitive(const wchar_t* dir) {
    std::wstring dummy = std::wstring(dir) + L"\\cs_probe_ov.txt";
    (void)DoWrite(dummy.c_str());

    HANDLE hDir = CreateFileW(
        dir, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) return MapLastError();

    ULONG flags = 0;
    BOOL ok = GetFileInformationByHandleEx(
        hDir, static_cast<FILE_INFO_BY_HANDLE_CLASS>(23), &flags, sizeof(flags));
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(hDir);
    if (ok) return kOk;
    if (err == ERROR_BAD_LENGTH || err == ERROR_MORE_DATA ||
        err == ERROR_INSUFFICIENT_BUFFER) {
        return kOtherError;
    }
    return kOk;
}

}  // namespace

void RegisterEnumerationProbes(ProbeRegistry& reg) {
    reg.Register1(L"enumerate", DoEnumerate);
    reg.Register2(L"enumfind", DoEnumFind, L"usage: probe enumfind <dir> <name>");
    reg.Register2(L"enumfinda", DoEnumFindA, L"usage: probe enumfinda <dir> <name>");
    reg.Register2(L"enumfindnt", DoEnumFindNt, L"usage: probe enumfindnt <dir> <name>");
    reg.Register2(L"enumfindntdirect", DoEnumFindNtDirect,
                  L"usage: probe enumfindntdirect <dir> <name>");
    reg.Register2(L"enumfindntsingle", DoEnumFindNtSingle);
    reg.Register2(L"enumfindntdup", DoEnumFindNtDup);
    reg.Register1(L"querycasesensitive", DoQueryCaseSensitive);
    reg.Register2(L"writeenum", DoWriteEnum, L"usage: probe writeenum <dir> <name>");
    reg.RegisterRaw(
        L"writeenummulti", 5,
        [](int argc, wchar_t** argv) {
            ULONG bufBytes = static_cast<ULONG>(_wtoi(argv[3]));
            std::vector<std::wstring> names;
            for (int i = 4; i < argc; ++i) names.emplace_back(argv[i]);
            return DoWriteEnumMulti(argv[2], bufBytes, names);
        },
        L"usage: probe writeenummulti <dir> <bufBytes> <name1> [name2 ...]");
    reg.Register2(L"writeenumgfibhe", DoWriteEnumGfibhe,
                  L"usage: probe writeenumgfibhe <dir> <name>");
    reg.Register2(L"writeenumfind", DoWriteEnumFind,
                  L"usage: probe writeenumfind <dir> <name>");
    reg.Register2(L"writeenumfinda", DoWriteEnumFindA,
                  L"usage: probe writeenumfinda <dir> <name>");
    reg.Register2(L"writeenumex", DoWriteEnumEx, L"usage: probe writeenumex <dir> <name>");
    reg.Register4(L"writeenumfilterfind", DoWriteEnumFilterFind,
                  L"usage: probe writeenumfilterfind <dir> <wildcard> <match> <nomatch>");
    reg.Register4(L"writeenumfilternt", DoWriteEnumFilterNt,
                  L"usage: probe writeenumfilternt <dir> <wildcard> <match> <nomatch>");
    reg.Register3(L"writeenumsynth", DoWriteEnumSynth,
                  L"usage: probe writeenumsynth <dir> <wildcard> <name>");
    reg.Register1(L"writeenummeta", DoWriteEnumMeta);
}

}  // namespace probe
