#include "tests/probe/probe_registry.h"

#include <windows.h>
#include <winternl.h>

#include <cstring>
#include <cwchar>
#include <string>

#include "tests/probe/probe_support.h"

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

int DoWriteOvDirEnum(const wchar_t* base) {
    std::wstring sub = std::wstring(base) + L"\\ovsub";
    std::wstring file = sub + L"\\f.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    return DoEnumFindNtDirect(sub.c_str(), L"f.txt");
}

int DoWriteOvSubdirEnum(const wchar_t* base) {
    std::wstring sub = std::wstring(base) + L"\\ovsubdir";
    if (!CreateDirectoryW(sub.c_str(), nullptr)) return MapLastError();
    std::wstring pattern = std::wstring(base) + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    bool found = false, isDir = false;
    do {
        if (_wcsicmp(fd.cFileName, L"ovsubdir") == 0) {
            found = true;
            isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            break;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (!found) return kNotFound;
    if (!isDir) return kOtherError;
    return kOk;
}

int DoWriteOvSubdirInnerEnum(const wchar_t* base) {
    std::wstring sub = std::wstring(base) + L"\\ovinner";
    if (!CreateDirectoryW(sub.c_str(), nullptr)) return MapLastError();
    std::wstring file = sub + L"\\inside.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    int rc = DoEnumFind(sub.c_str(), L"inside.txt");
    if (rc != kOk) return rc;
    return DoEnumFindNtDirect(sub.c_str(), L"inside.txt");
}

int DoWriteOvDelete(const wchar_t* base) {
    std::wstring file = std::wstring(base) + L"\\ovdel.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    return DoDelete(file.c_str());
}

int DoWriteOvDeleteH(const wchar_t* base) {
    std::wstring file = std::wstring(base) + L"\\ovdelh.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    return DoDeleteByHandle(file.c_str());
}

int DoWriteOvRename(const wchar_t* base) {
    std::wstring src = std::wstring(base) + L"\\ovr_src.txt";
    std::wstring dst = std::wstring(base) + L"\\ovr_dst.txt";
    int w = DoWrite(src.c_str());
    if (w != kOk) return w;
    int r = DoRename(src.c_str(), dst.c_str());
    if (r != kOk) return r;
    return DoRead(dst.c_str());
}

int DoWriteOvRenameH(const wchar_t* base) {
    std::wstring src = std::wstring(base) + L"\\ovrh_src.txt";
    std::wstring dst = std::wstring(base) + L"\\ovrh_dst.txt";
    int w = DoWrite(src.c_str());
    if (w != kOk) return w;
    int r = DoRenameByHandle(src.c_str(), dst.c_str());
    if (r != kOk) return r;
    return DoRead(dst.c_str());
}

int DoWriteOvStat(const wchar_t* base) {
    std::wstring file = std::wstring(base) + L"\\ovstat.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    int rc = DoStat(file.c_str());
    if (rc != kOk) return rc;
    rc = DoStatEx(file.c_str());
    if (rc != kOk) return rc;
    rc = DoStatByName(file.c_str());
    if (rc != kOk) return rc;
    return DoFindFile(file.c_str());
}

int DoWriteOvHardlink(const wchar_t* base) {
    std::wstring target = std::wstring(base) + L"\\ovhl_tgt.txt";
    std::wstring link = std::wstring(base) + L"\\ovhl_lnk.txt";
    int w = DoWrite(target.c_str());
    if (w != kOk) return w;
    int h = DoHardlink(link.c_str(), target.c_str());
    if (h != kOk) return h;
    return DoRead(link.c_str());
}

int DoWriteOvSymlink(const wchar_t* base) {
    std::wstring target = std::wstring(base) + L"\\ovsl_tgt.txt";
    std::wstring link = std::wstring(base) + L"\\ovsl_lnk.txt";
    int w = DoWrite(target.c_str());
    if (w != kOk) return w;
    return DoSymlink(link.c_str(), target.c_str());
}

int DoWriteOvReplace(const wchar_t* base) {
    std::wstring replaced = std::wstring(base) + L"\\ovrep_dst.txt";
    std::wstring replacement = std::wstring(base) + L"\\ovrep_src.txt";
    int w = DoWrite(replaced.c_str());
    if (w != kOk) return w;
    w = DoWrite(replacement.c_str());
    if (w != kOk) return w;
    int r = DoReplace(replaced.c_str(), replacement.c_str());
    if (r != kOk) return r;
    return DoRead(replaced.c_str());
}

int DoWriteOvRmdir(const wchar_t* base) {
    std::wstring dir = std::wstring(base) + L"\\ovrmdir";
    if (!CreateDirectoryW(dir.c_str(), nullptr)) return MapLastError();
    return DoRmdir(dir.c_str());
}

int DoWriteFinalPathA(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    char got[MAX_PATH * 4];
    DWORD n = GetFinalPathNameByHandleA(h, got, _countof(got), FILE_NAME_NORMALIZED);
    CloseHandle(h);
    if (n == 0 || n >= _countof(got)) return kOtherError;
    const char* g = got;
    if (strncmp(g, "\\\\?\\", 4) == 0) g += 4;
    char wantA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, path.c_str(), -1, wantA, _countof(wantA), nullptr, nullptr) == 0)
        return kOtherError;
    const char* w2 = wantA;
    if (strncmp(w2, "\\\\?\\", 4) == 0) w2 += 4;
    return _stricmp(g, w2) == 0 ? kOk : kOtherError;
}

int DoScratchTree(const wchar_t* base) {
    std::wstring dir = std::wstring(base) + L"\\d";
    std::wstring file = dir + L"\\f.class";

    int rc = DoMkdir(dir.c_str());
    if (rc != kOk) return rc;
    rc = DoWrite(file.c_str());
    if (rc != kOk) return rc;

    rc = DoEnumFind(base, L"d");
    if (rc != kOk) return rc;
    rc = DoEnumFind(dir.c_str(), L"f.class");
    if (rc != kOk) return rc;

    rc = DoDelete(file.c_str());
    if (rc != kOk) return rc;
    return DoRmdir(dir.c_str());
}

int DoScratchNoExt(const wchar_t* base) {
    std::wstring dir = std::wstring(base) + L"\\d";
    std::wstring realExe = dir + L"\\tool.exe";
    std::wstring noExt = dir + L"\\tool";

    int rc = DoMkdir(dir.c_str());
    if (rc != kOk) return rc;
    rc = DoWrite(realExe.c_str());
    if (rc != kOk) return rc;

    HANDLE h = CreateFileW(noExt.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return kOtherError; }
    DWORD e = GetLastError();
    if (e == ERROR_PATH_NOT_FOUND) return kOtherError;
    if (e != ERROR_FILE_NOT_FOUND) return MapLastError();

    return DoRead(realExe.c_str());
}

int DoOpenAlwaysReadEmpty(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    char buf[16]{};
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &n, nullptr);
    if (!ok || n != 0) {
        CloseHandle(h);
        return kOtherError;
    }
    DWORD written = 0;
    WriteFile(h, "ov", 2, &written, nullptr);
    CloseHandle(h);
    return (written == 2) ? kOk : kOtherError;
}

int DoOpenExistingRw(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

int DoWriteAdsKeepBase(const wchar_t* filePath) {
    std::wstring adsPath = std::wstring(filePath) + L":ads";
    HANDLE hAds = CreateFileW(adsPath.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hAds == INVALID_HANDLE_VALUE) return MapLastError();
    const char kAdsPayload[] = "ADS_OK";
    DWORD written = 0;
    BOOL wok = WriteFile(hAds, kAdsPayload, sizeof(kAdsPayload) - 1, &written, nullptr);
    CloseHandle(hAds);
    if (!wok || written != sizeof(kAdsPayload) - 1) return kOtherError;

    HANDLE hBase = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hBase == INVALID_HANDLE_VALUE) return MapLastError();
    char baseBuf[64]{};
    DWORD baseRead = 0;
    BOOL brok = ReadFile(hBase, baseBuf, sizeof(baseBuf) - 1, &baseRead, nullptr);
    CloseHandle(hBase);
    if (!brok || baseRead == 0 || strncmp(baseBuf, "seed-data", 9) != 0) {
        return kOtherError;
    }

    HANDLE hAdsR = CreateFileW(adsPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hAdsR == INVALID_HANDLE_VALUE) return MapLastError();
    char adsBuf[32]{};
    DWORD adsRead = 0;
    BOOL arok = ReadFile(hAdsR, adsBuf, sizeof(adsBuf) - 1, &adsRead, nullptr);
    CloseHandle(hAdsR);
    if (!arok || adsRead != sizeof(kAdsPayload) - 1 ||
        strncmp(adsBuf, kAdsPayload, sizeof(kAdsPayload) - 1) != 0) {
        return kOtherError;
    }
    return kOk;
}

int DoTruncLower(const wchar_t* filePath) {
    HANDLE h = CreateFileW(filePath, GENERIC_WRITE, 0, nullptr,
                           TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);

    HANDLE hr = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hr == INVALID_HANDLE_VALUE) return MapLastError();
    LARGE_INTEGER sz{};
    BOOL sok = GetFileSizeEx(hr, &sz);
    CloseHandle(hr);
    if (!sok || sz.QuadPart != 0) return kOtherError;
    return kOk;
}

int DoWriteDelOnClose(const wchar_t* path) {
    int rc = DoWrite(path);
    if (rc != kOk) return rc;
    HANDLE h = CreateFileW(
        path, DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return (DoRead(path) == kNotFound) ? kOk : kOtherError;
}

int DoCreateDelOnCloseOverHidden(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE | DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    const char msg[] = "temp";
    DWORD written = 0;
    BOOL ok = WriteFile(h, msg, sizeof(msg) - 1, &written, nullptr);
    CloseHandle(h);
    if (!ok || written != sizeof(msg) - 1) return kOtherError;
    if (DoRead(path) != kNotFound) return kOtherError;

    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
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

    HANDLE nh = nullptr;
    IO_STATUS_BLOCK iosb{};
    constexpr ULONG kFileOverwriteIf = 0x00000005;
    NTSTATUS st = ntCreateFile(
        &nh, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE, &oa, &iosb,
        nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        kFileOverwriteIf,
        FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st != 0) return (st == static_cast<NTSTATUS>(0xC0000034L)) ? kNotFound : kOtherError;
    CloseHandle(nh);
    return (DoRead(path) == kNotFound) ? kOk : kOtherError;
}

int DoBadTruncatePreservesContent(const wchar_t* path) {
    HANDLE hBad = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hBad != INVALID_HANDLE_VALUE) {
        CloseHandle(hBad);
        return kOtherError;
    }
    if (GetLastError() != ERROR_ACCESS_DENIED && GetLastError() != ERROR_INVALID_PARAMETER) {
        return kOtherError;
    }
    HANDLE hRead = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hRead == INVALID_HANDLE_VALUE) return MapLastError();
    char buf[16]{};
    DWORD n = 0;
    BOOL ok = ReadFile(hRead, buf, sizeof(buf), &n, nullptr);
    CloseHandle(hRead);
    return (ok && n > 0) ? kOk : kOtherError;
}

int DoNoSyntheticMissingCollision(const wchar_t* ws) {
    std::wstring decoy = std::wstring(ws) + L"\\__bsx_nonexistent_leaf__";
    if (DoWrite(decoy.c_str()) != kOk) return kOtherError;
    std::wstring missing = std::wstring(ws) + L"\\truly_missing_target.txt";
    HANDLE h = CreateFileW(
        missing.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return kOtherError;
    }
    return MapLastError();
}

int DoOpenAlwaysExistingReadOnly(const wchar_t* path) {
    SetLastError(0);
    HANDLE h = CreateFileW(
        path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    DWORD winErr = GetLastError();
    CloseHandle(h);
    if (winErr != ERROR_ALREADY_EXISTS) return kOtherError;

    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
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

    HANDLE nh = nullptr;
    IO_STATUS_BLOCK iosb{};
    constexpr ULONG kFileOpenIf = 0x00000003;
    constexpr ULONG_PTR kFileOpenedInfo = 1;
    NTSTATUS st = ntCreateFile(
        &nh, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        kFileOpenIf, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st != 0) return (st == static_cast<NTSTATUS>(0xC0000022L)) ? kDenied : kOtherError;
    CloseHandle(nh);
    return (iosb.Information == kFileOpenedInfo) ? kOk : kOtherError;
}

}  // namespace

void RegisterOverlayProbes(ProbeRegistry& reg) {
    reg.Register1(L"writeovdirenum", DoWriteOvDirEnum);
    reg.Register1(L"writeovsubdirenum", DoWriteOvSubdirEnum);
    reg.Register1(L"writeovsubdirinnerenum", DoWriteOvSubdirInnerEnum);
    reg.Register1(L"writeovdelete", DoWriteOvDelete);
    reg.Register1(L"writeovdeleteh", DoWriteOvDeleteH);
    reg.Register1(L"writeovrename", DoWriteOvRename);
    reg.Register1(L"writeovrenameh", DoWriteOvRenameH);
    reg.Register1(L"writeovstat", DoWriteOvStat);
    reg.Register1(L"writeovhardlink", DoWriteOvHardlink);
    reg.Register1(L"writeovsymlink", DoWriteOvSymlink);
    reg.Register1(L"writeovreplace", DoWriteOvReplace);
    reg.Register1(L"writeovrmdir", DoWriteOvRmdir);
    reg.Register2(L"writefinalpatha", DoWriteFinalPathA,
                  L"usage: probe writefinalpatha <dir> <name>");
    reg.Register1(L"scratchtree", DoScratchTree);
    reg.Register1(L"scratchnoext", DoScratchNoExt);
    reg.Register1(L"openalwaysreadempty", DoOpenAlwaysReadEmpty);
    reg.Register1(L"openexistingrw", DoOpenExistingRw);
    reg.Register1(L"writeadskeepbase", DoWriteAdsKeepBase);
    reg.Register1(L"trunclower", DoTruncLower);
    reg.Register1(L"writedelonclose", DoWriteDelOnClose);
    reg.Register1(L"createdelonclosehidden", DoCreateDelOnCloseOverHidden);
    reg.Register1(L"badtruncpreserve", DoBadTruncatePreservesContent);
    reg.Register1(L"nosyntheticcollision", DoNoSyntheticMissingCollision);
    reg.Register1(L"openalwaysexistingro", DoOpenAlwaysExistingReadOnly);
}

}  // namespace probe
