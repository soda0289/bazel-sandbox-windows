// Tiny test helper used by the enforcement tests. It performs one file-system
// operation (or spawns a child that does) and maps the result to a stable exit
// code so tests can distinguish "allowed" from "sandbox-denied":
//
//   0  = operation succeeded (access allowed)
//   10 = operation denied (ERROR_ACCESS_DENIED, i.e. the sandbox blocked it)
//   11 = operation reported the path as NOT_FOUND (the sandbox hid it; this is
//        how --filter-inputs masks a denied read - linux-sandbox "absent" parity)
//   20 = operation failed for some other reason
//   30 = bad usage
//
// Usage:
//   probe read  <path>            open <path> for reading
//   probe statbyname <path>       stat <path> via GetFileInformationByName
//                                 (FileStatBasicByNameInfo) -- the handle-less fast path
//                                 modern libuv/Node use for fs.stat; 0 visible, 11 hidden
//   probe write <path>            create/overwrite <path>
//   probe createnew <path>        CreateFileW(CREATE_NEW): 0 if newly created, 20
//                                 if it already exists (merged-view fail-if-exists)
//   probe delete <path>           delete <path>
//   probe deleteh <path>          delete <path> via SetFileInformationByHandle
//   probe delonclose <path>       delete <path> via FILE_FLAG_DELETE_ON_CLOSE
//   probe replace <old> <new>     ReplaceFileW(<old>, <new>) atomic replace
//   probe mkdir <path>            create directory <path>
//   probe rename <src> <dst>      move/rename <src> to <dst>
//   probe spawn <exe> [args...]   run a child process, return its exit code
//                                 (used to verify child-process propagation)
//   probe writespawnread <path> <childExe>
//                                 create <path> in this process, then spawn
//                                 <childExe> read <path>; returns the child's code
//                                 (verifies the created-set is shared cross-process)
//   probe writespawndelete <path> <childExe>
//                                 create <path> in this process, then spawn
//                                 <childExe> delete <path>; returns the child's code
//                                 (JavaBuilder create-here / clean-there parity)
//   probe writespawnenum <dir> <name> <childExe>
//                                 create <dir>\<name> in this process, then spawn
//                                 <childExe> enumfindntdirect <dir> <name>; returns
//                                 the child's code (verifies the overlay index is
//                                 shared cross-process and inserted into enumeration)
//   probe mkdirspawncwd <dir> <childExe>
//                                 create overlay-only <dir> in this process, then spawn
//                                 <childExe> with its working directory set to <dir>;
//                                 returns the child's code (verifies CreateProcess
//                                 redirects an overlay-only cwd to the backing dir)
//   probe connect <host> <port>   attempt an outbound TCP connect
//                                 (used to verify -N / -n network sandboxing)
//   probe stdio                   verify all three std handles are usable
//   probe exit  <code>            exit with <code> (exit-code fidelity)
//   probe sleep <ms>              sleep <ms> (used to exercise -T timeout)
//   probe cwdis <dir>             0 iff the current directory equals <dir>
//   probe cwdisa <dir>            0 iff GetCurrentDirectoryA (ANSI) equals <dir>
//   probe tempfile <dir>          GetTempFileNameW in <dir> (intercepted API)
//   probe ntread <path>           open <path> for read via native NtCreateFile
//   probe ntwriteread <base>      create+write <base>\ntov.txt via native NtCreateFile
//                                 (bypassing Win32), then read it back the same way;
//                                 0 iff both direct-NtCreateFile opens redirect to the
//                                 backing store (real execroot never gets the path)
//   probe findfile <path>         FindFirstFileEx on an EXACT file path (single-file
//                                 existence probe, as cmd `type` does); 0 if visible,
//                                 11 if absent/hidden, 10 if denied
//   probe enumfind <dir> <name>   0 iff <name> is listed when enumerating <dir>
//                                 via Win32 FindFirstFile/FindNextFile, else 11
//   probe enumfindnt <dir> <name> same, via GetFileInformationByHandleEx
//                                 (FileIdBothDirectoryInfo)
//   probe enumfindntdirect <dir> <name>
//                                 same, via a direct ntdll!NtQueryDirectoryFile
//                                 call (the path Node/libuv use)
//   probe writeenum <dir> <name>  create <dir>\<name> in this process, then
//                                 enumerate <dir> via ntdll!NtQueryDirectoryFile;
//                                 0 iff <name> is listed (Model W overlay insertion)
//   probe writeenummulti <dir> <bufBytes> <name1> [name2 ...]
//                                 write each name into the overlay, then enumerate
//                                 <dir> with a SMALL <bufBytes> buffer forcing many
//                                 NtQueryDirectoryFile calls; 0 iff every name is
//                                 listed EXACTLY once (multi-call cursor: 11 if any
//                                 skipped, 20 if any duplicated)
//   probe writeovdirenum <base>   write <base>\ovsub\f.txt (redirected into the
//                                 overlay so <base>\ovsub exists only in the backing
//                                 store), then enumerate the overlay-only directory
//                                 <base>\ovsub via ntdll!NtQueryDirectoryFile; 0 iff
//                                 f.txt is listed (overlay-only-dir open + enum)
//   probe writedelete <path>      write <path> into the overlay then delete it
//   probe writeovdelete <base>    write <base>\ovdel.txt into the overlay then delete
//                                 it; 0 iff the delete of the process's own overlay
//                                 file succeeds (backing removed, real untouched)
//   probe writedeleteread <path>  write <path> into the overlay, delete that overlay
//                                 copy, then READ <path> back; under a HIDDEN
//                                 undeclared input this must be NOT_FOUND (11) - the
//                                 masked real file must not re-surface after the
//                                 overlay copy is removed
//   probe writerenameawayread <path>
//                                 write <path> into the overlay, rename it away to
//                                 <path>.moved, then READ the original <path>; under a
//                                 HIDDEN undeclared input this must be NOT_FOUND (11)
//   probe writeovdeleteh <base>   like writeovdelete but deletes via a HANDLE
//                                 (SetFileInformationByHandle + FILE_DISPOSITION_INFO)
//   probe writeovrename <base>    write <base>\ovr_src.txt into the overlay, rename it
//                                 to <base>\ovr_dst.txt, read the dest back; 0 iff the
//                                 whole move stays inside the backing store
//   probe writeovrenameh <base>   like writeovrename but renames via a HANDLE
//                                 (SetFileInformationByHandle + FILE_RENAME_INFO), the
//                                 path cmd's ren/move take; 0 iff no real-execroot leak
//   probe writeovstat <base>      write <base>\ovstat.txt into the overlay then stat it
//                                 via GetFileAttributes(Ex)/GetFileInformationByName/
//                                 exact FindFirstFileEx; 0 iff every metadata API sees
//                                 the backing file (stat of own scratch works)

#include <windows.h>
#include <winternl.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

constexpr int kOk = 0;
constexpr int kDenied = 10;
constexpr int kNotFound = 11;
constexpr int kOtherError = 20;
constexpr int kBadUsage = 30;

int MapLastError() {
    DWORD e = GetLastError();
    if (e == ERROR_ACCESS_DENIED) return kDenied;
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return kNotFound;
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

// Write the same path twice (CREATE_ALWAYS) within a SINGLE process. Exercises the
// write-overlay per-process "files I created" cache: the first write creates a
// new file (allowed), the second sees it exists but was created by THIS process, so
// it must still be allowed. Returns the mapped result of the SECOND write.
int DoRewrite(const wchar_t* path) {
    int first = DoWrite(path);
    if (first != kOk) return first;
    return DoWrite(path);
}

// Create a NEW file, then read it back within the SAME process. Under execroot-
// writable this must succeed: the file the process just created has to be readable
// even though the execroot read-filter otherwise hides undeclared paths (mirrors
// vite writing then importing a .vite-temp timestamp module). Returns the mapped
// result of the READ.
int DoWriteRead(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return DoRead(path);
}

int DoDelete(const wchar_t* path) {
    if (DeleteFileW(path)) return kOk;
    return MapLastError();
}

// Open <path> with CREATE_NEW (create-if-absent, fail-if-exists) and report the
// mapped result: kOk if a brand-new file was created; kOtherError if it already
// exists (ERROR_FILE_EXISTS/ERROR_ALREADY_EXISTS - the fail-if-exists contract);
// kDenied/kNotFound per the usual mapping. Under --write-overlay this pins the
// merged-view semantics: CREATE_NEW must fail if the target exists in the real
// execroot OR the action's overlay, and must NOT silently succeed by creating an
// empty backing file over a pre-existing (undeclared) real file.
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

// Create a NEW file, then delete it within the SAME process. Under write-overlay
// this must succeed: a file the process just created has to be deletable. This is the
// create-temp-then-rename/delete idiom used by zip/cygwin (and many temp-file tools).
// It is distinct from DoRewrite: the delete resolves the file name via the handle
// (DetourGetFinalPathByHandle -> "\\?\C:\..."), while the create used the literal path
// ("\??\C:\..." / "C:\..."), so it regression-guards the per-process created-files
// tracker against keying on the (differing) path-type prefix.
int DoWriteDelete(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return DoDelete(path);
}

// Write <path> into the overlay, delete that overlay copy, then READ <path> back -
// all in one process. Under --filter-inputs --write-overlay where <path>'s name
// shadows a HIDDEN undeclared real input, the merged view after the delete must show
// the name GONE: the final READ must return NOT_FOUND, never re-reveal the masked
// real file's existence or bytes. Regression guard for the overlay created-set leak
// (HasOverlayBackingShadow must stop reporting a backing shadow once the backing copy
// is removed). Returns the mapped result of the final READ.
int DoWriteDeleteRead(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    int d = DoDelete(path);
    if (d != kOk) return d;
    return DoRead(path);
}

// Write <path> into the overlay, rename that overlay copy AWAY to <path>.moved, then
// READ the ORIGINAL <path> back. The source's overlay copy has moved, so the original
// name must read as GONE (NOT_FOUND) - it must not re-reveal a masked undeclared input
// sitting under it. Companion to DoWriteDeleteRead for the rename-source path. Returns
// the mapped result of the READ of the original path.
int DoWriteRenameAwayRead(const wchar_t* path) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    std::wstring dst = std::wstring(path) + L".moved";
    if (!MoveFileExW(path, dst.c_str(), MOVEFILE_REPLACE_EXISTING)) return MapLastError();
    return DoRead(path);
}

int DoMkdir(const wchar_t* path) {
    if (CreateDirectoryW(path, nullptr)) return kOk;
    return MapLastError();
}

int DoRename(const wchar_t* src, const wchar_t* dst) {
    if (MoveFileExW(src, dst, MOVEFILE_REPLACE_EXISTING)) return kOk;
    return MapLastError();
}

// Rename via a handle (SetFileInformationByHandle + FILE_RENAME_INFO). This is
// the path modern runtimes (Rust/uutils, .NET, MSVC) use instead of MoveFile,
// and is exactly what coreutils-based build actions exercise.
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

// Delete via a handle (SetFileInformationByHandle + FILE_DISPOSITION_INFO). This
// is how .NET (File.Delete) and other runtimes delete on Windows, distinct from
// the DeleteFileW path. The engine must enforce it identically (the DELETE open
// is the enforced access).
int DoDeleteByHandle(const wchar_t* path) {
    HANDLE h = CreateFileW(path, DELETE | SYNCHRONIZE, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FILE_DISPOSITION_INFO fdi{};
    fdi.DeleteFile = TRUE;
    BOOL ok = SetFileInformationByHandle(h, FileDispositionInfo, &fdi,
                                         sizeof(fdi));
    int rc = ok ? kOk : MapLastError();
    CloseHandle(h);
    return rc;
}

// Delete via CreateFile with FILE_FLAG_DELETE_ON_CLOSE - a common temp-file
// idiom. The delete intent rides on the open (DELETE access), so a read-only
// scope must reject it up front.
int DoDeleteOnClose(const wchar_t* path) {
    HANDLE h = CreateFileW(path, DELETE, FILE_SHARE_DELETE | FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING,
                           FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

// Atomic replace via ReplaceFileW (used by editors/tools for safe saves). Usage:
// replace <replaced> <replacement>. Enforcement must cover the replaced target.
int DoReplace(const wchar_t* replaced, const wchar_t* replacement) {
    if (ReplaceFileW(replaced, replacement, nullptr, 0, nullptr, nullptr)) {
        return kOk;
    }
    return MapLastError();
}

int DoStat(const wchar_t* path) {
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return MapLastError();
    return kOk;
}
// Stat via GetFileAttributesExW -- the API Java's WindowsFileSystemProvider.checkAccess /
// Files.createDirectories uses. Regression coverage for the probe read-masking fix: the
// ordinary "stat" op uses GetFileAttributesW (a sibling hook), so it could not catch the
// GetFileAttributesExW denial-masking divergence that broke Java compilation.
int DoStatEx(const wchar_t* path) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data)) return MapLastError();
    return kOk;
}
int DoStatA(const wchar_t* path) {
    char pathA[1024];
    WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, sizeof(pathA), nullptr,
                        nullptr);
    DWORD attrs = GetFileAttributesA(pathA);
    if (attrs == INVALID_FILE_ATTRIBUTES) return MapLastError();
    return kOk;
}

// Stat via GetFileInformationByName(FileStatBasicByNameInfo) -- the handle-less fast path that
// modern libuv (Node) uses for fs.stat. Resolved dynamically since it only exists on Win8+/Win11
// and may be absent from the SDK import lib. Regression coverage for the stat/read masking fix:
// the ordinary "stat" op above uses GetFileAttributesW, which was already masked, so it could
// not catch a GetFileInformationByName leak.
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
        (GetFileInformationByName_fn)GetProcAddress(
            GetModuleHandleW(L"kernelbase.dll"), "GetFileInformationByName");
    if (pGetFileInformationByName == nullptr) {
        // API unavailable on this OS: skip (harness treats this op as N/A -> allowed).
        return kOk;
    }

    P_FILE_STAT_BASIC_INFORMATION info{};
    if (!pGetFileInformationByName(path, pFileStatBasicByNameInfo, &info, sizeof(info))) {
        return MapLastError();
    }
    return kOk;
}

int DoReadA(const wchar_t* path) {
    char pathA[1024];
    WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, sizeof(pathA), nullptr,
                        nullptr);
    HANDLE h = CreateFileA(pathA, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

// Enumerate a directory: FindFirstFileW(dir\*) + FindNextFileW.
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

// Enumerate <dir> via the Win32 FindFirstFile/FindNextFile APIs and report
// whether an entry named <name> is visible: kOk if present, kNotFound if the
// directory lists but <name> is not among the entries (i.e. it was filtered).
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

// ANSI counterpart of DoEnumFind: enumerate <dir> via FindFirstFileA/FindNextFileA
// (the narrow-char Win32 enumeration path). These are hooked as pure passthroughs,
// but they funnel through the hooked ntdll!NtQueryDirectoryFile, so the input filter
// and write-overlay splice apply at the Nt layer just as for the wide variants.
int DoEnumFindA(const wchar_t* dir, const wchar_t* name) {
    std::wstring patternW = std::wstring(dir) + L"\\*";
    char patternA[MAX_PATH * 4];
    char nameA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, patternW.c_str(), -1, patternA, _countof(patternA), NULL, NULL) == 0)
        return kOtherError;
    if (WideCharToMultiByte(CP_ACP, 0, name, -1, nameA, _countof(nameA), NULL, NULL) == 0)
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

// FindFirstFileEx on an EXACT file path (no wildcard) - this is a single-file
// existence/metadata probe, not a directory enumeration. It is the path cmd.exe's
// `type`, GetShortPathName, and many CRT stat() implementations use. Under input
// filtering an undeclared-but-existing file must look ABSENT (kNotFound), matching
// linux-sandbox, rather than kDenied.
int DoFindFile(const wchar_t* path) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW(path, FindExInfoStandard, &fd, FindExSearchNameMatch,
                                nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FindClose(h);
    return kOk;
}

// ANSI counterpart of DoFindFile: exact-path existence probe via FindFirstFileExA.
// Like the wide variant it funnels through the hooked NtQueryDirectoryFile, so under
// input filtering an undeclared-but-existing file must look ABSENT (kNotFound).
int DoFindFileA(const wchar_t* path) {
    char pathA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, path, -1, pathA, _countof(pathA), NULL, NULL) == 0)
        return kOtherError;
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileExA(pathA, FindExInfoStandard, &fd, FindExSearchNameMatch,
                                nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    FindClose(h);
    return kOk;
}

// Enumerate <dir> via GetFileInformationByHandleEx(FileIdBothDirectoryInfo) and
// report whether an entry named <name> is visible. This is the path used by the
// .NET Directory APIs and some CRTs; it is filtered inside the sandbox's
// GetFileInformationByHandleEx interception (the wrapper shields the inner
// NtQueryDirectoryFile call from the native filter).
int DoEnumFindNt(const wchar_t* dir, const wchar_t* name) {
    HANDLE h = CreateFileW(
        dir, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();

    bool found = false;
    std::vector<char> buf(64 * 1024);
    while (!found &&
           GetFileInformationByHandleEx(h, FileIdBothDirectoryInfo, buf.data(), (DWORD)buf.size())) {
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

typedef NTSTATUS (NTAPI* NtQueryDirectoryFile_fn)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

// Enumerate <dir> by calling ntdll!NtQueryDirectoryFile directly (via
// GetProcAddress) with FILE_NAMES_INFORMATION, and report whether an entry named
// <name> is visible. This mirrors how Node/libuv enumerate directories, and
// exercises the native (un-nested) NtQueryDirectoryFile enumeration filter
// directly rather than going through a hooked Win32 wrapper.
int DoEnumFindNtDirect(const wchar_t* dir, const wchar_t* name) {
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
            buf.data(), (ULONG)buf.size(),
            (FILE_INFORMATION_CLASS)FileNamesInformation,
            FALSE, nullptr, restart);
        restart = FALSE;
        if (st != 0) break; // STATUS_NO_MORE_FILES or an error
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

// Model W write-overlay: create <dir>\<name> in THIS process (redirected into the
// process-private overlay backing store, so it does not appear on the real disk),
// then enumerate <dir> via the direct ntdll!NtQueryDirectoryFile path and report
// whether <name> is listed. Under --write-overlay the DLL must splice the overlay
// entry into the enumeration so the tool sees the file it just "wrote". Returns kOk
// iff the write succeeds AND the name is subsequently enumerated.
int DoWriteEnum(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindNtDirect(dir, name);
}

// Enumerate <dir> via ntdll!NtQueryDirectoryFile using a CALLER-SPECIFIED buffer
// size (deliberately small) so the multi-call enumeration cursor protocol is
// exercised, and count how many times each name in <names> appears across the
// whole scan. This is the analogue of usvfs's NtQueryDirectoryFileExVirtualFile
// test (small buffer + several varying-length virtual entries), extended to also
// catch DUPLICATES: with a point-in-time snapshot cursor each spliced overlay
// entry must appear EXACTLY once even when the listing spans many calls. Returns
// via outCounts (parallel to names). Result: kOk on a completed scan, else error.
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
            buf.data(), (ULONG)buf.size(),
            (FILE_INFORMATION_CLASS)FileNamesInformation,
            FALSE, nullptr, restart);
        restart = FALSE;
        if (st != 0) break; // STATUS_NO_MORE_FILES or an error terminates the scan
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

// Model W write-overlay, multi-call cursor stress: write several files (which are
// redirected into the overlay backing store) into <dir>, then enumerate <dir> with
// a SMALL buffer that forces NtQueryDirectoryFile to return across MANY calls, and
// verify every written name appears EXACTLY once (no skip from a shifting index, no
// duplicate from re-inserting on each call). This is the test the 64KB-buffer
// enumfindntdirect op cannot provide. argv: <dir> <bufBytes> <name1> [name2 ...].
// Returns kOk iff all writes succeed and every name is enumerated exactly once;
// kNotFound if any name is missing; kOtherError if any name is duplicated.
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
        if (c == 0) return kNotFound;   // cursor skipped an entry
        if (c > 1) return kOtherError;  // cursor emitted an entry more than once
    }
    return kOk;
}

// Model W write-overlay, OVERLAY-ONLY directory: write a file into a subdirectory
// that does NOT exist on the real disk. The redirected file write creates the
// subdirectory only in the backing store (EnsureBackingParentDirs), so <base>\<sub>
// exists solely in the overlay. Then enumerate that overlay-only directory via the
// direct ntdll!NtQueryDirectoryFile path: opening it must redirect the handle to the
// backing directory (there is no real directory to open) and the enumeration must
// list the file. Returns kOk iff the write succeeds AND the file is enumerated from
// the overlay-only directory. (This exercises overlay-only-dir open+enum without a
// CreateDirectoryW redirect, which is deferred to the enumeration-class work.)
int DoWriteOvDirEnum(const wchar_t* base) {
    std::wstring sub = std::wstring(base) + L"\\ovsub";
    std::wstring file = sub + L"\\f.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    return DoEnumFindNtDirect(sub.c_str(), L"f.txt");
}

// Model W delete: write a brand-new undeclared file into the overlay, then delete
// it within the same process. The delete must succeed (the backing copy is removed)
// and the real execroot is never touched. Regression-guards the delete redirect: a
// process must be able to delete a file it just created in the overlay.
int DoWriteOvDelete(const wchar_t* base) {
    std::wstring file = std::wstring(base) + L"\\ovdel.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    return DoDelete(file.c_str());
}

// Model W delete via a HANDLE (SetFileInformationByHandle + FILE_DISPOSITION_INFO):
// write a brand-new undeclared file into the overlay, then delete it through the
// handle-based disposition path. The disposition acts on the already-redirected
// backing handle, so the backing copy is removed and the real execroot is never
// touched. Regression-guards the handle-based delete overlay source resolution.
int DoWriteOvDeleteH(const wchar_t* base) {
    std::wstring file = std::wstring(base) + L"\\ovdelh.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    return DoDeleteByHandle(file.c_str());
}

// Model W rename: write a brand-new undeclared file into the overlay, rename it to
// another undeclared execroot path, then read back the destination. The whole move
// stays inside the backing store, so the read-back succeeds and neither real path is
// created. Regression-guards the rename source+dest redirect.
int DoWriteOvRename(const wchar_t* base) {
    std::wstring src = std::wstring(base) + L"\\ovr_src.txt";
    std::wstring dst = std::wstring(base) + L"\\ovr_dst.txt";
    int w = DoWrite(src.c_str());
    if (w != kOk) return w;
    int r = DoRename(src.c_str(), dst.c_str());
    if (r != kOk) return r;
    return DoRead(dst.c_str());
}

// Model W rename via a HANDLE (SetFileInformationByHandle + FILE_RENAME_INFO): the
// path cmd's `ren`/`move` and other tools take instead of MoveFileEx. Write a
// brand-new undeclared file into the overlay, rename it by handle to another
// undeclared execroot path, then read back the destination. The whole move must stay
// inside the backing store (read-back succeeds, neither real path is created).
// Regression-guards the handle-based rename dest redirect: previously the source
// handle pointed at the backing copy but the destination NAME was left as the virtual
// path, so the move leaked the destination onto the real execroot.
int DoWriteOvRenameH(const wchar_t* base) {
    std::wstring src = std::wstring(base) + L"\\ovrh_src.txt";
    std::wstring dst = std::wstring(base) + L"\\ovrh_dst.txt";
    int w = DoWrite(src.c_str());
    if (w != kOk) return w;
    int r = DoRenameByHandle(src.c_str(), dst.c_str());
    if (r != kOk) return r;
    return DoRead(dst.c_str());
}

// Model W metadata: write a brand-new undeclared file into the overlay, then stat it
// through every path-based metadata API (GetFileAttributesW, GetFileAttributesExW,
// GetFileInformationByName, and exact FindFirstFileEx). Each must observe the backing
// file the action just wrote (the real execroot has no such path), so a process can
// stat its own scratch. Returns the first non-kOk result; kOk iff all four succeed.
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

// Forward declarations: these composite overlay ops call link/rmdir primitives that
// are defined further down the file.
int DoHardlink(const wchar_t* link, const wchar_t* target);
int DoSymlink(const wchar_t* link, const wchar_t* target);
int DoRmdir(const wchar_t* path);

// Model W hardlink: write an overlay-only file, hardlink it to another undeclared
// execroot path, then read back through the link. The whole op stays in the backing
// store: the new link lands in the overlay (never the real execroot) and the
// read-back succeeds. Regression-guards the CreateHardLink overlay redirect, which
// previously leaked the link onto the real disk.
int DoWriteOvHardlink(const wchar_t* base) {
    std::wstring target = std::wstring(base) + L"\\ovhl_tgt.txt";
    std::wstring link = std::wstring(base) + L"\\ovhl_lnk.txt";
    int w = DoWrite(target.c_str());
    if (w != kOk) return w;
    int h = DoHardlink(link.c_str(), target.c_str());
    if (h != kOk) return h;
    return DoRead(link.c_str());
}

// Model W symlink: write an overlay-only target, then create a symlink at another
// undeclared execroot path pointing to it. The link must resolve into the backing
// store (never the real execroot). We do NOT read back through the link: a symlink
// whose target is itself an overlay path cannot be transparently followed (the kernel
// resolves the reparse target internally, bypassing the detours), so we only assert
// creation succeeds; the enforce harness separately asserts no real-execroot leak.
// Symlink creation needs SeCreateSymbolicLinkPrivilege / Developer Mode; when
// unavailable CreateSymbolicLinkW fails with a privilege error (kOtherError), which
// the harness treats as inconclusive (skip), not a failure.
int DoWriteOvSymlink(const wchar_t* base) {
    std::wstring target = std::wstring(base) + L"\\ovsl_tgt.txt";
    std::wstring link = std::wstring(base) + L"\\ovsl_lnk.txt";
    int w = DoWrite(target.c_str());
    if (w != kOk) return w;
    return DoSymlink(link.c_str(), target.c_str());  // kOtherError if unprivileged
}

// Model W ReplaceFile (atomic save): write an overlay-only "replaced" target and a
// "replacement" file, ReplaceFile the target with the replacement, then read back the
// replaced path. The replace resolves entirely inside the backing store, so the
// read-back succeeds and the real execroot is never touched. Regression-guards the
// ReplaceFile overlay redirect (was previously a no-op stub).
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

// Model W rmdir: create an overlay-only directory (CreateDirectoryW redirects it into
// the backing store), then remove it. The rmdir must succeed against the backing
// dir; without the RemoveDirectory overlay redirect the virtual path has no real
// directory to remove and the call returns NOT_FOUND. Regression-guards the symmetry
// with CreateDirectoryW.
int DoWriteOvRmdir(const wchar_t* base) {
    std::wstring dir = std::wstring(base) + L"\\ovrmdir";
    if (!CreateDirectoryW(dir.c_str(), nullptr)) return MapLastError();
    return DoRmdir(dir.c_str());
}

// Model W write-overlay, enumeration via GetFileInformationByHandleEx (class
// FileIdBothDirectoryInfo): write a file into the overlay, then enumerate <dir>
// through the GetFileInformationByHandleEx path (the .NET Directory / some-CRT
// path, whose Win32 wrapper shields the inner NtQueryDirectoryFileEx from the
// Nt-level hook) and report whether <name> is spliced in. kOk iff write succeeds
// AND the name is enumerated.
int DoWriteEnumGfibhe(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindNt(dir, name);
}

// Model W write-overlay, enumeration via the Win32 FindFirstFile/FindNextFile
// family: write a file into the overlay, then enumerate <dir> via FindFirstFileW +
// FindNextFileW (the classic Win32 path) and report whether <name> is spliced in.
// kOk iff write succeeds AND the name is enumerated.
int DoWriteEnumFind(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFind(dir, name);
}

// ANSI counterpart of DoWriteEnumFind: write into the overlay, then enumerate <dir>
// via FindFirstFileA/FindNextFileA and report whether <name> is spliced in. Proves
// the write-overlay entry insertion reaches narrow-char Win32 enumeration (it runs
// through the same hooked NtQueryDirectoryFile). kOk iff write succeeds AND the name
// is enumerated.
int DoWriteEnumFindA(const wchar_t* dir, const wchar_t* name) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return DoEnumFindA(dir, name);
}

typedef NTSTATUS (NTAPI* NtQueryDirectoryFileEx_fn)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, ULONG, PUNICODE_STRING);

// Enumerate <dir> via a direct ntdll!NtQueryDirectoryFileEx call (the modern
// successor hooked separately from NtQueryDirectoryFile) and report whether <name>
// is visible. Exercises the Ex hook's overlay insertion path directly.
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
            buf.data(), (ULONG)buf.size(),
            (FILE_INFORMATION_CLASS)FileNamesInformation, flags, nullptr);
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

// Model W write-overlay, wildcard filtering (gap #1): enumerate <dir>\<wildcard> via
// Win32 FindFirstFileW/FindNextFileW and report whether <match> (should match the
// wildcard) and <nomatch> (should NOT) appear. kOk iff <match> is listed and
// <nomatch> is not; kOtherError if <nomatch> leaked (over-inclusion bug); kNotFound
// if <match> was dropped.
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

// As EnumFilterFind but via a direct ntdll!NtQueryDirectoryFile call carrying the
// wildcard as the FileName expression on the first (restart) call. Exercises the
// native enumeration filter's overlay-splice wildcard honoring.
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
    us.Length = (USHORT)(wcslen(wildcard) * sizeof(wchar_t));
    us.MaximumLength = us.Length;

    const ULONG FileNamesInformation = 12;
    std::vector<char> buf(64 * 1024);
    bool foundMatch = false, foundNomatch = false;
    BOOLEAN restart = TRUE;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = pNtQuery(
            h, nullptr, nullptr, nullptr, &iosb,
            buf.data(), (ULONG)buf.size(),
            (FILE_INFORMATION_CLASS)FileNamesInformation,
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

// Write <match> and <nomatch> into the overlay, then check that a wildcard
// enumeration lists only the matching one (gap #1, Win32 FindFirstFile path).
int DoWriteEnumFilterFind(const wchar_t* dir, const wchar_t* wildcard,
                          const wchar_t* match, const wchar_t* nomatch) {
    std::wstring p1 = std::wstring(dir) + L"\\" + match;
    std::wstring p2 = std::wstring(dir) + L"\\" + nomatch;
    int w = DoWrite(p1.c_str()); if (w != kOk) return w;
    w = DoWrite(p2.c_str()); if (w != kOk) return w;
    return EnumFilterFind(dir, wildcard, match, nomatch);
}

// As DoWriteEnumFilterFind but via the direct NtQueryDirectoryFile path.
int DoWriteEnumFilterNt(const wchar_t* dir, const wchar_t* wildcard,
                        const wchar_t* match, const wchar_t* nomatch) {
    std::wstring p1 = std::wstring(dir) + L"\\" + match;
    std::wstring p2 = std::wstring(dir) + L"\\" + nomatch;
    int w = DoWrite(p1.c_str()); if (w != kOk) return w;
    w = DoWrite(p2.c_str()); if (w != kOk) return w;
    return EnumFilterNtDirect(dir, wildcard, match, nomatch);
}

// Model W write-overlay, narrow-filter synthesis (gap #2): write only <name> into
// the overlay, then FindFirstFileW(<dir>\<wildcard>) where NO real entry matches the
// wildcard. The OS would return not-found; the synthesize path must return our
// overlay-only file as the FIRST result. kOk iff the first result is <name>;
// kOtherError if some other entry came first; otherwise the mapped error.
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

// Model W write-overlay, synthetic-record METADATA correctness: write a file of
// KNOWN length and create a subdirectory (both redirected into the overlay), then
// enumerate <base> via GetFileInformationByHandleEx(FileIdBothDirectoryInfo) and
// verify the spliced records carry real metadata: the file's EndOfFile equals the
// bytes written, and the directory entry has FILE_ATTRIBUTE_DIRECTORY set (so tools
// recurse into overlay-only subdirs). kOk iff both hold; kNotFound if the file
// entry is missing/wrong-size; kOtherError if the dir entry lacks the directory bit.
int DoWriteEnumMeta(const wchar_t* base) {
    const char* content = "hello-overlay"; // 13 bytes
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
    while (GetFileInformationByHandleEx(h, FileIdBothDirectoryInfo, buf.data(), (DWORD)buf.size())) {
        auto* info = reinterpret_cast<FILE_ID_BOTH_DIR_INFO*>(buf.data());
        for (;;) {
            std::wstring n(info->FileName, info->FileNameLength / sizeof(wchar_t));
            if (_wcsicmp(n.c_str(), L"meta.txt") == 0) {
                fileOk = (info->EndOfFile.QuadPart == (LONGLONG)clen);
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

// Model W write-overlay, CreateDirectoryW redirect + Win32 parent splice: create a
// subdirectory that does NOT exist on the real disk (redirected into the backing
// store), then enumerate the PARENT via the Win32 FindFirstFile family and verify
// the overlay-only subdir appears WITH the directory attribute set. kOk iff present
// as a directory; kNotFound if missing; kOtherError if not flagged a directory.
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

// Model W write-overlay: create an overlay-only SUBDIRECTORY (redirected into the
// backing store, absent from the real disk), write a file INTO it, then enumerate
// the CONTENTS OF THE SUBDIR via both the Win32 FindFirstFile family and a direct
// ntdll!NtQueryDirectoryFile call, checking the just-written file is listed. This is
// the recursive-descent case (a tool that mkdir's a scratch dir then lists it, or
// `dir /s`): the parent enum shows the dir, and descending into it must reveal its
// overlay children. kOk iff BOTH enumeration surfaces list the file; otherwise the
// mapped error / kNotFound of the first surface that misses it.
int DoWriteOvSubdirInnerEnum(const wchar_t* base) {
    std::wstring sub = std::wstring(base) + L"\\ovinner";
    if (!CreateDirectoryW(sub.c_str(), nullptr)) return MapLastError();
    std::wstring file = sub + L"\\inside.txt";
    int w = DoWrite(file.c_str());
    if (w != kOk) return w;
    int rc = DoEnumFind(sub.c_str(), L"inside.txt");        // Win32 FindFirstFile path
    if (rc != kOk) return rc;
    return DoEnumFindNtDirect(sub.c_str(), L"inside.txt");   // direct NtQueryDirectoryFile
}

int DoCopy(const wchar_t* src, const wchar_t* dst) {
    if (CopyFileW(src, dst, FALSE)) return kOk;
    return MapLastError();
}

int DoRmdir(const wchar_t* path) {
    if (RemoveDirectoryW(path)) return kOk;
    return MapLastError();
}

// Reproduce JavaBuilder's scratch-tree flow inside a SINGLE process: create a
// nested subdirectory + file under <base>, then walk the tree (enumerate) to find
// the just-written entries, then recursively delete them. Under write-overlay
// input-filtering the process's OWN created directory and file must be VISIBLE to
// its later enumerations (matching linux-sandbox's readable+writable execroot), and
// the recursive delete must succeed (an enumeration that hid the scratch would
// leave a non-empty directory -> RemoveDirectory ACCESS_DENIED, and would produce an
// empty class jar). Returns kOk only if every step behaves as it must; otherwise the
// mapped error of the first failing step (so a hidden entry surfaces as kNotFound).
int DoScratchTree(const wchar_t* base) {
    std::wstring dir = std::wstring(base) + L"\\d";
    std::wstring file = dir + L"\\f.class";

    int rc = DoMkdir(dir.c_str());
    if (rc != kOk) return rc;
    rc = DoWrite(file.c_str());
    if (rc != kOk) return rc;

    // The process must see the subdirectory it just created when enumerating <base>.
    rc = DoEnumFind(base, L"d");
    if (rc != kOk) return rc;
    // ...and the file it just wrote when enumerating the subdirectory.
    rc = DoEnumFind(dir.c_str(), L"f.class");
    if (rc != kOk) return rc;

    // Recursive cleanup: delete the file, then remove the (now-empty) directory.
    rc = DoDelete(file.c_str());
    if (rc != kOk) return rc;
    return DoRmdir(dir.c_str());
}

// Regression for the overlay-only-directory not-found STATUS bug (the jlink/Exit 127
// genrule failure). A tool unzips a JDK into a scratch dir <base>\d that lives ONLY in
// the write-overlay backing store (no real on-disk counterpart), writes <d>\tool.exe,
// then - like a bare `exec "<d>/bin/jlink"` under cygwin/msys - PROBES the extension-less
// name <d>\tool first. Cygwin appends ".exe" and retries ONLY when that probe reports
// "file missing, directory present" (ERROR_FILE_NOT_FOUND); a "directory component
// missing" (ERROR_PATH_NOT_FOUND) makes it give up with ENOENT. Before the overlay fix a
// Real open of the virtual <d>\tool went to the real disk where <d> is absent -> PATH,
// not FILE, NOT_FOUND. This verb asserts the correct behaviour:
//   * opening the extension-less <d>\tool fails with ERROR_FILE_NOT_FOUND (kOk), NOT
//     ERROR_PATH_NOT_FOUND (kOtherError = the bug),
//   * the sibling <d>\tool.exe that WAS written opens successfully.
int DoScratchNoExt(const wchar_t* base) {
    std::wstring dir = std::wstring(base) + L"\\d";
    std::wstring realExe = dir + L"\\tool.exe";
    std::wstring noExt = dir + L"\\tool";

    int rc = DoMkdir(dir.c_str());
    if (rc != kOk) return rc;
    rc = DoWrite(realExe.c_str());
    if (rc != kOk) return rc;

    // Probe the extension-less name: it does not exist, but its parent DOES (in backing).
    HANDLE h = CreateFileW(noExt.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return kOtherError; }  // must not exist
    DWORD e = GetLastError();
    if (e == ERROR_PATH_NOT_FOUND) return kOtherError;   // the bug: parent looked absent
    if (e != ERROR_FILE_NOT_FOUND) return MapLastError();

    // The extension-completed sibling that was actually written must open.
    return DoRead(realExe.c_str());
}

int DoHardlink(const wchar_t* link, const wchar_t* target) {
    if (CreateHardLinkW(link, target, nullptr)) return kOk;
    return MapLastError();
}

// Create a symbolic link. Note: this usually needs SeCreateSymbolicLinkPrivilege
// or Developer Mode; without it the call fails with a privilege error (kOther),
// not a sandbox denial. Tests treat "other error" as inconclusive.
int DoSymlink(const wchar_t* link, const wchar_t* target) {
    if (CreateSymbolicLinkW(link, target, 0)) return kOk;
    return MapLastError();
}

// Attempt an outbound TCP connect. We measure whether the SANDBOX permitted the
// attempt, not whether a server was actually listening:
//   kOk     = the call reached the network stack (connected, or failed with a
//             network error such as connection-refused / timeout)
//   kDenied = the sandbox blocked it (ERROR/WSAEACCES from our hooks, or the
//             socket could not even be created because \Device\Afd was denied)
int DoConnect(const wchar_t* host, const wchar_t* portStr) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    char hostA[256];
    WideCharToMultiByte(CP_ACP, 0, host, -1, hostA, sizeof(hostA), nullptr, nullptr);
    unsigned short port = static_cast<unsigned short>(_wtoi(portStr));

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (InetPtonA(AF_INET, hostA, &addr.sin_addr) != 1) {
        closesocket(s);
        WSACleanup();
        return kBadUsage;
    }

    int r = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    int e = (r == 0) ? 0 : WSAGetLastError();
    closesocket(s);
    WSACleanup();

    if (r == 0) return kOk;
    return (e == WSAEACCES) ? kDenied : kOk;
}

// Validate that all three standard handles are usable in the child. This
// reproduces the "The handle is invalid" failure seen when Bazel drives the
// launcher: with STARTF_USESTDHANDLES the child must receive valid, inheritable
// std handles for stdin/stdout/stderr (a missing stdin must be substituted with
// NUL). Returns kOk only if every handle is present and writable/queryable.
constexpr int kBadStdHandle = 40;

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
    // Actually write to stdout/stderr to confirm they are usable, not just
    // valid handle values.
    DWORD written = 0;
    if (!WriteFile(out, "o", 1, &written, nullptr)) return kBadStdHandle;
    if (!WriteFile(err, "e", 1, &written, nullptr)) return kBadStdHandle;
    return kOk;
}

// Run "<exe> <op> <path>" as a child process (same sandbox tree) and return the
// child's mapped exit code. Shared by the cross-process created-set ops below.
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

// Create a NEW file in THIS (parent) process, then spawn a SEPARATE child process
// that reads it back. Under --write-overlay this must succeed only if the
// "files created by the tree" set is shared ACROSS processes: the parent records
// the creation, and the child - a distinct process attaching to the same manifest-
// carried shared-memory region - must see it and be allowed to read the otherwise-
// hidden undeclared path. With a per-process-only set the child would be denied
// (10) or see the path as hidden (11). Returns the mapped result of the CHILD read.
// This is the JavaBuilder pattern: one process writes _javac scratch, another reads
// it. argv[2] = path to create, argv[3] = child probe exe.
int DoWriteSpawnRead(const wchar_t* path, const wchar_t* childExe) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return RunChildOp(childExe, L"read", path);
}

// Same as DoWriteSpawnRead but the child DELETES the parent-created file. This is
// the JavaBuilder cleanup pattern: one process creates _javac/*_tmp scratch and a
// DIFFERENT process removes it. It must succeed only if the created-set propagates
// cross-process; otherwise the child's delete of an undeclared path is denied (10).
// Returns the mapped result of the CHILD delete.
int DoWriteSpawnDelete(const wchar_t* path, const wchar_t* childExe) {
    int w = DoWrite(path);
    if (w != kOk) return w;
    return RunChildOp(childExe, L"delete", path);
}

// Like RunChildOp but forwards a two-argument child op (e.g. "enumfindntdirect
// <dir> <name>"). Returns the child's exit code, or kOtherError if spawn failed.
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

// Model W write-overlay, CROSS-PROCESS enumeration: create <dir>\<name> in THIS
// (parent) process - redirected into the shared per-action overlay backing store -
// then spawn a SEPARATE child that enumerates <dir> via ntdll!NtQueryDirectoryFile.
// The child must SEE the parent's overlay file spliced into its listing (0), which
// only works if the overlay index propagates cross-process (manifest-carried SHM)
// and each process independently inserts from it. This is the enumeration analogue
// of writespawnread/writespawndelete. Returns the CHILD's exit code.
int DoWriteSpawnEnum(const wchar_t* dir, const wchar_t* name, const wchar_t* childExe) {
    std::wstring path = std::wstring(dir) + L"\\" + name;
    int w = DoWrite(path.c_str());
    if (w != kOk) return w;
    return RunChildOp2(childExe, L"enumfindntdirect", dir, name);
}

int DoSpawn(int argc, wchar_t** argv) {
    // argv[2] = exe, argv[3..] = args. Rebuild a command line.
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

// Model W write-overlay, CROSS-PROCESS working directory: create an overlay-only
// directory in THIS (parent) process - CreateDirectoryW redirects it into the
// process-private backing store, so the real execroot path never exists - then
// spawn a child whose CURRENT DIRECTORY is set to that overlay-only dir. This is
// rules_go's GoStdlib builder pattern (it creates per-package output dirs under
// bazel-out and runs the compiler with its cwd set there). Without the CreateProcess
// working-directory overlay redirect the OS cannot resolve the (absent) real dir and
// CreateProcess fails with ERROR_DIRECTORY (267 -> kOtherError). With the redirect the
// child launches from the concrete backing dir and exits 0 (kOk). argv[2] = dir,
// argv[3] = child probe exe.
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

// Exit with the number of operands supplied after the op (argv[2..]). Used to
// verify argument boundaries survive the launcher's @response-file expansion and
// BuildChildCommandLine round-trip: an argument that embeds a newline must arrive
// as ONE operand, not be split on the newline into several.
int DoArgCount(int argc, wchar_t** /*argv*/) {
    return argc - 2;
}

// Write each argument after the op (argv[2..]) to stdout, one per line (LF).
// Used by the launcher suite to verify BuildChildCommandLine round-trips the
// child's arguments intact - a space-containing token must arrive as ONE argv
// element (escaped regime) and cmd.exe's tail must arrive VERBATIM (quotes
// preserved). Writes via the stdout HANDLE so the launcher's -l capture sees it.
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

// Succeeds (0) iff the process's current directory equals <expected>
// (case-insensitively), else kOtherError. Used to verify -W sets the child cwd.
int DoCwdIs(const wchar_t* expected) {
    wchar_t buf[MAX_PATH * 4];
    DWORD n = GetCurrentDirectoryW(_countof(buf), buf);
    if (n == 0 || n >= _countof(buf)) return kOtherError;
    return (_wcsicmp(buf, expected) == 0) ? kOk : kOtherError;
}

// ANSI counterpart of DoCwdIs: reads the current directory via GetCurrentDirectoryA
// (the narrow-char API) to verify the overlay backing->virtual reverse-map is also
// applied to ANSI callers (e.g. the CRT's _getcwd).
int DoCwdIsA(const wchar_t* expected) {
    char buf[MAX_PATH * 4];
    DWORD n = GetCurrentDirectoryA(_countof(buf), buf);
    if (n == 0 || n >= _countof(buf)) return kOtherError;
    char expectedA[MAX_PATH * 4];
    int m = WideCharToMultiByte(CP_ACP, 0, expected, -1, expectedA, _countof(expectedA), NULL, NULL);
    if (m == 0) return kOtherError;
    return (_stricmp(buf, expectedA) == 0) ? kOk : kOtherError;
}

// Creates an overlay-only <dir>, then spawns <childExe> with its working directory
// set to that dir (lpCurrentDirectory = the overlay-only path, which the CreateProcess
// detour rewrites to the concrete backing directory so the child can launch). The child
// runs `cwdis <expected>`: it must observe <expected> (the VIRTUAL execroot path) from
// GetCurrentDirectoryW. This exercises the GetCurrentDirectory overlay reverse-map on
// the path that actually leaks the backing store - a child whose initial cwd was set to
// the backing directory by the parent's CreateProcess. Without the hook the child sees
// the raw backing path and returns kOtherError. (Note: an in-process SetCurrentDirectoryW
// stores the input string verbatim, so it would NOT reproduce the leak - only an
// inherited/injected child cwd does.)
int DoMkdirSpawnCwdIs(const wchar_t* dir, const wchar_t* childExe, const wchar_t* expected,
                      const wchar_t* childOp = L"cwdis") {
    if (!CreateDirectoryW(dir, nullptr)) return MapLastError();
    std::wstring cmd = L"\"";
    cmd += childExe; cmd += L"\" "; cmd += childOp; cmd += L" \""; cmd += expected; cmd += L"\"";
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

// --- Relative-path resolution probes (cwd-leak / PEB DosPath coverage) --------
//
// These run in a CHILD spawned with its working directory set to an overlay-only
// directory (physically the backing store). A relative path like "..\seed.txt"
// must resolve against the VIRTUAL execroot (so it finds the real declared input
// via the overlay's real-fallback), NOT against the private backing store (where
// the input was never copied). The relative->absolute join happens inside ntdll
// using the PEB CurrentDirectory.DosPath BEFORE our NtCreateFile hook runs, so
// hooking a single API cannot fix it - the DosPath itself must name the virtual
// path. Each verb returns kOk if the relative op reached the real input, kNotFound
// if it resolved against backing and missed, kOtherError otherwise.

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

// LoadLibraryExW with LOAD_LIBRARY_AS_DATAFILE maps the file without requiring a
// valid PE image, so a plain declared input can stand in for a DLL. The relative
// name must resolve against the virtual execroot to be found.
int DoRelLoadLib(const wchar_t* rel) {
    HMODULE m = LoadLibraryExW(rel, nullptr, LOAD_LIBRARY_AS_DATAFILE);
    if (m == nullptr) return MapLastError();
    FreeLibrary(m);
    return kOk;
}

// GetFullPathNameW joins the relative name with the PEB DosPath, then we open the
// result. Both the join and the open must land on the virtual path for this to hit.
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

// DeleteFileW on a declared input reached via a relative path. Resolution must
// reach the virtual path (the overlay then tombstones it); if it resolves against
// backing the source is absent -> kNotFound. The real execroot file is protected
// by the overlay, so this never mutates the shipped input.
int DoRelDelete(const wchar_t* rel) {
    if (DeleteFileW(rel)) return kOk;
    return MapLastError();
}

int DoRelSetAttr(const wchar_t* rel) {
    if (SetFileAttributesW(rel, FILE_ATTRIBUTE_NORMAL)) return kOk;
    return MapLastError();
}

// CopyFileW with a relative SOURCE (the real declared input) and a destination in
// the current (overlay-only) directory. The leak is in the source resolution.
int DoRelCopy(const wchar_t* relSrc, const wchar_t* dst) {
    if (CopyFileW(relSrc, dst, FALSE)) return kOk;
    return MapLastError();
}

// MoveFileW with a relative SOURCE. Source resolution is the leak point.
int DoRelMove(const wchar_t* relSrc, const wchar_t* dst) {
    if (MoveFileW(relSrc, dst)) return kOk;
    return MapLastError();
}

// Write <content> to a RELATIVE path, then read it straight back through the same
// relative name. From an overlay-only cwd both the write and the read must resolve
// against the VIRTUAL execroot. Two placements are exercised by the callers:
//   * undeclared in-cone target -> the write is redirected into the overlay backing
//     store and the read-back returns it (backing-first), while the real execroot
//     stays untouched (asserted by the caller).
//   * -w declared-output target -> the write passes THROUGH to the real execroot and
//     the read-back returns it from there.
// Returns kOk iff the write succeeds AND the read-back matches <content> byte-for-byte.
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
    BOOL rok = ReadFile(r, buf.data(), static_cast<DWORD>(buf.size() * sizeof(wchar_t)), &got, nullptr);
    CloseHandle(r);
    if (!rok || got != n || memcmp(buf.data(), content, n) != 0) return kOtherError;
    return kOk;
}

// Write a scratch file to a RELATIVE name from an overlay-only cwd (it lands in the
// backing store), then STAT and OPEN it through the same relative name; every access
// must agree the file exists. Regression for the stat/open desync fixed in the
// backing-reverse-map: an EXISTING backing file's GetFileAttributes was reverse-mapped
// to its (undeclared) virtual path and masked to NOT_FOUND under --filter-inputs, while
// the open still resolved to backing. That broke a JVM whose entire runtime is unzipped
// into an overlay scratch dir - it opened <backing>\lib\modules but stat'd it as missing,
// disabling CDS and failing SystemImage init / jimage.dll dependent-library loading.
// Returns kOk iff write + GetFileAttributes + GetFileAttributesEx + FindFirstFile + open
// all succeed (i.e. stat and open are consistent).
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

// Parent-side: creates an overlay-only <dir>, then spawns <childExe> with cwd set
// to <dir> (the CreateProcess detour rewrites the overlay-only cwd to the concrete
// backing dir) running "<childOp> <rel>". Returns the child's exit code. Drives the
// single-relative-arg relop verbs above from an overlay-only working directory.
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

// Like DoMkdirSpawnRel but for two-argument relops (copy/move): runs
// "<childOp> <rel> <dst>" with cwd=<dir>.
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

// Creates a temp file in <dir> via GetTempFileNameW (an intercepted API) and
// reports whether the sandbox allowed it.
int DoTempFile(const wchar_t* dir) {
    wchar_t out[MAX_PATH];
    if (GetTempFileNameW(dir, L"prb", 0, out) == 0) return MapLastError();
    return kOk;
}

// ANSI counterpart of DoTempFile: create a uniquely-named temp file under <dir> via
// GetTempFileNameA (which creates the file, so it exercises the write policy). kOk
// iff the file was created; kDenied when writes to <dir> are not granted.
int DoTempFileA(const wchar_t* dir) {
    char dirA[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_ACP, 0, dir, -1, dirA, _countof(dirA), NULL, NULL) == 0)
        return kOtherError;
    char out[MAX_PATH];
    if (GetTempFileNameA(dirA, "prb", 0, out) == 0) return MapLastError();
    return kOk;
}

// Write <dir>\<name> into the write-overlay, open it via CreateFileW, then resolve
// its final path via GetFinalPathNameByHandleA and confirm the ANSI variant reports
// the VIRTUAL (execroot) path, reverse-mapped from the backing store. kOk iff the
// returned path (leading \\?\ stripped) matches the requested virtual path.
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
    if (WideCharToMultiByte(CP_ACP, 0, path.c_str(), -1, wantA, _countof(wantA), NULL, NULL) == 0)
        return kOtherError;
    const char* w2 = wantA;
    if (strncmp(w2, "\\\\?\\", 4) == 0) w2 += 4;
    return _stricmp(g, w2) == 0 ? kOk : kOtherError;
}

// Smoke test for GetVolumePathNameW: resolve the volume mount point that contains
// <path>. kOk iff the API succeeds and returns a non-empty mount point.
int DoVolumePath(const wchar_t* path) {
    wchar_t mount[MAX_PATH];
    if (!GetVolumePathNameW(path, mount, _countof(mount))) return MapLastError();
    return mount[0] != L'\0' ? kOk : kOtherError;
}

// Opens <path> for reading via the native NtCreateFile syscall (resolved from
// ntdll at runtime), bypassing the Win32 CreateFileW wrapper. This exercises the
// engine's Nt* hooks directly, which is the layer many runtimes (and the CRT)
// ultimately call. <path> must be an absolute Win32 path; it is converted to the
// NT object path form "\??\<path>".
#ifndef FILE_OPEN
#define FILE_OPEN 0x00000001
#endif
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif
int DoNtRead(const wchar_t* path) {
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us;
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
    // STATUS_ACCESS_DENIED.
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    // STATUS_OBJECT_NAME_NOT_FOUND / STATUS_OBJECT_PATH_NOT_FOUND (how
    // --filter-inputs masks a denied native read).
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
    return kOtherError;
}

#ifndef FILE_OVERWRITE_IF
#define FILE_OVERWRITE_IF 0x00000005
#endif

// Model W NT-layer redirect: create + write <base>\ntov.txt via the native
// NtCreateFile syscall (bypassing Win32 CreateFileW), then read it back the same way.
// Both opens must be redirected to the backing store (the real execroot never gets the
// path), so the read-back succeeds. Exercises the OBJECT_ATTRIBUTES rewrite in
// Detoured_NtCreateFile that Win32-layer redirection alone cannot cover.
int DoNtWriteRead(const wchar_t* base) {
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    std::wstring path = std::wstring(base) + L"\\ntov.txt";
    std::wstring nt = L"\\??\\";
    nt += path;
    UNICODE_STRING us;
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

// Regression (Item 1): OPEN_ALWAYS + GENERIC_READ|GENERIC_WRITE on a path whose
// lower file is hidden by --filter-inputs must NOT copy up the hidden file's
// contents into the overlay scratch file. Returns kOk only if the opened scratch
// file starts with 0 bytes (empty), then writes "ov" to it.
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
        return kOtherError; // Leaked hidden lower-file bytes!
    }
    DWORD written = 0;
    WriteFile(h, "ov", 2, &written, nullptr);
    CloseHandle(h);
    return (written == 2) ? kOk : kOtherError;
}

// Regression (Item 1): OPEN_EXISTING + GENERIC_READ|GENERIC_WRITE on a hidden
// undeclared file must fail with ERROR_FILE_NOT_FOUND (kNotFound) rather than
// copying up the hidden file.
int DoOpenExistingRw(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

// Regression (Item 2): Enumerate <dir> with ReturnSingleEntry = TRUE via
// NtQueryDirectoryFile so EVERY file entry lands at offset 0 of its own
// continuation call. Before offset-0 compaction and multi-batch trace filtering,
// hidden entries at offset 0 leaked directly to callers.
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
            TRUE /* ReturnSingleEntry */, nullptr, restart);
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

// Regression (Item 2): Duplicate a directory handle via DuplicateHandle, close
// the original handle, and enumerate through the unregistered duplicate handle.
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

// Regression (Item 3): Attempt to plant an NTFS mount-point junction on <dir>
// pointing to <target> via DeviceIoControl(FSCTL_SET_REPARSE_POINT).
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4
#endif
int DoSetJunction(const wchar_t* dir, const wchar_t* target) {
    HANDLE h = CreateFileW(
        dir, GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        // Also try opening with FILE_WRITE_ATTRIBUTES only (bypasses GENERIC_WRITE
        // if CreateFileW only gated generic write, directly testing DeviceIoControl).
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

// Regression (Item 6): Connect via WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER,
// WSAID_CONNECTEX) to ensure extension function pointers cannot bypass -N / -n.
int DoConnectEx(const wchar_t* host, const wchar_t* portStr) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    // Bind to loopback so Detoured_bind succeeds under -N (LoopbackOnly),
    // ensuring pConnectEx itself is exercised for both loopback and external targets.
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
        int e = WSAGetLastError();
        closesocket(s);
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    struct GuidPod {
        uint32_t Data1;
        uint16_t Data2;
        uint16_t Data3;
        uint8_t Data4[8];
    };
    static const GuidPod kConnectExGuid = {
        0x25a207b9, 0xddf3, 0x4660, {0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e}};
    using ConnectExFn = BOOL(PASCAL*)(SOCKET, const sockaddr*, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED);
    ConnectExFn pConnectEx = nullptr;
    DWORD bytes = 0;
    constexpr DWORD kSioGetExtFnPtr = 0xC8000006; // SIO_GET_EXTENSION_FUNCTION_POINTER
    if (WSAIoctl(s, kSioGetExtFnPtr,
                 const_cast<GuidPod*>(&kConnectExGuid), sizeof(kConnectExGuid),
                 &pConnectEx, sizeof(pConnectEx), &bytes, nullptr, nullptr) != 0 ||
        pConnectEx == nullptr) {
        int e = WSAGetLastError();
        closesocket(s);
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    char hostA[256]{};
    WideCharToMultiByte(CP_ACP, 0, host, -1, hostA, sizeof(hostA), nullptr, nullptr);
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(static_cast<unsigned short>(_wtoi(portStr)));
    if (InetPtonA(AF_INET, hostA, &remote.sin_addr) != 1) {
        closesocket(s);
        WSACleanup();
        return kBadUsage;
    }

    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BOOL ok = pConnectEx(s, reinterpret_cast<sockaddr*>(&remote), sizeof(remote),
                         nullptr, 0, nullptr, &ov);
    int e = ok ? 0 : WSAGetLastError();
    if (!ok && e == ERROR_IO_PENDING) {
        WaitForSingleObject(ov.hEvent, 200);
        e = 0; // Reached network stack!
    }
    CloseHandle(ov.hEvent);
    closesocket(s);
    WSACleanup();
    return (e == WSAEACCES || e == ERROR_ACCESS_DENIED) ? kDenied : kOk;
}

// Regression (Item 6): Clear BAZEL_SANDBOX_NETWORK in parent environment, then
// spawn child probe to verify manifest-carried network policy still blocks!
int DoClearEnvSpawnConnect(const wchar_t* childExe, const wchar_t* host, const wchar_t* portStr) {
    SetEnvironmentVariableW(L"BAZEL_SANDBOX_NETWORK", nullptr);
    SetEnvironmentVariableW(L"BAZEL_SANDBOX_NET", L"allow");
    std::wstring cmd = L"\"";
    cmd += childExe;
    cmd += L"\" connect ";
    cmd += host;
    cmd += L" ";
    cmd += portStr;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(L'\0');
    if (!CreateProcessW(childExe, mutableCmd.data(), nullptr, nullptr, FALSE, 0,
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

// Regression (Item 6): Open \Device\Afd\Endpoint directly via NtCreateFile.
int DoOpenAfd() {
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    const wchar_t* kAfd = L"\\Device\\Afd\\Endpoint";
    UNICODE_STRING us;
    us.Buffer = const_cast<wchar_t*>(kAfd);
    us.Length = static_cast<USHORT>(wcslen(kAfd) * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>(us.Length + sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, nullptr,
        0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, nullptr, 0);
    if (st == 0 && h != nullptr) CloseHandle(h);
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    return kOk; // Any other status (e.g. invalid EA) means hook allowed it through to AFD!
}

// Regression (Item 6): Convert a drive-letter Win32 path (X:\foo\bar) to its
// native NT device path (\Device\HarddiskVolumeN\foo\bar) via QueryDosDeviceW
// and open it via NtCreateFile.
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

    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    UNICODE_STRING us;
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
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
    return kOtherError;
}

// Regression (Item 6): Open <dir>, DuplicateHandle to an unregistered handle,
// close original, and call NtCreateFile with RootDirectory = hDup and relative
// ObjectName = <relName>.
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

    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) { CloseHandle(hDup); return kOtherError; }

    UNICODE_STRING us;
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
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
    return kOtherError;
}

// Regression (#1): CopyFile2 wrapper mapping HRESULT to probe exit codes.
int DoCopy2(const wchar_t* src, const wchar_t* dst) {
    HRESULT hr = CopyFile2(src, dst, nullptr);
    if (SUCCEEDED(hr)) return kOk;
    DWORD err = (HRESULT_FACILITY(hr) == FACILITY_WIN32) ? HRESULT_CODE(hr) : static_cast<DWORD>(hr);
    if (err == ERROR_ACCESS_DENIED) return kDenied;
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return kNotFound;
    return kOtherError;
}

// Regression (#2): Query FileCaseSensitiveInfo (Win32 FILE_INFO_BY_HANDLE_CLASS == 23,
// 4-byte buffer) on <dir> after writing an overlay entry inside it. Must NOT be
// misrouted into directory-enumeration splicing (which failed with ERROR_BAD_LENGTH
// / ERROR_MORE_DATA on the 4-byte buffer).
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
    // ERROR_NOT_SUPPORTED / ERROR_INVALID_PARAMETER / ERROR_INVALID_FUNCTION are
    // normal OS responses when per-dir case sensitivity is not enabled; buffer-size
    // errors indicate TryMapHandleDirInfoClass hijacked class 23 as a dir enum!
    if (err == ERROR_BAD_LENGTH || err == ERROR_MORE_DATA ||
        err == ERROR_INSUFFICIENT_BUFFER) {
        return kOtherError;
    }
    return kOk;
}

// Regression (#4): Dual-stack AF_INET6 TCP connect (e.g. ::ffff:127.0.0.1 vs ::ffff:8.8.8.8).
int DoConnect6(const wchar_t* host6, const wchar_t* portStr) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }
    DWORD v6only = 0;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));

    sockaddr_in6 addr6{};
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons(static_cast<unsigned short>(_wtoi(portStr)));
    if (InetPtonW(AF_INET6, host6, &addr6.sin6_addr) != 1) {
        closesocket(s);
        WSACleanup();
        return kBadUsage;
    }
    int r = connect(s, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6));
    int e = (r == 0) ? 0 : WSAGetLastError();
    closesocket(s);
    WSACleanup();
    if (r == 0) return kOk;
    return (e == WSAEACCES) ? kDenied : kOk;
}

// Regression (#5): WSAConnectByNameW + GetAddrInfoW name-policy check.
// Under -N, non-loopback hostnames (including "127.leak.invalid") must be rejected
// by our detour BEFORE touching DNS: GetAddrInfoW returns WSAHOST_NOT_FOUND and
// WSAConnectByNameW fails with WSAEACCES (whereas if allowed through to DNS,
// WSAConnectByNameW would fail with WSAHOST_NOT_FOUND instead of WSAEACCES).
int DoCheckLocalName(const wchar_t* nodename) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    PADDRINFOW res = nullptr;
    int gai = GetAddrInfoW(nodename, L"9", &hints, &res);
    if (res != nullptr) FreeAddrInfoW(res);

    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }
    DWORD v6only = 0;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
    wchar_t nodeMut[256]{};
    wcsncpy_s(nodeMut, nodename, _TRUNCATE);
    wchar_t portMut[] = L"9";
    SOCKADDR_STORAGE localAddr{}, remoteAddr{};
    DWORD localLen = sizeof(localAddr), remoteLen = sizeof(remoteAddr);
    timeval tv{0, 100000};
    BOOL cbn = WSAConnectByNameW(
        s, nodeMut, portMut, &localLen, reinterpret_cast<LPSOCKADDR>(&localAddr),
        &remoteLen, reinterpret_cast<LPSOCKADDR>(&remoteAddr), &tv, nullptr);
    int cbnErr = cbn ? 0 : WSAGetLastError();
    closesocket(s);
    WSACleanup();

    if (cbnErr == WSAEACCES) return kDenied;
    if (gai == 0) return kOk;
    return (gai == WSAHOST_NOT_FOUND) ? kNotFound : kOtherError;
}

// Regression (#6): Write an NTFS alternate data stream (<file>:ads) under
// --write-overlay and verify the visible lower file's default stream is preserved
// via copy-up (not shadowed by a 0-byte empty backing file) while :ads reads back.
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

    // Default stream must still contain non-empty lower bytes ("seed-data").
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

    // Alternate stream must read back "ADS_OK".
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

// Regression (#7): Open an existing lower file with TRUNCATE_EXISTING + GENERIC_WRITE
// and verify it succeeds and truncates the overlay view to 0 bytes.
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

// Regression (#8): Open \Device via NtOpenDirectoryObject and then open relative
// "Afd\Endpoint" via NtCreateFile(RootDirectory = hDeviceDir). Must be blocked
// under -n with STATUS_ACCESS_DENIED (kDenied).
int DoOpenAfdRelative() {
    using NtOpenDirectoryObjectFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntOpenDir = reinterpret_cast<NtOpenDirectoryObjectFn>(
        GetProcAddress(ntdll, "NtOpenDirectoryObject"));
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(ntdll, "NtCreateFile"));
    if (ntOpenDir == nullptr || ntCreateFile == nullptr) return kOtherError;

    const wchar_t kDevDir[] = L"\\Device";
    UNICODE_STRING usDir{};
    usDir.Buffer = const_cast<wchar_t*>(kDevDir);
    usDir.Length = sizeof(kDevDir) - sizeof(wchar_t);
    usDir.MaximumLength = sizeof(kDevDir);
    OBJECT_ATTRIBUTES oaDir;
    InitializeObjectAttributes(&oaDir, &usDir, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE hDevDir = nullptr;
    NTSTATUS stDir = ntOpenDir(&hDevDir, 0x0003 /*DIRECTORY_QUERY|DIRECTORY_TRAVERSE*/, &oaDir);
    if (stDir != 0 || hDevDir == nullptr) return kOtherError;

    const wchar_t kRelAfd[] = L"Afd\\Endpoint";
    UNICODE_STRING usRel{};
    usRel.Buffer = const_cast<wchar_t*>(kRelAfd);
    usRel.Length = sizeof(kRelAfd) - sizeof(wchar_t);
    usRel.MaximumLength = sizeof(kRelAfd);
    OBJECT_ATTRIBUTES oaRel;
    InitializeObjectAttributes(&oaRel, &usRel, OBJ_CASE_INSENSITIVE, hDevDir, nullptr);

    HANDLE hAfd = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &hAfd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oaRel, &iosb,
        nullptr, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF, 0, nullptr, 0);
    if (hAfd != nullptr) CloseHandle(hAfd);
    CloseHandle(hDevDir);
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    return kOk;
}

// Attempts 205 distinct writes under <dir> (plus 2 repeats of the 205th, which
// sits past the 200-entry -D display cap) and exits 0. Exercises the -D summary
// deduplication and >200 unique-denial omission path without failing the child.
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

#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE 0x00000001
#endif
#ifndef FILE_CREATE
#define FILE_CREATE 0x00000002
#endif

NTSTATUS RawNtCreateDirectoryNoWriteBits(const wchar_t* win32Path) {
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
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
    // Matches MSYS2 msys-2.0.dll mkdir: FILE_CREATE + FILE_DIRECTORY_FILE with
    // NO write bits in DesiredAccess (READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE).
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
    NTSTATUS st = RawNtCreateDirectoryNoWriteBits(path);
    if (st == 0) return kOk;
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
    return kOtherError;
}

int DoNtMkdirExists(const wchar_t* path) {
    NTSTATUS st = RawNtCreateDirectoryNoWriteBits(path);
    return (st == static_cast<NTSTATUS>(0xC0000035L)) ? kOk : kOtherError;
}

#ifndef FILE_DELETE_ON_CLOSE
#define FILE_DELETE_ON_CLOSE 0x00001000
#endif

// Create a regular file via NtCreateFile(FILE_CREATE, FILE_NON_DIRECTORY_FILE)
// with NO write bits in DesiredAccess (READ_CONTROL | SYNCHRONIZE). If created,
// verify it is subsequently readable via DoRead.
int DoNtCreateFileNoWriteBits(const wchar_t* path) {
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

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, READ_CONTROL | SYNCHRONIZE, &oa, &iosb, nullptr,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st != 0) {
        if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
        if (st == static_cast<NTSTATUS>(0xC0000034L) ||
            st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
        return kOtherError;
    }
    if (h != nullptr) CloseHandle(h);
    return DoRead(path);
}

// Native NtCreateFile with FILE_DELETE_ON_CLOSE.
int DoNtDeleteOnClose(const wchar_t* path) {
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
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
    return kOtherError;
}

// Open an existing file with WRITE_DAC (as chmod / ACL tools do) without GENERIC_WRITE.
int DoOpenWriteDac(const wchar_t* path) {
    HANDLE h = CreateFileW(
        path, READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

// Create an overlay scratch file then delete it via FILE_FLAG_DELETE_ON_CLOSE,
// confirming the file is gone afterwards.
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

// Create <dir> via RawNtCreateDirectoryNoWriteBits and enumerate it for <name>;
// under --filter-inputs --write-overlay when <dir>\<name> exists on real disk as
// an undeclared file, creating <dir> in the overlay must NOT expose <name>.
int DoNtMkdirThenEnum(const wchar_t* dir, const wchar_t* name) {
    NTSTATUS st = RawNtCreateDirectoryNoWriteBits(dir);
    if (st != 0) {
        if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
        return kOtherError;
    }
    return DoEnumFind(dir, name);
}

// Win32 directory open with WRITE_DAC (FILE_FLAG_BACKUP_SEMANTICS).
int DoDirOpenWriteDac(const wchar_t* dir) {
    HANDLE h = CreateFileW(
        dir, READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return MapLastError();
    CloseHandle(h);
    return kOk;
}

// Native NtOpenFile on a directory with DesiredAccess = accessMask.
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
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    if (st == static_cast<NTSTATUS>(0xC0000034L) ||
        st == static_cast<NTSTATUS>(0xC000003AL)) return kNotFound;
    return kOtherError;
}

int DoNtDirOpenWriteDac(const wchar_t* dir) {
    return RawNtOpenDirWithAccess(dir, READ_CONTROL | WRITE_DAC | SYNCHRONIZE);
}

int DoNtDirOpenDelete(const wchar_t* dir) {
    return RawNtOpenDirWithAccess(dir, DELETE | SYNCHRONIZE);
}

// Touch directory mtime via FILE_WRITE_ATTRIBUTES (as tar/unzip do).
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

// Python O_TEMPORARY pattern: CREATE_NEW | FILE_FLAG_DELETE_ON_CLOSE (and NT
// FILE_OVERWRITE_IF | FILE_DELETE_ON_CLOSE) at a path where an undeclared lower
// file sits hidden by --filter-inputs. Both must create in the overlay, allow I/O,
// and vanish on close without touching the hidden lower file.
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

    // Also test native NtCreateFile with FILE_OVERWRITE_IF | FILE_DELETE_ON_CLOSE.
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
        kFileOverwriteIf, FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (st != 0) return (st == static_cast<NTSTATUS>(0xC0000034L)) ? kNotFound : kOtherError;
    CloseHandle(nh);
    return (DoRead(path) == kNotFound) ? kOk : kOtherError;
}

// Rejected TRUNCATE_EXISTING (GENERIC_READ without GENERIC_WRITE) must fail with
// ERROR_ACCESS_DENIED and NOT leave a 0-byte shadow hiding the file's original bytes.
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

// Creating a scratch file named __bsx_nonexistent_leaf__ must never cause an
// unrelated missing write-open to collide with it.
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

// Verify OPEN_ALWAYS and NT FILE_OPEN_IF without write bits on an existing read-only
// file still succeed and preserve ERROR_ALREADY_EXISTS / FILE_OPENED after TOCTOU downgrade.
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

// Reproduces Bazel's //src:embedded_jdk_minimal (MSYS2 mkdir -p + unzip + mv + rm -rf):
// 1. Create <base>\target_jdk and <base>\target_jdk\sub via NtCreateFile(FILE_CREATE,
//    FILE_DIRECTORY_FILE) WITHOUT write bits in DesiredAccess.
// 2. Write <base>\target_jdk\sub\release.
// 3. Rename <base>\target_jdk\sub -> <base>\target_jdk_tmp via SetFileInformationByHandle.
// 4. Remove <base>\target_jdk.
// 5. Probe OPEN_EXISTING + DELETE on <base>\target_jdk\missing (must fail with
//    ERROR_PATH_NOT_FOUND without resurrecting a phantom <overlay>\target_jdk dir).
// 6. Rename <base>\target_jdk_tmp -> <base>\target_jdk and read <base>\target_jdk\release.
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

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2 && std::wstring(argv[1]) == L"stdio") return DoStdio();
    if (argc >= 2 && std::wstring(argv[1]) == L"openafd") return DoOpenAfd();
    if (argc >= 2 && std::wstring(argv[1]) == L"openafdrel") return DoOpenAfdRelative();
    if (argc < 3) {
        fwprintf(stderr, L"usage: probe <op> <arg> [args...]  (see header for the op list)\n");
        return kBadUsage;
    }
    std::wstring op = argv[1];
    if (op == L"read") return DoRead(argv[2]);
    if (op == L"write") return DoWrite(argv[2]);
    if (op == L"createnew") return DoCreateNew(argv[2]);
    if (op == L"rewrite") return DoRewrite(argv[2]);
    if (op == L"writeread") return DoWriteRead(argv[2]);
    if (op == L"writedelete") return DoWriteDelete(argv[2]);
    if (op == L"writedeleteread") return DoWriteDeleteRead(argv[2]);
    if (op == L"writerenameawayread") return DoWriteRenameAwayRead(argv[2]);
    if (op == L"writespawnread") {
        if (argc < 4) return kBadUsage;
        return DoWriteSpawnRead(argv[2], argv[3]);
    }
    if (op == L"writespawndelete") {
        if (argc < 4) return kBadUsage;
        return DoWriteSpawnDelete(argv[2], argv[3]);
    }
    if (op == L"writespawnenum") {
        if (argc < 5) {
            fwprintf(stderr, L"usage: probe writespawnenum <dir> <name> <childExe>\n");
            return kBadUsage;
        }
        return DoWriteSpawnEnum(argv[2], argv[3], argv[4]);
    }
    if (op == L"mkdirspawncwd") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe mkdirspawncwd <dir> <childExe>\n");
            return kBadUsage;
        }
        return DoMkdirSpawnCwd(argv[2], argv[3]);
    }
    if (op == L"delete") return DoDelete(argv[2]);
    if (op == L"deleteh") return DoDeleteByHandle(argv[2]);
    if (op == L"delonclose") return DoDeleteOnClose(argv[2]);
    if (op == L"mkdir") return DoMkdir(argv[2]);
    if (op == L"rename") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe rename <src> <dst>\n");
            return kBadUsage;
        }
        return DoRename(argv[2], argv[3]);
    }
    if (op == L"renameh") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe renameh <src> <dst>\n");
            return kBadUsage;
        }
        return DoRenameByHandle(argv[2], argv[3]);
    }
    if (op == L"replace") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe replace <replaced> <replacement>\n");
            return kBadUsage;
        }
        return DoReplace(argv[2], argv[3]);
    }
    if (op == L"stat") return DoStat(argv[2]);
    if (op == L"statex") return DoStatEx(argv[2]);
    if (op == L"statbyname") return DoStatByName(argv[2]);
    if (op == L"stata") return DoStatA(argv[2]);
    if (op == L"reada") return DoReadA(argv[2]);
    if (op == L"enumerate") return DoEnumerate(argv[2]);
    if (op == L"findfile") return DoFindFile(argv[2]);
    if (op == L"findfilea") return DoFindFileA(argv[2]);
    if (op == L"enumfind") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe enumfind <dir> <name>\n");
            return kBadUsage;
        }
        return DoEnumFind(argv[2], argv[3]);
    }
    if (op == L"enumfinda") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe enumfinda <dir> <name>\n");
            return kBadUsage;
        }
        return DoEnumFindA(argv[2], argv[3]);
    }
    if (op == L"enumfindnt") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe enumfindnt <dir> <name>\n");
            return kBadUsage;
        }
        return DoEnumFindNt(argv[2], argv[3]);
    }
    if (op == L"enumfindntdirect") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe enumfindntdirect <dir> <name>\n");
            return kBadUsage;
        }
        return DoEnumFindNtDirect(argv[2], argv[3]);
    }
    if (op == L"writeenum") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe writeenum <dir> <name>\n");
            return kBadUsage;
        }
        return DoWriteEnum(argv[2], argv[3]);
    }
    if (op == L"writeenummulti") {
        if (argc < 5) {
            fwprintf(stderr, L"usage: probe writeenummulti <dir> <bufBytes> <name1> [name2 ...]\n");
            return kBadUsage;
        }
        ULONG bufBytes = (ULONG)_wtoi(argv[3]);
        std::vector<std::wstring> names;
        for (int i = 4; i < argc; ++i) names.emplace_back(argv[i]);
        return DoWriteEnumMulti(argv[2], bufBytes, names);
    }
    if (op == L"rmdir") return DoRmdir(argv[2]);
    if (op == L"writeovdirenum") return DoWriteOvDirEnum(argv[2]);
    if (op == L"writeenumgfibhe") {
        if (argc < 4) { fwprintf(stderr, L"usage: probe writeenumgfibhe <dir> <name>\n"); return kBadUsage; }
        return DoWriteEnumGfibhe(argv[2], argv[3]);
    }
    if (op == L"writeenumfind") {
        if (argc < 4) { fwprintf(stderr, L"usage: probe writeenumfind <dir> <name>\n"); return kBadUsage; }
        return DoWriteEnumFind(argv[2], argv[3]);
    }
    if (op == L"writeenumfinda") {
        if (argc < 4) { fwprintf(stderr, L"usage: probe writeenumfinda <dir> <name>\n"); return kBadUsage; }
        return DoWriteEnumFindA(argv[2], argv[3]);
    }
    if (op == L"writefinalpatha") {
        if (argc < 4) { fwprintf(stderr, L"usage: probe writefinalpatha <dir> <name>\n"); return kBadUsage; }
        return DoWriteFinalPathA(argv[2], argv[3]);
    }
    if (op == L"writeenumex") {
        if (argc < 4) { fwprintf(stderr, L"usage: probe writeenumex <dir> <name>\n"); return kBadUsage; }
        return DoWriteEnumEx(argv[2], argv[3]);
    }
    if (op == L"writeenumfilterfind") {
        if (argc < 6) { fwprintf(stderr, L"usage: probe writeenumfilterfind <dir> <wildcard> <match> <nomatch>\n"); return kBadUsage; }
        return DoWriteEnumFilterFind(argv[2], argv[3], argv[4], argv[5]);
    }
    if (op == L"writeenumfilternt") {
        if (argc < 6) { fwprintf(stderr, L"usage: probe writeenumfilternt <dir> <wildcard> <match> <nomatch>\n"); return kBadUsage; }
        return DoWriteEnumFilterNt(argv[2], argv[3], argv[4], argv[5]);
    }
    if (op == L"writeenumsynth") {
        if (argc < 5) { fwprintf(stderr, L"usage: probe writeenumsynth <dir> <wildcard> <name>\n"); return kBadUsage; }
        return DoWriteEnumSynth(argv[2], argv[3], argv[4]);
    }
    if (op == L"writeenummeta") return DoWriteEnumMeta(argv[2]);
    if (op == L"writeovsubdirenum") return DoWriteOvSubdirEnum(argv[2]);
    if (op == L"writeovsubdirinnerenum") return DoWriteOvSubdirInnerEnum(argv[2]);
    if (op == L"writeovdelete") return DoWriteOvDelete(argv[2]);
    if (op == L"writeovdeleteh") return DoWriteOvDeleteH(argv[2]);
    if (op == L"writeovrename") return DoWriteOvRename(argv[2]);
    if (op == L"writeovrenameh") return DoWriteOvRenameH(argv[2]);
    if (op == L"writeovstat") return DoWriteOvStat(argv[2]);
    if (op == L"writeovhardlink") return DoWriteOvHardlink(argv[2]);
    if (op == L"writeovsymlink") return DoWriteOvSymlink(argv[2]);
    if (op == L"writeovreplace") return DoWriteOvReplace(argv[2]);
    if (op == L"writeovrmdir") return DoWriteOvRmdir(argv[2]);
    if (op == L"scratchtree") return DoScratchTree(argv[2]);
    if (op == L"scratchnoext") return DoScratchNoExt(argv[2]);
    if (op == L"copy") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe copy <src> <dst>\n");
            return kBadUsage;
        }
        return DoCopy(argv[2], argv[3]);
    }
    if (op == L"hardlink") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe hardlink <link> <target>\n");
            return kBadUsage;
        }
        return DoHardlink(argv[2], argv[3]);
    }
    if (op == L"symlink") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe symlink <link> <target>\n");
            return kBadUsage;
        }
        return DoSymlink(argv[2], argv[3]);
    }
    if (op == L"connect") {
        if (argc < 4) {
            fwprintf(stderr, L"usage: probe connect <host> <port>\n");
            return kBadUsage;
        }
        return DoConnect(argv[2], argv[3]);
    }
    if (op == L"spawn") return DoSpawn(argc, argv);
    if (op == L"echoargs") return DoEchoArgs(argc, argv);
    if (op == L"exit") return DoExit(argv[2]);
    if (op == L"argcount") return DoArgCount(argc, argv);
    if (op == L"sleep") return DoSleep(argv[2]);
    if (op == L"cwdis") return DoCwdIs(argv[2]);
    if (op == L"cwdisa") return DoCwdIsA(argv[2]);
    if (op == L"mkdirspawncwdis") {
        if (argc < 5) {
            fwprintf(stderr, L"usage: probe mkdirspawncwdis <dir> <childExe> <expected>\n");
            return kBadUsage;
        }
        return DoMkdirSpawnCwdIs(argv[2], argv[3], argv[4]);
    }
    if (op == L"mkdirspawncwdisa") {
        if (argc < 5) {
            fwprintf(stderr, L"usage: probe mkdirspawncwdisa <dir> <childExe> <expected>\n");
            return kBadUsage;
        }
        return DoMkdirSpawnCwdIs(argv[2], argv[3], argv[4], L"cwdisa");
    }
    // Child-side relative-op verbs (run with cwd = overlay-only dir):
    if (op == L"relread_w") return DoRelReadW(argv[2]);
    if (op == L"relread_a") return DoRelReadA(argv[2]);
    if (op == L"relread_2") return DoRelRead2(argv[2]);
    if (op == L"relstat_w") return DoRelStatW(argv[2]);
    if (op == L"relstat_ex") return DoRelStatEx(argv[2]);
    if (op == L"relfind") return DoRelFind(argv[2]);
    if (op == L"relwritestat") return DoRelWriteStat(argv[2]);
    if (op == L"relloadlib") return DoRelLoadLib(argv[2]);
    if (op == L"relfullpathread") return DoRelFullPathRead(argv[2]);
    if (op == L"reldelete") return DoRelDelete(argv[2]);
    if (op == L"relsetattr") return DoRelSetAttr(argv[2]);
    if (op == L"relcopy") {
        if (argc < 4) return kBadUsage;
        return DoRelCopy(argv[2], argv[3]);
    }
    if (op == L"relmove") {
        if (argc < 4) return kBadUsage;
        return DoRelMove(argv[2], argv[3]);
    }
    if (op == L"relwriteread") {
        if (argc < 4) return kBadUsage;
        return DoRelWriteRead(argv[2], argv[3]);
    }
    // Parent-side drivers that spawn the above from an overlay-only cwd:
    if (op == L"mkdirspawnrel") {
        if (argc < 6) {
            fwprintf(stderr, L"usage: probe mkdirspawnrel <dir> <childExe> <childOp> <rel>\n");
            return kBadUsage;
        }
        return DoMkdirSpawnRel(argv[2], argv[3], argv[4], argv[5]);
    }
    if (op == L"mkdirspawnrel2") {
        if (argc < 7) {
            fwprintf(stderr, L"usage: probe mkdirspawnrel2 <dir> <childExe> <childOp> <rel> <dst>\n");
            return kBadUsage;
        }
        return DoMkdirSpawnRel2(argv[2], argv[3], argv[4], argv[5], argv[6]);
    }
    if (op == L"tempfile") return DoTempFile(argv[2]);
    if (op == L"tempfilea") return DoTempFileA(argv[2]);
    if (op == L"volumepath") return DoVolumePath(argv[2]);
    if (op == L"ntread") return DoNtRead(argv[2]);
    if (op == L"ntwriteread") return DoNtWriteRead(argv[2]);
    if (op == L"openalwaysreadempty") return DoOpenAlwaysReadEmpty(argv[2]);
    if (op == L"openexistingrw") return DoOpenExistingRw(argv[2]);
    if (op == L"enumfindntsingle") {
        if (argc < 4) return kBadUsage;
        return DoEnumFindNtSingle(argv[2], argv[3]);
    }
    if (op == L"enumfindntdup") {
        if (argc < 4) return kBadUsage;
        return DoEnumFindNtDup(argv[2], argv[3]);
    }
    if (op == L"setjunction") {
        if (argc < 4) return kBadUsage;
        return DoSetJunction(argv[2], argv[3]);
    }
    if (op == L"connectex") {
        if (argc < 4) return kBadUsage;
        return DoConnectEx(argv[2], argv[3]);
    }
    if (op == L"clearenvconnect") {
        if (argc < 5) return kBadUsage;
        return DoClearEnvSpawnConnect(argv[2], argv[3], argv[4]);
    }
    if (op == L"openafd") return DoOpenAfd();
    if (op == L"ntdevread") return DoNtDevRead(argv[2]);
    if (op == L"ntrootdupread") {
        if (argc < 4) return kBadUsage;
        return DoNtRootDupRead(argv[2], argv[3]);
    }
    if (op == L"copy2") {
        if (argc < 4) return kBadUsage;
        return DoCopy2(argv[2], argv[3]);
    }
    if (op == L"querycasesensitive") return DoQueryCaseSensitive(argv[2]);
    if (op == L"connect6") {
        if (argc < 4) return kBadUsage;
        return DoConnect6(argv[2], argv[3]);
    }
    if (op == L"checklocalname") return DoCheckLocalName(argv[2]);
    if (op == L"writeadskeepbase") return DoWriteAdsKeepBase(argv[2]);
    if (op == L"trunclower") return DoTruncLower(argv[2]);
    if (op == L"manydenials") return DoManyDenials(argv[2]);
    if (op == L"ntmkdir") return DoNtMkdir(argv[2]);
    if (op == L"ntmkdirexists") return DoNtMkdirExists(argv[2]);
    if (op == L"ntmkdirmvrm") return DoNtMkdirMvRm(argv[2]);
    if (op == L"ntcreatefilenowrite") return DoNtCreateFileNoWriteBits(argv[2]);
    if (op == L"ntdelonclose") return DoNtDeleteOnClose(argv[2]);
    if (op == L"openwritedac") return DoOpenWriteDac(argv[2]);
    if (op == L"writedelonclose") return DoWriteDelOnClose(argv[2]);
    if (op == L"ntmkdirthenenum") {
        if (argc < 4) return kBadUsage;
        return DoNtMkdirThenEnum(argv[2], argv[3]);
    }
    if (op == L"diropenwritedac") return DoDirOpenWriteDac(argv[2]);
    if (op == L"ntdiropenwritedac") return DoNtDirOpenWriteDac(argv[2]);
    if (op == L"ntdiropendelete") return DoNtDirOpenDelete(argv[2]);
    if (op == L"dirtouchmtime") return DoDirTouchMtime(argv[2]);
    if (op == L"createdelonclosehidden") return DoCreateDelOnCloseOverHidden(argv[2]);
    if (op == L"badtruncpreserve") return DoBadTruncatePreservesContent(argv[2]);
    if (op == L"nosyntheticcollision") return DoNoSyntheticMissingCollision(argv[2]);
    if (op == L"openalwaysexistingro") return DoOpenAlwaysExistingReadOnly(argv[2]);
    fwprintf(stderr, L"probe: unknown op '%s'\n", argv[1]);
    return kBadUsage;
}
