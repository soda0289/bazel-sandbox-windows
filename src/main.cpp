// BazelSandbox.exe: a standalone Windows process sandbox that reproduces
// BuildXL's BazelSandbox using only upstream Detours + the vendored
// DetoursServices enforcement engine. See plan.md and README.md.

#include <windows.h>
#include <detours.h>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <fstream>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "manifest_builder.h"

// Same GUID as DetoursServices.h g_manifestGuid / IDetourServicesManifest. The
// injected DetoursServices.dll reads the serialized file-access manifest from
// its process payload under this GUID (via DetourFindPayload) in DllMain.
static const GUID kManifestGuid = {
    0x7CFDBB96, 0xC3D6, 0x47CD, {0x90, 0x26, 0x8F, 0xA8, 0x63, 0xC5, 0x2F, 0xEC}};

// ---------------------------------------------------------------------------
// Options (ported from BuildXL SandboxOption.cs).
// ---------------------------------------------------------------------------
namespace {

constexpr uint32_t kInfiniteTime = 0;

struct Options {
    std::wstring workingDir;
    uint32_t timeoutSecs = kInfiniteTime;
    uint32_t killDelaySecs = kInfiniteTime;
    std::wstring stdoutPath;
    std::wstring stderrPath;
    std::vector<std::wstring> readonlyFiles;
    std::vector<std::wstring> writableFiles;
    std::vector<std::wstring> blockedFiles;
    // -D <file>: write launcher diagnostics to this file (linux-sandbox parity).
    std::wstring debugPath;
    // --trace <file>: write a per-access report (from the injected DLL) here.
    std::wstring tracePath;
    // -S <file>: write child resource-usage statistics (ExecutionStatistics
    // protobuf) here, for linux-sandbox parity.
    std::wstring statsPath;
    // Network sandboxing (Bazel linux-sandbox parity): 0 = allow (default),
    // 1 = loopback only (-N), 2 = no network at all (-n).
    int networkPolicy = 0;
    // Strict hermetic input filtering + Model W write-overlay are ON by default so
    // Bazel's backend-agnostic windows-sandbox runner needs no Detours-specific CLI
    // flags to get linux-sandbox parity (undeclared inputs masked NOT_FOUND and
    // hidden from directory listings; undeclared scratch writes inside -W redirected
    // to a per-invocation overlay backing store).
    //
    // Explicit flags remain available to select isolated enforcement modes:
    //   --permissive        unconstrain reads inside -W (implies --no-filter-inputs)
    //   -H / --hermetic     deny undeclared reads inside -W
    //   --filter-inputs     imply -H and mask denied reads as NOT_FOUND (default)
    //   --no-filter-inputs  report denied reads as ACCESS_DENIED without masking
    //   --write-overlay     redirect undeclared writes in -W to overlay (default)
    //   --no-write-overlay  deny undeclared writes in -W with ACCESS_DENIED
    bool hermetic = true;
    bool filterInputs = true;
    bool writeOverlay = true;
    // Model W write-overlay: optional explicit location for the overlay backing
    // store (where redirected undeclared writes physically land). Empty => the
    // launcher co-locates under the parent directory of -S <stats> when outside -W
    // (Bazel's per-spawn sandbox dir on the same volume as execroot), falling back
    // to %TMP%.
    std::wstring overlayDir;
    std::vector<std::wstring> args;  // tool + arguments
};

[[noreturn]] void Die(const std::wstring& msg) {
    fwprintf(stderr, L"BazelSandbox: %s\n", msg.c_str());
    exit(1);
}

std::wstring ToAbsolute(const std::wstring& path) {
    wchar_t buf[MAX_PATH];
    DWORD n = GetFullPathNameW(path.c_str(), MAX_PATH, buf, nullptr);
    if (n == 0) {
        Die(L"cannot resolve path: " + path);
    }
    std::wstring abs;
    if (n < MAX_PATH) {
        abs.assign(buf, n);
    } else {
        std::vector<wchar_t> big(n);
        DWORD n2 = GetFullPathNameW(path.c_str(), n, big.data(), nullptr);
        if (n2 == 0 || n2 >= n) {
            Die(L"cannot resolve path: " + path);
        }
        abs.assign(big.data(), n2);
    }
    bazelsandbox::ExpandShortDrivePathBestEffort(abs);
    return abs;
}

// Ordinal case-insensitive prefix helpers matching Windows/NTFS path comparison
// (including non-ASCII BMP characters).
static bool PathEqualsOrdinalIgnoreCase(const std::wstring& a, const std::wstring& b) {
    size_t alen = a.size();
    size_t blen = b.size();
    if (alen > 3 && (a.back() == L'\\' || a.back() == L'/')) alen -= 1;
    if (blen > 3 && (b.back() == L'\\' || b.back() == L'/')) blen -= 1;
    if (alen != blen) return false;
    return CompareStringOrdinal(a.c_str(), static_cast<int>(alen),
                                b.c_str(), static_cast<int>(blen),
                                TRUE) == CSTR_EQUAL;
}

// Case-insensitive test whether `path` is a strict descendant of `root`, both
// normalized absolute paths (as returned by ToAbsolute, no trailing separator
// except for a bare drive root like "C:\").
static bool IsStrictlyUnder(const std::wstring& path, const std::wstring& root) {
    if (root.empty()) return false;
    size_t rlen = root.size();
    if (root.back() == L'\\' || root.back() == L'/') rlen -= 1;  // ignore trailing sep
    if (path.size() <= rlen) return false;
    if (CompareStringOrdinal(path.c_str(), static_cast<int>(rlen),
                             root.c_str(), static_cast<int>(rlen),
                             TRUE) != CSTR_EQUAL) {
        return false;
    }
    wchar_t sep = path[rlen];
    return sep == L'\\' || sep == L'/';
}

static bool IsSameOrUnder(const std::wstring& path, const std::wstring& root) {
    return PathEqualsOrdinalIgnoreCase(path, root) || IsStrictlyUnder(path, root);
}

// Parent directory of an absolute path (everything before the last separator,
// preserving "X:\" for root-level files like "C:\stats.out").
static std::wstring ParentDir(const std::wstring& path) {
    size_t end = path.size();
    while (end > 3 && (path[end - 1] == L'\\' || path[end - 1] == L'/')) {
        end -= 1;
    }
    size_t pos = path.find_last_of(L"\\/", end - 1);
    if (pos == std::wstring::npos) return std::wstring();
    if (pos == 2 && path[1] == L':') return path.substr(0, 3);
    return path.substr(0, pos);
}

void PrintUsage(int exitCode) {
    fwprintf(stderr,
        L"\nUsage: BazelSandbox [option...] -- command [arg...]\n"
        L"\nOptions:\n"
        L"  -W <dir>   working directory (default: current directory)\n"
        L"  -T <secs>  timeout after which the child is terminated\n"
        L"  -t <secs>  grace period before force kill after timeout\n"
        L"  -l <file>  redirect stdout to a file\n"
        L"  -L <file>  redirect stderr to a file\n"
        L"  -w <path>  make a file/directory read/writable in the sandbox\n"
        L"  -r <path>  make a file/directory read-only in the sandbox\n"
        L"  -b <path>  make a file/directory inaccessible in the sandbox\n"
        L"  -N         allow only loopback network access (block external)\n"
        L"  -n         block all network access (no loopback either)\n"
        L"  --filter-inputs     mask undeclared inputs in -W as NOT_FOUND and hide\n"
        L"                      them from directory listings (default: on)\n"
        L"  --no-filter-inputs  report denied reads as ACCESS_DENIED without masking\n"
        L"  --write-overlay     redirect undeclared writes in -W to a per-invocation\n"
        L"                      write overlay (default: on)\n"
        L"  --no-write-overlay  deny undeclared writes in -W with ACCESS_DENIED\n"
        L"  -H, --hermetic      deny undeclared reads inside -W (implied by default)\n"
        L"  --permissive        allow undeclared reads inside -W (implies --no-filter-inputs)\n"
        L"  --overlay-dir <dir> location for the write-overlay backing store (default:\n"
        L"                      parent of -S when outside -W, else %%TMP%%)\n"
        L"  -D <file>  write launcher diagnostics to a file\n"
        L"  --trace <file>  write a per-access report (from the sandbox DLL) to a file\n"
        L"  -S <file>  write child resource-usage statistics (protobuf) to a file\n"
        L"  @FILE      read UTF-8 newline-separated arguments from FILE (one raw unquoted\n"
        L"             arg per line; cannot carry an argument containing a newline -- keep\n"
        L"             the '--' command tail inline for multi-line 'bash -c' scripts)\n"
        L"  --         command to run in the sandbox, followed by arguments\n");
    exit(exitCode);
}

static std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) {
        Die(L"invalid UTF-8 sequence in response file");
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

// Expand UTF-8 @response-files; expansion stops at the first "--".
// NOTE: each '\n'-delimited line of @FILE becomes one raw, unquoted argument
// (an optional UTF-8 BOM on line 0 and trailing '\r' are stripped). This
// encoding cannot represent an argument that itself contains a newline, so
// callers must keep any such argument (e.g. a multi-line `bash -c` script)
// INLINE after "--" rather than spilling it into a response file.
std::vector<std::wstring> ExpandArguments(const std::vector<std::wstring>& args) {
    std::vector<std::wstring> out;
    for (size_t i = 0; i < args.size(); i++) {
        const std::wstring& a = args[i];
        if (a.size() > 1 && a[0] == L'@') {
            std::ifstream f(a.substr(1).c_str(), std::ios::binary);
            if (!f) {
                Die(L"cannot open response file: " + a.substr(1));
            }
            std::string line;
            bool firstLine = true;
            while (std::getline(f, line)) {
                if (firstLine) {
                    firstLine = false;
                    if (line.size() >= 3 &&
                        static_cast<unsigned char>(line[0]) == 0xEF &&
                        static_cast<unsigned char>(line[1]) == 0xBB &&
                        static_cast<unsigned char>(line[2]) == 0xBF) {
                        line.erase(0, 3);
                    }
                }
                if (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (line.empty()) {
                    continue;
                }
                out.push_back(Utf8ToWide(line));
            }
        } else if (a == L"--") {
            for (size_t j = i; j < args.size(); j++) {
                out.push_back(args[j]);
            }
            break;
        } else {
            out.push_back(a);
        }
    }
    return out;
}

uint32_t ParseUint(const std::wstring& s) {
    if (s.empty() || iswspace(s[0]) || s[0] == L'-' || s[0] == L'+') {
        Die(L"invalid unsigned integer value: " + s);
    }
    errno = 0;
    wchar_t* end = nullptr;
    unsigned long long val = wcstoull(s.c_str(), &end, 10);
    if (errno == ERANGE || end == s.c_str() || *end != L'\0' || val > UINT32_MAX) {
        Die(L"invalid unsigned integer value: " + s);
    }
    return static_cast<uint32_t>(val);
}

Options ParseOptions(std::vector<std::wstring> args) {
    args = ExpandArguments(args);
    Options o;
    size_t i = 0;
    for (; i < args.size() && args[i] != L"--"; i++) {
        const std::wstring& arg = args[i];
        if (arg.size() > 1 && (arg[0] == L'/' || arg[0] == L'-')) {
            std::wstring name = arg.substr(1);
            auto next = [&]() -> std::wstring {
                if (i + 1 >= args.size()) Die(L"missing value for " + arg);
                return args[++i];
            };
            if (name == L"h") {
                PrintUsage(0);
            } else if (name == L"W") {
                o.workingDir = ToAbsolute(next());
            } else if (name == L"T") {
                o.timeoutSecs = ParseUint(next());
            } else if (name == L"t") {
                o.killDelaySecs = ParseUint(next());
            } else if (name == L"l") {
                o.stdoutPath = ToAbsolute(next());
            } else if (name == L"L") {
                o.stderrPath = ToAbsolute(next());
            } else if (name == L"w") {
                o.writableFiles.push_back(ToAbsolute(next()));
            } else if (name == L"r") {
                o.readonlyFiles.push_back(ToAbsolute(next()));
            } else if (name == L"b") {
                o.blockedFiles.push_back(ToAbsolute(next()));
            } else if (name == L"N") {
                if (o.networkPolicy == 2) Die(L"-N and -n are mutually exclusive");
                o.networkPolicy = 1;
            } else if (name == L"n") {
                if (o.networkPolicy == 1) Die(L"-N and -n are mutually exclusive");
                o.networkPolicy = 2;
            } else if (name == L"H" || name == L"-hermetic") {
                o.hermetic = true;
            } else if (name == L"-permissive" || name == L"-no-hermetic") {
                o.hermetic = false;
                o.filterInputs = false;
            } else if (name == L"-filter-inputs") {
                o.filterInputs = true;
                o.hermetic = true;
            } else if (name == L"-no-filter-inputs") {
                o.filterInputs = false;
            } else if (name == L"-write-overlay") {
                o.writeOverlay = true;
            } else if (name == L"-no-write-overlay") {
                o.writeOverlay = false;
            } else if (name == L"-overlay-dir") {
                o.overlayDir = ToAbsolute(next());
            } else if (name == L"D") {
                o.debugPath = ToAbsolute(next());
            } else if (name == L"-trace") {
                o.tracePath = ToAbsolute(next());
            } else if (name == L"S") {
                o.statsPath = ToAbsolute(next());
            } else {
                Die(L"unknown option: " + arg);
            }
        } else {
            Die(L"unknown argument: " + arg);
        }
    }
    if (i >= args.size() || args[i] != L"--") {
        Die(L"command to sandbox not specified (missing --)");
    }
    for (size_t j = i + 1; j < args.size(); j++) {
        o.args.push_back(args[j]);
    }
    if (o.args.empty()) {
        Die(L"no command specified after --");
    }
    if (o.workingDir.empty()) {
        DWORD needed = GetCurrentDirectoryW(0, nullptr);
        if (needed == 0) Die(L"cannot query current directory");
        std::vector<wchar_t> cwd(needed);
        DWORD n = GetCurrentDirectoryW(needed, cwd.data());
        if (n == 0 || n >= needed) Die(L"cannot query current directory");
        o.workingDir = ToAbsolute(std::wstring(cwd.data(), n));
    }
    if (o.tracePath.empty()) {
        DWORD needed = GetEnvironmentVariableW(L"BAZEL_SANDBOX_TRACE", nullptr, 0);
        if (needed > 1) {
            std::vector<wchar_t> envTrace(needed);
            DWORD n = GetEnvironmentVariableW(L"BAZEL_SANDBOX_TRACE", envTrace.data(), needed);
            if (n > 0 && n < needed) {
                o.tracePath = ToAbsolute(std::wstring(envTrace.data(), n)) + L"." +
                              std::to_wstring(GetCurrentProcessId());
            }
        }
    }
    return o;
}

// Append one Windows-escaped argument (CommandLineToArgvW rules).
void EscapeArg(const std::wstring& s, std::wstring& out) {
    if (s.empty()) {
        out += L"\"\"";
        return;
    }
    bool needEscape = false;
    for (wchar_t c : s) {
        if (c == L' ' || c == L'\t' || c == L'\n' || c == L'\v' || c == L'"') {
            needEscape = true;
            break;
        }
    }
    if (!needEscape) {
        out += s;
        return;
    }
    out += L'"';
    for (size_t i = 0; i < s.size(); i++) {
        size_t backslashes = 0;
        while (i < s.size() && s[i] == L'\\') {
            i++;
            backslashes++;
        }
        if (i == s.size()) {
            out.append(backslashes * 2, L'\\');
            break;
        } else if (s[i] == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out += L'"';
        } else {
            out.append(backslashes, L'\\');
            out += s[i];
        }
    }
    out += L'"';
}

// Case-insensitive test whether a tool path's final component is "cmd.exe".
bool IsCmdExe(const std::wstring& toolPath) {
    size_t slash = toolPath.find_last_of(L"\\/");
    std::wstring base =
        (slash == std::wstring::npos) ? toolPath : toolPath.substr(slash + 1);
    if (base.size() != 7) return false;
    static const wchar_t kCmd[] = L"cmd.exe";
    for (size_t k = 0; k < 7; k++) {
        if (towlower(base[k]) != kCmd[k]) return false;
    }
    return true;
}

// Build the child command line from the parsed argv (o.args).
//
// We deliberately match how Bazel itself launches Windows subprocesses (see
// Bazel's src/main/java/com/google/devtools/build/lib/shell/
// WindowsSubprocessFactory.java, method escapeArgvRest). Doing exactly what
// Bazel's own launcher does means a command behaves identically whether Bazel
// runs it directly (local strategy) or through this sandbox wrapper.
//
// The child's command-line STRING must be quoted for the child's own parser, and
// Windows has two parsing regimes, so Bazel dispatches on argv0 == "cmd.exe":
//
//  - Normal programs parse their command line with the CommandLineToArgvW / CRT
//    convention (inner quotes as \"), so each argument is escaped with EscapeArg
//    (Bazel uses ShellUtils.windowsEscapeArg for this branch).
//  - cmd.exe does NOT use that convention: it strips one outer quote pair (with
//    /S) and otherwise treats the text literally, and does not understand \".
//    So when argv0 is cmd.exe, Bazel (and therefore we) append its arguments
//    VERBATIM (no escaping). The command already carries real, literal quotes:
//    Bazel's transport \" escaping was consumed when THIS process parsed its own
//    argv via CommandLineToArgvW. Re-escaping would corrupt quoted paths such as
//    "external\zlib+\crc32.h" (cmd's copy would then read '+' as its file-
//    concatenation operator).
//
// This is dispatch on the child's command-line grammar (the same key Bazel uses),
// not filename special-casing.
std::wstring BuildChildCommandLine(const std::vector<std::wstring>& args) {
    bool isCmd = !args.empty() && IsCmdExe(args[0]);
    std::wstring out;
    for (size_t k = 0; k < args.size(); k++) {
        if (k != 0) out += L' ';
        // argv0 is always escaped so a path with spaces stays one token; the
        // rest is verbatim for cmd.exe, escaped for every other tool.
        if (k == 0 || !isCmd) {
            EscapeArg(args[k], out);
        } else {
            out += args[k];
        }
    }
    return out;
}

// Model W write-overlay: create a fresh per-invocation backing-store root and
// Prefix a canonical Win32 path with \\?\ (or \\?\UNC\) so FindFirstFileW,
// DeleteFileW, and RemoveDirectoryW succeed even when mirrored overlay paths
// exceed MAX_PATH.
std::wstring ToExtendedPath(const std::wstring& path) {
    if (path.size() >= 4 && path[0] == L'\\' &&
        (path[1] == L'\\' || path[1] == L'?') &&
        (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\') {
        return path;
    }
    if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\') {
        return L"\\\\?\\UNC\\" + path.substr(2);
    }
    return L"\\\\?\\" + path;
}

bool TryResolveFinalDriveDir(const std::wstring& dir, std::wstring& out) {
    std::wstring ext = ToExtendedPath(dir);
    HANDLE h = CreateFileW(
        ext.c_str(), 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    wchar_t finalBuf[MAX_PATH + 8];
    const DWORD cap = static_cast<DWORD>(std::size(finalBuf));
    DWORD fn = GetFinalPathNameByHandleW(
        h, finalBuf, cap, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    std::wstring resolved;
    if (fn > 0 && fn < cap) {
        resolved.assign(finalBuf, fn);
    } else if (fn >= cap) {
        std::vector<wchar_t> big(fn);
        DWORD fn2 = GetFinalPathNameByHandleW(
            h, big.data(), fn, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (fn2 > 0 && fn2 < fn) {
            resolved.assign(big.data(), fn2);
        }
    }
    CloseHandle(h);
    if (resolved.size() < 7 ||
        resolved.compare(0, 4, L"\\\\?\\") != 0 ||
        !((resolved[4] >= L'A' && resolved[4] <= L'Z') ||
          (resolved[4] >= L'a' && resolved[4] <= L'z')) ||
        resolved[5] != L':' || resolved[6] != L'\\') {
        return false;
    }
    resolved.erase(0, 4);
    while (resolved.size() > 3 && resolved.back() == L'\\') {
        resolved.pop_back();
    }
    out = std::move(resolved);
    return true;
}

bool IsNonReparseDirectory(const std::wstring& dir) {
    std::wstring ext = ToExtendedPath(dir);
    HANDLE h = CreateFileW(
        ext.c_str(), 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    return ok &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

struct WriteOverlayStore {
    std::wstring overlayRoot;
    std::wstring cleanupWrapper;
};

// return its absolute path + private wrapper, or empty strings on failure.
// Resolution order:
//   1. Explicit `--overlay-dir <dir>`
//   2. `BAZEL_SANDBOX_OVERLAY_DIR` environment variable
//   3. Parent directory of `-S <statsPath>` when outside `workingDir` (under
//      Bazel this is `<output_base>/sandbox/windows-sandbox/<id>`, guaranteeing
//      the overlay is on the same NTFS volume as execroot for atomic renames)
//   4. `%TMP%` via GetTempPathW
// The final layout is <base>\bzlsbx-<pid>-<tick>\overlay in all cases, and
// `cleanupWrapper` always tracks the exact `bzlsbx-*` wrapper created here.
WriteOverlayStore SetupWriteOverlayRoot(const std::wstring& explicitDir,
                                        const std::wstring& statsPath,
                                        const std::wstring& workingDir) {
    std::wstring resolvedWorkingDir;
    TryResolveFinalDriveDir(workingDir, resolvedWorkingDir);

    auto isInsideWorkingDir = [&](const std::wstring& candidate) -> bool {
        if (IsSameOrUnder(candidate, workingDir)) return true;
        if (!resolvedWorkingDir.empty() &&
            IsSameOrUnder(candidate, resolvedWorkingDir)) {
            return true;
        }
        return false;
    };

    std::wstring chosenDir = explicitDir;
    if (chosenDir.empty()) {
        DWORD needed = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_DIR", nullptr, 0);
        if (needed > 1) {
            std::vector<wchar_t> envDir(needed);
            DWORD en = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_DIR", envDir.data(), needed);
            if (en > 0 && en < needed) {
                chosenDir = ToAbsolute(std::wstring(envDir.data(), en));
            }
        }
    }
    if (chosenDir.empty() && !statsPath.empty()) {
        std::wstring statsDir = ParentDir(statsPath);
        if (!statsDir.empty() &&
            !isInsideWorkingDir(statsDir) &&
            GetFileAttributesW(ToExtendedPath(statsDir).c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::wstring resolvedStatsDir;
            if (!TryResolveFinalDriveDir(statsDir, resolvedStatsDir) ||
                !isInsideWorkingDir(resolvedStatsDir)) {
                chosenDir = statsDir;
            }
        }
    }

    std::wstring base;
    if (chosenDir.empty()) {
        DWORD needed = GetTempPathW(0, nullptr);
        if (needed == 0) return {};
        std::vector<wchar_t> tmp(needed + 1);
        DWORD n = GetTempPathW(static_cast<DWORD>(tmp.size()), tmp.data());
        if (n == 0 || n >= tmp.size()) return {};
        // Canonicalize via ToAbsolute: Bazel's test wrapper sets TMP with '/'
        // separators, which NT \??\ paths (e.g. FileRenameInformation) reject.
        base = ToAbsolute(std::wstring(tmp.data(), n));
    } else {
        base = chosenDir;
        // Create the caller-provided dir if it does not exist yet.
        std::wstring extBase = ToExtendedPath(base);
        if (!CreateDirectoryW(extBase.c_str(), nullptr) &&
            GetLastError() != ERROR_ALREADY_EXISTS) {
            return {};
        }
    }
    if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    std::wstring wrapper;
    std::wstring wrapperLeaf;
    for (uint32_t attempt = 0; attempt < 256; ++attempt) {
        std::wstring leaf = L"bzlsbx-" + std::to_wstring(pid) + L"-" +
                            std::to_wstring(tick);
        if (attempt > 0) {
            leaf += L"-" + std::to_wstring(attempt);
        }
        std::wstring candidate = base + leaf;
        if (CreateDirectoryW(ToExtendedPath(candidate).c_str(), nullptr)) {
            wrapper = std::move(candidate);
            wrapperLeaf = std::move(leaf);
            break;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            return {};
        }
    }
    if (wrapper.empty()) {
        return {};
    }
    std::wstring root = wrapper + L"\\overlay";
    std::wstring stage = wrapper + L"\\stage";
    if (!CreateDirectoryW(ToExtendedPath(root).c_str(), nullptr) ||
        !CreateDirectoryW(ToExtendedPath(stage).c_str(), nullptr) ||
        !IsNonReparseDirectory(wrapper) ||
        !IsNonReparseDirectory(root)) {
        SetFileAttributesW(ToExtendedPath(stage).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(stage).c_str());
        SetFileAttributesW(ToExtendedPath(root).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(root).c_str());
        SetFileAttributesW(ToExtendedPath(wrapper).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(wrapper).c_str());
        return {};
    }

    // Normalize `wrapper` via GetFinalPathNameByHandleW when it stays on the
    // same drive letter (preserving SUBST drive letters that keep paths under
    // MAX_PATH), still ends with our private `bzlsbx-*` leaf, and does not
    // resolve inside `workingDir`. This aligns g_bazelWriteOverlayRoot (and
    // OverlayStageDir's `<wrapper>\stage` sibling) with Real_GetFinalPathNameByHandleW
    // even when TEMP / --overlay-dir traverses a directory junction or custom
    // tilde-free short name.
    std::wstring resolvedWrapper;
    if (wrapper.size() >= 3 && wrapper[1] == L':' &&
        TryResolveFinalDriveDir(wrapper, resolvedWrapper) &&
        resolvedWrapper.size() > wrapperLeaf.size() + 1 &&
        towupper(resolvedWrapper[0]) == towupper(wrapper[0]) &&
        resolvedWrapper[resolvedWrapper.size() - wrapperLeaf.size() - 1] == L'\\' &&
        PathEqualsOrdinalIgnoreCase(
            resolvedWrapper.substr(resolvedWrapper.size() - wrapperLeaf.size()),
            wrapperLeaf) &&
        !isInsideWorkingDir(resolvedWrapper)) {
        root = resolvedWrapper + L"\\overlay";
    }

    return WriteOverlayStore{std::move(root), std::move(wrapper)};
}

// Recursively delete the overlay backing store on tree exit (linux-sandbox throws
// away its writable execroot after every action). Kept under -D for inspection.
// Removes both the overlay root and its parent bzlsbx-* wrapper dir. Uses a
// manual FindFirstFile walk (no shell32 dependency), handles long paths via
// \\?\, and removes directory junctions/symlinks without recursing into targets.
void RemoveTreeRecursive(const std::wstring& dir) {
    const std::wstring extDir = ToExtendedPath(dir);
    const DWORD rootAttrs = GetFileAttributesW(extDir.c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    if (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        SetFileAttributesW(extDir.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (rootAttrs & FILE_ATTRIBUTE_DIRECTORY) {
            RemoveDirectoryW(extDir.c_str());
        } else {
            DeleteFileW(extDir.c_str());
        }
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((extDir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            const std::wstring child = dir + L"\\" + name;
            const std::wstring extChild = ToExtendedPath(child);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    // Directory symlink or junction: remove the link itself,
                    // never recurse into the target, and use RemoveDirectoryW
                    // (DeleteFileW fails with ACCESS_DENIED on dir reparse points).
                    SetFileAttributesW(extChild.c_str(), FILE_ATTRIBUTE_NORMAL);
                    RemoveDirectoryW(extChild.c_str());
                } else {
                    RemoveTreeRecursive(child);
                }
            } else {
                // Clear read-only so DeleteFile succeeds; ignore failures.
                SetFileAttributesW(extChild.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(extChild.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    SetFileAttributesW(extDir.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(extDir.c_str());
}

void CleanupWriteOverlay(const std::wstring& wrapperDir) {
    if (wrapperDir.empty()) return;
    RemoveTreeRecursive(wrapperDir);
}

// Encode a uint64 as a protobuf base-128 varint.
void PutVarint(std::string& out, uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<char>((v & 0x7F) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

// Append a proto3 int64 field (wire type 0) if the value is non-zero. Only used
// with field numbers <= 15, so the tag always fits in a single byte.
void PutInt64Field(std::string& out, uint32_t fieldNum, uint64_t value) {
    if (value == 0) return;  // proto3 omits default (zero) values
    out.push_back(static_cast<char>((fieldNum << 3) | 0));  // tag: varint field
    PutVarint(out, value);
}

// Write a tools.protos.ExecutionStatistics protobuf describing the child's
// resource usage, mirroring what linux-sandbox writes with -S. The numbers come
// from the job object, which accounts for the whole (possibly multi-process)
// tree and retains the totals after the processes have exited. Bazel parses the
// whole file as a single message (no length framing), so we write raw bytes.
void WriteStats(const std::wstring& statsPath, HANDLE hJob) {
    if (statsPath.empty() || hJob == nullptr) return;

    uint64_t utimeSec = 0, utimeUsec = 0, stimeSec = 0, stimeUsec = 0;
    uint64_t maxrssKb = 0, inBlock = 0, ouBlock = 0;

    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION acct{};
    if (QueryInformationJobObject(hJob, JobObjectBasicAndIoAccountingInformation,
                                  &acct, sizeof(acct), nullptr)) {
        // Times are in 100-ns units; split into whole seconds + microseconds.
        uint64_t user100ns = static_cast<uint64_t>(acct.BasicInfo.TotalUserTime.QuadPart);
        uint64_t kern100ns = static_cast<uint64_t>(acct.BasicInfo.TotalKernelTime.QuadPart);
        utimeSec = user100ns / 10000000ULL;
        utimeUsec = (user100ns % 10000000ULL) / 10ULL;
        stimeSec = kern100ns / 10000000ULL;
        stimeUsec = (kern100ns % 10000000ULL) / 10ULL;
        inBlock = acct.IoInfo.ReadOperationCount;
        ouBlock = acct.IoInfo.WriteOperationCount;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext{};
    if (QueryInformationJobObject(hJob, JobObjectExtendedLimitInformation,
                                  &ext, sizeof(ext), nullptr)) {
        // Bazel treats maxrss as kilobytes on non-Darwin platforms (matching
        // Linux getrusage); PeakJobMemoryUsed is in bytes.
        maxrssKb = static_cast<uint64_t>(ext.PeakJobMemoryUsed) / 1024ULL;
    }

    // ResourceUsage message (field numbers from execution_statistics.proto).
    std::string ru;
    PutInt64Field(ru, 1, utimeSec);   // utime_sec
    PutInt64Field(ru, 2, utimeUsec);  // utime_usec
    PutInt64Field(ru, 3, stimeSec);   // stime_sec
    PutInt64Field(ru, 4, stimeUsec);  // stime_usec
    PutInt64Field(ru, 5, maxrssKb);   // maxrss (KiB)
    PutInt64Field(ru, 12, inBlock);   // inblock
    PutInt64Field(ru, 13, ouBlock);   // oublock

    // ExecutionStatistics { ResourceUsage resource_usage = 1; }
    // Always emit the length-delimited field so hasResourceUsage() is true.
    std::string msg;
    msg.push_back(static_cast<char>((1 << 3) | 2));  // tag: field 1, wire type 2
    PutVarint(msg, ru.size());
    msg.append(ru);

    HANDLE h = CreateFileW(statsPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, msg.data(), static_cast<DWORD>(msg.size()), &written, nullptr);
    CloseHandle(h);
}

std::string ToAnsi(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()),
                                nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()), &s[0],
                        n, nullptr, nullptr);
    return s;
}

std::wstring ExeDir() {
    std::vector<wchar_t> buf(MAX_PATH);
    while (true) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) Die(L"GetModuleFileNameW failed");
        if (n < buf.size()) {
            std::wstring path(buf.data(), n);
            size_t slash = path.find_last_of(L"\\/");
            return slash == std::wstring::npos ? L"." : path.substr(0, slash);
        }
        buf.resize(buf.size() * 2);
    }
}

static bool SearchToolInPath(const wchar_t* searchDir,
                             const wchar_t* name,
                             const wchar_t* ext,
                             std::wstring& out) {
    DWORD needed = SearchPathW(searchDir, name, ext, 0, nullptr, nullptr);
    if (needed == 0) return false;
    std::vector<wchar_t> buf(needed);
    DWORD n = SearchPathW(searchDir, name, ext, needed, buf.data(), nullptr);
    if (n == 0 || n >= needed) return false;
    out.assign(buf.data(), n);
    return true;
}

static std::wstring ReplaceCaseInsensitive(std::wstring input,
                                           const wchar_t* token,
                                           const std::wstring& replacement) {
    const size_t tokenLen = wcslen(token);
    if (tokenLen == 0) return input;
    size_t pos = 0;
    while (pos + tokenLen <= input.size()) {
        if (_wcsnicmp(input.c_str() + pos, token, tokenLen) == 0) {
            input.replace(pos, tokenLen, replacement);
            pos += replacement.size();
        } else {
            ++pos;
        }
    }
    return input;
}

static bool IsEqualOrUnderWindowsDir(const std::wstring& candidate,
                                     const std::wstring& winDir) {
    if (candidate.size() < winDir.size()) return false;
    if (_wcsnicmp(candidate.c_str(), winDir.c_str(), winDir.size()) != 0) return false;
    return candidate.size() == winDir.size() || candidate[winDir.size()] == L'\\';
}

static bool SearchSystemRootOsPath(const wchar_t* fileName,
                                   const wchar_t* defaultExt,
                                   std::wstring& resolvedOut) {
    wchar_t winDirBuf[MAX_PATH]{};
    DWORD winLen = GetSystemWindowsDirectoryW(winDirBuf, MAX_PATH);
    if (winLen == 0 || winLen >= MAX_PATH) return false;
    std::wstring winDir = ToAbsolute(std::wstring(winDirBuf, winLen));
    while (winDir.size() > 3 && winDir.back() == L'\\') winDir.pop_back();

    static constexpr const wchar_t* kEnvSubKey =
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
    DWORD cbData = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kEnvSubKey, L"Path",
                     RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                     nullptr, nullptr, &cbData) != ERROR_SUCCESS ||
        cbData < sizeof(wchar_t)) {
        return false;
    }
    std::wstring rawPath(cbData / sizeof(wchar_t), L'\0');
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kEnvSubKey, L"Path",
                     RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                     nullptr, &rawPath[0], &cbData) != ERROR_SUCCESS) {
        return false;
    }
    size_t nulPos = rawPath.find(L'\0');
    if (nulPos != std::wstring::npos) rawPath.resize(nulPos);

    // Substitute %SystemRoot% / %windir% from GetSystemWindowsDirectoryW() first so
    // expansion succeeds even if the action's environment omitted SystemRoot.
    rawPath = ReplaceCaseInsensitive(std::move(rawPath), L"%SystemRoot%", winDir);
    rawPath = ReplaceCaseInsensitive(std::move(rawPath), L"%windir%", winDir);
    DWORD expandedLen = ExpandEnvironmentStringsW(rawPath.c_str(), nullptr, 0);
    if (expandedLen > 0) {
        std::wstring expanded(expandedLen, L'\0');
        DWORD written = ExpandEnvironmentStringsW(rawPath.c_str(), &expanded[0], expandedLen);
        if (written > 0 && written <= expandedLen) {
            expanded.resize(written - 1);
            rawPath = std::move(expanded);
        }
    }

    std::set<std::wstring> seenLower;
    size_t start = 0;
    while (start <= rawPath.size()) {
        size_t semi = rawPath.find(L';', start);
        std::wstring entry = (semi == std::wstring::npos)
                                 ? rawPath.substr(start)
                                 : rawPath.substr(start, semi - start);
        start = (semi == std::wstring::npos) ? (rawPath.size() + 1) : (semi + 1);

        if (entry.size() >= 2 && entry.front() == L'"' && entry.back() == L'"') {
            entry = entry.substr(1, entry.size() - 2);
        }
        if (entry.empty() || entry.find(L'%') != std::wstring::npos) continue;
        std::wstring absEntry = ToAbsolute(entry);
        while (absEntry.size() > 3 && absEntry.back() == L'\\') absEntry.pop_back();
        if (!IsEqualOrUnderWindowsDir(absEntry, winDir)) continue;

        std::wstring lowerKey = absEntry;
        std::transform(lowerKey.begin(), lowerKey.end(), lowerKey.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        if (!seenLower.insert(std::move(lowerKey)).second) continue;

        if (SearchToolInPath(absEntry.c_str(), fileName, defaultExt, resolvedOut)) {
            return true;
        }
    }
    return false;
}

static bool HasExtensionInBasename(const std::wstring& tool) {
    size_t sep = tool.find_last_of(L"\\/:");
    size_t dot = tool.find_last_of(L'.');
    if (dot == std::wstring::npos) return false;
    return sep == std::wstring::npos || dot > sep;
}

// Resolve argv[0] relative to workingDir (NOT the launcher's initial CWD) and
// via Windows CreateProcessW search rules (workingDir + System32 + PATH, with
// ".exe" appended when no extension is present — matching CreateProcessW).
static std::wstring ResolveToolPath(const std::wstring& normalizedArg0,
                                    const std::wstring& workingDir) {
    const bool hasPathComponent =
        normalizedArg0.find(L'\\') != std::wstring::npos ||
        normalizedArg0.find(L':') != std::wstring::npos;
    const bool hasExt = HasExtensionInBasename(normalizedArg0);

    if (hasPathComponent) {
        const bool isAbsolute =
            (normalizedArg0.size() >= 2 && normalizedArg0[0] == L'\\' &&
             normalizedArg0[1] == L'\\') ||
            (normalizedArg0.size() >= 3 && normalizedArg0[1] == L':' &&
             normalizedArg0[2] == L'\\');
        std::wstring candidate = isAbsolute
                                     ? ToAbsolute(normalizedArg0)
                                     : ToAbsolute(workingDir + L"\\" + normalizedArg0);
        if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return candidate;
        }
        if (!hasExt) {
            std::wstring withExe = candidate + L".exe";
            if (GetFileAttributesW(withExe.c_str()) != INVALID_FILE_ATTRIBUTES) {
                return ToAbsolute(withExe);
            }
        }
        return candidate;
    }

    // Bare command name (e.g. "cmd.exe", "python"): check workingDir first,
    // then standard SearchPathW order (exe dir, system dirs, PATH). CreateProcessW
    // appends ".exe" only when no extension is present.
    std::wstring resolved;
    const wchar_t* defaultExt = hasExt ? nullptr : L".exe";
    if (SearchToolInPath(workingDir.c_str(), normalizedArg0.c_str(), defaultExt, resolved) ||
        SearchToolInPath(nullptr, normalizedArg0.c_str(), defaultExt, resolved)) {
        return ToAbsolute(resolved);
    }
    // Workaround for a Windows CreateProcessW vs. sandboxed-wrapper mismatch exposed
    // by rulesets that invoke bare OS inbox commands without setting PATH (notably
    // rules_python's PyWriteBuildData calling ctx.actions.run(executable="powershell.exe")
    // with the default use_default_shell_env=False, and Bazel's own
    // WindowsPowershellCommandConstructor emitting bare "powershell.exe"):
    //
    //   * Win32 CreateProcessW(nullptr, cmdLine, ..., lpEnvironment, ...) resolves
    //     argv[0] against the CALLING PARENT's PATH, NOT lpEnvironment.
    //   * Under Bazel's `local` strategy, the parent is the Bazel server JVM (which
    //     carries the host's PATH), silently masking missing-PATH rule bugs.
    //   * Under `windows-sandbox`, Bazel launches BazelSandbox.exe itself with the
    //     action's PATH-less lpEnvironment, stripping that parent PATH. Unlike POSIX
    //     execvp() (which falls back to _CS_PATH / "/bin:/usr/bin" when PATH is unset),
    //     Win32 SearchPathW(nullptr, ...) checks only %SystemRoot%\System32 and
    //     %SystemRoot% root, missing OS inbox subdirectories on Windows's default PATH.
    //
    // When PATH is unset or empty, consult Windows's machine-level Environment\Path
    // restricted strictly to directories under %SystemRoot% (already mounted read-only
    // in every sandbox). This avoids hardcoding directory/tool names while keeping
    // third-party host installs (Program Files, Python, etc.) invisible for hermeticity,
    // and leaves the child's environment untouched.
    wchar_t pathProbe[2]{};
    if (GetEnvironmentVariableW(L"PATH", pathProbe, 2) == 0 &&
        SearchSystemRootOsPath(normalizedArg0.c_str(), defaultExt, resolved)) {
        return ToAbsolute(resolved);
    }
    return ToAbsolute(workingDir + L"\\" + normalizedArg0);
}

static DWORD ClampSecondsToTimeoutMs(uint32_t secs) {
    if (secs == kInfiniteTime) return INFINITE;
    uint64_t ms = static_cast<uint64_t>(secs) * 1000ULL;
    return (ms >= static_cast<uint64_t>(INFINITE)) ? (INFINITE - 1) : static_cast<DWORD>(ms);
}

HANDLE OpenOutputFile(const std::wstring& path) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        Die(L"cannot open output file: " + path);
    }
    return h;
}

// Returns a standard handle that is safe to hand to a child via
// STARTF_USESTDHANDLES with bInheritHandles=TRUE. When we are launched as a
// subprocess (e.g. by Bazel), our inherited std handles are valid but may not
// carry the HANDLE_FLAG_INHERIT bit, and stdin may be missing entirely. With
// STARTF_USESTDHANDLES every slot must be an inheritable, valid handle or the
// child receives an invalid handle (manifesting as "The handle is invalid").
// So we mark real handles inheritable and substitute the NUL device for any
// that are absent. If a NUL handle is opened, it is returned via *openedNul so
// the caller can close it afterwards.
HANDLE PrepareStdHandle(HANDLE h, bool forRead, HANDLE* openedNul) {
    *openedNul = nullptr;
    DWORD type;
    if (h == nullptr || h == INVALID_HANDLE_VALUE) {
        type = FILE_TYPE_UNKNOWN;
        SetLastError(ERROR_INVALID_HANDLE);
    } else {
        SetLastError(NO_ERROR);
        type = GetFileType(h);
    }
    if (type == FILE_TYPE_UNKNOWN && GetLastError() != NO_ERROR) {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE nul = CreateFileW(L"NUL", forRead ? GENERIC_READ : GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                 OPEN_EXISTING, 0, nullptr);
        *openedNul = nul;
        return nul;
    }
    SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    return h;
}

// Reads the machine architecture from a PE file's COFF header (the value in
// IMAGE_FILE_HEADER.Machine, e.g. IMAGE_FILE_MACHINE_AMD64 / _I386 / _ARM64).
// Returns false if the file cannot be opened or is not a PE image (e.g. a .bat
// script), in which case the caller should not treat it as a bitness mismatch.
static bool PeMachine(const std::wstring& path, USHORT* out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    if (ReadFile(h, &dos, sizeof(dos), &read, nullptr) && read == sizeof(dos) &&
        dos.e_magic == IMAGE_DOS_SIGNATURE &&
        SetFilePointer(h, dos.e_lfanew, nullptr, FILE_BEGIN) != INVALID_SET_FILE_POINTER) {
        DWORD sig = 0;
        IMAGE_FILE_HEADER fh{};
        if (ReadFile(h, &sig, sizeof(sig), &read, nullptr) && read == sizeof(sig) &&
            sig == IMAGE_NT_SIGNATURE &&
            ReadFile(h, &fh, sizeof(fh), &read, nullptr) && read == sizeof(fh)) {
            *out = fh.Machine;
            ok = true;
        }
    }
    CloseHandle(h);
    return ok;
}

std::wstring g_tempDenialReportPath;

void CleanupTempDenialReport() noexcept {
    if (!g_tempDenialReportPath.empty()) {
        DeleteFileW(g_tempDenialReportPath.c_str());
        g_tempDenialReportPath.clear();
    }
}

std::wstring CreateTempDenialReportFile(const std::wstring& debugPath,
                                        const std::wstring& workingDir) {
    std::wstring base;
    if (!debugPath.empty()) {
        const std::wstring dbgDir = ParentDir(debugPath);
        if (!dbgDir.empty() && !IsSameOrUnder(dbgDir, workingDir) &&
            GetFileAttributesW(dbgDir.c_str()) != INVALID_FILE_ATTRIBUTES) {
            base = dbgDir;
        }
    }
    if (base.empty()) {
        const DWORD needed = GetTempPathW(0, nullptr);
        if (needed > 0) {
            std::vector<wchar_t> tmp(needed + 1);
            const DWORD n = GetTempPathW(static_cast<DWORD>(tmp.size()), tmp.data());
            if (n > 0 && n < tmp.size()) {
                base = ToAbsolute(std::wstring(tmp.data(), n));
            }
        }
    }
    if (base.empty()) return std::wstring();
    if (base.back() != L'\\') base.push_back(L'\\');

    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    for (uint32_t attempt = 0; attempt < 256; ++attempt) {
        std::wstring candidate = base + L"bzlsbx-denials-" + std::to_wstring(pid) +
                                 L"-" + std::to_wstring(tick);
        if (attempt > 0) candidate += L"-" + std::to_wstring(attempt);
        candidate += L".tmp";
        HANDLE h = CreateFileW(candidate.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                               nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            return candidate;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            break;
        }
    }
    return std::wstring();
}

// Reads the UTF-16LE report file written by DetoursServices.dll and appends a
// human-readable, deduplicated summary of `DENY ...` entries to `dbgFp` (-D /
// --sandbox_debug). Caps read size and unique entries so noisy actions stay
// concise while preserving first-seen order.
void AppendDenialSummary(FILE* dbgFp, const std::wstring& reportPath) {
    if (dbgFp == nullptr || reportPath.empty()) return;

    HANDLE h = CreateFileW(reportPath.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fputws(L"denied accesses: unavailable\n", dbgFp);
        return;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(h, &fileSize)) {
        CloseHandle(h);
        fputws(L"denied accesses: unavailable\n", dbgFp);
        return;
    }
    if (fileSize.QuadPart == 0) {
        CloseHandle(h);
        fputws(L"denied accesses: none\n", dbgFp);
        return;
    }

    constexpr size_t kMaxUnique = 200;
    struct DenialEntry {
        std::wstring text;
        size_t count = 0;
    };
    std::vector<DenialEntry> entries;
    std::unordered_map<std::wstring, size_t> indexByText;
    size_t totalDenials = 0;
    size_t omittedUnique = 0;

    auto processLine = [&](std::wstring_view line) {
        if (!line.empty() && line.back() == L'\r') {
            line.remove_suffix(1);
        }
        // Must match `^[pid=<digits>] DENY ` immediately after the PID prefix
        // so an ALLOW/DBG record whose path contains `] DENY ` never matches.
        if (line.size() <= 13 || line.substr(0, 5) != L"[pid=") {
            return;
        }
        size_t p = 5;
        while (p < line.size() && line[p] >= L'0' && line[p] <= L'9') {
            ++p;
        }
        constexpr std::wstring_view kDenyTag = L"] DENY ";
        if (p == 5 || line.substr(p, kDenyTag.size()) != kDenyTag) {
            return;
        }

        std::wstring body(line.substr(p + 2));  // `DENY <KIND> <Op> <Target> ...`
        ++totalDenials;
        auto it = indexByText.find(body);
        if (it != indexByText.end()) {
            if (it->second != SIZE_MAX) {
                ++entries[it->second].count;
            }
        } else if (entries.size() < kMaxUnique) {
            indexByText.emplace(body, entries.size());
            entries.push_back(DenialEntry{std::move(body), 1});
        } else {
            indexByText.emplace(std::move(body), SIZE_MAX);
            ++omittedUnique;
        }
    };

    constexpr size_t kChunkWchars = 32768;
    std::vector<wchar_t> chunk(kChunkWchars);
    std::wstring carry;
    unsigned char oddByte = 0;
    bool hasOddByte = false;
    bool readFailed = false;

    for (;;) {
        char* dst = reinterpret_cast<char*>(chunk.data());
        DWORD maxBytes = static_cast<DWORD>(kChunkWchars * sizeof(wchar_t));
        if (hasOddByte) {
            dst[0] = static_cast<char>(oddByte);
            dst += 1;
            maxBytes -= 1;
        }
        DWORD bytesRead = 0;
        if (!ReadFile(h, dst, maxBytes, &bytesRead, nullptr)) {
            readFailed = true;
            break;
        }
        const DWORD totalBytes = bytesRead + (hasOddByte ? 1u : 0u);
        if (bytesRead == 0) {
            break;
        }
        hasOddByte = (totalBytes & 1u) != 0;
        if (hasOddByte) {
            oddByte = reinterpret_cast<const unsigned char*>(chunk.data())[totalBytes - 1];
        }
        const size_t cch = totalBytes / sizeof(wchar_t);
        size_t segStart = 0;
        for (size_t i = 0; i < cch; ++i) {
            if (chunk[i] != L'\n') continue;
            if (carry.empty()) {
                processLine(std::wstring_view(chunk.data() + segStart, i - segStart));
            } else {
                carry.append(chunk.data() + segStart, i - segStart);
                processLine(carry);
                carry.clear();
            }
            segStart = i + 1;
        }
        if (segStart < cch) {
            carry.append(chunk.data() + segStart, cch - segStart);
        }
    }
    CloseHandle(h);

    if (!carry.empty()) {
        processLine(carry);
    }

    if (readFailed && totalDenials == 0) {
        fputws(L"denied accesses: unavailable\n", dbgFp);
        return;
    }
    if (totalDenials == 0) {
        fputws(L"denied accesses: none\n", dbgFp);
        return;
    }

    const size_t totalUnique = entries.size() + omittedUnique;
    fwprintf(dbgFp, L"denied accesses (%zu unique, %zu total):\n",
             totalUnique, totalDenials);
    for (const auto& e : entries) {
        if (e.count > 1) {
            fwprintf(dbgFp, L"  %s (x%zu)\n", e.text.c_str(), e.count);
        } else {
            fwprintf(dbgFp, L"  %s\n", e.text.c_str());
        }
    }
    if (omittedUnique > 0) {
        fwprintf(dbgFp,
                 L"  ... (%zu more unique denied accesses omitted; pass --trace <file> for full log)\n",
                 omittedUnique);
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::vector<std::wstring> rawArgs(argv + 1, argv + argc);
    Options o = ParseOptions(std::move(rawArgs));

    // -D <file>: launcher-side diagnostics (Bazel linux-sandbox parity). This
    // logs what *the sandbox wrapper* did (options, resolved paths, the manifest
    // policy scopes, injection status, exit). It is distinct from --trace, which
    // logs what the *sandboxed process* touched. Buffered writes are flushed by
    // the CRT on any exit()/return-from-main path (incl. Die()).
    FILE* dbgFp = nullptr;
    if (!o.debugPath.empty()) {
        // "N" (_O_NOINHERIT) keeps the launcher's debug log handle out of the child.
        dbgFp = _wfopen(o.debugPath.c_str(), L"wN, ccs=UTF-8");
        if (dbgFp == nullptr) Die(L"cannot open debug file: " + o.debugPath);
    }
    auto dline = [&](const std::wstring& s) {
        if (dbgFp) { fputws(s.c_str(), dbgFp); fputwc(L'\n', dbgFp); }
    };
    // Scope-policy line (kind = na/ro/rw); mirrors the manifest we build.
    auto dbg = [&](const wchar_t* kind, const std::wstring& p) {
        if (dbgFp) fwprintf(dbgFp, L"scope %s: %s\n", kind, p.c_str());
    };

    dline(L"BazelSandbox debug log");
    dline(L"working dir: " + o.workingDir);
    if (o.timeoutSecs != kInfiniteTime)
        dline(L"timeout (s): " + std::to_wstring(o.timeoutSecs));
    if (!o.stdoutPath.empty()) dline(L"stdout -> " + o.stdoutPath);
    if (!o.stderrPath.empty()) dline(L"stderr -> " + o.stderrPath);
    dline(L"network policy: " +
          std::wstring(o.networkPolicy == 0   ? L"allow"
                       : o.networkPolicy == 1 ? L"loopback-only"
                                              : L"blocked"));
    if (!o.tracePath.empty()) dline(L"trace -> " + o.tracePath);

    // Bazel passes the executable using its internal forward-slash path style
    // (e.g. "bazel-out/.../validator.bat"). CreateProcessW - and the cmd.exe it
    // auto-invokes for a .bat/.cmd target - only resolve a *relative* executable
    // when it uses Windows '\' separators. Given forward slashes, cmd treats the
    // first component as a bare command ("'bazel-out' is not recognized") and
    // CreateProcessW fails outright (ERROR_FILE_NOT_FOUND). Normalize separators
    // in the executable token only; the remaining arguments are left untouched so
    // tools receive Bazel's forward-slash paths verbatim, exactly as they do under
    // the local strategy.
    std::replace(o.args[0].begin(), o.args[0].end(), L'/', L'\\');

    const std::wstring toolPath = ResolveToolPath(o.args[0], o.workingDir);
    dline(L"tool: " + toolPath);

    // Refuse a target we cannot sandbox BEFORE spawning it. The injected hook
    // DLL is x64, so a non-x64 target (32-bit, or native ARM64) could not load
    // it - which raises a blocking hard-error dialog and would leave the child
    // running unsandboxed. We read the target's PE machine type from disk and
    // fail closed with a clear message, so nothing is ever created. A path that
    // is not a PE image (e.g. a .bat) is left alone - its real interpreter is
    // the process that actually runs. (A 32-bit *grandchild* spawned by an x64
    // tool is still a gap; see the README's cross-bitness limitation.)
    USHORT toolMachine = 0;
    const bool isPeTool = PeMachine(toolPath, &toolMachine);
    if (isPeTool && toolMachine != IMAGE_FILE_MACHINE_AMD64) {
        dline(L"refused: non-x64 target");
        fwprintf(stderr,
                 L"BazelSandbox: refusing to run non-x64 target '%s' (machine "
                 L"0x%04X). Only x64 children can be sandboxed by the x64 hook "
                 L"DLL; rebuild the tool as x64 or add an x86 DetoursServices.dll.\n",
                 toolPath.c_str(), toolMachine);
        return 3;
    }

    // DLL to inject (same-architecture). We only build x64.
    const std::wstring dllPath = ExeDir() + L"\\DetoursServices.dll";
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Die(L"cannot find DetoursServices.dll next to BazelSandbox.exe");
    }
    const std::string dllAnsi = ToAnsi(dllPath);
    dline(L"dll: " + dllPath);

    // Build the file access manifest (CreateManifest in SandboxedProcess.cs).
    using namespace bazelsandbox;
    // Enforce policy on the literal path opened rather than resolving symlinks/junctions to their
    // targets. Reparse-point resolution cannot help the in-place execution model here: policy is
    // evaluated on the path as opened (DetouredFunctions Detoured_CreateFileW computes accessCheck
    // from the literal path and denies on it unconditionally), and resolution only ADDS enforcement
    // on the target - it never turns a denied literal path into an allowed one. It is a
    // hermeticity-tightening feature (deny symlink escapes), not an allow mechanism. Enabling full
    // resolution was also unstable in this standalone build (broke plain file copies with
    // ERROR_INVALID_HANDLE), so it is hardcoded off in the DLL. Instead the runner
    // (WindowsSandboxedSpawnRunner) grants the in-place LINK paths directly: each declared input's
    // execroot location is granted readable, which covers runfiles symlink forests name-agnostically.
    // The one residual is the aspect_rules_js pnpm node_modules store, whose package directory
    // junctions are not declared as inputs; the runner grants that store as a readable cone.
    // The always-on behaviors (fail-on-unexpected-access, monitor NtCreateFile,
    // monitor child processes, monitor Zw file functions, ignore reparse points,
    // ignore full reparse-point resolving) are all hardcoded in the DLL, so no
    // policy flags need to be set in the wire format here.
    uint32_t flags = Flag_None;

    // --filter-inputs turns on the subtractive behaviors in the DLL: denied reads
    // report NOT_FOUND (not ACCESS_DENIED) and directory enumerations hide
    // undeclared children. See docs/architecture.md.
    uint32_t extraFlags = ExtraFlag_None;
    if (o.filterInputs) {
        extraFlags |= ExtraFlag_DeniedReadsAsNotFound |
                      ExtraFlag_FilterDirectoryEnumeration;
    }
    // --write-overlay: redirect undeclared writes in -W to a private backing store.
    if (o.writeOverlay) {
        extraFlags |= ExtraFlag_WriteOverlay;
    }
    // Network policy (-N / -n): embed directly in the immutable Detours manifest
    // payload so child processes cannot bypass restrictions by altering env vars.
    if (o.networkPolicy == 1) {
        extraFlags |= ExtraFlag_NetworkLoopbackOnly;
    } else if (o.networkPolicy == 2) {
        extraFlags |= ExtraFlag_NetworkBlockAll;
    }

    // --trace <file> and/or -D <file>: wire the DLL's report channel.
    // --trace records both allowed and denied accesses directly to `o.tracePath`;
    // -D alone uses a temporary report file with `Flag_ReportUnexpectedFileAccesses`
    // only so we can append a concise human-readable denial summary to `dbgFp`
    // (`--sandbox_debug`) without recording allowed operations.
    std::wstring reportPath = o.tracePath;
    if (!o.tracePath.empty()) {
        flags |= Flag_ReportFileAccesses | Flag_ReportUnexpectedFileAccesses;
        HANDLE ht = CreateFileW(o.tracePath.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (ht == INVALID_HANDLE_VALUE) Die(L"cannot open trace file: " + o.tracePath);
        CloseHandle(ht);
    } else if (!o.debugPath.empty()) {
        std::atexit(CleanupTempDenialReport);
        g_tempDenialReportPath = CreateTempDenialReportFile(o.debugPath, o.workingDir);
        if (!g_tempDenialReportPath.empty()) {
            flags |= Flag_ReportUnexpectedFileAccesses;
            reportPath = g_tempDenialReportPath;
        }
    }

    // Pass an empty x86 DLL slot: we only build an x64 hook DLL, so if an x64
    // child tries to spawn a 32-bit WoW64 grandchild, DetouredProcessInjector
    // detects the empty x86 slot and fails CreateProcess cleanly with
    // ERROR_BAD_EXE_FORMAT instead of injecting a 64-bit DLL into a 32-bit image.
    ManifestBuilder mb(flags, /*extraFlags*/ extraFlags, /*dllX86Ansi*/ "", dllAnsi);
    mb.SetReportPath(reportPath);

    // Whole file system read-only. AllowReadIfNonExistent lets probes of files that do not exist
    // return the real "not found" status instead of a synthesized access-denied error: with plain
    // AllowRead, BuildXL's policy (PolicyResult_common.cpp) only permits reads of files that exist,
    // so a probe of an absent path is denied. Many tools probe optional files at startup - e.g.
    // node.exe opens C:\Program Files\Common Files\SSL\openssl.cnf, which does not exist here, and
    // treats access-denied (but not "not found") as a fatal OpenSSL configuration error. Granting
    // AllowReadIfNonExistent never exposes file contents (it only changes the error for absent
    // paths) and matches how the process behaves outside the sandbox and under linux-sandbox.
    mb.AddRootScope(Policy_MaskAll, Policy_AllowRead | Policy_AllowReadIfNonExistent);
    // Working directory (execroot) policy. In the default (permissive) mode the
    // execroot stays READABLE like the rest of the file system - this mirrors the
    // default linux-sandbox, where the whole FS is read-only and only writes are
    // confined, so undeclared reads inside the execroot (e.g. sibling split-config
    // outputs reached via --preserveSymlinks, or package.json files node walks for
    // module-type resolution) succeed exactly as they do under linux. Writes are
    // still confined because we grant no write bit here (only -w does). In hermetic
    // mode the execroot is denied by default, so only -r/-w declared inputs are
    // visible (Goal 2 / --experimental_use_hermetic_linux_sandbox parity).
    uint32_t workingDirPolicy = o.hermetic
        ? Policy_Deny
        : (Policy_AllowRead | Policy_AllowReadIfNonExistent);
    // --write-overlay: grant write + create-directory on the execroot cone, with
    // OverrideAllowWriteForExistingFiles so the DLL allows creating NEW files/dirs and
    // re-writing files created this run but denies clobbering pre-existing undeclared
    // files (undeclared writes are redirected into the process-private overlay backing
    // store). Read bits are unchanged (still hidden under a hermetic/filter-inputs
    // execroot). Declared -w outputs (AllowAll) and -r inputs are applied as more
    // specific scopes below and are unaffected.
    if (o.writeOverlay) {
        workingDirPolicy |= Policy_AllowWrite | Policy_AllowCreateDirectory |
                            Policy_OverrideAllowWriteForExistingFiles;
    }
    if (!mb.AddScope(o.workingDir, Policy_MaskAll, workingDirPolicy))
        Die(L"bad working dir: " + o.workingDir);
    dbg(o.hermetic ? L"na" : L"ro", o.workingDir);
    // Declared inputs (-r) and the tool are strictly read-only (linux-sandbox parity:
    // input files are symlinked read-only into the throwaway execroot). Policy_MaskAll
    // makes each scope REPLACE the execroot cone's policy for its subtree; new scratch
    // paths a tool creates inside an input directory are handled by the execroot cone
    // itself (they resolve outside the -r subtree) or fail exactly as linux-sandbox
    // would deny a write to a read-only input.
    // Allow reading the tool itself.
    if (!mb.AddScope(toolPath, Policy_MaskAll,
                     Policy_AllowRead | Policy_AllowReadIfNonExistent | Policy_DeclaredInput))
        Die(L"bad tool path: " + toolPath);
    dbg(L"ro", toolPath);

    auto isBlockedPath = [&](const std::wstring& candidate) {
        for (const auto& b : o.blockedFiles) {
            if (IsSameOrUnder(candidate, b)) return true;
        }
        return false;
    };

    for (const auto& p : o.readonlyFiles) {
        if (isBlockedPath(p)) continue;
        if (!mb.AddScope(p, Policy_MaskAll,
                         Policy_AllowRead | Policy_AllowReadIfNonExistent | Policy_DeclaredInput))
            Die(L"bad -r: " + p);
        dbg(L"ro", p);
    }
    for (const auto& p : o.writableFiles) {
        if (isBlockedPath(p)) continue;
        if (!mb.AddScope(p, Policy_MaskAll, Policy_AllowAll | Policy_DeclaredInput)) Die(L"bad -w: " + p);
        dbg(L"rw", p);
    }
    // Output parent directories (linux-sandbox parity, no CLI flag). linux-sandbox
    // PRE-CREATES each declared output's parent directories in its writable sandbox
    // execroot before the action runs; its symlink forest then contains only those
    // dirs plus declared inputs, so undeclared siblings simply do not exist. We run
    // in-place in the real execroot, so we reproduce that by (1) deriving each
    // writable (output) path's parent-directory chain, bounded strictly below the
    // working dir, (2) creating those dirs on disk now, and (3) applying a node-only
    // reveal (read + create-dir + write on the EXACT dir) so a tool can stat/
    // enumerate the dir and its recursive mkdir succeeds, while the dir's subtree
    // stays Deny - undeclared files inside remain hidden and unwritable. The dirs
    // are created by the launcher (not the injected tree), so they are absent from
    // the created-files set and are never discarded on exit.
    std::vector<std::wstring> outputDirs;
    {
        std::set<std::wstring> seen;
        for (const auto& p : o.writableFiles) {
            if (isBlockedPath(p)) continue;
            for (std::wstring dir = ParentDir(p);
                 IsStrictlyUnder(dir, o.workingDir);
                 dir = ParentDir(dir)) {
                if (isBlockedPath(dir)) continue;
                if (seen.insert(dir).second) outputDirs.push_back(dir);
            }
        }
    }
    // Create shallowest-first so each dir's parent already exists.
    std::sort(outputDirs.begin(), outputDirs.end(),
              [](const std::wstring& a, const std::wstring& b) { return a.size() < b.size(); });
    for (const auto& p : outputDirs) {
        CreateDirectoryW(p.c_str(), nullptr);  // ok if it already exists
    }
    for (const auto& p : outputDirs) {
        if (!mb.AddNodeScope(p, Policy_MaskAll,
                             Policy_AllowRead | Policy_AllowReadIfNonExistent |
                                 Policy_AllowWrite | Policy_AllowCreateDirectory |
                                 Policy_DeclaredInput))
            Die(L"bad output dir: " + p);
        dbg(L"od", p);
    }
    // Apply -b blocked paths AFTER -r, -w, and output-dir node grants so an
    // explicit -b revokes both cone and exact-node permissions on the same path,
    // and marks them Policy_ExplicitBlock so symlink/probe rescue cannot override -b.
    for (const auto& p : o.blockedFiles) {
        if (!mb.AddScope(p, Policy_MaskAll, Policy_ExplicitBlock) ||
            !mb.AddNodeScope(p, Policy_MaskAll, Policy_ExplicitBlock)) {
            Die(L"bad -b: " + p);
        }
        dbg(L"na", p);
    }

    // Model W write-overlay: create the per-invocation backing store, grant its
    // `\overlay` subtree as an AllowAll cone (`\stage` is only accessed inside
    // DetouredScope via Real_* calls and stays ungranted to child processes),
    // and embed its root in the manifest payload.
    std::wstring writeOverlayRoot;
    std::wstring writeOverlayCleanupWrapper;
    if (o.writeOverlay) {
        WriteOverlayStore store =
            SetupWriteOverlayRoot(o.overlayDir, o.statsPath, o.workingDir);
        writeOverlayRoot = std::move(store.overlayRoot);
        writeOverlayCleanupWrapper = std::move(store.cleanupWrapper);
        if (writeOverlayRoot.empty() || writeOverlayCleanupWrapper.empty())
            Die(L"cannot create write-overlay backing store");
        if (!mb.AddScope(writeOverlayRoot, Policy_MaskAll, Policy_AllowAll))
            Die(L"bad write-overlay root: " + writeOverlayRoot);
        mb.SetWriteOverlayRoot(writeOverlayRoot);
        // The overlay source root is the redirect cone == the working dir. The DLL
        // strips it from a virtual path to compute the backing path.
        mb.SetOverlaySourceRoot(o.workingDir);
        dbg(L"ov", writeOverlayRoot);
        dbg(L"ovsrc", o.workingDir);
    }

    std::vector<uint8_t> manifest = mb.Build();
    dline(L"manifest bytes: " + std::to_wstring(manifest.size()));

    // DetoursServices.dll does not read the raw manifest directly. It reads a
    // "payload wrapper" (see DetouredProcessInjector::Init) laid out as:
    //   [u32 totalSize][u32 handleCount][u64 handles...][manifest bytes...]
    // The fixed device-map / remote-injector-pipe / report-pipe handle slots
    // were removed (hard fork), so we pass zero handles. handleCount is 0 and
    // the manifest bytes follow immediately after the two u32 header fields.
    const uint32_t kHandleCount = 0;
    const uint32_t kPrefixSize =
        2 * sizeof(uint32_t) + kHandleCount * sizeof(uint64_t);
    const uint32_t kTotalSize =
        kPrefixSize + static_cast<uint32_t>(manifest.size());
    std::vector<uint8_t> payload(kTotalSize, 0);
    {
        uint8_t* p = payload.data();
        *reinterpret_cast<uint32_t*>(p) = kTotalSize;
        p += sizeof(uint32_t);
        *reinterpret_cast<uint32_t*>(p) = kHandleCount;
        p += sizeof(uint32_t);
        memcpy(p, manifest.data(), manifest.size());
    }

    // cmd.exe's builtins resolve DRIVE-RELATIVE source paths (e.g. copy's
    // "external\foo\bar.h") via the child's own current directory, which we set
    // below through lpCurrentDirectory / SetCurrentDirectoryW - no environment
    // manipulation is needed.
    if (!SetCurrentDirectoryW(o.workingDir.c_str())) {
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        Die(L"cannot enter working directory: " + o.workingDir);
    }

    // Standard handles (with optional redirection).
    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hStdErr = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE hStdIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hStdOutFile = nullptr;
    HANDLE hStdErrFile = nullptr;
    if (!o.stdoutPath.empty()) {
        hStdOutFile = OpenOutputFile(o.stdoutPath);
        hStdOut = hStdOutFile;
    }
    if (!o.stderrPath.empty()) {
        hStdErrFile = OpenOutputFile(o.stderrPath);
        hStdErr = hStdErrFile;
    }
    // Make each std handle a valid, inheritable handle for the child (see
    // PrepareStdHandle). Any NUL device we open here is closed after the child
    // starts. The file handles from -l/-L are already inheritable NUL-safe.
    HANDLE nulIn = nullptr, nulOut = nullptr, nulErr = nullptr;
    hStdIn = PrepareStdHandle(hStdIn, /*forRead*/ true, &nulIn);
    hStdOut = PrepareStdHandle(hStdOut, /*forRead*/ false, &nulOut);
    hStdErr = PrepareStdHandle(hStdErr, /*forRead*/ false, &nulErr);

    auto closeChildSetupHandles = [&]() {
        if (nulIn) { CloseHandle(nulIn); nulIn = nullptr; }
        if (nulOut) { CloseHandle(nulOut); nulOut = nullptr; }
        if (nulErr) { CloseHandle(nulErr); nulErr = nullptr; }
        if (hStdOutFile) { CloseHandle(hStdOutFile); hStdOutFile = nullptr; }
        if (hStdErrFile) { CloseHandle(hStdErrFile); hStdErrFile = nullptr; }
    };

    // Job object (mandatory, fail-closed) so the whole process tree is contained,
    // accounted for (-S), and terminated before overlay cleanup.
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (hJob == nullptr) {
        DWORD err = GetLastError();
        closeChildSetupHandles();
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        Die(L"CreateJobObjectW failed (gle=" + std::to_wstring(err) + L")");
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli,
                                 sizeof(jeli))) {
        DWORD err = GetLastError();
        CloseHandle(hJob);
        closeChildSetupHandles();
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        Die(L"SetInformationJobObject failed (gle=" + std::to_wstring(err) + L")");
    }
    HANDLE hJobIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
    if (hJobIocp != nullptr) {
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT jacp{};
        jacp.CompletionKey = hJob;
        jacp.CompletionPort = hJobIocp;
        if (!SetInformationJobObject(hJob, JobObjectAssociateCompletionPortInformation,
                                     &jacp, sizeof(jacp))) {
            CloseHandle(hJobIocp);
            hJobIocp = nullptr;
        }
    }

    // Reconstruct the child command line from the parsed argv. Handles the
    // cmd.exe "/c <command>" shape specially so cmd receives literal quotes (see
    // BuildChildCommandLine); other tools get standard CommandLineToArgvW escaping.
    std::wstring cmdLine = BuildChildCommandLine(o.args);
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    // Restrict handle inheritance strictly to {hStdIn, hStdOut, hStdErr} via
    // PROC_THREAD_ATTRIBUTE_HANDLE_LIST (skipping only if a std handle is an
    // interactive console screen buffer, which older ConHost builds reject in
    // handle lists).
    auto isConsoleHandle = [](HANDLE h) -> bool {
        DWORD mode = 0;
        return h != nullptr && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode) != 0;
    };
    std::vector<HANDLE> inheritedHandles;
    if (!isConsoleHandle(hStdIn) && !isConsoleHandle(hStdOut) && !isConsoleHandle(hStdErr)) {
        for (HANDLE h : {hStdIn, hStdOut, hStdErr}) {
            if (h != nullptr && h != INVALID_HANDLE_VALUE &&
                std::find(inheritedHandles.begin(), inheritedHandles.end(), h) ==
                    inheritedHandles.end()) {
                inheritedHandles.push_back(h);
            }
        }
    }

    STARTUPINFOEXW siex{};
    siex.StartupInfo.cb = sizeof(STARTUPINFOW);
    siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    siex.StartupInfo.hStdInput = hStdIn;
    siex.StartupInfo.hStdOutput = hStdOut;
    siex.StartupInfo.hStdError = hStdErr;

    std::vector<uint8_t> attrBuf;
    bool hasAttrList = false;
    DWORD creationFlags = CREATE_SUSPENDED;
    if (!inheritedHandles.empty()) {
        SIZE_T attrSize = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
        if (attrSize > 0) {
            attrBuf.resize(attrSize);
            siex.lpAttributeList =
                reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
            if (InitializeProcThreadAttributeList(siex.lpAttributeList, 1, 0, &attrSize)) {
                hasAttrList = true;
                if (UpdateProcThreadAttribute(
                        siex.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        inheritedHandles.data(),
                        inheritedHandles.size() * sizeof(HANDLE),
                        nullptr, nullptr)) {
                    siex.StartupInfo.cb = sizeof(STARTUPINFOEXW);
                    creationFlags |= EXTENDED_STARTUPINFO_PRESENT;
                }
            }
        }
    }
    PROCESS_INFORMATION pi{};

    // Create the sandboxed process suspended with DetoursServices.dll injected,
    // using upstream Detours directly. DetourCreateProcessWithDllEx wires the
    // DLL into the child's import table; because the child is suspended the DLL
    // has not run yet, so we can attach the manifest payload and assign the job
    // before anything executes. Child/grandchild propagation is handled inside
    // DetoursServices.dll itself (it re-injects using the DLL path carried in
    // the manifest), so the launcher only injects this first process.
    BOOL created = DetourCreateProcessWithDllExW(
        /*lpApplicationName*/ isPeTool ? toolPath.c_str() : nullptr, cmdBuf.data(),
        /*lpProcessAttributes*/ nullptr, /*lpThreadAttributes*/ nullptr,
        /*bInheritHandles*/ TRUE, creationFlags,
        /*lpEnvironment*/ nullptr,
        o.workingDir.c_str(), &siex.StartupInfo, &pi, dllAnsi.c_str(),
        /*pfCreateProcessW*/ nullptr);
    const DWORD createErr = created ? NO_ERROR : GetLastError();
    if (hasAttrList) {
        DeleteProcThreadAttributeList(siex.lpAttributeList);
    }
    closeChildSetupHandles();

    if (!created) {
        dline(L"CreateProcess failed (gle=" + std::to_wstring(createErr) + L")");
        fwprintf(stderr,
                 L"BazelSandbox: DetourCreateProcessWithDllEx failed (gle=%lu)\n",
                 createErr);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        return 2;
    }

    HANDLE hProcess = pi.hProcess, hThread = pi.hThread;
    dline(L"child started, pid " + std::to_wstring(pi.dwProcessId));

    // Attach the file-access manifest so DetoursServices.dll finds it (via
    // DetourFindPayload under kManifestGuid) when its DllMain runs.
    if (!DetourCopyPayloadToProcess(hProcess, kManifestGuid, payload.data(),
                                    static_cast<DWORD>(payload.size()))) {
        const DWORD err = GetLastError();
        dline(L"payload copy failed (gle=" + std::to_wstring(err) + L")");
        fwprintf(stderr,
                 L"BazelSandbox: DetourCopyPayloadToProcess failed (gle=%lu)\n",
                 err);
        TerminateProcess(hProcess, 1);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        return 2;
    }

    // Put the child in the job before it runs so the whole tree is contained.
    // Fail closed if job assignment fails so no child runs outside job containment.
    if (!AssignProcessToJobObject(hJob, hProcess)) {
        const DWORD err = GetLastError();
        dline(L"AssignProcessToJobObject failed (gle=" + std::to_wstring(err) + L")");
        fwprintf(stderr,
                 L"BazelSandbox: AssignProcessToJobObject failed (gle=%lu)\n",
                 err);
        TerminateProcess(hProcess, 1);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        return 2;
    }

    if (ResumeThread(hThread) == static_cast<DWORD>(-1)) {
        const DWORD err = GetLastError();
        dline(L"ResumeThread failed (gle=" + std::to_wstring(err) + L")");
        TerminateJobObject(hJob, 1);
        CloseHandle(hThread);
        CloseHandle(hProcess);
        if (hJobIocp) CloseHandle(hJobIocp);
        CloseHandle(hJob);
        if (o.writeOverlay && o.debugPath.empty())
            CleanupWriteOverlay(writeOverlayCleanupWrapper);
        return 2;
    }

    DWORD exitCode = 0;
    const DWORD waitMs = ClampSecondsToTimeoutMs(o.timeoutSecs);
    DWORD wr = WaitForSingleObject(hProcess, waitMs);
    if (wr == WAIT_TIMEOUT) {
        dline(L"timeout after " + std::to_wstring(o.timeoutSecs) + L" s");
        fwprintf(stderr, L"BazelSandbox: timeout after %u s, terminating\n",
                 o.timeoutSecs);
        if (o.killDelaySecs != kInfiniteTime) {
            // Give the tree a grace period, then force-kill via the job.
            WaitForSingleObject(hProcess, ClampSecondsToTimeoutMs(o.killDelaySecs));
        }
        TerminateJobObject(hJob, 1);
        WaitForSingleObject(hProcess, 5000);
        exitCode = 1;
    } else if (wr == WAIT_OBJECT_0) {
        GetExitCodeProcess(hProcess, &exitCode);
        // Mirror linux-sandbox PID-namespace semantics: once the root child exits,
        // terminate any lingering background grandchildren in the job BEFORE
        // collecting job accounting or deleting the write-overlay directory so no
        // surviving grandchild holds open handles in writeOverlayRoot.
        TerminateJobObject(hJob, 1);
    } else {
        const DWORD err = GetLastError();
        dline(L"WaitForSingleObject failed (gle=" + std::to_wstring(err) + L")");
        fwprintf(stderr, L"BazelSandbox: WaitForSingleObject failed (gle=%lu)\n", err);
        TerminateJobObject(hJob, 1);
        exitCode = 2;
    }

    // Drain any remaining processes in the job before reading stats / deleting
    // the overlay directory (falls back to brief polling if IOCP setup failed).
    {
        const ULONGLONG deadline = GetTickCount64() + 5000ULL;
        while (true) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION basicAcct{};
            if (QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation,
                                          &basicAcct, sizeof(basicAcct), nullptr) &&
                basicAcct.ActiveProcesses == 0) {
                break;
            }
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            if (hJobIocp != nullptr) {
                DWORD bytes = 0;
                ULONG_PTR key = 0;
                LPOVERLAPPED ov = nullptr;
                if (GetQueuedCompletionStatus(hJobIocp, &bytes, &key, &ov,
                                              static_cast<DWORD>(deadline - now)) &&
                    bytes == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO) {
                    break;
                }
            } else {
                Sleep(10);
            }
        }
        if (hJobIocp != nullptr) {
            CloseHandle(hJobIocp);
            hJobIocp = nullptr;
        }
    }
    if (dbgFp != nullptr && !reportPath.empty()) {
        AppendDenialSummary(dbgFp, reportPath);
    }
    CleanupTempDenialReport();
    dline(L"child exit code: " + std::to_wstring(exitCode));

    // Collect resource-usage statistics from the job before we close it.
    WriteStats(o.statsPath, hJob);

    // Model W: discard the overlay backing store on tree exit (linux-sandbox
    // parity). Kept under -D for inspection; its path was printed via dbg("ov").
    if (o.writeOverlay && o.debugPath.empty()) {
        CleanupWriteOverlay(writeOverlayCleanupWrapper);
    }

    if (hStdOutFile) CloseHandle(hStdOutFile);
    if (hStdErrFile) CloseHandle(hStdErrFile);
    if (nulIn) CloseHandle(nulIn);
    if (nulOut) CloseHandle(nulOut);
    if (nulErr) CloseHandle(nulErr);
    if (hThread) CloseHandle(hThread);
    if (hProcess) CloseHandle(hProcess);
    if (hJob) CloseHandle(hJob);

    if (dbgFp) fclose(dbgFp);
    return static_cast<int>(exitCode);
}
