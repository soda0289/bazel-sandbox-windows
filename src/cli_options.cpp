// cli_options.cpp - CLI flag parsing, @response-file expansion, and argv quoting.
//
// Licensed under the MIT License (see LICENSE).

#include "cli_options.h"

#include "launcher_paths.h"
#include "overlay_paths.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cwctype>
#include <fstream>
#include <utility>

namespace bazelsandbox {
namespace {

[[noreturn]] void PrintUsageAndExit(int exitCode) {
    fwprintf(stderr,
        L"\nUsage: BazelSandbox [option...] -- command [arg...]\n"
        L"\nOptions:\n"
        L"  -W <dir>   working directory (default: current directory)\n"
        L"  -T <secs>  timeout after which the child is terminated\n"
        L"  -t <secs>  grace period (after CTRL_BREAK_EVENT) before force kill\n"
        L"  -e, --clear-env  start child with an empty environment block\n"
        L"  -E <K=V>   set/override an environment variable in the child (repeatable)\n"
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
        L"  --map-config <cfg>  map virtual bazel-out\\cfg\\... reads onto real\n"
        L"                      bazel-out\\<cfg>\\... (repeatable; order sets precedence)\n"
        L"  --stage-outputs     route declared -w outputs inside -W into --overlay-dir\n"
        L"                      instead of mutating the shared working directory\n"
        L"  --keep-overlay      preserve --overlay-dir on exit so the caller can move\n"
        L"                      staged outputs (uses --overlay-dir directly when given)\n"
        L"  -D <file>  write launcher diagnostics to a file\n"
        L"  --trace <file>  write a per-access report (from the sandbox DLL) to a file\n"
        L"  -S <file>  write child resource-usage statistics (protobuf) to a file\n"
        L"  @FILE      read UTF-8 newline-separated arguments from FILE (one raw unquoted\n"
        L"             arg per line; cannot carry an argument containing a newline -- keep\n"
        L"             the '--' command tail inline for multi-line 'bash -c' scripts)\n"
        L"  --         command to run in the sandbox, followed by arguments\n");
    std::exit(exitCode);
}

bool TryUtf8ToWide(const std::string& s, std::wstring& out) {
    if (s.empty()) {
        out.clear();
        return true;
    }
    int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) {
        return false;
    }
    out.assign(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return true;
}

}  // namespace

bool TryParseUint32(std::wstring_view s, uint32_t& out) {
    if (s.empty() || iswspace(s[0]) || s[0] == L'-' || s[0] == L'+') {
        return false;
    }
    std::wstring copy(s);
    errno = 0;
    wchar_t* end = nullptr;
    unsigned long long val = wcstoull(copy.c_str(), &end, 10);
    if (errno == ERANGE || end == copy.c_str() || *end != L'\0' || val > UINT32_MAX) {
        return false;
    }
    out = static_cast<uint32_t>(val);
    return true;
}

bool TryExpandArguments(
    const std::vector<std::wstring>& args,
    std::vector<std::wstring>& out,
    std::wstring& errorOut) {
    out.clear();
    errorOut.clear();
    for (size_t i = 0; i < args.size(); i++) {
        const std::wstring& a = args[i];
        if (a.size() > 1 && a[0] == L'@') {
            std::wstring rspPath = a.substr(1);
            std::ifstream f(rspPath.c_str(), std::ios::binary);
            if (!f) {
                errorOut = L"cannot open response file: " + rspPath;
                return false;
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
                std::wstring wideLine;
                if (!TryUtf8ToWide(line, wideLine)) {
                    errorOut = L"invalid UTF-8 sequence in response file";
                    return false;
                }
                out.push_back(std::move(wideLine));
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
    return true;
}

ParseResult TryParseOptions(const std::vector<std::wstring>& rawArgs) {
    ParseResult res;
    std::vector<std::wstring> args;
    if (!TryExpandArguments(rawArgs, args, res.error)) {
        res.status = ParseStatus::Error;
        return res;
    }

    auto fail = [&](std::wstring msg) -> ParseResult {
        res.status = ParseStatus::Error;
        res.error = std::move(msg);
        return res;
    };

    LauncherOptions& o = res.options;
    size_t i = 0;
    for (; i < args.size() && args[i] != L"--"; i++) {
        const std::wstring& arg = args[i];
        if (arg.size() > 1 && (arg[0] == L'/' || arg[0] == L'-')) {
            std::wstring name = arg.substr(1);
            auto nextVal = [&](std::wstring& valOut) -> bool {
                if (i + 1 >= args.size()) {
                    res.error = L"missing value for " + arg;
                    res.status = ParseStatus::Error;
                    return false;
                }
                valOut = args[++i];
                return true;
            };
            auto nextAbs = [&](std::wstring& absOut) -> bool {
                std::wstring raw;
                if (!nextVal(raw)) return false;
                if (!TryToAbsolute(raw, absOut)) {
                    res.error = L"cannot resolve path: " + raw;
                    res.status = ParseStatus::Error;
                    return false;
                }
                return true;
            };
            auto nextUint = [&](uint32_t& uOut) -> bool {
                std::wstring raw;
                if (!nextVal(raw)) return false;
                if (!TryParseUint32(raw, uOut)) {
                    res.error = L"invalid unsigned integer value: " + raw;
                    res.status = ParseStatus::Error;
                    return false;
                }
                return true;
            };

            if (name == L"h") {
                res.status = ParseStatus::HelpRequested;
                return res;
            } else if (name == L"W") {
                if (!nextAbs(o.workingDir)) return res;
            } else if (name == L"T") {
                if (!nextUint(o.timeoutSecs)) return res;
            } else if (name == L"t") {
                if (!nextUint(o.killDelaySecs)) return res;
            } else if (name == L"e" || name == L"-clear-env") {
                o.clearEnv = true;
            } else if (name == L"E") {
                std::wstring kv;
                if (!nextVal(kv)) return res;
                const size_t eq = kv.find(L'=');
                if (eq == std::wstring::npos || eq == 0) {
                    return fail(L"invalid -E entry (expected KEY=VALUE): " + kv);
                }
                o.envOverrides.push_back(std::move(kv));
            } else if (name == L"l") {
                if (!nextAbs(o.stdoutPath)) return res;
            } else if (name == L"L") {
                if (!nextAbs(o.stderrPath)) return res;
            } else if (name == L"w") {
                std::wstring p;
                if (!nextAbs(p)) return res;
                o.writableFiles.push_back(std::move(p));
            } else if (name == L"r") {
                std::wstring p;
                if (!nextAbs(p)) return res;
                o.readonlyFiles.push_back(std::move(p));
            } else if (name == L"b") {
                std::wstring p;
                if (!nextAbs(p)) return res;
                o.blockedFiles.push_back(std::move(p));
            } else if (name == L"N") {
                if (o.networkPolicy == 2) return fail(L"-N and -n are mutually exclusive");
                o.networkPolicy = 1;
            } else if (name == L"n") {
                if (o.networkPolicy == 1) return fail(L"-N and -n are mutually exclusive");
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
                if (!nextAbs(o.overlayDir)) return res;
            } else if (name == L"-map-config") {
                std::wstring cfg;
                if (!nextVal(cfg)) return res;
                if (!IsValidMappedConfigName(cfg)) {
                    return fail(L"invalid --map-config name: " + cfg);
                }
                bool dup = false;
                for (const std::wstring& existing : o.mappedConfigs) {
                    if (PathEqualsOrdinalIgnoreCase(existing, cfg)) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    o.mappedConfigs.push_back(std::move(cfg));
                }
            } else if (name == L"-stage-outputs") {
                o.stageOutputs = true;
            } else if (name == L"-keep-overlay") {
                o.keepOverlay = true;
            } else if (name == L"D") {
                if (!nextAbs(o.debugPath)) return res;
            } else if (name == L"-trace") {
                if (!nextAbs(o.tracePath)) return res;
            } else if (name == L"S") {
                if (!nextAbs(o.statsPath)) return res;
            } else {
                return fail(L"unknown option: " + arg);
            }
        } else {
            return fail(L"unknown argument: " + arg);
        }
    }

    if (i >= args.size() || args[i] != L"--") {
        return fail(L"command to sandbox not specified (missing --)");
    }
    for (size_t j = i + 1; j < args.size(); j++) {
        o.args.push_back(args[j]);
    }
    if (o.args.empty()) {
        return fail(L"no command specified after --");
    }
    if (!o.writeOverlay) {
        if (o.stageOutputs) {
            return fail(L"--stage-outputs requires --write-overlay");
        }
        if (!o.mappedConfigs.empty()) {
            return fail(L"--map-config requires --write-overlay");
        }
        if (o.keepOverlay) {
            return fail(L"--keep-overlay requires --write-overlay");
        }
    }
    if (o.workingDir.empty()) {
        DWORD needed = GetCurrentDirectoryW(0, nullptr);
        if (needed == 0) return fail(L"cannot query current directory");
        std::vector<wchar_t> cwd(needed);
        DWORD n = GetCurrentDirectoryW(needed, cwd.data());
        if (n == 0 || n >= needed) return fail(L"cannot query current directory");
        if (!TryToAbsolute(std::wstring(cwd.data(), n), o.workingDir)) {
            return fail(L"cannot query current directory");
        }
    }
    if (o.tracePath.empty()) {
        DWORD needed = GetEnvironmentVariableW(L"BAZEL_SANDBOX_TRACE", nullptr, 0);
        if (needed > 1) {
            std::vector<wchar_t> envTrace(needed);
            DWORD n = GetEnvironmentVariableW(L"BAZEL_SANDBOX_TRACE", envTrace.data(), needed);
            if (n > 0 && n < needed) {
                std::wstring absTrace;
                if (!TryToAbsolute(std::wstring(envTrace.data(), n), absTrace)) {
                    return fail(L"cannot resolve path: " + std::wstring(envTrace.data(), n));
                }
                o.tracePath = absTrace + L"." + std::to_wstring(GetCurrentProcessId());
            }
        }
    }
    return res;
}

LauncherOptions ParseOptionsOrExit(const std::vector<std::wstring>& rawArgs) {
    ParseResult res = TryParseOptions(rawArgs);
    if (res.status == ParseStatus::HelpRequested) {
        PrintUsageAndExit(0);
    }
    if (res.status == ParseStatus::Error) {
        LauncherDie(res.error);
    }
    return std::move(res.options);
}

void EscapeArg(std::wstring_view s, std::wstring& out) {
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
        out.append(s);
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

bool IsCmdExe(std::wstring_view toolPath) {
    size_t slash = toolPath.find_last_of(L"\\/");
    std::wstring_view base =
        (slash == std::wstring_view::npos) ? toolPath : toolPath.substr(slash + 1);
    if (base.size() != 7) return false;
    static const wchar_t kCmd[] = L"cmd.exe";
    for (size_t k = 0; k < 7; k++) {
        if (towlower(base[k]) != kCmd[k]) return false;
    }
    return true;
}

// Reconstruct child command line matching Bazel's WindowsSubprocessFactory.escapeArgvRest:
// standard CommandLineToArgvW escaping for normal executables, verbatim tail for cmd.exe.
std::wstring BuildChildCommandLine(const std::vector<std::wstring>& args) {
    bool isCmd = !args.empty() && IsCmdExe(args[0]);
    std::wstring out;
    for (size_t k = 0; k < args.size(); k++) {
        if (k != 0) out += L' ';
        if (k == 0 || !isCmd) {
            EscapeArg(args[k], out);
        } else {
            out += args[k];
        }
    }
    return out;
}

DWORD ClampSecondsToTimeoutMs(uint32_t secs) {
    if (secs == kInfiniteTime) return INFINITE;
    uint64_t ms = static_cast<uint64_t>(secs) * 1000ULL;
    return (ms >= static_cast<uint64_t>(INFINITE)) ? (INFINITE - 1) : static_cast<DWORD>(ms);
}

namespace {

int CompareEnvNamesIgnoreCase(std::wstring_view a, std::wstring_view b) {
    int cmp = CompareStringOrdinal(
        a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()),
        /*bIgnoreCase=*/TRUE);
    if (cmp == CSTR_LESS_THAN) return -1;
    if (cmp == CSTR_GREATER_THAN) return 1;
    return 0;
}

}  // namespace

bool TryGetEffectiveEnvVar(
    const LauncherOptions& opts,
    std::wstring_view name,
    std::wstring& valueOut) {
    valueOut.clear();
    if (name.empty()) return false;

    for (auto it = opts.envOverrides.rbegin(); it != opts.envOverrides.rend(); ++it) {
        const size_t eq = it->find(L'=');
        if (eq == std::wstring::npos || eq == 0) continue;
        std::wstring_view key(it->data(), eq);
        if (CompareEnvNamesIgnoreCase(key, name) == 0) {
            valueOut.assign(it->data() + eq + 1, it->size() - eq - 1);
            return true;
        }
    }

    if (opts.clearEnv) {
        return false;
    }

    std::wstring keyZ(name);
    SetLastError(ERROR_SUCCESS);
    DWORD needed = GetEnvironmentVariableW(keyZ.c_str(), nullptr, 0);
    if (needed == 0) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
            return false;
        }
        return true;  // Defined with empty value.
    }
    std::wstring buf(needed, L'\0');
    DWORD written = GetEnvironmentVariableW(keyZ.c_str(), &buf[0], needed);
    if (written == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
        return false;
    }
    if (written < buf.size()) {
        buf.resize(written);
    }
    valueOut = std::move(buf);
    return true;
}

std::vector<wchar_t> BuildChildEnvironmentBlock(
    bool clearEnv,
    const std::vector<std::wstring>& envOverrides,
    const wchar_t* parentEnvStrings) {
    std::vector<std::wstring> hiddenEntries;
    std::vector<std::pair<std::wstring, std::wstring>> namedEntries;

    auto upsertNamed = [&](std::wstring key, std::wstring val) {
        for (auto& existing : namedEntries) {
            if (CompareEnvNamesIgnoreCase(existing.first, key) == 0) {
                existing.first = std::move(key);
                existing.second = std::move(val);
                return;
            }
        }
        namedEntries.emplace_back(std::move(key), std::move(val));
    };

    if (!clearEnv && parentEnvStrings != nullptr) {
        const wchar_t* p = parentEnvStrings;
        while (*p != L'\0') {
            const size_t len = wcslen(p);
            std::wstring entry(p, len);
            p += len + 1;
            if (entry[0] == L'=') {
                // Hidden per-drive cwd / ExitCode pseudo-variables (=C:=C:\foo).
                hiddenEntries.push_back(std::move(entry));
                continue;
            }
            const size_t eq = entry.find(L'=');
            if (eq == std::wstring::npos || eq == 0) continue;
            upsertNamed(entry.substr(0, eq), entry.substr(eq + 1));
        }
    }

    for (const std::wstring& kv : envOverrides) {
        const size_t eq = kv.find(L'=');
        if (eq == std::wstring::npos || eq == 0) continue;
        upsertNamed(kv.substr(0, eq), kv.substr(eq + 1));
    }

    std::sort(hiddenEntries.begin(), hiddenEntries.end(),
              [](const std::wstring& a, const std::wstring& b) {
                  return CompareEnvNamesIgnoreCase(a, b) < 0;
              });
    std::sort(namedEntries.begin(), namedEntries.end(),
              [](const auto& a, const auto& b) {
                  return CompareEnvNamesIgnoreCase(a.first, b.first) < 0;
              });

    std::vector<wchar_t> block;
    for (const std::wstring& h : hiddenEntries) {
        block.insert(block.end(), h.begin(), h.end());
        block.push_back(L'\0');
    }
    for (const auto& [k, v] : namedEntries) {
        block.insert(block.end(), k.begin(), k.end());
        block.push_back(L'=');
        block.insert(block.end(), v.begin(), v.end());
        block.push_back(L'\0');
    }
    if (block.empty()) {
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

}  // namespace bazelsandbox
