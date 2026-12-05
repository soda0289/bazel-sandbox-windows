// tool_resolver.cpp - Child executable path resolution & PE machine inspection.
//
// Licensed under the MIT License (see LICENSE).

#include "tool_resolver.h"

#include "cli_options.h"
#include "launcher_paths.h"
#include "overlay_paths.h"

#include <algorithm>
#include <cwctype>
#include <set>

namespace bazelsandbox {
namespace {

bool SearchToolInPath(
    const wchar_t* searchDir,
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

std::wstring ReplaceCaseInsensitive(
    std::wstring input,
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

bool SearchSystemRootOsPath(
    const wchar_t* fileName,
    const wchar_t* defaultExt,
    std::wstring& resolvedOut) {
    wchar_t winDirBuf[MAX_PATH]{};
    DWORD winLen = GetSystemWindowsDirectoryW(winDirBuf, MAX_PATH);
    if (winLen == 0 || winLen >= MAX_PATH) return false;
    std::wstring winDir;
    if (!TryToAbsolute(std::wstring(winDirBuf, winLen), winDir)) return false;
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

    for (const std::wstring& absEntry : ParseSystemRootScopedPathEntries(std::move(rawPath), winDir)) {
        if (SearchToolInPath(absEntry.c_str(), fileName, defaultExt, resolvedOut)) {
            return true;
        }
    }
    return false;
}

}  // namespace

bool HasExtensionInBasename(std::wstring_view tool) {
    size_t sep = tool.find_last_of(L"\\/:");
    size_t dot = tool.find_last_of(L'.');
    if (dot == std::wstring_view::npos) return false;
    return sep == std::wstring_view::npos || dot > sep;
}

std::vector<std::wstring> ParseSystemRootScopedPathEntries(
    std::wstring rawRegistryPath,
    const std::wstring& winDir) {
    std::wstring normWinDir = winDir;
    while (normWinDir.size() > 3 && normWinDir.back() == L'\\') normWinDir.pop_back();

    // Substitute %SystemRoot% / %windir% first so expansion succeeds even if the
    // action's environment omitted SystemRoot.
    rawRegistryPath = ReplaceCaseInsensitive(std::move(rawRegistryPath), L"%SystemRoot%", normWinDir);
    rawRegistryPath = ReplaceCaseInsensitive(std::move(rawRegistryPath), L"%windir%", normWinDir);
    DWORD expandedLen = ExpandEnvironmentStringsW(rawRegistryPath.c_str(), nullptr, 0);
    if (expandedLen > 0) {
        std::wstring expanded(expandedLen, L'\0');
        DWORD written = ExpandEnvironmentStringsW(rawRegistryPath.c_str(), &expanded[0], expandedLen);
        if (written > 0 && written <= expandedLen) {
            expanded.resize(written - 1);
            rawRegistryPath = std::move(expanded);
        }
    }

    std::vector<std::wstring> entries;
    std::set<std::wstring> seenLower;
    size_t start = 0;
    while (start <= rawRegistryPath.size()) {
        size_t semi = rawRegistryPath.find(L';', start);
        std::wstring entry = (semi == std::wstring::npos)
                                 ? rawRegistryPath.substr(start)
                                 : rawRegistryPath.substr(start, semi - start);
        start = (semi == std::wstring::npos) ? (rawRegistryPath.size() + 1) : (semi + 1);

        if (entry.size() >= 2 && entry.front() == L'"' && entry.back() == L'"') {
            entry = entry.substr(1, entry.size() - 2);
        }
        if (entry.empty() || entry.find(L'%') != std::wstring::npos) continue;

        std::wstring absEntry;
        if (!TryToAbsolute(entry, absEntry)) continue;
        while (absEntry.size() > 3 && absEntry.back() == L'\\') absEntry.pop_back();
        if (!IsSameOrUnder(absEntry, normWinDir)) continue;

        std::wstring lowerKey = absEntry;
        std::transform(lowerKey.begin(), lowerKey.end(), lowerKey.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        if (!seenLower.insert(std::move(lowerKey)).second) continue;

        entries.push_back(std::move(absEntry));
    }
    return entries;
}

std::wstring ResolveToolPath(
    const std::wstring& normalizedArg0,
    const std::wstring& workingDir,
    const LauncherOptions* envOpts) {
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
                                     ? ToAbsoluteOrDie(normalizedArg0)
                                     : ToAbsoluteOrDie(workingDir + L"\\" + normalizedArg0);
        if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return candidate;
        }
        if (!hasExt) {
            std::wstring withExe = candidate + L".exe";
            if (GetFileAttributesW(withExe.c_str()) != INVALID_FILE_ATTRIBUTES) {
                return ToAbsoluteOrDie(withExe);
            }
        }
        return candidate;
    }

    std::wstring resolved;
    const wchar_t* defaultExt = hasExt ? nullptr : L".exe";
    if (SearchToolInPath(workingDir.c_str(), normalizedArg0.c_str(), defaultExt, resolved)) {
        return ToAbsoluteOrDie(resolved);
    }

    if (envOpts != nullptr && (envOpts->clearEnv || !envOpts->envOverrides.empty())) {
        wchar_t sysDirBuf[MAX_PATH]{};
        DWORD sysLen = GetSystemDirectoryW(sysDirBuf, MAX_PATH);
        if (sysLen > 0 && sysLen < MAX_PATH &&
            SearchToolInPath(sysDirBuf, normalizedArg0.c_str(), defaultExt, resolved)) {
            return ToAbsoluteOrDie(resolved);
        }
        wchar_t winDirBuf[MAX_PATH]{};
        DWORD winLen = GetSystemWindowsDirectoryW(winDirBuf, MAX_PATH);
        if (winLen > 0 && winLen < MAX_PATH &&
            SearchToolInPath(winDirBuf, normalizedArg0.c_str(), defaultExt, resolved)) {
            return ToAbsoluteOrDie(resolved);
        }
        std::wstring effectivePath;
        if (TryGetEffectiveEnvVar(*envOpts, L"PATH", effectivePath) && !effectivePath.empty()) {
            if (SearchToolInPath(effectivePath.c_str(), normalizedArg0.c_str(), defaultExt, resolved)) {
                return ToAbsoluteOrDie(resolved);
            }
        } else if (SearchSystemRootOsPath(normalizedArg0.c_str(), defaultExt, resolved)) {
            return ToAbsoluteOrDie(resolved);
        }
        return ToAbsoluteOrDie(workingDir + L"\\" + normalizedArg0);
    }

    if (SearchToolInPath(nullptr, normalizedArg0.c_str(), defaultExt, resolved)) {
        return ToAbsoluteOrDie(resolved);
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
        return ToAbsoluteOrDie(resolved);
    }
    return ToAbsoluteOrDie(workingDir + L"\\" + normalizedArg0);
}

ResolvedToolPaths ResolveToolPaths(
    const std::wstring& normalizedArg0,
    const std::wstring& workingDir,
    const std::vector<std::wstring>& mappedConfigs,
    const std::wstring& overlayDir,
    const LauncherOptions* envOpts) {
    std::wstring resolved = ResolveToolPath(normalizedArg0, workingDir, envOpts);
    if (mappedConfigs.empty() && overlayDir.empty()) {
        return ResolvedToolPaths{resolved, resolved};
    }

    const bool hasExt = HasExtensionInBasename(normalizedArg0);
    std::wstring subPath;
    if (!TryParseBazelOutCfgSubpath(resolved, workingDir, subPath) || subPath.empty()) {
        return ResolvedToolPaths{resolved, resolved};
    }

    auto tryCandidate = [&](const std::wstring& baseCand, const std::wstring& baseVirt,
                            ResolvedToolPaths& out) -> bool {
        if (GetFileAttributesW(ToExtendedPath(baseCand).c_str()) != INVALID_FILE_ATTRIBUTES) {
            out = ResolvedToolPaths{baseVirt, baseCand};
            return true;
        }
        if (!hasExt) {
            std::wstring candExe = baseCand + L".exe";
            if (GetFileAttributesW(ToExtendedPath(candExe).c_str()) != INVALID_FILE_ATTRIBUTES) {
                out = ResolvedToolPaths{baseVirt + L".exe", candExe};
                return true;
            }
        }
        return false;
    };

    ResolvedToolPaths match;
    if (!overlayDir.empty()) {
        std::wstring absOverlay;
        if (TryToAbsolute(overlayDir, absOverlay)) {
            std::wstring ovCand = absOverlay + L"\\bazel-out\\cfg\\" + subPath;
            if (tryCandidate(ovCand, resolved, match)) {
                return match;
            }
        }
    }
    for (const std::wstring& cfg : mappedConfigs) {
        std::wstring cfgCand = BuildMappedConfigPath(workingDir, cfg, subPath);
        if (!cfgCand.empty() && tryCandidate(cfgCand, resolved, match)) {
            return match;
        }
    }
    return ResolvedToolPaths{resolved, resolved};
}

bool PeMachine(const std::wstring& path, USHORT* out) {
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

}  // namespace bazelsandbox
