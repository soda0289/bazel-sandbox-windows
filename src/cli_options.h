// cli_options.h - CLI flag parsing, @response-file expansion, and argv quoting.
//
// Pure launcher module (no Detours dependency) exercised by //tests:launcher_unit.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <windows.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace bazelsandbox {

constexpr uint32_t kInfiniteTime = 0;

struct LauncherOptions {
    std::wstring workingDir;
    uint32_t timeoutSecs = kInfiniteTime;
    uint32_t killDelaySecs = kInfiniteTime;
    std::wstring stdoutPath;
    std::wstring stderrPath;
    std::vector<std::wstring> readonlyFiles;
    std::vector<std::wstring> writableFiles;
    std::vector<std::wstring> blockedFiles;
    std::wstring debugPath;
    std::wstring tracePath;
    std::wstring statsPath;
    // 0 = allow (default), 1 = loopback only (-N), 2 = no network (-n).
    int networkPolicy = 0;
    bool hermetic = true;
    bool filterInputs = true;
    bool writeOverlay = true;
    bool stageOutputs = false;
    bool keepOverlay = false;
    bool clearEnv = false;
    std::vector<std::wstring> envOverrides;
    std::vector<std::wstring> mappedConfigs;
    std::wstring overlayDir;
    std::vector<std::wstring> args;
};

enum class ParseStatus {
    Ok,
    HelpRequested,
    Error,
};

struct ParseResult {
    ParseStatus status = ParseStatus::Ok;
    LauncherOptions options;
    std::wstring error;
};

bool TryParseUint32(std::wstring_view s, uint32_t& out);

bool TryExpandArguments(
    const std::vector<std::wstring>& args,
    std::vector<std::wstring>& out,
    std::wstring& errorOut);

ParseResult TryParseOptions(const std::vector<std::wstring>& rawArgs);

LauncherOptions ParseOptionsOrExit(const std::vector<std::wstring>& rawArgs);

void EscapeArg(std::wstring_view s, std::wstring& out);
bool IsCmdExe(std::wstring_view toolPath);
std::wstring BuildChildCommandLine(const std::vector<std::wstring>& args);
DWORD ClampSecondsToTimeoutMs(uint32_t secs);

bool TryGetEffectiveEnvVar(
    const LauncherOptions& opts,
    std::wstring_view name,
    std::wstring& valueOut);

std::vector<wchar_t> BuildChildEnvironmentBlock(
    bool clearEnv,
    const std::vector<std::wstring>& envOverrides,
    const wchar_t* parentEnvStrings);

}  // namespace bazelsandbox
