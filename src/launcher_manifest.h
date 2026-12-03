// launcher_manifest.h - Sandbox file-access manifest assembly & payload framing.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include "cli_options.h"

#include <cstdint>
#include <string>
#include <vector>

namespace bazelsandbox {

using ScopeDebugLogFn = void (*)(void* context, const wchar_t* kind, const std::wstring& path);

// Computes deduplicated output parent directories strictly under `workingDir`
// for non-blocked `writableFiles`, sorted shallowest-first.
std::vector<std::wstring> ComputeOutputParentDirs(
    const std::vector<std::wstring>& writableFiles,
    const std::vector<std::wstring>& blockedFiles,
    const std::wstring& workingDir);

// Wraps serialized FileAccessManifest bytes in the Detours payload header
// (`[u32 totalSize][u32 handleCount=0][manifest bytes...]`).
std::vector<uint8_t> WrapManifestPayload(const std::vector<uint8_t>& manifestBytes);

// Assembles the serialized FileAccessManifest from `opts`, `toolPath`, and
// optional `writeOverlayRoot`. When `createOutputDirsOnDisk` is true, pre-creates
// output parent directories on disk (linux-sandbox parity).
bool BuildSandboxManifest(
    const LauncherOptions& opts,
    const std::wstring& toolPath,
    const std::string& dllAnsi,
    const std::wstring& reportPath,
    uint32_t reportFlags,
    const std::wstring& writeOverlayRoot,
    bool createOutputDirsOnDisk,
    ScopeDebugLogFn debugFn,
    void* debugContext,
    std::vector<uint8_t>& manifestOut,
    std::wstring& errorOut);

}  // namespace bazelsandbox
