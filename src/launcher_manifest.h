// launcher_manifest.h - Sandbox file-access manifest assembly & payload framing.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include "cli_options.h"
#include "overlay_store.h"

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

// Assembles the serialized FileAccessManifest from `opts` and `toolPath`.
// When `createOutputDirsOnDisk` is true, pre-creates output parent directories
// on disk before allocating `inOutOverlayStore` (if `opts.writeOverlay` is enabled
// and `inOutOverlayStore.overlayRoot` is not pre-populated).
bool BuildSandboxManifest(
    const LauncherOptions& opts,
    const std::wstring& toolPath,
    const std::string& dllAnsi,
    const std::wstring& reportPath,
    uint32_t reportFlags,
    WriteOverlayStore& inOutOverlayStore,
    bool createOutputDirsOnDisk,
    ScopeDebugLogFn debugFn,
    void* debugContext,
    std::vector<uint8_t>& manifestOut,
    std::wstring& errorOut,
    const std::wstring& physicalToolPath = std::wstring());

}  // namespace bazelsandbox
