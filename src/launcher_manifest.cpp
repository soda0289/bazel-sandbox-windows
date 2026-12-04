// launcher_manifest.cpp - Sandbox file-access manifest assembly & payload framing.
//
// Licensed under the MIT License (see LICENSE).

#include "launcher_manifest.h"

#include "launcher_paths.h"
#include "manifest_builder.h"
#include "overlay_paths.h"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <set>

namespace bazelsandbox {

std::vector<std::wstring> ComputeOutputParentDirs(
    const std::vector<std::wstring>& writableFiles,
    const std::vector<std::wstring>& blockedFiles,
    const std::wstring& workingDir) {
    auto isBlockedPath = [&](const std::wstring& candidate) {
        for (const auto& b : blockedFiles) {
            if (IsSameOrUnder(candidate, b)) return true;
        }
        return false;
    };

    std::vector<std::wstring> outputDirs;
    std::set<std::wstring> seen;
    for (const auto& p : writableFiles) {
        if (isBlockedPath(p)) continue;
        for (std::wstring dir = ParentDir(p);
             IsStrictlyUnder(dir, workingDir);
             dir = ParentDir(dir)) {
            if (isBlockedPath(dir)) continue;
            if (seen.insert(dir).second) {
                outputDirs.push_back(dir);
            }
        }
    }
    std::sort(outputDirs.begin(), outputDirs.end(),
              [](const std::wstring& a, const std::wstring& b) { return a.size() < b.size(); });
    return outputDirs;
}

std::vector<uint8_t> WrapManifestPayload(const std::vector<uint8_t>& manifestBytes) {
    const uint32_t kHandleCount = 0;
    const uint32_t kPrefixSize = 2 * sizeof(uint32_t) + kHandleCount * sizeof(uint64_t);
    const uint32_t kTotalSize = kPrefixSize + static_cast<uint32_t>(manifestBytes.size());
    std::vector<uint8_t> payload(kTotalSize, 0);
    uint8_t* p = payload.data();
    std::memcpy(p, &kTotalSize, sizeof(kTotalSize));
    p += sizeof(uint32_t);
    std::memcpy(p, &kHandleCount, sizeof(kHandleCount));
    p += sizeof(uint32_t);
    if (!manifestBytes.empty()) {
        std::memcpy(p, manifestBytes.data(), manifestBytes.size());
    }
    return payload;
}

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
    const std::wstring& physicalToolPath) {
    auto dbg = [&](const wchar_t* kind, const std::wstring& path) {
        if (debugFn != nullptr) {
            debugFn(debugContext, kind, path);
        }
    };

    uint32_t extraFlags = ExtraFlag_None;
    if (opts.filterInputs) {
        extraFlags |= ExtraFlag_DeniedReadsAsNotFound |
                      ExtraFlag_FilterDirectoryEnumeration;
    }
    if (opts.writeOverlay) {
        extraFlags |= ExtraFlag_WriteOverlay;
    }
    if (opts.stageOutputs) {
        extraFlags |= ExtraFlag_StageOutputs;
    }
    if (opts.networkPolicy == 1) {
        extraFlags |= ExtraFlag_NetworkLoopbackOnly;
    } else if (opts.networkPolicy == 2) {
        extraFlags |= ExtraFlag_NetworkBlockAll;
    }

    ManifestBuilder mb(reportFlags, extraFlags, /*dllX86Ansi=*/"", dllAnsi);
    mb.SetReportPath(reportPath);

    // Whole file system read-only (with AllowReadIfNonExistent so probes of absent
    // optional files return NOT_FOUND rather than ACCESS_DENIED).
    mb.AddRootScope(Policy_MaskAll, Policy_AllowRead | Policy_AllowReadIfNonExistent);

    uint32_t workingDirPolicy = opts.hermetic
        ? Policy_Deny
        : (Policy_AllowRead | Policy_AllowReadIfNonExistent);
    if (opts.writeOverlay) {
        workingDirPolicy |= Policy_AllowWrite | Policy_AllowCreateDirectory |
                            Policy_OverrideAllowWriteForExistingFiles;
    }
    if (!mb.AddScope(opts.workingDir, Policy_MaskAll, workingDirPolicy)) {
        errorOut = L"bad working dir: " + opts.workingDir;
        return false;
    }
    dbg(opts.hermetic ? L"na" : L"ro", opts.workingDir);

    if (!mb.AddScope(toolPath, Policy_MaskAll,
                     Policy_AllowRead | Policy_AllowReadIfNonExistent | Policy_DeclaredInput)) {
        errorOut = L"bad tool path: " + toolPath;
        return false;
    }
    dbg(L"ro", toolPath);
    if (!physicalToolPath.empty() && !PathEqualsOrdinalIgnoreCase(physicalToolPath, toolPath)) {
        if (!mb.AddScope(physicalToolPath, Policy_MaskAll,
                         Policy_AllowRead | Policy_AllowReadIfNonExistent | Policy_DeclaredInput)) {
            errorOut = L"bad physical tool path: " + physicalToolPath;
            return false;
        }
        dbg(L"ro", physicalToolPath);
    }

    auto isBlockedPath = [&](const std::wstring& candidate) {
        for (const auto& b : opts.blockedFiles) {
            if (IsSameOrUnder(candidate, b)) return true;
        }
        return false;
    };

    const uint32_t kReadDeclared =
        Policy_AllowRead | Policy_AllowReadIfNonExistent | Policy_DeclaredInput;
    for (const auto& p : opts.readonlyFiles) {
        if (isBlockedPath(p)) continue;
        if (!mb.AddScope(p, Policy_MaskAll, kReadDeclared)) {
            errorOut = L"bad -r: " + p;
            return false;
        }
        dbg(L"ro", p);

        if (!opts.mappedConfigs.empty()) {
            std::wstring cfgVirtual;
            if (TryRewriteRealConfigToCfgVirtual(
                    p, opts.workingDir, opts.mappedConfigs, cfgVirtual) &&
                !isBlockedPath(cfgVirtual)) {
                if (!mb.AddScope(cfgVirtual, Policy_MaskAll, kReadDeclared)) {
                    errorOut = L"bad mapped -r: " + cfgVirtual;
                    return false;
                }
                dbg(L"ro", cfgVirtual);
            } else {
                std::wstring cfgSub;
                if (TryParseBazelOutCfgSubpath(p, opts.workingDir, cfgSub) && !cfgSub.empty()) {
                    for (const std::wstring& cfg : opts.mappedConfigs) {
                        std::wstring realCand = BuildMappedConfigPath(opts.workingDir, cfg, cfgSub);
                        if (!realCand.empty() && !isBlockedPath(realCand) &&
                            GetFileAttributesW(ToExtendedPath(realCand).c_str()) !=
                                INVALID_FILE_ATTRIBUTES) {
                            if (!mb.AddScope(realCand, Policy_MaskAll, kReadDeclared)) {
                                errorOut = L"bad mapped -r: " + realCand;
                                return false;
                            }
                            dbg(L"ro", realCand);
                        }
                    }
                }
            }
        }
    }

    std::vector<std::wstring> effectiveWritableFiles;
    effectiveWritableFiles.reserve(opts.writableFiles.size() * 2);
    for (const auto& p : opts.writableFiles) {
        if (isBlockedPath(p)) continue;
        if (!mb.AddScope(p, Policy_MaskAll, Policy_AllowAll | Policy_DeclaredInput)) {
            errorOut = L"bad -w: " + p;
            return false;
        }
        dbg(L"rw", p);
        effectiveWritableFiles.push_back(p);

        if (!opts.mappedConfigs.empty()) {
            std::wstring cfgVirtual;
            if (TryRewriteRealConfigToCfgVirtual(
                    p, opts.workingDir, opts.mappedConfigs, cfgVirtual) &&
                !isBlockedPath(cfgVirtual)) {
                if (!mb.AddScope(cfgVirtual, Policy_MaskAll,
                                 Policy_AllowAll | Policy_DeclaredInput)) {
                    errorOut = L"bad mapped -w: " + cfgVirtual;
                    return false;
                }
                dbg(L"rw", cfgVirtual);
                effectiveWritableFiles.push_back(std::move(cfgVirtual));
            }
        }
    }

    const std::vector<std::wstring> outputDirs =
        ComputeOutputParentDirs(effectiveWritableFiles, opts.blockedFiles, opts.workingDir);
    for (const auto& p : outputDirs) {
        if (!mb.AddNodeScope(p, Policy_MaskAll,
                             Policy_AllowRead | Policy_AllowReadIfNonExistent |
                                 Policy_AllowWrite | Policy_AllowCreateDirectory |
                                 Policy_DeclaredInput)) {
            errorOut = L"bad output dir: " + p;
            return false;
        }
        dbg(L"od", p);
    }

    for (const auto& p : opts.blockedFiles) {
        if (!mb.AddScope(p, Policy_MaskAll, Policy_ExplicitBlock) ||
            !mb.AddNodeScope(p, Policy_MaskAll, Policy_ExplicitBlock)) {
            errorOut = L"bad -b: " + p;
            return false;
        }
        dbg(L"na", p);
    }

    // All user-supplied scopes validated: now materialize in-place output dirs
    // before allocating the write-overlay store (which may sit under an output dir).
    if (createOutputDirsOnDisk) {
        for (const auto& p : outputDirs) {
            std::wstring dummyCfgSub;
            const bool isVirtualCfgDir =
                !opts.mappedConfigs.empty() &&
                TryParseBazelOutCfgSubpath(p, opts.workingDir, dummyCfgSub);
            if (!(opts.stageOutputs || isVirtualCfgDir)) {
                CreateDirectoryW(p.c_str(), nullptr);
            }
        }
    }

    bool allocatedOverlayHere = false;
    auto cleanupAllocatedOverlayOnError = [&]() {
        if (allocatedOverlayHere && opts.debugPath.empty()) {
            CleanupWriteOverlayStore(inOutOverlayStore, /*keepOverlay=*/false);
            inOutOverlayStore = WriteOverlayStore{};
        }
    };

    if (opts.writeOverlay) {
        if (inOutOverlayStore.overlayRoot.empty()) {
            const bool directOverlayRoot =
                !opts.overlayDir.empty() && (opts.keepOverlay || opts.stageOutputs);
            inOutOverlayStore = SetupWriteOverlayRoot(
                opts.overlayDir, opts.statsPath, opts.workingDir, directOverlayRoot);
            if (inOutOverlayStore.overlayRoot.empty() ||
                (!directOverlayRoot && inOutOverlayStore.cleanupWrapper.empty())) {
                errorOut = L"cannot create write-overlay backing store";
                return false;
            }
            allocatedOverlayHere = true;
        }
        if (createOutputDirsOnDisk) {
            for (const auto& p : outputDirs) {
                std::wstring dummyCfgSub;
                const bool isVirtualCfgDir =
                    !opts.mappedConfigs.empty() &&
                    TryParseBazelOutCfgSubpath(p, opts.workingDir, dummyCfgSub);
                if (opts.stageOutputs || isVirtualCfgDir) {
                    std::wstring backingDir = MapVirtualToOverlayBacking(
                        p, opts.workingDir, inOutOverlayStore.overlayRoot);
                    if (backingDir.rfind(L"\\\\?\\", 0) == 0) backingDir.erase(0, 4);
                    EnsureDirectoryTreeExists(backingDir);
                }
            }
            if (!opts.mappedConfigs.empty()) {
                EnsureDirectoryTreeExists(inOutOverlayStore.overlayRoot + L"\\bazel-out\\cfg");
            }
        }
        if (!mb.AddScope(inOutOverlayStore.overlayRoot, Policy_MaskAll, Policy_AllowAll)) {
            errorOut = L"bad write-overlay root: " + inOutOverlayStore.overlayRoot;
            cleanupAllocatedOverlayOnError();
            return false;
        }
        if (!inOutOverlayStore.exeStageDir.empty()) {
            if (!mb.AddScope(inOutOverlayStore.exeStageDir, Policy_MaskAll, kReadDeclared)) {
                errorOut = L"bad exe-stage dir: " + inOutOverlayStore.exeStageDir;
                cleanupAllocatedOverlayOnError();
                return false;
            }
        }
        mb.SetWriteOverlayRoot(inOutOverlayStore.overlayRoot);
        mb.SetOverlaySourceRoot(opts.workingDir);
        if (!opts.mappedConfigs.empty()) {
            mb.SetMappedConfigsPayload(SerializeMappedConfigsPayload(opts.mappedConfigs));
        }
        dbg(L"ov", inOutOverlayStore.overlayRoot);
        dbg(L"ovsrc", opts.workingDir);
    }

    manifestOut = mb.Build();
    return true;
}

}  // namespace bazelsandbox
