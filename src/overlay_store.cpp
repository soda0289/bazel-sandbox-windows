// overlay_store.cpp - Per-invocation write-overlay backing store setup & cleanup.
//
// Licensed under the MIT License (see LICENSE).

#include "overlay_store.h"

#include "launcher_paths.h"
#include "overlay_paths.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <iterator>
#include <set>
#include <vector>

namespace bazelsandbox {
namespace {

bool IsSingleLinkFile(const std::wstring& extFile) {
    HANDLE hAttr = CreateFileW(
        extFile.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (hAttr == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION bhfi{};
    const bool singleLink =
        GetFileInformationByHandle(hAttr, &bhfi) && bhfi.nNumberOfLinks <= 1;
    CloseHandle(hAttr);
    return singleLink;
}

bool UnlinkFileSafe(const std::wstring& extFile) {
    HANDLE h = CreateFileW(
        extFile.c_str(),
        DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        FILE_DISPOSITION_INFO_EX dispEx{};
        dispEx.Flags = FILE_DISPOSITION_FLAG_DELETE |
                       FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                       FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
        if (SetFileInformationByHandle(h, FileDispositionInfoEx, &dispEx, sizeof(dispEx))) {
            CloseHandle(h);
            return true;
        }
        BY_HANDLE_FILE_INFORMATION bhfi{};
        const bool singleLink =
            GetFileInformationByHandle(h, &bhfi) && bhfi.nNumberOfLinks <= 1;
        CloseHandle(h);
        if (!singleLink) {
            return DeleteFileW(extFile.c_str()) != 0;
        }
        SetFileAttributesW(extFile.c_str(), FILE_ATTRIBUTE_NORMAL);
        return DeleteFileW(extFile.c_str()) != 0;
    }
    if (DeleteFileW(extFile.c_str()) != 0) {
        return true;
    }
    // Never clear READONLY on a multi-link hardlink (e.g. exe_stage link into
    // real bazel-out / CAS): doing so would mutate the shared inode's attributes.
    if (!IsSingleLinkFile(extFile)) {
        return false;
    }
    SetFileAttributesW(extFile.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(extFile.c_str()) != 0;
}

std::wstring ResolveFinalFileForLink(const std::wstring& srcFile) {
    const std::wstring extSrc = ToExtendedPath(srcFile);
    HANDLE h = CreateFileW(
        extSrc.c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return extSrc;
    }
    wchar_t stackBuf[MAX_PATH + 8]{};
    const DWORD cap = static_cast<DWORD>(std::size(stackBuf));
    DWORD fn = GetFinalPathNameByHandleW(
        h, stackBuf, cap, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    std::wstring resolved;
    if (fn > 0 && fn < cap) {
        resolved.assign(stackBuf, fn);
    } else if (fn >= cap) {
        std::vector<wchar_t> big(fn);
        DWORD fn2 = GetFinalPathNameByHandleW(
            h, big.data(), fn, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (fn2 > 0 && fn2 < fn) {
            resolved.assign(big.data(), fn2);
        }
    }
    CloseHandle(h);
    return resolved.empty() ? extSrc : resolved;
}

}  // namespace

bool EnsureDirectoryTreeExists(const std::wstring& dir) {
    if (dir.empty()) return false;
    std::wstring clean = dir;
    while (clean.size() > 3 && (clean.back() == L'\\' || clean.back() == L'/')) {
        clean.pop_back();
    }
    const DWORD existing = GetFileAttributesW(ToExtendedPath(clean).c_str());
    if (existing != INVALID_FILE_ATTRIBUTES) {
        return (existing & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    const std::wstring parent = ParentDir(clean);
    if (!parent.empty() && !PathEqualsOrdinalIgnoreCase(parent, clean)) {
        if (!EnsureDirectoryTreeExists(parent)) {
            return false;
        }
    }
    if (CreateDirectoryW(ToExtendedPath(clean).c_str(), nullptr)) {
        return true;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

bool LinkOrCopyFileReadOnlySafe(const std::wstring& srcFile, const std::wstring& dstFile) {
    const std::wstring resolvedSrc = ResolveFinalFileForLink(srcFile);
    const std::wstring extDst = ToExtendedPath(dstFile);
    const DWORD dstAttrs = GetFileAttributesW(extDst.c_str());
    if (dstAttrs != INVALID_FILE_ATTRIBUTES) {
        UnlinkFileSafe(extDst);
    }
    if (CreateHardLinkW(extDst.c_str(), resolvedSrc.c_str(), nullptr)) {
        return true;
    }
    if (!CopyFileW(resolvedSrc.c_str(), extDst.c_str(), FALSE)) {
        return false;
    }
    const DWORD copiedAttrs = GetFileAttributesW(extDst.c_str());
    if (copiedAttrs != INVALID_FILE_ATTRIBUTES && (copiedAttrs & FILE_ATTRIBUTE_READONLY) != 0) {
        DWORD writableAttrs = copiedAttrs & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
        if (writableAttrs == 0) writableAttrs = FILE_ATTRIBUTE_NORMAL;
        SetFileAttributesW(extDst.c_str(), writableAttrs);
    }
    return true;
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

WriteOverlayStore SetupWriteOverlayRoot(
    const std::wstring& explicitDir,
    const std::wstring& statsPath,
    const std::wstring& workingDir,
    bool directOverlayRoot) {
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

    auto overlapsWorkingDir = [&](const std::wstring& candidate) -> bool {
        if (isInsideWorkingDir(candidate) ||
            IsSameOrUnder(workingDir, candidate)) {
            return true;
        }
        if (!resolvedWorkingDir.empty() &&
            IsSameOrUnder(resolvedWorkingDir, candidate)) {
            return true;
        }
        return false;
    };

    if (directOverlayRoot && !explicitDir.empty()) {
        std::wstring root = ToAbsoluteOrDie(explicitDir);
        while (root.size() > 3 && root.back() == L'\\') root.pop_back();
        if (overlapsWorkingDir(root)) {
            return {};
        }
        std::wstring stageExt = ComputeOverlayStagePath(root);
        std::wstring stage = StripExtendedPrefixForChild(stageExt);
        if (stage.rfind(L"\\\\?\\", 0) == 0) stage.erase(0, 4);
        std::wstring exeStage = ComputeOverlayExeStageDir(root);
        if (stage.empty() || exeStage.empty() ||
            overlapsWorkingDir(stage) || overlapsWorkingDir(exeStage)) {
            return {};
        }
        const bool rootPreExisted =
            GetFileAttributesW(ToExtendedPath(root).c_str()) != INVALID_FILE_ATTRIBUTES;
        const bool stagePreExisted =
            GetFileAttributesW(ToExtendedPath(stage).c_str()) != INVALID_FILE_ATTRIBUTES;
        const bool exeStagePreExisted =
            GetFileAttributesW(ToExtendedPath(exeStage).c_str()) != INVALID_FILE_ATTRIBUTES;
        if (stagePreExisted || exeStagePreExisted) {
            return {};
        }
        if (!EnsureDirectoryTreeExists(root) ||
            !EnsureDirectoryTreeExists(stage) ||
            !EnsureDirectoryTreeExists(exeStage) ||
            !IsNonReparseDirectory(root) ||
            !IsNonReparseDirectory(stage) ||
            !IsNonReparseDirectory(exeStage)) {
            if (!exeStagePreExisted) RemoveTreeRecursive(exeStage);
            if (!stagePreExisted) RemoveTreeRecursive(stage);
            if (!rootPreExisted) RemoveTreeRecursive(root);
            return {};
        }
        std::wstring resolvedRoot;
        if (root.size() >= 3 && root[1] == L':' &&
            TryResolveFinalDriveDir(root, resolvedRoot)) {
            if (overlapsWorkingDir(resolvedRoot)) {
                if (!exeStagePreExisted) RemoveTreeRecursive(exeStage);
                if (!stagePreExisted) RemoveTreeRecursive(stage);
                if (!rootPreExisted) RemoveTreeRecursive(root);
                return {};
            }
            if (!PathEqualsOrdinalIgnoreCase(resolvedRoot, root)) {
                std::wstring resolvedStageExt = ComputeOverlayStagePath(resolvedRoot);
                std::wstring resolvedStage = StripExtendedPrefixForChild(resolvedStageExt);
                if (resolvedStage.rfind(L"\\\\?\\", 0) == 0) resolvedStage.erase(0, 4);
                std::wstring resolvedExeStage = ComputeOverlayExeStageDir(resolvedRoot);
                if (resolvedStage.empty() || resolvedExeStage.empty() ||
                    overlapsWorkingDir(resolvedStage) || overlapsWorkingDir(resolvedExeStage)) {
                    if (!exeStagePreExisted) RemoveTreeRecursive(exeStage);
                    if (!stagePreExisted) RemoveTreeRecursive(stage);
                    if (!rootPreExisted) RemoveTreeRecursive(root);
                    return {};
                }
                root = std::move(resolvedRoot);
                stage = std::move(resolvedStage);
                exeStage = std::move(resolvedExeStage);
                if (!EnsureDirectoryTreeExists(stage) ||
                    !EnsureDirectoryTreeExists(exeStage) ||
                    !IsNonReparseDirectory(stage) ||
                    !IsNonReparseDirectory(exeStage)) {
                    return {};
                }
            }
        }
        WriteOverlayStore store;
        store.overlayRoot = std::move(root);
        store.stageDir = std::move(stage);
        store.exeStageDir = std::move(exeStage);
        store.directOverlayRoot = true;
        store.ownsOverlayRoot = !rootPreExisted;
        store.ownsStageDir = true;
        store.ownsExeStageDir = true;
        return store;
    }

    std::wstring chosenDir = explicitDir;
    if (chosenDir.empty()) {
        DWORD needed = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_DIR", nullptr, 0);
        if (needed > 1) {
            std::vector<wchar_t> envDir(needed);
            DWORD en = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_DIR", envDir.data(), needed);
            if (en > 0 && en < needed) {
                chosenDir = ToAbsoluteOrDie(std::wstring(envDir.data(), en));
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
        base = ToAbsoluteOrDie(std::wstring(tmp.data(), n));
    } else {
        base = chosenDir;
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
    std::wstring exeStage = wrapper + L"\\exe_stage";
    if (!CreateDirectoryW(ToExtendedPath(root).c_str(), nullptr) ||
        !CreateDirectoryW(ToExtendedPath(stage).c_str(), nullptr) ||
        !CreateDirectoryW(ToExtendedPath(exeStage).c_str(), nullptr) ||
        !IsNonReparseDirectory(wrapper) ||
        !IsNonReparseDirectory(root)) {
        SetFileAttributesW(ToExtendedPath(exeStage).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(exeStage).c_str());
        SetFileAttributesW(ToExtendedPath(stage).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(stage).c_str());
        SetFileAttributesW(ToExtendedPath(root).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(root).c_str());
        SetFileAttributesW(ToExtendedPath(wrapper).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(wrapper).c_str());
        return {};
    }

    std::wstring resolvedWrapper;
    if (wrapper.size() >= 3 && wrapper[1] == L':' &&
        TryResolveFinalDriveDir(wrapper, resolvedWrapper) &&
        resolvedWrapper.size() > wrapperLeaf.size() + 1 &&
        towupper(resolvedWrapper[0]) == towupper(wrapper[0]) &&
        resolvedWrapper[resolvedWrapper.size() - wrapperLeaf.size() - 1] == L'\\' &&
        PathEqualsOrdinalIgnoreCase(
            std::wstring_view(resolvedWrapper).substr(resolvedWrapper.size() - wrapperLeaf.size()),
            wrapperLeaf) &&
        !isInsideWorkingDir(resolvedWrapper)) {
        root = resolvedWrapper + L"\\overlay";
        stage = resolvedWrapper + L"\\stage";
        exeStage = resolvedWrapper + L"\\exe_stage";
    }

    WriteOverlayStore store;
    store.overlayRoot = std::move(root);
    store.cleanupWrapper = std::move(wrapper);
    store.stageDir = std::move(stage);
    store.exeStageDir = std::move(exeStage);
    store.directOverlayRoot = false;
    return store;
}

std::wstring MaybeStageRootExecutableWithSiblings(
    const LauncherOptions& opts,
    const WriteOverlayStore& store,
    const std::wstring& virtualToolPath,
    const std::wstring& physicalToolPath,
    bool* outStageFailed) {
    if (outStageFailed != nullptr) *outStageFailed = false;
    if (!opts.writeOverlay || store.exeStageDir.empty() ||
        !IsStrictlyUnder(virtualToolPath, opts.workingDir)) {
        return physicalToolPath;
    }

    std::wstring effectiveVirtualTool = virtualToolPath;
    if (!opts.mappedConfigs.empty()) {
        std::wstring cfgRewritten;
        if (TryRewriteRealConfigToCfgVirtual(
                effectiveVirtualTool, opts.workingDir, opts.mappedConfigs, cfgRewritten)) {
            effectiveVirtualTool = std::move(cfgRewritten);
        }
    }

    const std::wstring virtualDir = ParentDir(effectiveVirtualTool);
    const std::wstring exeName = effectiveVirtualTool.substr(virtualDir.size() + 1);
    std::wstring cfgSubDir;
    const bool isUnderCfg =
        !opts.mappedConfigs.empty() &&
        TryParseBazelOutCfgSubpath(virtualDir, opts.workingDir, cfgSubDir);

    auto isBlocked = [&](const std::wstring& p) -> bool {
        for (const auto& b : opts.blockedFiles) {
            if (IsSameOrUnder(p, b)) return true;
        }
        return false;
    };
    auto isDeclaredReadable = [&](const std::wstring& p) -> bool {
        if (isBlocked(p)) return false;
        if (!opts.hermetic) return true;
        if (PathEqualsOrdinalIgnoreCase(p, physicalToolPath) ||
            PathEqualsOrdinalIgnoreCase(p, virtualToolPath)) {
            return true;
        }
        for (const auto& r : opts.readonlyFiles) {
            if (IsSameOrUnder(p, r)) return true;
        }
        for (const auto& w : opts.writableFiles) {
            if (IsSameOrUnder(p, w)) return true;
        }
        return false;
    };

    const std::wstring physicalDir = ParentDir(physicalToolPath);
    const std::wstring relVirtualDir = virtualDir.substr(opts.workingDir.size());
    const std::wstring backingDir =
        !store.overlayRoot.empty() ? (store.overlayRoot + relVirtualDir) : std::wstring();
    const bool imageInBacking =
        !store.overlayRoot.empty() && IsSameOrUnder(physicalToolPath, store.overlayRoot);

    auto makeLower = [](std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return s;
    };
    const std::wstring exeLowerKey = makeLower(exeName);

    auto isLoaderSiblingVisible = [&](const std::wstring& scanDir,
                                      const std::wstring& name,
                                      DWORD fileAttrs,
                                      bool checkPolicy) -> bool {
        const std::wstring srcSibling = JoinDirectoryAndName(scanDir, name);
        const std::wstring virtSibling = JoinDirectoryAndName(virtualDir, name);
        if (isBlocked(srcSibling) || (isUnderCfg && isBlocked(virtSibling))) {
            return false;
        }
        bool reparseTargetDeclared = false;
        if ((fileAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            HANDLE hLink = CreateFileW(
                ToExtendedPath(srcSibling).c_str(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                nullptr);
            if (hLink != INVALID_HANDLE_VALUE) {
                wchar_t targetBuf[MAX_PATH + 1];
                std::wstring resolvedTarget;
                DWORD n = GetFinalPathNameByHandleW(
                    hLink, targetBuf, MAX_PATH + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (n > 0 && n <= MAX_PATH) {
                    resolvedTarget.assign(targetBuf, n);
                } else if (n > MAX_PATH) {
                    resolvedTarget.assign(n, L'\0');
                    DWORD n2 = GetFinalPathNameByHandleW(
                        hLink, &resolvedTarget[0], n, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                    if (n2 > 0 && n2 < n) resolvedTarget.resize(n2);
                    else resolvedTarget.clear();
                }
                CloseHandle(hLink);
                if (!resolvedTarget.empty()) {
                    if (isBlocked(resolvedTarget)) {
                        return false;
                    }
                    reparseTargetDeclared = isDeclaredReadable(resolvedTarget);
                }
            }
        }
        if (!checkPolicy) {
            return true;
        }
        return isUnderCfg
            ? (isDeclaredReadable(srcSibling) || isDeclaredReadable(virtSibling) || reparseTargetDeclared)
            : (isDeclaredReadable(srcSibling) || reparseTargetDeclared);
    };

    bool needsStaging = false;
    std::set<std::wstring> physicalVisibleSiblings;
    {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((ToExtendedPath(physicalDir) + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
                const std::wstring name = fd.cFileName;
                if (!IsPreDllMainLoaderSibling(name)) continue;
                const std::wstring lowerKey = makeLower(name);
                if (lowerKey == exeLowerKey) continue;
                if (!isLoaderSiblingVisible(physicalDir, name, fd.dwFileAttributes, /*checkPolicy=*/!imageInBacking)) {
                    needsStaging = true;
                    break;
                }
                physicalVisibleSiblings.insert(lowerKey);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }

    auto dirHasVisibleLoaderSibling = [&](const std::wstring& scanDir,
                                          bool checkPolicy,
                                          bool onlyMissingFromPhysical) -> bool {
        if (scanDir.empty()) return false;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((ToExtendedPath(scanDir) + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return false;
        bool found = false;
        do {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
            const std::wstring name = fd.cFileName;
            if (!IsPreDllMainLoaderSibling(name)) continue;
            const std::wstring lowerKey = makeLower(name);
            if (lowerKey == exeLowerKey) continue;
            if (onlyMissingFromPhysical && physicalVisibleSiblings.count(lowerKey) != 0) continue;
            if (isLoaderSiblingVisible(scanDir, name, fd.dwFileAttributes, checkPolicy)) {
                found = true;
                break;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        return found;
    };

    if (!needsStaging) {
        if (imageInBacking) {
            if (isUnderCfg) {
                for (const std::wstring& cfg : opts.mappedConfigs) {
                    const std::wstring cfgDir = BuildMappedConfigPath(opts.workingDir, cfg, cfgSubDir);
                    if (dirHasVisibleLoaderSibling(cfgDir, /*checkPolicy=*/true, /*onlyMissingFromPhysical=*/true)) {
                        needsStaging = true;
                        break;
                    }
                }
            } else if (dirHasVisibleLoaderSibling(virtualDir, /*checkPolicy=*/true, /*onlyMissingFromPhysical=*/true)) {
                needsStaging = true;
            }
        } else {
            if (dirHasVisibleLoaderSibling(backingDir, /*checkPolicy=*/false, /*onlyMissingFromPhysical=*/false)) {
                needsStaging = true;
            } else if (isUnderCfg) {
                bool reachedPhysical = false;
                for (const std::wstring& cfg : opts.mappedConfigs) {
                    const std::wstring cfgDir = BuildMappedConfigPath(opts.workingDir, cfg, cfgSubDir);
                    if (PathEqualsOrdinalIgnoreCase(cfgDir, physicalDir)) {
                        reachedPhysical = true;
                        continue;
                    }
                    if (dirHasVisibleLoaderSibling(cfgDir, /*checkPolicy=*/true, /*onlyMissingFromPhysical=*/reachedPhysical)) {
                        needsStaging = true;
                        break;
                    }
                }
            }
        }
    }

    if (!needsStaging) {
        return physicalToolPath;
    }

    const std::wstring stageTargetDir = store.exeStageDir + L"\\0" + relVirtualDir;
    if (!EnsureDirectoryTreeExists(stageTargetDir)) {
        if (outStageFailed != nullptr) *outStageFailed = true;
        return {};
    }

    const std::wstring stagedExePath = JoinDirectoryAndName(stageTargetDir, exeName);
    if (!LinkOrCopyFileReadOnlySafe(physicalToolPath, stagedExePath)) {
        if (outStageFailed != nullptr) *outStageFailed = true;
        return {};
    }

    std::set<std::wstring> stagedLowerNames;
    stagedLowerNames.insert(exeLowerKey);

    auto stageVisibleSiblingsFromDir = [&](const std::wstring& scanDir, bool checkPolicy) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((ToExtendedPath(scanDir) + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return;
        do {
            const std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
            if (!IsPreDllMainLoaderSibling(name)) continue;
            const std::wstring lowerName = makeLower(name);
            if (stagedLowerNames.count(lowerName) != 0) continue;
            if (!isLoaderSiblingVisible(scanDir, name, fd.dwFileAttributes, checkPolicy)) {
                continue;
            }
            const std::wstring srcSibling = JoinDirectoryAndName(scanDir, name);
            if (LinkOrCopyFileReadOnlySafe(
                    srcSibling, JoinDirectoryAndName(stageTargetDir, name))) {
                stagedLowerNames.insert(lowerName);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    };

    if (!backingDir.empty()) {
        stageVisibleSiblingsFromDir(backingDir, /*checkPolicy=*/false);
    }
    if (isUnderCfg) {
        for (const std::wstring& cfg : opts.mappedConfigs) {
            const std::wstring cfgDir = BuildMappedConfigPath(opts.workingDir, cfg, cfgSubDir);
            if (!cfgDir.empty()) {
                stageVisibleSiblingsFromDir(cfgDir, /*checkPolicy=*/true);
            }
        }
    } else {
        stageVisibleSiblingsFromDir(physicalDir, /*checkPolicy=*/true);
    }

    return StripExtendedPrefixForChild(ToExtendedPath(stagedExePath));
}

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
                    SetFileAttributesW(extChild.c_str(), FILE_ATTRIBUTE_NORMAL);
                    RemoveDirectoryW(extChild.c_str());
                } else {
                    RemoveTreeRecursive(child);
                }
            } else {
                UnlinkFileSafe(extChild);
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

void CleanupWriteOverlayStore(const WriteOverlayStore& store, bool keepOverlay) {
    if (store.ownsStageDir && !store.stageDir.empty()) {
        RemoveTreeRecursive(store.stageDir);
    }
    if (store.ownsExeStageDir && !store.exeStageDir.empty()) {
        RemoveTreeRecursive(store.exeStageDir);
    }
    if (!keepOverlay) {
        if (!store.cleanupWrapper.empty()) {
            RemoveTreeRecursive(store.cleanupWrapper);
        } else if (store.ownsOverlayRoot && !store.overlayRoot.empty()) {
            RemoveTreeRecursive(store.overlayRoot);
        }
    }
}

}  // namespace bazelsandbox
