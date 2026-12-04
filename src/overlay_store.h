// overlay_store.h - Per-invocation write-overlay backing store setup & cleanup.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include "cli_options.h"

#include <string>

namespace bazelsandbox {

struct WriteOverlayStore {
    std::wstring overlayRoot;
    std::wstring cleanupWrapper;
    std::wstring stageDir;
    std::wstring exeStageDir;
    bool directOverlayRoot = false;
    bool ownsOverlayRoot = true;
    bool ownsStageDir = true;
    bool ownsExeStageDir = true;
};

bool TryResolveFinalDriveDir(const std::wstring& dir, std::wstring& out);
bool IsNonReparseDirectory(const std::wstring& dir);
bool EnsureDirectoryTreeExists(const std::wstring& dir);
bool LinkOrCopyFileReadOnlySafe(const std::wstring& srcFile, const std::wstring& dstFile);

WriteOverlayStore SetupWriteOverlayRoot(
    const std::wstring& explicitDir,
    const std::wstring& statsPath,
    const std::wstring& workingDir,
    bool directOverlayRoot = false);

// Stages `physicalToolPath` and its declared sibling files into
// `<store.exeStageDir>\0\<relVirtualDir>\` when `virtualToolPath` is inside
// `opts.workingDir` and either lives under `bazel-out\cfg\...` or shares its
// real directory with undeclared/blocked `.dll` files.
// Returns `physicalToolPath` unchanged when staging is unnecessary. Sets
// `*outStageFailed = true` and returns empty when staging was required for
// isolation/mapping and failed.
std::wstring MaybeStageRootExecutableWithSiblings(
    const LauncherOptions& opts,
    const WriteOverlayStore& store,
    const std::wstring& virtualToolPath,
    const std::wstring& physicalToolPath,
    bool* outStageFailed = nullptr);

// Recursively deletes `dir`, handling extended-length paths (>MAX_PATH),
// read-only attributes (via FileDispositionInfoEx without mutating shared
// hardlink inodes), and directory symlinks/junctions without traversing into
// reparse targets.
void RemoveTreeRecursive(const std::wstring& dir);
void CleanupWriteOverlay(const std::wstring& wrapperDir);
void CleanupWriteOverlayStore(const WriteOverlayStore& store, bool keepOverlay);

}  // namespace bazelsandbox
