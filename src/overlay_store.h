// overlay_store.h - Per-invocation write-overlay backing store setup & cleanup.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <string>

namespace bazelsandbox {

struct WriteOverlayStore {
    std::wstring overlayRoot;
    std::wstring cleanupWrapper;
};

bool TryResolveFinalDriveDir(const std::wstring& dir, std::wstring& out);
bool IsNonReparseDirectory(const std::wstring& dir);

WriteOverlayStore SetupWriteOverlayRoot(
    const std::wstring& explicitDir,
    const std::wstring& statsPath,
    const std::wstring& workingDir);

// Recursively deletes `dir`, handling extended-length paths (>MAX_PATH),
// read-only attributes, and directory symlinks/junctions without traversing into
// reparse targets.
void RemoveTreeRecursive(const std::wstring& dir);
void CleanupWriteOverlay(const std::wstring& wrapperDir);

}  // namespace bazelsandbox
