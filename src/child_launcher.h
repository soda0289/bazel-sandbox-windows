// child_launcher.h - Detours child injection, Job Object containment & lifecycle.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include "cli_options.h"
#include "overlay_store.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace bazelsandbox {

struct ChildLaunchSpec {
    const LauncherOptions* options = nullptr;
    std::wstring toolPath;
    bool isPeTool = false;
    std::string dllAnsi;
    const std::vector<uint8_t>* payload = nullptr;
    std::wstring reportPath;
    WriteOverlayStore overlayStore;
    FILE* dbgFp = nullptr;
};

// Spawns the sandboxed child suspended via DetourCreateProcessWithDllExW, attaches
// the manifest payload, assigns it to a mandatory kill-on-close Job Object before
// ResumeThread, enforces timeouts, drains residual job processes via IOCP, writes
// denial summaries and ExecutionStatistics, and cleans up the write-overlay tree.
int LaunchAndWaitSandboxedChild(const ChildLaunchSpec& spec);

}  // namespace bazelsandbox
