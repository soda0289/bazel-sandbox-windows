// BazelSandbox.exe: standalone Windows process sandbox launcher.
//
// Parses Bazel/linux-sandbox-compatible CLI flags, resolves the child executable,
// constructs the serialized FileAccessManifest, sets up the optional write-overlay
// backing store, and delegates suspended Detours injection + Job Object containment
// to child_launcher.cpp.
//
// Licensed under the MIT License (see LICENSE).

#include "child_launcher.h"
#include "cli_options.h"
#include "denial_summary.h"
#include "launcher_manifest.h"
#include "launcher_paths.h"
#include "manifest_builder.h"
#include "overlay_store.h"
#include "tool_resolver.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

std::wstring g_tempDenialReportPath;

void CleanupTempDenialReport() noexcept {
    if (!g_tempDenialReportPath.empty()) {
        DeleteFileW(g_tempDenialReportPath.c_str());
        g_tempDenialReportPath.clear();
    }
}

void LogScopeLine(void* ctx, const wchar_t* kind, const std::wstring& path) {
    FILE* fp = static_cast<FILE*>(ctx);
    if (fp != nullptr) {
        fwprintf(fp, L"scope %s: %s\n", kind, path.c_str());
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    using namespace bazelsandbox;

    std::vector<std::wstring> rawArgs(argv + 1, argv + argc);
    LauncherOptions o = ParseOptionsOrExit(rawArgs);

    FILE* dbgFp = nullptr;
    if (!o.debugPath.empty()) {
        dbgFp = _wfopen(o.debugPath.c_str(), L"wN, ccs=UTF-8");
        if (dbgFp == nullptr) {
            LauncherDie(L"cannot open debug file: " + o.debugPath);
        }
    }
    auto dline = [&](const std::wstring& s) {
        if (dbgFp != nullptr) {
            fputws(s.c_str(), dbgFp);
            fputwc(L'\n', dbgFp);
        }
    };

    dline(L"BazelSandbox debug log");
    dline(L"working dir: " + o.workingDir);
    if (o.timeoutSecs != kInfiniteTime) {
        dline(L"timeout (s): " + std::to_wstring(o.timeoutSecs));
    }
    if (!o.stdoutPath.empty()) dline(L"stdout -> " + o.stdoutPath);
    if (!o.stderrPath.empty()) dline(L"stderr -> " + o.stderrPath);
    dline(L"network policy: " +
          std::wstring(o.networkPolicy == 0   ? L"allow"
                       : o.networkPolicy == 1 ? L"loopback-only"
                                              : L"blocked"));
    if (!o.tracePath.empty()) dline(L"trace -> " + o.tracePath);

    // Normalize '/' -> '\' in the executable token only so CreateProcessW and
    // cmd.exe resolve relative executables, while preserving forward slashes in
    // tool arguments verbatim.
    std::replace(o.args[0].begin(), o.args[0].end(), L'/', L'\\');

    const ResolvedToolPaths resolvedTool =
        ResolveToolPaths(o.args[0], o.workingDir, o.mappedConfigs, o.overlayDir, &o);
    const std::wstring& toolPath = resolvedTool.virtualPath;
    const std::wstring& physicalToolPath = resolvedTool.physicalPath;
    dline(L"tool: " + toolPath);
    if (!PathEqualsOrdinalIgnoreCase(physicalToolPath, toolPath)) {
        dline(L"physical tool: " + physicalToolPath);
    }

    USHORT toolMachine = 0;
    const bool isPeTool = PeMachine(physicalToolPath, &toolMachine);
    if (isPeTool && toolMachine != IMAGE_FILE_MACHINE_AMD64) {
        dline(L"refused: non-x64 target");
        fwprintf(stderr,
                 L"BazelSandbox: refusing to run non-x64 target '%s' (machine "
                 L"0x%04X). Only x64 children can be sandboxed by the x64 hook "
                 L"DLL; rebuild the tool as x64 or add an x86 DetoursServices.dll.\n",
                 physicalToolPath.c_str(), toolMachine);
        if (dbgFp != nullptr) fclose(dbgFp);
        return 3;
    }

    const std::wstring dllPath = ExeDir() + L"\\DetoursServices.dll";
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        LauncherDie(L"cannot find DetoursServices.dll next to BazelSandbox.exe");
    }
    const std::string dllAnsi = ToAnsi(dllPath);
    dline(L"dll: " + dllPath);

    uint32_t reportFlags = Flag_None;
    std::wstring reportPath = o.tracePath;
    if (!o.tracePath.empty()) {
        reportFlags |= Flag_ReportFileAccesses | Flag_ReportUnexpectedFileAccesses;
        HANDLE ht = CreateFileW(o.tracePath.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (ht == INVALID_HANDLE_VALUE) {
            LauncherDie(L"cannot open trace file: " + o.tracePath);
        }
        CloseHandle(ht);
    } else if (!o.debugPath.empty()) {
        std::atexit(CleanupTempDenialReport);
        g_tempDenialReportPath = CreateTempDenialReportFile(o.debugPath, o.workingDir);
        if (!g_tempDenialReportPath.empty()) {
            reportFlags |= Flag_ReportUnexpectedFileAccesses;
            reportPath = g_tempDenialReportPath;
        }
    }

    WriteOverlayStore overlayStore;
    std::vector<uint8_t> manifest;
    std::wstring manifestErr;
    if (!BuildSandboxManifest(
            o, toolPath, dllAnsi, reportPath, reportFlags, overlayStore,
            /*createOutputDirsOnDisk=*/true, &LogScopeLine, dbgFp, manifest, manifestErr,
            physicalToolPath)) {
        LauncherDie(manifestErr);
    }
    dline(L"manifest bytes: " + std::to_wstring(manifest.size()));

    std::wstring launchToolPath = physicalToolPath;
    if (isPeTool && o.writeOverlay) {
        bool rootStageFailed = false;
        launchToolPath = MaybeStageRootExecutableWithSiblings(
            o, overlayStore, toolPath, physicalToolPath, &rootStageFailed);
        if (rootStageFailed) {
            CleanupWriteOverlayStore(overlayStore, o.keepOverlay);
            CleanupTempDenialReport();
            if (dbgFp != nullptr) fclose(dbgFp);
            LauncherDie(L"cannot stage sandboxed executable: " + physicalToolPath);
        }
        if (!PathEqualsOrdinalIgnoreCase(launchToolPath, physicalToolPath)) {
            dline(L"staged tool: " + launchToolPath);
        }
    }

    const std::vector<uint8_t> payload = WrapManifestPayload(manifest);

    ChildLaunchSpec launchSpec;
    launchSpec.options = &o;
    launchSpec.toolPath = launchToolPath;
    launchSpec.isPeTool = isPeTool;
    launchSpec.dllAnsi = dllAnsi;
    launchSpec.payload = &payload;
    launchSpec.reportPath = reportPath;
    launchSpec.overlayStore = overlayStore;
    launchSpec.dbgFp = dbgFp;

    const int exitCode = LaunchAndWaitSandboxedChild(launchSpec);
    CleanupTempDenialReport();
    if (dbgFp != nullptr) {
        fclose(dbgFp);
    }
    return exitCode;
}