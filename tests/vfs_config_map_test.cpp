// vfs_config_map_test.cpp - Unit tests for Phase 7 Bazel Path Mapping (--map-config,
// --stage-outputs, --keep-overlay, config-prefix VFS algebra, and sibling DLL staging).

#include "cli_options.h"
#include "launcher_manifest.h"
#include "launcher_paths.h"
#include "manifest_builder.h"
#include "overlay_paths.h"
#include "overlay_store.h"
#include "tool_resolver.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace bazelsandbox {
namespace {

struct ScopedTempTree {
    std::wstring path;
    ~ScopedTempTree() {
        if (!path.empty()) RemoveTreeRecursive(path);
    }
};

std::wstring MakeUniqueTempDir(const wchar_t* tag) {
    wchar_t tmpBuf[MAX_PATH]{};
    const DWORD n = GetTempPathW(MAX_PATH, tmpBuf);
    if (n == 0 || n >= MAX_PATH) return L"";
    std::wstring dir = std::wstring(tmpBuf, n) + L"bzlsbx_" + tag + L"_" +
                       std::to_wstring(GetCurrentProcessId()) + L"_" +
                       std::to_wstring(GetTickCount64());
    EnsureDirectoryTreeExists(dir);
    return ToAbsoluteOrDie(dir);
}

void WriteDummyFile(const std::wstring& path, const char* content = "test") {
    EnsureDirectoryTreeExists(ParentDir(path));
    std::ofstream f(path.c_str(), std::ios::binary);
    f.write(content, static_cast<std::streamsize>(strlen(content)));
}

TEST(VfsConfigMapTest, ValidatesConfigSegmentNames) {
    EXPECT_TRUE(IsValidMappedConfigName(L"x64_windows-fastbuild"));
    EXPECT_TRUE(IsValidMappedConfigName(L"x64_windows-opt-exec-ST-d57f47055a04"));
    EXPECT_TRUE(IsValidMappedConfigName(L"cfg_other"));

    EXPECT_FALSE(IsValidMappedConfigName(L""));
    EXPECT_FALSE(IsValidMappedConfigName(L"."));
    EXPECT_FALSE(IsValidMappedConfigName(L".."));
    EXPECT_FALSE(IsValidMappedConfigName(L"cfg"));
    EXPECT_FALSE(IsValidMappedConfigName(L"CFG"));
    EXPECT_FALSE(IsValidMappedConfigName(L"a\\b"));
    EXPECT_FALSE(IsValidMappedConfigName(L"a/b"));
    EXPECT_FALSE(IsValidMappedConfigName(L"C:foo"));
    EXPECT_FALSE(IsValidMappedConfigName(L"a;b"));
    EXPECT_FALSE(IsValidMappedConfigName(L"foo*"));
    EXPECT_FALSE(IsValidMappedConfigName(L"trailing."));
    EXPECT_FALSE(IsValidMappedConfigName(L"trailing "));
}

TEST(VfsConfigMapTest, ParsesBazelOutAndCfgSubpathsAndRewritesPrefixes) {
    const std::wstring src = L"D:\\_bazel\\execroot\\_main";

    EXPECT_TRUE(IsBazelOutRootPath(L"d:\\_bazel\\execroot\\_main\\bazel-out", src));
    EXPECT_TRUE(IsBazelOutRootPath(L"\\\\?\\D:\\_bazel\\execroot\\_main\\BAZEL-OUT\\", src));
    EXPECT_FALSE(IsBazelOutRootPath(L"D:\\_bazel\\execroot\\_main\\bazel-out\\cfg", src));
    EXPECT_FALSE(IsBazelOutRootPath(L"D:\\_bazel\\execroot\\_main\\bazel-output", src));

    std::wstring sub;
    EXPECT_TRUE(TryParseBazelOutCfgSubpath(
        L"D:\\_bazel\\execroot\\_main\\bazel-out\\cfg", src, sub));
    EXPECT_EQ(sub, L"");

    EXPECT_TRUE(TryParseBazelOutCfgSubpath(
        L"\\??\\d:\\_bazel\\execroot\\_main\\bazel-out\\CFG\\bin\\pkg\\out.obj", src, sub));
    EXPECT_EQ(sub, L"bin\\pkg\\out.obj");

    EXPECT_FALSE(TryParseBazelOutCfgSubpath(
        L"D:\\_bazel\\execroot\\_main\\bazel-out\\cfg_real\\bin\\a", src, sub));
    EXPECT_FALSE(TryParseBazelOutCfgSubpath(
        L"D:\\_bazel\\execroot\\_main\\src\\file.cc", src, sub));

    EXPECT_EQ(
        BuildMappedConfigPath(src, L"x64_windows-fastbuild", L""),
        L"D:\\_bazel\\execroot\\_main\\bazel-out\\x64_windows-fastbuild");
    EXPECT_EQ(
        BuildMappedConfigPath(src, L"x64_windows-fastbuild", L"bin/pkg/a.h"),
        L"D:\\_bazel\\execroot\\_main\\bazel-out\\x64_windows-fastbuild\\bin\\pkg\\a.h");

    const std::vector<std::wstring> cfgs = {
        L"x64_windows-fastbuild",
        L"x64_windows-opt-exec-ST-1234",
    };
    std::wstring virt;
    std::wstring matched;
    EXPECT_TRUE(TryRewriteRealConfigToCfgVirtual(
        L"\\\\?\\D:\\_bazel\\execroot\\_main\\bazel-out\\x64_windows-opt-exec-ST-1234\\bin\\tool.exe",
        src, cfgs, virt, &matched));
    EXPECT_EQ(virt, L"\\\\?\\D:\\_bazel\\execroot\\_main\\bazel-out\\cfg\\bin\\tool.exe");
    EXPECT_EQ(matched, L"x64_windows-opt-exec-ST-1234");

    EXPECT_TRUE(TryRewriteRealConfigToCfgVirtual(
        L"\\??\\d:\\_bazel\\execroot\\_main\\bazel-out\\X64_WINDOWS-FASTBUILD",
        src, cfgs, virt, &matched));
    EXPECT_EQ(virt, L"\\??\\D:\\_bazel\\execroot\\_main\\bazel-out\\cfg");
    EXPECT_EQ(matched, L"x64_windows-fastbuild");

    EXPECT_FALSE(TryRewriteRealConfigToCfgVirtual(
        L"D:\\_bazel\\execroot\\_main\\bazel-out\\k8-fastbuild\\bin\\a",
        src, cfgs, virt));
}

TEST(VfsConfigMapTest, PayloadRoundTripAndExeStageReverseMap) {
    const std::vector<std::wstring> cfgs = {
        L"x64_windows-fastbuild",
        L"x64_windows-opt-exec-ST-deadbeef",
    };
    const std::wstring encoded = SerializeMappedConfigsPayload(cfgs);
    EXPECT_EQ(encoded, L"x64_windows-fastbuild;x64_windows-opt-exec-ST-deadbeef");
    EXPECT_EQ(ParseMappedConfigsPayload(encoded), cfgs);
    EXPECT_TRUE(ParseMappedConfigsPayload(L"").empty());

    const std::wstring backingRoot = L"D:\\_sbx\\windows-sandbox\\7\\overlay";
    const std::wstring sourceRoot = L"D:\\_bazel\\execroot\\_main";
    EXPECT_EQ(
        ComputeOverlayExeStageDir(backingRoot),
        L"D:\\_sbx\\windows-sandbox\\7\\exe_stage");

    std::wstring rev;
    EXPECT_TRUE(ReverseMapOverlayExeStageToVirtual(
        L"\\\\?\\D:\\_sbx\\windows-sandbox\\7\\exe_stage\\0\\bazel-out\\cfg\\bin\\pkg\\tool.exe",
        sourceRoot, backingRoot, rev));
    EXPECT_EQ(rev, L"\\\\?\\D:\\_bazel\\execroot\\_main\\bazel-out\\cfg\\bin\\pkg\\tool.exe");

    EXPECT_TRUE(ReverseMapOverlayExeStageToVirtual(
        L"D:\\_sbx\\windows-sandbox\\7\\exe_stage\\4120-2\\tools\\gen.exe",
        sourceRoot, backingRoot, rev));
    EXPECT_EQ(rev, L"D:\\_bazel\\execroot\\_main\\tools\\gen.exe");

    EXPECT_FALSE(ReverseMapOverlayExeStageToVirtual(
        L"D:\\_sbx\\windows-sandbox\\7\\exe_stage",
        sourceRoot, backingRoot, rev));
}

TEST(VfsConfigMapTest, CliOptionsParseAndValidatePathMappingFlags) {
    ParseResult ok = TryParseOptions({
        L"-W", L"C:\\Windows",
        L"--map-config", L"x64_windows-fastbuild",
        L"--map-config", L"X64_WINDOWS-FASTBUILD",
        L"--map-config", L"x64_windows-opt-exec-ST-abc",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--", L"cmd.exe"
    });
    ASSERT_EQ(ok.status, ParseStatus::Ok) << ok.error;
    EXPECT_TRUE(ok.options.stageOutputs);
    EXPECT_TRUE(ok.options.keepOverlay);
    ASSERT_EQ(ok.options.mappedConfigs.size(), 2u);
    EXPECT_EQ(ok.options.mappedConfigs[0], L"x64_windows-fastbuild");
    EXPECT_EQ(ok.options.mappedConfigs[1], L"x64_windows-opt-exec-ST-abc");

    ParseResult badCfg = TryParseOptions({
        L"--map-config", L"cfg", L"--", L"cmd.exe"
    });
    EXPECT_EQ(badCfg.status, ParseStatus::Error);

    ParseResult badSep = TryParseOptions({
        L"--map-config", L"foo\\bar", L"--", L"cmd.exe"
    });
    EXPECT_EQ(badSep.status, ParseStatus::Error);

    ParseResult noOverlay = TryParseOptions({
        L"--no-write-overlay", L"--stage-outputs", L"--", L"cmd.exe"
    });
    EXPECT_EQ(noOverlay.status, ParseStatus::Error);
}

TEST(VfsConfigMapTest, DirectOverlayStoreStagesCrossConfigSiblingsAndPreservesReadOnlyInode) {
    ScopedTempTree tempRoot{MakeUniqueTempDir(L"vfs_unit")};
    ASSERT_FALSE(tempRoot.path.empty());

    const std::wstring execRoot = tempRoot.path + L"\\execroot";
    const std::wstring sbxDir = tempRoot.path + L"\\sandbox_42";
    const std::wstring explicitOverlay = sbxDir + L"\\overlay";

    const std::wstring cfgExec = L"x64_windows-opt-exec-ST-111";
    const std::wstring cfgTarget = L"x64_windows-fastbuild";
    const std::wstring realExe =
        execRoot + L"\\bazel-out\\" + cfgExec + L"\\bin\\pkg\\gen_tool.exe";
    const std::wstring realSiblingDll =
        execRoot + L"\\bazel-out\\" + cfgTarget + L"\\bin\\pkg\\helper.dll";
    const std::wstring undeclaredSiblingDll =
        execRoot + L"\\bazel-out\\" + cfgExec + L"\\bin\\pkg\\undeclared_leak.dll";

    WriteDummyFile(realExe, "MZ_FAKE_EXE");
    WriteDummyFile(realSiblingDll, "MZ_DECLARED_DLL");
    WriteDummyFile(undeclaredSiblingDll, "MZ_UNDECLARED_DLL");

    // Mark real artifacts READONLY (0555), matching Bazel's output permissions.
    ASSERT_TRUE(SetFileAttributesW(realExe.c_str(), FILE_ATTRIBUTE_READONLY));
    ASSERT_TRUE(SetFileAttributesW(realSiblingDll.c_str(), FILE_ATTRIBUTE_READONLY));

    LauncherOptions opts;
    opts.workingDir = execRoot;
    opts.overlayDir = explicitOverlay;
    opts.stageOutputs = true;
    opts.keepOverlay = true;
    opts.mappedConfigs = {cfgTarget, cfgExec};
    opts.readonlyFiles = {realExe, realSiblingDll};
    opts.writableFiles = {execRoot + L"\\bazel-out\\" + cfgTarget + L"\\bin\\pkg\\out\\res.txt"};
    opts.args = {L"bazel-out\\cfg\\bin\\pkg\\gen_tool.exe"};

    const ResolvedToolPaths resolved =
        ResolveToolPaths(opts.args[0], opts.workingDir, opts.mappedConfigs, opts.overlayDir);
    EXPECT_EQ(resolved.virtualPath, execRoot + L"\\bazel-out\\cfg\\bin\\pkg\\gen_tool.exe");
    EXPECT_EQ(resolved.physicalPath, realExe);

    WriteOverlayStore store;
    std::vector<uint8_t> manifestBytes;
    std::wstring err;
    ASSERT_TRUE(BuildSandboxManifest(
        opts, resolved.virtualPath, "DetoursServices.dll", L"", 0,
        store, /*createOutputDirsOnDisk=*/true, nullptr, nullptr,
        manifestBytes, err, resolved.physicalPath)) << err;
    EXPECT_EQ(manifestBytes.size() % 4u, 0u);
    EXPECT_TRUE(store.directOverlayRoot);

    // Output skeleton must be created inside <overlayRoot>\bazel-out\cfg\..., NOT real execRoot!
    EXPECT_EQ(GetFileAttributesW((execRoot + L"\\bazel-out\\cfg").c_str()),
              INVALID_FILE_ATTRIBUTES);
    EXPECT_NE(GetFileAttributesW(
                  (store.overlayRoot + L"\\bazel-out\\cfg\\bin\\pkg\\out").c_str()),
              INVALID_FILE_ATTRIBUTES);

    const std::wstring stagedExe = MaybeStageRootExecutableWithSiblings(
        opts, store, resolved.virtualPath, resolved.physicalPath);
    EXPECT_NE(stagedExe, realExe);
    EXPECT_NE(GetFileAttributesW(stagedExe.c_str()), INVALID_FILE_ATTRIBUTES);

    const std::wstring stagedDir = ParentDir(stagedExe);
    EXPECT_NE(GetFileAttributesW((stagedDir + L"\\helper.dll").c_str()),
              INVALID_FILE_ATTRIBUTES);
    EXPECT_EQ(GetFileAttributesW((stagedDir + L"\\undeclared_leak.dll").c_str()),
              INVALID_FILE_ATTRIBUTES);

    // Write a simulated staged output into overlayRoot, then run keepOverlay cleanup:
    // stageDir and exeStageDir must be deleted, overlayRoot must stay intact, AND
    // FILE_ATTRIBUTE_READONLY on realExe and realSiblingDll must remain untouched!
    const std::wstring simulatedOut =
        store.overlayRoot + L"\\bazel-out\\cfg\\bin\\pkg\\out\\res.txt";
    WriteDummyFile(simulatedOut, "ok");

    CleanupWriteOverlayStore(store, /*keepOverlay=*/true);
    EXPECT_EQ(GetFileAttributesW(store.stageDir.c_str()), INVALID_FILE_ATTRIBUTES);
    EXPECT_EQ(GetFileAttributesW(store.exeStageDir.c_str()), INVALID_FILE_ATTRIBUTES);
    EXPECT_NE(GetFileAttributesW(simulatedOut.c_str()), INVALID_FILE_ATTRIBUTES);

    EXPECT_NE(GetFileAttributesW(realExe.c_str()) & FILE_ATTRIBUTE_READONLY, 0u);
    EXPECT_NE(GetFileAttributesW(realSiblingDll.c_str()) & FILE_ATTRIBUTE_READONLY, 0u);
}

}  // namespace
}  // namespace bazelsandbox
