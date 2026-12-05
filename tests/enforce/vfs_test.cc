// End-to-end enforcement tests for Phase 7: Bazel Path Mapping VFS
// (`--map-config`, `--stage-outputs`, `--keep-overlay`) and zero-copy sibling
// `.dll` staging (`exe_stage`) across root and nested child processes.

#include <windows.h>

#include <filesystem>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

constexpr int kPathNotFound = 12;
constexpr int kAlreadyExists = 13;

void CopyBinaryFile(const std::wstring& src, const std::wstring& dst) {
    EnforceTest::MakeDirs(std::filesystem::path(dst).parent_path().wstring());
    ASSERT_TRUE(CopyFileW(src.c_str(), dst.c_str(), FALSE))
        << "CopyFileW failed (" << GetLastError() << ")";
}

struct ScopedClearReadOnly {
    std::wstring path;
    ~ScopedClearReadOnly() {
        if (!path.empty()) {
            DWORD attrs = GetFileAttributesW(path.c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
                SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
            }
        }
    }
};

TEST_F(EnforceTest, MultiConfigReadPriorityAndVirtualParamFile) {
    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-fastbuild";
    const std::wstring c2 = L"x64_windows-opt-exec-ST-abc123";
    const std::wstring sbxDir = (TempRoot() / L"sbx_prio").make_preferred().wstring();
    const std::wstring overlayRoot = Join(sbxDir, L"overlay");
    const std::wstring extRoDir = (TempRoot() / L"ext_ro").make_preferred().wstring();

    const std::wstring c1Bin = Join(ws, L"bazel-out\\" + c1 + L"\\bin");
    const std::wstring c2Bin = Join(ws, L"bazel-out\\" + c2 + L"\\bin");
    MakeDirs(c1Bin);
    MakeDirs(c2Bin);
    MakeDirs(extRoDir);
    WriteText(Join(c1Bin, L"in_c1.txt"), "from-c1");
    WriteText(Join(c2Bin, L"in_c2.txt"), "from-c2");
    WriteText(Join(c1Bin, L"shared.txt"), "c1-wins");
    WriteText(Join(c2Bin, L"shared.txt"), "c2-shadowed");

    // Pre-populate a VirtualActionInput (e.g. ParamFileActionInput) directly into
    // `<overlayRoot>\bazel-out\cfg\bin\params.args` without granting `-r` on it.
    const std::wstring overlayParam =
        Join(overlayRoot, L"bazel-out\\cfg\\bin\\params.args");
    MakeDirs(std::filesystem::path(overlayParam).parent_path().wstring());
    WriteText(overlayParam, "--virtual-param");

    const std::wstring cfgBin = Join(ws, L"bazel-out\\cfg\\bin");
    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", overlayRoot,
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", Join(cfgBin, L"in_c1.txt"),
        L"-r", Join(cfgBin, L"in_c2.txt"),
        L"-r", Join(cfgBin, L"shared.txt"),
        L"-r", extRoDir,
    };

    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_read_expect", Join(cfgBin, L"in_c1.txt"), L"from-c1"}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_read_expect", Join(cfgBin, L"in_c2.txt"), L"from-c2"}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_read_expect", Join(cfgBin, L"shared.txt"), L"c1-wins"}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_read_expect", Join(cfgBin, L"params.args"), L"--virtual-param"}));

    // Read-only OPEN_ALWAYS and NtCreateFile(FILE_OPEN_IF) succeed on mapped inputs without `-w`,
    // while OPEN_ALWAYS on a non-existent path in a read-only external directory is denied.
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_open_always_ro", Join(cfgBin, L"in_c2.txt"), L"from-c2"}));
    EXPECT_EQ(kDenied, RunProbeRaw(sbxArgs, {L"vfs_open_always_ro", Join(extRoDir, L"absent.txt"), L"x"}));
}

TEST_F(EnforceTest, MissingFileVsMissingPathErrorSemantics) {
    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-fastbuild";
    MakeDirs(Join(ws, L"bazel-out\\" + c1 + L"\\bin"));

    const std::wstring cfgBin = Join(ws, L"bazel-out\\cfg\\bin");
    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", c1,
        L"-r", cfgBin,
    };

    // Parent `bin` exists in `<C_1>` -> missing leaf returns ERROR_FILE_NOT_FOUND (11).
    EXPECT_EQ(kNotFound, RunProbeRaw(sbxArgs, {L"vfs_read_errkind", Join(cfgBin, L"missing.txt")}));
    // Intermediate directory does not exist in any layer -> ERROR_PATH_NOT_FOUND (12).
    EXPECT_EQ(kPathNotFound,
              RunProbeRaw(sbxArgs, {L"vfs_read_errkind", Join(cfgBin, L"no_such_dir\\missing.txt")}));
}

TEST_F(EnforceTest, StageOutputsAndKeepOverlayLifecycle) {
    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-fastbuild";
    const std::wstring sbxDir = (TempRoot() / L"sbx_stage").make_preferred().wstring();
    const std::wstring overlayRoot = Join(sbxDir, L"overlay");
    const std::wstring extTmp = (TempRoot() / L"ext_tmp").make_preferred().wstring();
    MakeDirs(Join(ws, L"bazel-out\\" + c1 + L"\\bin"));
    MakeDirs(extTmp);

    const std::wstring cfgBin = Join(ws, L"bazel-out\\cfg\\bin");
    const std::wstring outVirt = Join(cfgBin, L"pkg\\out.txt");
    const std::wstring tmpVirt = Join(cfgBin, L"pkg\\out.txt.tmp");
    const std::wstring extFile = Join(extTmp, L"scratch.txt");

    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", overlayRoot,
        L"-W", ws,
        L"--map-config", c1,
        L"-w", Join(cfgBin, L"pkg"),
        L"-w", extTmp,
    };

    // 1. Write to tmpVirt and atomically rename onto outVirt inside execroot.
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"write", tmpVirt}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"rename", tmpVirt, outVirt}));
    EXPECT_FALSE(Exists(Join(ws, L"bazel-out\\cfg\\bin\\pkg\\out.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"bazel-out\\" + c1 + L"\\bin\\pkg\\out.txt")));

    const std::wstring stagedOut = Join(sbxDir, L"overlay\\bazel-out\\cfg\\bin\\pkg\\out.txt");
    EXPECT_TRUE(Exists(stagedOut));
    EXPECT_FALSE(Exists(Join(sbxDir, L"stage")));
    EXPECT_FALSE(Exists(Join(sbxDir, L"exe_stage")));

    // 2. Writes to an external -w directory outside -W pass through directly to disk.
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"write", extFile}));
    EXPECT_TRUE(Exists(extFile));
}

TEST_F(EnforceTest, MultiConfigDirectoryEnumerationAndFiltering) {
    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-fastbuild";
    const std::wstring c2 = L"x64_windows-opt-exec-ST-999";
    const std::wstring sbxDir = (TempRoot() / L"sbx_enum").make_preferred().wstring();
    const std::wstring overlayRoot = Join(sbxDir, L"overlay");

    const std::wstring c1Bin = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\inc");
    const std::wstring c2Bin = Join(ws, L"bazel-out\\" + c2 + L"\\bin\\inc");
    const std::wstring unmappedDir = Join(ws, L"bazel-out\\unmapped-cfg");
    MakeDirs(c1Bin);
    MakeDirs(c2Bin);
    MakeDirs(unmappedDir);
    WriteText(Join(unmappedDir, L"keep.txt"), "u");

    WriteText(Join(c1Bin, L"a_c1.h"), "a");
    WriteText(Join(c1Bin, L"dup.h"), "c1");
    WriteText(Join(c1Bin, L"undeclared_secret.h"), "secret");
    MakeDirs(Join(c1Bin, L"tree_art"));
    WriteText(Join(c1Bin, L"tree_art\\leaf1.txt"), "1");
    WriteText(Join(c1Bin, L"tree_art\\leaf2.txt"), "2");

    WriteText(Join(c2Bin, L"b_c2.h"), "b");
    WriteText(Join(c2Bin, L"dup.h"), "c2");
    WriteText(Join(c2Bin, L"only.cc"), "cc");

    const std::wstring cfgInc = Join(ws, L"bazel-out\\cfg\\bin\\inc");
    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", overlayRoot,
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", Join(unmappedDir, L"keep.txt"),
        L"-r", Join(cfgInc, L"a_c1.h"),
        L"-r", Join(cfgInc, L"b_c2.h"),
        L"-r", Join(cfgInc, L"dup.h"),
        L"-r", Join(cfgInc, L"only.cc"),
        L"-r", Join(cfgInc, L"tree_art"),
    };

    // Narrow wildcard `*.h` BEFORE `<overlay>\bazel-out\cfg\bin\inc` exists on disk!
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_enum_exact", cfgInc, L"*.h", L"a_c1.h;b_c2.h;dup.h"}));

    // Seed a Layer-0 virtual file in `<overlay>` and verify all 4 enumeration APIs
    // (FindFirstFileW, GetFileInformationByHandleEx, NtQueryDirectoryFile, NtQueryDirectoryFileEx)
    // merge Layer 0 + C_1 + C_2, deduplicate `dup.h`, and hide `undeclared_secret.h`.
    const std::wstring ovExtra = Join(sbxDir, L"overlay\\bazel-out\\cfg\\bin\\inc\\gen.h");
    MakeDirs(std::filesystem::path(ovExtra).parent_path().wstring());
    WriteText(ovExtra, "gen");

    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_enum_exact", cfgInc, L"*", L"a_c1.h;b_c2.h;dup.h;gen.h;only.cc;tree_art"}));

    // Enumerating `bazel-out` hides mapped `<C_1>` and `<C_2>` and shows `cfg` + declared `unmapped-cfg`.
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_enum_exact", Join(ws, L"bazel-out"), L"*", L"cfg;unmapped-cfg"}));

    // TreeArtifact subdirectory enumeration works seamlessly through `bazel-out\cfg\...`.
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_enum_exact", Join(cfgInc, L"tree_art"), L"*", L"leaf1.txt;leaf2.txt"}));
}

TEST_F(EnforceTest, CanonicalReverseMappingForHandlesAndCwd) {
    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-fastbuild";
    const std::wstring sbxDir = (TempRoot() / L"sbx_canon").make_preferred().wstring();
    const std::wstring overlayRoot = Join(sbxDir, L"overlay");

    const std::wstring c1Bin = Join(ws, L"bazel-out\\" + c1 + L"\\bin");
    MakeDirs(c1Bin);
    WriteText(Join(c1Bin, L"in.txt"), "hello-cwd");

    const std::wstring ovOut = Join(overlayRoot, L"bazel-out\\cfg\\bin\\out.txt");
    MakeDirs(std::filesystem::path(ovOut).parent_path().wstring());
    WriteText(ovOut, "from-overlay");

    const std::wstring cfgBin = Join(ws, L"bazel-out\\cfg\\bin");
    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", overlayRoot,
        L"-W", ws,
        L"--map-config", c1,
        L"-r", Join(cfgBin, L"in.txt"),
        L"-w", Join(cfgBin, L"out.txt"),
    };

    // Handle to lower `<C_1>` input canonicalizes to `bazel-out\cfg\bin\in.txt`.
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs, {L"vfs_finalpath", Join(cfgBin, L"in.txt"), Join(cfgBin, L"in.txt")}));
    // Handle to upper `\overlay` output canonicalizes to `bazel-out\cfg\bin\out.txt`.
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs, {L"vfs_finalpath", Join(cfgBin, L"out.txt"), Join(cfgBin, L"out.txt")}));
    // Handle to virtual directory `bazel-out\cfg\bin` canonicalizes to `bazel-out\cfg\bin`.
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_finalpath", cfgBin, cfgBin}));
    // SetCurrentDirectoryW(`bazel-out\cfg\bin`) + GetCurrentDirectoryW/A + relative open.
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs, {L"vfs_cwd_roundtrip", cfgBin, L"in.txt", L"hello-cwd"}));
}

TEST_F(EnforceTest, CopyUpAndHardlinkPreserveReadOnlyLowerInode) {
    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-fastbuild";
    const std::wstring c1Bin = Join(ws, L"bazel-out\\" + c1 + L"\\bin");
    MakeDirs(c1Bin);
    const std::wstring realRo = Join(c1Bin, L"ro.txt");
    WriteText(realRo, "immutable-lower");
    ASSERT_TRUE(SetFileAttributesW(realRo.c_str(), FILE_ATTRIBUTE_READONLY));
    ScopedClearReadOnly guard{realRo};

    const std::wstring cfgBin = Join(ws, L"bazel-out\\cfg\\bin");
    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", c1,
        L"-r", Join(cfgBin, L"ro.txt"),
        L"-w", cfgBin,
    };

    // Hardlink from lower `<C_1>` file into `-w` cfgBin copies into overlay rather
    // than sharing the read-only lower inode, so mutating the link succeeds!
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_hardlink_copyup", Join(cfgBin, L"ro.txt"), Join(cfgBin, L"linked.txt"), L"mutated-upper"}));

    // CreateDirectoryW on an existing lower directory returns ERROR_ALREADY_EXISTS (13).
    EXPECT_EQ(kAlreadyExists, RunProbeRaw(sbxArgs, {L"vfs_mkdir", cfgBin}));

    // Physical `<C_1>` file remains untouched and still carries FILE_ATTRIBUTE_READONLY.
    EXPECT_EQ("immutable-lower", ReadText(realRo));
    const DWORD attrsAfter = GetFileAttributesW(realRo.c_str());
    EXPECT_NE(INVALID_FILE_ATTRIBUTES, attrsAfter);
    EXPECT_NE(0u, attrsAfter & FILE_ATTRIBUTE_READONLY);
}

TEST_F(EnforceTest, CrossConfigStaticSiblingDllRootAndNestedSpawn) {
    ASSERT_FALSE(VfsStaticAppPath().empty());
    ASSERT_FALSE(VfsStaticDllPath().empty());

    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-opt-exec-ST-111";
    const std::wstring c2 = L"x64_windows-opt-exec-ST-222";

    // Place `.exe` in `<C_1>\bin` and its statically-imported `.dll` in `<C_2>\bin`!
    CopyBinaryFile(VfsStaticAppPath(), Join(ws, L"bazel-out\\" + c1 + L"\\bin\\vfs_static_app.exe"));
    CopyBinaryFile(VfsStaticDllPath(), Join(ws, L"bazel-out\\" + c2 + L"\\bin\\vfs_static_dll.dll"));

    const std::wstring cfgApp = Join(ws, L"bazel-out\\cfg\\bin\\vfs_static_app.exe");
    const std::wstring cfgDll = Join(ws, L"bazel-out\\cfg\\bin\\vfs_static_dll.dll");

    // 1. Root sandboxed process: `BazelSandbox ... -- <cfgApp> checkmodule <cfgApp> <cfgDll>`
    const std::vector<std::wstring> rootCmd = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", cfgApp,
        L"-r", cfgDll,
        L"--",
        cfgApp,
        L"checkmodule",
        cfgApp,
        cfgDll,
    };
    EXPECT_EQ(kOk, RunSandbox(rootCmd));

    // 2. Nested child `CreateProcessW` inside sandboxed `probe.exe`:
    const std::vector<std::wstring> nestedSbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", ProbePath(),
        L"-r", cfgApp,
        L"-r", cfgDll,
    };
    EXPECT_EQ(kOk, RunProbeRaw(nestedSbxArgs, {L"vfs_spawn_app", cfgApp, L"checkmodule", cfgApp, cfgDll}));
}

TEST_F(EnforceTest, UndeclaredSiblingDllExcludedFromStaticLoader) {
    ASSERT_FALSE(VfsStaticAppPath().empty());
    ASSERT_FALSE(VfsStaticDllPath().empty());

    const auto ws = NewWorkspace();
    // Place BOTH `.exe` and `.dll` side-by-side in the SAME physical directory `<ws>\tools`,
    // but grant `-r` ONLY to `vfs_static_app.exe` (NOT `vfs_static_dll.dll`)!
    const std::wstring appPath = Join(ws, L"tools\\vfs_static_app.exe");
    const std::wstring dllPath = Join(ws, L"tools\\vfs_static_dll.dll");
    CopyBinaryFile(VfsStaticAppPath(), appPath);
    CopyBinaryFile(VfsStaticDllPath(), dllPath);

    // 1. Root process: staged into `exe_stage` without `vfs_static_dll.dll` -> fails with
    // STATUS_DLL_NOT_FOUND (0xC0000135) instead of loading the undeclared sibling DLL!
    const std::vector<std::wstring> rootCmd = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"-W", ws,
        L"-r", appPath,
        L"--",
        appPath,
    };
    EXPECT_NE(kOk, RunSandbox(rootCmd));

    // 2. Nested child `CreateProcessW`: also fails with kNotFound (mapped from STATUS_DLL_NOT_FOUND).
    const std::vector<std::wstring> nestedSbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"-W", ws,
        L"-r", ProbePath(),
        L"-r", appPath,
    };
    EXPECT_EQ(kNotFound, RunProbeRaw(nestedSbxArgs, {L"vfs_spawn_app", appPath, L"-", L"-", L"-"}));

    // 3. Control check: once `-r dllPath` IS granted, nested launch succeeds!
    std::vector<std::wstring> allowedArgs = nestedSbxArgs;
    allowedArgs.push_back(L"-r");
    allowedArgs.push_back(dllPath);
    EXPECT_EQ(kOk, RunProbeRaw(allowedArgs, {L"vfs_spawn_app", appPath, L"checkmodule", appPath, dllPath}));
}

TEST_F(EnforceTest, InheritedCfgCwdDotEnumerationAndReplaceFile) {
    const auto ws = NewWorkspace();
    const std::wstring sbxDir = (TempRoot() / L"sbx_cwd_rep").make_preferred().wstring();
    const std::wstring ovDir = Join(sbxDir, L"overlay");
    MakeDirs(ovDir);
    const std::wstring c1 = L"x64_windows-fastbuild";
    const std::wstring c2 = L"x64_windows-opt-exec-ST-999";

    const std::wstring c1Pkg = Join(ws, L"bazel-out\\" + c1 + L"\\pkg");
    const std::wstring c2Pkg = Join(ws, L"bazel-out\\" + c2 + L"\\pkg");
    MakeDirs(c1Pkg);
    MakeDirs(c2Pkg);

    const std::wstring realIn1 = Join(c1Pkg, L"in1.txt");
    const std::wstring realIn2 = Join(c2Pkg, L"in2.txt");
    WriteText(realIn1, "orig-c1");
    WriteText(Join(c1Pkg, L"undeclared.txt"), "secret");
    WriteText(realIn2, "orig-c2");

    const std::wstring cfgPkg = Join(ws, L"bazel-out\\cfg\\pkg");
    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", ProbePath(),
        L"-r", realIn1,
        L"-r", realIn2,
        L"-w", Join(cfgPkg, L"in1.txt"),
    };

    // 1. Denied write/ReplaceFileW on read-only mapped `bazel-out\cfg\pkg\in2.txt`
    // returns ERROR_ACCESS_DENIED (kDenied), not ERROR_PATH_NOT_FOUND, and leaves `realIn2` intact.
    EXPECT_EQ(kDenied, RunProbeRaw(
        sbxArgs,
        {L"vfs_replace_file", Join(cfgPkg, L"in2.txt"), Join(ws, L"ro_repl.tmp"), L"blocked"}));
    EXPECT_EQ("orig-c2", ReadText(realIn2));

    // 2. Atomic ReplaceFileW on writable mapped `bazel-out\cfg\pkg\in1.txt` copies up from
    // `<c1>` into `ovDir` and replaces cleanly without mutating `realIn1`!
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_replace_file", Join(cfgPkg, L"in1.txt"), Join(cfgPkg, L"in1.tmp"), L"replaced-upper"}));
    EXPECT_EQ("orig-c1", ReadText(realIn1));
    EXPECT_EQ("replaced-upper", ReadText(Join(ovDir, L"bazel-out\\cfg\\pkg\\in1.txt")));

    // 3. Parent SetCurrentDirectoryW(cfgPkg) + CreateProcessW(lpCurrentDirectory = NULL):
    // child sees virtual GetCurrentDirectoryW == cfgPkg AND handle/NT/Win32 "." enumeration
    // merges upper `in1.txt` + lower `in2.txt` while hiding `undeclared.txt`!
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_chdir_and_spawn", cfgPkg, ProbePath(), cfgPkg, L"in1.txt;in2.txt"}));
}

TEST_F(EnforceTest, NoFilterInputsDoesNotShadowDeclaredInputOrLeakSiblingDll) {
    ASSERT_FALSE(VfsStaticAppPath().empty());
    ASSERT_FALSE(VfsStaticDllPath().empty());

    const auto ws = NewWorkspace();
    const std::wstring targetCfg = L"x64_windows-fastbuild";
    const std::wstring execCfg = L"x64_windows-opt-exec-ST-777";

    // Undeclared leftover file in `targetCfg` (mapped first) vs declared `-r` input in `execCfg`.
    MakeDirs(Join(ws, L"bazel-out\\" + targetCfg + L"\\pkg"));
    MakeDirs(Join(ws, L"bazel-out\\" + execCfg + L"\\pkg"));
    WriteText(Join(ws, L"bazel-out\\" + targetCfg + L"\\pkg\\data.txt"), "stale-undeclared");
    const std::wstring declaredExecData = Join(ws, L"bazel-out\\" + execCfg + L"\\pkg\\data.txt");
    WriteText(declaredExecData, "declared-exec");

    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--no-filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", targetCfg,
        L"--map-config", execCfg,
        L"-r", declaredExecData,
    };
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_read_expect", Join(ws, L"bazel-out\\cfg\\pkg\\data.txt"), L"declared-exec"}));

    // Undeclared sibling DLL is also excluded under `-H --no-filter-inputs`.
    const std::wstring appPath = Join(ws, L"tools\\vfs_static_app.exe");
    const std::wstring dllPath = Join(ws, L"tools\\vfs_static_dll.dll");
    CopyBinaryFile(VfsStaticAppPath(), appPath);
    CopyBinaryFile(VfsStaticDllPath(), dllPath);
    EXPECT_NE(kOk, RunSandbox({
        L"-H",
        L"--no-filter-inputs",
        L"--write-overlay",
        L"-W", ws,
        L"-r", appPath,
        L"--",
        appPath,
    }));
}

TEST_F(EnforceTest, ConcreteConfigNestedLaunchAndExplicitBlockPrecedence) {
    ASSERT_FALSE(VfsStaticAppPath().empty());
    ASSERT_FALSE(VfsStaticDllPath().empty());

    const auto ws = NewWorkspace();
    const std::wstring c1 = L"x64_windows-opt-exec-ST-311";
    const std::wstring c2 = L"x64_windows-opt-exec-ST-322";

    const std::wstring c1App = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\vfs_static_app.exe");
    const std::wstring c2Dll = Join(ws, L"bazel-out\\" + c2 + L"\\bin\\vfs_static_dll.dll");
    CopyBinaryFile(VfsStaticAppPath(), c1App);
    CopyBinaryFile(VfsStaticDllPath(), c2Dll);

    const std::wstring cfgApp = Join(ws, L"bazel-out\\cfg\\bin\\vfs_static_app.exe");
    const std::wstring cfgDll = Join(ws, L"bazel-out\\cfg\\bin\\vfs_static_dll.dll");

    // 1. Nested child spawned via CONCRETE `<c1>` path (`c1App`, like a runfiles wrapper)
    // still stages into `exe_stage`, finds cross-config `<c2>` DLL, and reverse-maps
    // GetModuleFileNameA/W to `cfgApp` and `cfgDll`!
    const std::vector<std::wstring> concreteSpawnArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", ProbePath(),
        L"-r", c1App,
        L"-r", c2Dll,
    };
    EXPECT_EQ(kOk, RunProbeRaw(
        concreteSpawnArgs,
        {L"vfs_spawn_app", c1App, L"checkmodule", cfgApp, cfgDll}));

    // 2. Explicit `-b` on virtual `cfgDll` OR physical `c2Dll` overrides `-r` in both
    // root and nested `exe_stage` staging!
    std::vector<std::wstring> blockedVirtNested = concreteSpawnArgs;
    blockedVirtNested.push_back(L"-b");
    blockedVirtNested.push_back(cfgDll);
    EXPECT_EQ(kNotFound, RunProbeRaw(
        blockedVirtNested,
        {L"vfs_spawn_app", c1App, L"-", L"-", L"-"}));

    EXPECT_NE(kOk, RunSandbox({
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", c1App,
        L"-r", c2Dll,
        L"-b", c2Dll,
        L"--",
        cfgApp,
    }));
}

TEST_F(EnforceTest, StageOutputsDirectoryMoveAndNoReplaceLowerCollisions) {
    const auto ws = NewWorkspace();
    const std::wstring sbxDir = (TempRoot() / L"sbx_dir_move").make_preferred().wstring();
    const std::wstring ovDir = Join(sbxDir, L"overlay");
    MakeDirs(ovDir);
    const std::wstring c1 = L"x64_windows-fastbuild";

    const std::wstring c1Pkg = Join(ws, L"bazel-out\\" + c1 + L"\\pkg");
    const std::wstring c1LowerDir = Join(c1Pkg, L"lower_dir");
    MakeDirs(c1LowerDir);
    const std::wstring realExisting = Join(c1Pkg, L"existing.txt");
    WriteText(realExisting, "lower-orig");
    WriteText(Join(c1LowerDir, L"inside.txt"), "keep-me");

    const std::wstring cfgPkg = Join(ws, L"bazel-out\\cfg\\pkg");
    const std::wstring cfgExisting = Join(cfgPkg, L"existing.txt");
    const std::wstring cfgSrcTmp = Join(cfgPkg, L"tmp.txt");
    const std::wstring cfgTmpTree = Join(cfgPkg, L"tmp_tree");
    const std::wstring cfgOutTree = Join(cfgPkg, L"out_tree");

    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", c1,
        L"-r", ProbePath(),
        L"-r", realExisting,
        L"-r", Join(c1LowerDir, L"inside.txt"),
        L"-w", cfgExisting,
        L"-w", cfgOutTree,
    };

    // Create scratch file in overlay, then verify no-replace move & fail-if-exists copy
    // onto visible lower `cfgExisting` fail with kAlreadyExists instead of shadowing it!
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"write", cfgSrcTmp}));
    EXPECT_EQ(kAlreadyExists, RunProbeRaw(sbxArgs, {L"vfs_copy_fail_exists", cfgSrcTmp, cfgExisting}));
    EXPECT_EQ(kAlreadyExists, RunProbeRaw(sbxArgs, {L"vfs_move_noreplace", cfgSrcTmp, cfgExisting}));
    EXPECT_EQ("lower-orig", ReadText(realExisting));
    EXPECT_FALSE(std::filesystem::exists(Join(ovDir, L"bazel-out\\cfg\\pkg\\existing.txt")));

    // Pure-upper scratch directory created in overlay moves cleanly to declared `-w cfgOutTree`
    // inside `ovDir` without touching real execroot!
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_mkdir", cfgTmpTree}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"write", Join(cfgTmpTree, L"leaf.js")}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_move_noreplace", cfgTmpTree, cfgOutTree}));
    EXPECT_TRUE(std::filesystem::exists(Join(ovDir, L"bazel-out\\cfg\\pkg\\out_tree\\leaf.js")));
    EXPECT_FALSE(std::filesystem::exists(Join(ws, L"bazel-out\\cfg")));

    // Moving a lower-backed directory fails closed with kDenied!
    EXPECT_EQ(kDenied, RunProbeRaw(
        sbxArgs, {L"vfs_move_noreplace", Join(cfgPkg, L"lower_dir"), Join(cfgPkg, L"moved_lower")}));
    EXPECT_EQ("keep-me", ReadText(Join(c1LowerDir, L"inside.txt")));

    // Also verify `--overlay-dir` ancestor of `-W` is rejected and never deletes `-W`!
    const std::wstring nestedWs = Join(ws, L"sub_ws");
    MakeDirs(nestedWs);
    WriteText(Join(nestedWs, L"keep.txt"), "safe");
    EXPECT_NE(kOk, RunSandbox({
        L"-H",
        L"--write-overlay",
        L"--stage-outputs",
        L"--overlay-dir", ws,
        L"-W", nestedWs,
        L"-r", ProbePath(),
        L"--",
        ProbePath(), L"noop",
    }));
    EXPECT_EQ("safe", ReadText(Join(nestedWs, L"keep.txt")));
}

TEST_F(EnforceTest, MappedBatchScriptRootAndNestedRelativeSpawn) {
    const auto ws = NewWorkspace();
    const std::wstring sbxDir = (TempRoot() / L"sbx_bat_vfs").make_preferred().wstring();
    const std::wstring ovDir = Join(sbxDir, L"overlay");
    MakeDirs(ovDir);
    const std::wstring targetCfg = L"x64_windows-fastbuild";
    const std::wstring execCfg = L"x64_windows-opt-exec-ST-555";

    const std::wstring targetBin = Join(ws, L"bazel-out\\" + targetCfg + L"\\bin");
    const std::wstring execBin = Join(ws, L"bazel-out\\" + execCfg + L"\\bin");
    const std::wstring execSub = Join(execBin, L"sub");
    MakeDirs(targetBin);
    MakeDirs(execSub);

    const std::wstring realIn = Join(targetBin, L"in.txt");
    const std::wstring realRootBat = Join(execBin, L"tsc_wrap.bat");
    const std::wstring realSubCmd = Join(execSub, L"helper.cmd");
    WriteText(realIn, "ts-input-ok");

    // Nested `.cmd` script invoked via relative `bazel-out\cfg\bin\sub\helper.cmd`
    // AND an overlay-created `.bat` script invoked via relative `bazel-out\cfg\bin\gen.bat`.
    WriteText(
        realSubCmd,
        "@echo off\r\n"
        "set /p PAYLOAD=<\"%~1\"\r\n"
        "echo @echo off>\"bazel-out\\cfg\\bin\\gen.bat\"\r\n"
        "echo echo %~0:%PAYLOAD%^>\"%~2\">>\"bazel-out\\cfg\\bin\\gen.bat\"\r\n"
        "call \"bazel-out\\cfg\\bin\\gen.bat\"\r\n");

    // Root `.bat` tool launched by undetoured BazelSandbox.exe at virtual `bazel-out\cfg\...`:
    // verifies `%~0` preserves virtual `cfg` path (no `execCfg` leak) and spawns nested `.cmd`
    // via a real detoured child CreateProcessW(nullptr, "bazel-out\\cfg\\bin\\sub\\helper.cmd ...").
    WriteText(
        realRootBat,
        "@echo off\r\n"
        "set \"SELF=%~0\"\r\n"
        "if not \"%SELF:x64_windows-opt-exec-ST-555=%\"==\"%SELF%\" exit /b 91\r\n"
        "\"%~3\" vfs_spawn_cmdline \"bazel-out\\cfg\\bin\\sub\\helper.cmd\" \"%~1\" \"%~2\"\r\n"
        "if errorlevel 1 exit /b %errorlevel%\r\n");

    const std::wstring relCfgRootBat = L"bazel-out\\cfg\\bin\\tsc_wrap.bat";
    const std::wstring relCfgIn = L"bazel-out\\cfg\\bin\\in.txt";
    const std::wstring relCfgOut = L"bazel-out\\cfg\\bin\\out.txt";
    const std::wstring absCfgGenBat = Join(ws, L"bazel-out\\cfg\\bin\\gen.bat");
    const std::wstring absCfgOut = Join(ws, relCfgOut);

    wchar_t sysRootBuf[MAX_PATH] = {};
    const DWORD sysRootLen = GetWindowsDirectoryW(sysRootBuf, MAX_PATH);
    ASSERT_GT(sysRootLen, 0u);
    const std::wstring sysRoot(sysRootBuf, sysRootLen);

    const int rc = RunSandbox({
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", targetCfg,
        L"--map-config", execCfg,
        L"-r", sysRoot,
        L"-r", ProbePath(),
        L"-r", realRootBat,
        L"-r", realSubCmd,
        L"-r", realIn,
        L"-w", absCfgGenBat,
        L"-w", absCfgOut,
        L"--",
        relCfgRootBat,
        relCfgIn,
        relCfgOut,
        ProbePath(),
    });
    EXPECT_EQ(kOk, rc);

    const std::string stagedOut = ReadText(Join(ovDir, relCfgOut));
    EXPECT_NE(std::string::npos, stagedOut.find("bazel-out\\cfg\\bin\\sub\\helper.cmd:ts-input-ok"));
    EXPECT_EQ(std::string::npos, stagedOut.find("x64_windows-opt-exec"));
    EXPECT_FALSE(std::filesystem::exists(Join(ws, L"bazel-out\\cfg")));
}

TEST_F(EnforceTest, MappedDirectoryJunctionPreservesReparseSemanticsAndAvoidsDuplicateEnum) {
    const auto ws = NewWorkspace();
    const std::wstring sbxDir = (TempRoot() / L"sbx_cfg_junction").make_preferred().wstring();
    const std::wstring ovDir = Join(sbxDir, L"overlay");
    MakeDirs(ovDir);
    const std::wstring execCfg = L"x64_windows-opt-exec";

    // Mirror aspect_rules_js's pnpm virtual store layout under bazel-out\<execCfg>:
    // real store directory `store\yargs` + subdirectory `store\yargs\lib`, linked via
    // NTFS directory junction `runfiles\node_modules\yargs` -> `store\yargs`.
    const std::wstring realYargs = Join(ws, L"bazel-out\\" + execCfg + L"\\bin\\store\\yargs");
    const std::wstring realYargsLib = Join(realYargs, L"lib");
    MakeDirs(realYargsLib);
    WriteText(Join(realYargs, L"package.json"), "{\"name\":\"yargs\"}");
    WriteText(Join(realYargs, L"cliui.txt"), "ok");
    WriteText(Join(realYargsLib, L"esm.mjs"), "export default 1;");

    const std::wstring realRunfilesNm =
        Join(ws, L"bazel-out\\" + execCfg + L"\\bin\\runfiles\\node_modules");
    MakeDirs(realRunfilesNm);
    const std::wstring realJunction = Join(realRunfilesNm, L"yargs");
    ASSERT_TRUE(MakeJunction(realJunction, realYargs));

    const std::wstring cfgJunction =
        Join(ws, L"bazel-out\\cfg\\bin\\runfiles\\node_modules\\yargs");
    const std::wstring cfgJunctionLib = Join(cfgJunction, L"lib");
    const std::wstring cfgRealYargs = Join(ws, L"bazel-out\\cfg\\bin\\store\\yargs");
    const std::wstring cfgRealYargsLib = Join(cfgRealYargs, L"lib");

    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", execCfg,
        L"-r", ProbePath(),
        L"-r", realYargs,
        L"-r", realRunfilesNm,
    };

    // 1. Probing absent children inside the junction or a subdirectory traversed through
    // the junction must return FILE_NOT_FOUND (kNotFound, not PATH_NOT_FOUND) WITHOUT
    // materializing a plain directory at `overlay\...\yargs` that would shadow the junction!
    EXPECT_EQ(kNotFound, RunProbeRaw(
        sbxArgs, {L"vfs_read_errkind", Join(cfgJunction, L"absent.js")}));
    EXPECT_EQ(kNotFound, RunProbeRaw(
        sbxArgs, {L"vfs_read_errkind", Join(cfgJunctionLib, L"absent.mjs")}));
    EXPECT_FALSE(std::filesystem::exists(
        Join(ovDir, L"bazel-out\\cfg\\bin\\runfiles\\node_modules\\yargs")));

    // 2. Opening with FILE_FLAG_OPEN_REPARSE_POINT (lstat / readlink) sees
    // FILE_ATTRIBUTE_REPARSE_POINT, succeeds FSCTL_GET_REPARSE_POINT, AND rewrites
    // SubstituteName / PrintName from `<execCfg>` to virtual `bazel-out\cfg\...`!
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_check_reparse", cfgJunction, cfgRealYargs}));

    // 2b. Opening the mapped junction with MAXIMUM_ALLOWED succeeds read-only without
    // shadowing in `ovDir` and denies SetFileTime / FileDispositionInfo on Win32 + NT!
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_max_allowed_ro", cfgJunction}));
    EXPECT_FALSE(std::filesystem::exists(
        Join(ovDir, L"bazel-out\\cfg\\bin\\runfiles\\node_modules\\yargs")));

    // 3. Normal handle resolution (realpathSync.native / GetFinalPathNameByHandleW)
    // follows the junction to `store\yargs` (and `store\yargs\lib`) and canonicalizes
    // `<execCfg>` to `cfg`!
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_finalpath", cfgJunction, cfgRealYargs}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_finalpath", cfgJunctionLib, cfgRealYargsLib}));

    // 4. All 4 directory enumeration APIs (FindFirstFileW, GetFileInformationByHandleEx,
    // NtQueryDirectoryFile, NtQueryDirectoryFileEx) on both the junction and its
    // subdirectory emit each entry ONCE (no duplicate splicing) without creating any
    // backing directory in `ovDir`!
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs, {L"vfs_enum_exact", cfgJunction, L"*", L"cliui.txt;lib;package.json"}));
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs, {L"vfs_enum_exact", cfgJunctionLib, L"*", L"esm.mjs"}));
    EXPECT_FALSE(std::filesystem::exists(
        Join(ovDir, L"bazel-out\\cfg\\bin\\runfiles\\node_modules\\yargs")));
}

TEST_F(EnforceTest, StandaloneMappedAndScratchExesSkipUnnecessaryExeStageCopies) {
    const auto ws = NewWorkspace();
    const std::wstring sbxDir = (TempRoot() / L"sbx_go_no_stage").make_preferred().wstring();
    const std::wstring ovDir = Join(sbxDir, L"overlay");
    MakeDirs(ovDir);
    const std::wstring execCfg = L"x64_windows-opt-exec";

    // Place standalone PE `.exe` tools (with a sibling `.exe` and ZERO `.dll` files,
    // mirroring `rules_go` GoStdlib `builder.exe` / `compile.exe` / `asm.exe`) in both
    // lower `<execCfg>` and Layer 0 `overlay\`.
    const std::wstring realToolDir = Join(ws, L"bazel-out\\" + execCfg + L"\\bin\\gotool");
    CopyBinaryFile(ProbePath(), Join(realToolDir, L"builder.exe"));
    CopyBinaryFile(ProbePath(), Join(realToolDir, L"sibling_unused.exe"));

    const std::wstring ovStdlibToolDir =
        Join(ovDir, L"bazel-out\\cfg\\bin\\stdlib\\pkg\\tool\\windows_amd64");
    CopyBinaryFile(ProbePath(), Join(ovStdlibToolDir, L"asm.exe"));
    CopyBinaryFile(ProbePath(), Join(ovStdlibToolDir, L"compile.exe"));

    const std::wstring cfgBuilder = Join(ws, L"bazel-out\\cfg\\bin\\gotool\\builder.exe");
    const std::wstring cfgAsm =
        Join(ws, L"bazel-out\\cfg\\bin\\stdlib\\pkg\\tool\\windows_amd64\\asm.exe");

    // 1. Root launch of mapped `cfgBuilder` succeeds, canonicalizes GetModuleFileNameW
    // to `cfgBuilder`, and creates ZERO `exe_stage` copies!
    EXPECT_EQ(kOk, RunSandbox({
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", execCfg,
        L"-r", Join(realToolDir, L"builder.exe"),
        L"--",
        cfgBuilder,
        L"vfs_check_self_module",
        cfgBuilder,
    }));

    // 2. Nested spawn of both lower `cfgBuilder` and upper scratch `cfgAsm` succeeds,
    // canonicalizes GetModuleFileNameW to `bazel-out\cfg\...`, and still creates ZERO
    // `exe_stage` directories!
    const std::vector<std::wstring> nestedArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", execCfg,
        L"-r", ProbePath(),
        L"-r", Join(realToolDir, L"builder.exe"),
        L"-w", Join(ws, L"bazel-out\\cfg\\bin\\stdlib"),
    };
    EXPECT_EQ(kOk, RunProbeRaw(
        nestedArgs, {L"vfs_spawn_app", cfgBuilder, L"vfs_check_self_module", cfgBuilder, L"-"}));
    EXPECT_EQ(kOk, RunProbeRaw(
        nestedArgs, {L"vfs_spawn_app", cfgAsm, L"vfs_check_self_module", cfgAsm, L"-"}));

    EXPECT_FALSE(std::filesystem::exists(Join(sbxDir, L"exe_stage")));
    EXPECT_FALSE(std::filesystem::exists(ovDir + L".bzlsbx_exe_stage"));
}

TEST_F(EnforceTest, MultiConfigPrecedenceMaxAllowedAndUnquotedSpaceSpawn) {
    ASSERT_FALSE(VfsStaticAppPath().empty());
    ASSERT_FALSE(VfsStaticDllPath().empty());

    const auto ws = NewWorkspace();
    const std::wstring sbxDir = (TempRoot() / L"sbx_review_fixes").make_preferred().wstring();
    const std::wstring ovDir = Join(sbxDir, L"overlay");
    MakeDirs(ovDir);

    const std::wstring c1 = L"x64_windows-fastbuild-ST-101";
    const std::wstring c2 = L"x64_windows-opt-exec-ST-202";

    // (a) Link-rescue vs direct-declaration precedence across configs:
    // `c1` has an UNDECLARED junction `pkg\entry` -> declared `store_target` ("rescued-c1"),
    // while `c2` has a DIRECTLY declared directory `pkg\entry` ("direct-c2").
    const std::wstring c1StoreTarget = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\store_target");
    MakeDirs(c1StoreTarget);
    WriteText(Join(c1StoreTarget, L"val.txt"), "rescued-c1");
    const std::wstring c1Pkg = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\pkg");
    MakeDirs(c1Pkg);
    ASSERT_TRUE(MakeJunction(Join(c1Pkg, L"entry"), c1StoreTarget));

    // Also place an undeclared `secret.txt` in `c1\bin\shared_dir` while granting `-r` on
    // `c2\bin\shared_dir` (which does NOT contain `secret.txt`) to verify `stat` on
    // `bazel-out\cfg\bin\shared_dir\secret.txt` returns kNotFound instead of leaking attributes.
    const std::wstring c1Shared = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\shared_dir");
    const std::wstring c2Shared = Join(ws, L"bazel-out\\" + c2 + L"\\bin\\shared_dir");
    MakeDirs(c1Shared);
    MakeDirs(c2Shared);
    WriteText(Join(c1Shared, L"secret.txt"), "hidden-c1");
    WriteText(Join(c2Shared, L"visible.txt"), "visible-c2");

    const std::wstring c2Entry = Join(ws, L"bazel-out\\" + c2 + L"\\bin\\pkg\\entry");
    MakeDirs(c2Entry);
    WriteText(Join(c2Entry, L"val.txt"), "direct-c2");

    // (b) Per-config `exe_stage` DLL selection:
    // `c1\bin\appdir` has declared `vfs_static_app.exe` AND an UNDECLARED corrupt `vfs_static_dll.dll`.
    // `c2\bin\appdir` has the DECLARED valid `vfs_static_dll.dll`.
    const std::wstring c1App = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\appdir\\vfs_static_app.exe");
    const std::wstring c1BadDll = Join(ws, L"bazel-out\\" + c1 + L"\\bin\\appdir\\vfs_static_dll.dll");
    const std::wstring c2GoodDll = Join(ws, L"bazel-out\\" + c2 + L"\\bin\\appdir\\vfs_static_dll.dll");
    CopyBinaryFile(VfsStaticAppPath(), c1App);
    WriteText(c1BadDll, "corrupt-undeclared-dll");
    CopyBinaryFile(VfsStaticDllPath(), c2GoodDll);

    // (c) Unquoted relative `CreateProcessW` path containing spaces under `bazel-out\cfg\...`:
    const std::wstring c2SpaceExe =
        Join(ws, L"bazel-out\\" + c2 + L"\\bin\\sub dir with spaces\\space_probe.exe");
    CopyBinaryFile(ProbePath(), c2SpaceExe);

    // (d) Undeclared workspace file + external `-r` read-only file to verify MAXIMUM_ALLOWED:
    const std::wstring undeclaredMax = Join(ws, L"undeclared_max.txt");
    WriteText(undeclaredMax, "nope");
    const std::wstring extRoDir = (TempRoot() / L"ext_ro_max").make_preferred().wstring();
    MakeDirs(extRoDir);
    const std::wstring extRoFile = Join(extRoDir, L"readonly_tool.dat");
    WriteText(extRoFile, "ro-external");

    const std::wstring cfgApp = Join(ws, L"bazel-out\\cfg\\bin\\appdir\\vfs_static_app.exe");
    const std::wstring cfgDll = Join(ws, L"bazel-out\\cfg\\bin\\appdir\\vfs_static_dll.dll");

    const std::vector<std::wstring> sbxArgs = {
        L"-H",
        L"--filter-inputs",
        L"--write-overlay",
        L"--stage-outputs",
        L"--keep-overlay",
        L"--overlay-dir", ovDir,
        L"-W", ws,
        L"--map-config", c1,
        L"--map-config", c2,
        L"-r", ProbePath(),
        L"-r", c1StoreTarget,
        L"-r", c2Entry,
        L"-r", c2Shared,
        L"-r", c1App,
        L"-r", c2GoodDll,
        L"-r", c2SpaceExe,
        L"-r", extRoFile,
    };

    // (a1) Direct declaration in `c2` wins over undeclared rescue link in `c1`:
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_read_expect", Join(ws, L"bazel-out\\cfg\\bin\\pkg\\entry\\val.txt"), L"direct-c2"}));

    // (a2) Undeclared leaf in `c1` under a directory granted in `c2` stays hidden from stat:
    EXPECT_EQ(kNotFound, RunProbeRaw(
        sbxArgs,
        {L"stat", Join(ws, L"bazel-out\\cfg\\bin\\shared_dir\\secret.txt")}));

    // (b) `exe_stage` rejects `c1`'s undeclared corrupt DLL and stages `c2`'s declared valid DLL:
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_spawn_app", cfgApp, L"checkmodule", cfgApp, cfgDll}));

    // (c) Unquoted relative command line with spaces resolves across tokens via VFS:
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_spawn_unquoted",
         L"bazel-out\\cfg\\bin\\sub dir with spaces\\space_probe.exe --unquoted-noop-ok"}));

    // (d) MAXIMUM_ALLOWED on undeclared file fails with kNotFound, and on both external `-r`
    // files and mapped lower directories succeeds read-only while denying write/delete:
    EXPECT_EQ(kNotFound, RunProbeRaw(sbxArgs, {L"vfs_max_allowed_ro", undeclaredMax}));
    EXPECT_EQ(kOk, RunProbeRaw(sbxArgs, {L"vfs_max_allowed_ro", extRoFile}));
    EXPECT_EQ("ro-external", ReadText(extRoFile));
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"vfs_max_allowed_ro", Join(ws, L"bazel-out\\cfg\\bin\\shared_dir")}));

    // (e) NtQueryAttributesFile / NtQueryFullAttributesFile and CreateProcessAsUserW
    // resolve virtual `bazel-out\cfg\...` paths without buffer leaks and with full
    // `exe_stage` + Detours child injection:
    for (const wchar_t* verb : {L"ntqueryattr", L"ntqueryfullattr"}) {
        EXPECT_EQ(kOk, RunProbeRaw(
            sbxArgs,
            {verb, Join(ws, L"bazel-out\\cfg\\bin\\shared_dir\\visible.txt")})) << verb;
        EXPECT_EQ(kNotFound, RunProbeRaw(
            sbxArgs,
            {verb, Join(ws, L"bazel-out\\cfg\\bin\\shared_dir\\secret.txt")})) << verb;
    }
    EXPECT_EQ(kOk, RunProbeRaw(
        sbxArgs,
        {L"spawn_as_user_w", L"null", cfgApp, L"checkmodule", cfgApp, cfgDll}));
}

}  // namespace
}  // namespace bsx
