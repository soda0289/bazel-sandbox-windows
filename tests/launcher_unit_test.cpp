// launcher_unit_test.cpp - Unit tests for pure BazelSandbox launcher modules.

#include "cli_options.h"
#include "denial_summary.h"
#include "launcher_manifest.h"
#include "launcher_paths.h"
#include "overlay_store.h"
#include "stats_writer.h"
#include "tool_resolver.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace bazelsandbox {
namespace {

struct ScopedTempFile {
    std::wstring path;
    ~ScopedTempFile() {
        if (!path.empty()) DeleteFileW(path.c_str());
    }
};

struct ScopedTempTree {
    std::wstring path;
    ~ScopedTempTree() {
        if (!path.empty()) RemoveTreeRecursive(path);
    }
};

TEST(LauncherPathsTest, PrefixAndParentPredicatesHandleTrailingSlashesAndBoundaries) {
    EXPECT_TRUE(PathEqualsOrdinalIgnoreCase(L"C:\\ws\\repo\\", L"c:\\WS\\repo"));
    EXPECT_TRUE(PathEqualsOrdinalIgnoreCase(L"C:\\", L"c:\\"));
    EXPECT_FALSE(PathEqualsOrdinalIgnoreCase(L"C:\\ws\\repo", L"C:\\ws\\repo2"));

    EXPECT_TRUE(IsStrictlyUnder(L"D:\\ws\\sub\\a.txt", L"d:\\ws\\"));
    EXPECT_FALSE(IsStrictlyUnder(L"D:\\ws", L"D:\\ws"));
    EXPECT_FALSE(IsStrictlyUnder(L"D:\\ws_other\\a.txt", L"D:\\ws"));
    EXPECT_TRUE(IsSameOrUnder(L"D:\\ws", L"d:\\ws\\"));

    EXPECT_EQ(ParentDir(L"C:\\stats.out"), L"C:\\");
    EXPECT_EQ(ParentDir(L"D:\\ws\\pkg\\out\\a.obj"), L"D:\\ws\\pkg\\out");
    EXPECT_EQ(ToExtendedPath(L"C:\\dir\\file"), L"\\\\?\\C:\\dir\\file");
    EXPECT_EQ(ToExtendedPath(L"\\\\srv\\share\\dir"), L"\\\\?\\UNC\\srv\\share\\dir");
}

TEST(CliOptionsTest, ParsesFlagsResponseFilesAndRejectsInvalidCombinations) {
    // Write a temporary UTF-8 response file with BOM and CRLF lines.
    wchar_t tmpDir[MAX_PATH]{};
    ASSERT_GT(GetTempPathW(MAX_PATH, tmpDir), 0u);
    ScopedTempFile rspGuard{std::wstring(tmpDir) + L"bzlsbx_launcher_unit_" +
                            std::to_wstring(GetCurrentProcessId()) + L".rsp"};
    {
        std::ofstream f(rspGuard.path.c_str(), std::ios::binary);
        const char kBomAndFlags[] =
            "\xEF\xBB\xBF-T\r\n"
            "45\r\n"
            "-N\r\n"
            "--permissive\r\n"
            "--no-write-overlay\r\n";
        f.write(kBomAndFlags, sizeof(kBomAndFlags) - 1);
    }

    ParseResult res = TryParseOptions({
        L"@" + rspGuard.path,
        L"-W", L"C:\\Windows",
        L"--", L"cmd.exe", L"/c", L"@rsp_after_dashdash_stays_literal"
    });

    ASSERT_EQ(res.status, ParseStatus::Ok) << res.error;
    EXPECT_EQ(res.options.timeoutSecs, 45u);
    EXPECT_EQ(res.options.networkPolicy, 1);
    EXPECT_FALSE(res.options.hermetic);
    EXPECT_FALSE(res.options.filterInputs);
    EXPECT_FALSE(res.options.writeOverlay);
    ASSERT_EQ(res.options.args.size(), 3u);
    EXPECT_EQ(res.options.args[2], L"@rsp_after_dashdash_stays_literal");

    // Flag ordering: last flag wins between --permissive, -H, and --filter-inputs.
    ParseResult reEnabled = TryParseOptions({
        L"--permissive", L"--filter-inputs", L"--", L"tool.exe"
    });
    ASSERT_EQ(reEnabled.status, ParseStatus::Ok);
    EXPECT_TRUE(reEnabled.options.hermetic);
    EXPECT_TRUE(reEnabled.options.filterInputs);

    ParseResult dashHAfPerms = TryParseOptions({
        L"--permissive", L"-H", L"--", L"tool.exe"
    });
    ASSERT_EQ(dashHAfPerms.status, ParseStatus::Ok);
    EXPECT_TRUE(dashHAfPerms.options.hermetic);
    EXPECT_FALSE(dashHAfPerms.options.filterInputs);

    // Invalid UTF-8 in @response file fails cleanly.
    ScopedTempFile badUtf8Guard{std::wstring(tmpDir) + L"bzlsbx_bad_utf8_" +
                                std::to_wstring(GetCurrentProcessId()) + L".rsp"};
    {
        std::ofstream f(badUtf8Guard.path.c_str(), std::ios::binary);
        const unsigned char kInvalidUtf8[] = {0xFF, 0xFE, '\n'};
        f.write(reinterpret_cast<const char*>(kInvalidUtf8), sizeof(kInvalidUtf8));
    }
    ParseResult badRsp = TryParseOptions({L"@" + badUtf8Guard.path, L"--", L"tool.exe"});
    EXPECT_EQ(badRsp.status, ParseStatus::Error);

    // Mutually exclusive -N and -n.
    ParseResult badNet = TryParseOptions({L"-N", L"-n", L"--", L"tool.exe"});
    EXPECT_EQ(badNet.status, ParseStatus::Error);

    // Missing -- separator.
    ParseResult noSep = TryParseOptions({L"-N"});
    EXPECT_EQ(noSep.status, ParseStatus::Error);

    // Help flag returns HelpRequested without exiting.
    ParseResult help = TryParseOptions({L"-h"});
    EXPECT_EQ(help.status, ParseStatus::HelpRequested);
}

TEST(CliOptionsTest, ClearEnvAndEnvOverridesBuildSortedUnicodeBlock) {
    ParseResult ok = TryParseOptions({
        L"-e",
        L"-E", L"Z_KEY=last",
        L"-E", L"A_KEY=first",
        L"-E", L"EMPTY_VAL=",
        L"-E", L"MULTI_EQ=a=b=c",
        L"--", L"tool.exe"
    });
    ASSERT_EQ(ok.status, ParseStatus::Ok) << ok.error;
    EXPECT_TRUE(ok.options.clearEnv);
    ASSERT_EQ(ok.options.envOverrides.size(), 4u);

    ParseResult longClear = TryParseOptions({L"--clear-env", L"--", L"tool.exe"});
    ASSERT_EQ(longClear.status, ParseStatus::Ok);
    EXPECT_TRUE(longClear.options.clearEnv);

    // Malformed -E values (missing '=' or empty key) fail cleanly.
    EXPECT_EQ(TryParseOptions({L"-E", L"NO_EQUALS", L"--", L"tool.exe"}).status,
              ParseStatus::Error);
    EXPECT_EQ(TryParseOptions({L"-E", L"=bad", L"--", L"tool.exe"}).status,
              ParseStatus::Error);

    auto splitBlock = [](const std::vector<wchar_t>& blk) {
        std::vector<std::wstring> entries;
        size_t i = 0;
        while (i < blk.size() && blk[i] != L'\0') {
            size_t end = i;
            while (end < blk.size() && blk[end] != L'\0') ++end;
            entries.emplace_back(blk.data() + i, end - i);
            i = end + 1;
        }
        return entries;
    };

    // 1. Empty cleared block is double-NUL "\0\0".
    const wchar_t kSampleParent[] =
        L"=D:=D:\\ws\0"
        L"Path=C:\\OldPath\0"
        L"KEEP_ME=yes\0";
    std::vector<wchar_t> emptyCleared =
        BuildChildEnvironmentBlock(/*clearEnv=*/true, {}, kSampleParent);
    ASSERT_EQ(emptyCleared.size(), 2u);
    EXPECT_EQ(emptyCleared[0], L'\0');
    EXPECT_EQ(emptyCleared[1], L'\0');

    // 2. Cleared block + case-insensitive override replacement + sorted order.
    std::vector<wchar_t> customCleared = BuildChildEnvironmentBlock(
        /*clearEnv=*/true,
        {L"zVar=9", L"AVar=1", L"avar=2", L"Empty="},
        kSampleParent);
    ASSERT_GE(customCleared.size(), 2u);
    EXPECT_EQ(customCleared[customCleared.size() - 1], L'\0');
    EXPECT_EQ(customCleared[customCleared.size() - 2], L'\0');
    std::vector<std::wstring> clearedEntries = splitBlock(customCleared);
    ASSERT_EQ(clearedEntries.size(), 3u);
    EXPECT_EQ(clearedEntries[0], L"avar=2");
    EXPECT_EQ(clearedEntries[1], L"Empty=");
    EXPECT_EQ(clearedEntries[2], L"zVar=9");

    // 3. Inherited block preserves hidden `=D:=...` entries and replaces `Path` case-insensitively.
    std::vector<wchar_t> inheritedOverride = BuildChildEnvironmentBlock(
        /*clearEnv=*/false,
        {L"PATH=C:\\CustomBin"},
        kSampleParent);
    std::vector<std::wstring> inheritedEntries = splitBlock(inheritedOverride);
    ASSERT_EQ(inheritedEntries.size(), 3u);
    EXPECT_EQ(inheritedEntries[0], L"=D:=D:\\ws");
    EXPECT_EQ(inheritedEntries[1], L"KEEP_ME=yes");
    EXPECT_EQ(inheritedEntries[2], L"PATH=C:\\CustomBin");

    // 4. TryGetEffectiveEnvVar honors clearEnv and last case-insensitive -E override.
    LauncherOptions envOpts;
    envOpts.clearEnv = true;
    envOpts.envOverrides = {L"Path=C:\\First", L"pAtH=C:\\Second"};
    std::wstring val;
    EXPECT_TRUE(TryGetEffectiveEnvVar(envOpts, L"PATH", val));
    EXPECT_EQ(val, L"C:\\Second");
    EXPECT_FALSE(TryGetEffectiveEnvVar(envOpts, L"SYSTEMROOT", val));

    // Unsigned integer edge cases.
    uint32_t v = 0;
    EXPECT_TRUE(TryParseUint32(L"0", v));
    EXPECT_TRUE(TryParseUint32(L"4294967295", v));
    EXPECT_EQ(v, UINT32_MAX);
    EXPECT_FALSE(TryParseUint32(L"4294967296", v));
    EXPECT_FALSE(TryParseUint32(L"-1", v));
    EXPECT_FALSE(TryParseUint32(L" 10", v));
    EXPECT_EQ(ClampSecondsToTimeoutMs(0), INFINITE);
    EXPECT_EQ(ClampSecondsToTimeoutMs(UINT32_MAX), INFINITE - 1);
}

TEST(CliOptionsTest, BuildChildCommandLineEscapesNormalToolsAndPreservesCmdVerbatim) {
    EXPECT_EQ(
        BuildChildCommandLine({L"C:\\Program Files\\tool.exe", L"plain", L"", L"a \"b\"\\", L"x y"}),
        L"\"C:\\Program Files\\tool.exe\" plain \"\" \"a \\\"b\\\"\\\\\" \"x y\"");

    // cmd.exe keeps arguments after argv0 verbatim so quotes around '+' paths survive.
    EXPECT_EQ(
        BuildChildCommandLine({L"C:\\Windows\\System32\\CMD.EXE", L"/d", L"/c", L"copy \"a+b.h\" \"out.h\""}),
        L"C:\\Windows\\System32\\CMD.EXE /d /c copy \"a+b.h\" \"out.h\"");
}

TEST(StatsWriterTest, EncodesExecutionStatisticsProtobufWireFormat) {
    JobAccountingStats s;
    s.utimeSec = 2;
    s.utimeUsec = 300;
    s.maxrssKb = 1024;
    // Zero fields (stime, inblock, oublock) must be omitted per proto3 rules.
    const std::string wire = EncodeExecutionStatisticsProto(s);
    ASSERT_GE(wire.size(), 2u);
    // Outer tag: field 1, wire type 2 (0x0A), followed by inner payload length.
    EXPECT_EQ(static_cast<uint8_t>(wire[0]), 0x0Au);
    EXPECT_EQ(static_cast<size_t>(static_cast<uint8_t>(wire[1])), wire.size() - 2u);

    // Empty stats still emits the outer ResourceUsage submessage (length 0) so
    // Bazel's hasResourceUsage() returns true.
    const std::string emptyWire = EncodeExecutionStatisticsProto(JobAccountingStats{});
    ASSERT_EQ(emptyWire.size(), 2u);
    EXPECT_EQ(static_cast<uint8_t>(emptyWire[0]), 0x0Au);
    EXPECT_EQ(static_cast<uint8_t>(emptyWire[1]), 0x00u);
}

struct OddChunkStream {
    std::vector<uint8_t> data;
    size_t pos = 0;
    size_t step = 7;  // prime odd byte size to split UTF-16 code units across reads
};

bool ReadOddChunks(void* ctx, void* dst, size_t maxBytes, size_t& bytesRead) {
    auto* s = static_cast<OddChunkStream*>(ctx);
    if (s->pos >= s->data.size()) {
        bytesRead = 0;
        return true;
    }
    size_t n = s->data.size() - s->pos;
    if (n > s->step) n = s->step;
    if (n > maxBytes) n = maxBytes;
    std::memcpy(dst, s->data.data() + s->pos, n);
    s->pos += n;
    bytesRead = n;
    return true;
}

TEST(DenialSummaryTest, ReassemblesOddByteUtf16ChunksIgnoresSpoofedAllowAndDeduplicates) {
    const std::wstring report =
        L"[pid=101] ALLOW READ C:\\tricky] DENY READ fake.txt\r\n"
        L"[pid=101] DENY READ D:\\ws\\secret.txt\r\n"
        L"[pid=202] DENY WRITE D:\\ws\\readonly.txt\n"
        L"[pid=303] DENY READ D:\\ws\\secret.txt\r\n"
        L"[pid=404] DENY NETWORK 8.8.8.8:443\r\n";

    OddChunkStream stream;
    stream.data.resize(report.size() * sizeof(wchar_t));
    std::memcpy(stream.data.data(), report.data(), stream.data.size());

    const std::wstring summary = FormatDenialSummaryFromReader(&ReadOddChunks, &stream, /*maxUnique=*/2);
    EXPECT_NE(summary.find(L"denied accesses (3 unique, 4 total):"), std::wstring::npos) << summary;
    EXPECT_NE(summary.find(L"  DENY READ D:\\ws\\secret.txt (x2)\n"), std::wstring::npos) << summary;
    EXPECT_NE(summary.find(L"  DENY WRITE D:\\ws\\readonly.txt\n"), std::wstring::npos) << summary;
    EXPECT_NE(summary.find(L"1 more unique denied accesses omitted"), std::wstring::npos) << summary;
    EXPECT_EQ(summary.find(L"fake.txt"), std::wstring::npos) << summary;
}

TEST(ToolResolverTest, FiltersSystemRootOsPathStrictlyUnderWindowsDir) {
    const std::wstring raw =
        L"%SystemRoot%\\System32;"
        L"\"%windir%\\System32\\WindowsPowerShell\\v1.0\\\";"
        L"C:\\Program Files\\Git\\cmd;"
        L"%UNEXPANDED_TOKEN%\\bin;"
        L"%SYSTEMROOT%\\system32";  // duplicate with different case

    const auto entries = ParseSystemRootScopedPathEntries(raw, L"C:\\Windows\\");
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_TRUE(PathEqualsOrdinalIgnoreCase(entries[0], L"C:\\Windows\\System32"));
    EXPECT_TRUE(PathEqualsOrdinalIgnoreCase(
        entries[1], L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0"));
}

TEST(LauncherManifestTest, ComputesShallowestFirstOutputDirsExcludingBlockedAndWrapsPayload) {
    const std::vector<std::wstring> writable = {
        L"D:\\ws\\bazel-out\\cfg\\bin\\pkg\\sub\\out.obj",
        L"D:\\ws\\bazel-out\\cfg\\bin\\blocked_pkg\\out.obj",
    };
    const std::vector<std::wstring> blocked = {
        L"D:\\ws\\bazel-out\\cfg\\bin\\blocked_pkg",
    };
    const auto dirs = ComputeOutputParentDirs(writable, blocked, L"D:\\ws");
    ASSERT_EQ(dirs.size(), 5u);
    EXPECT_EQ(dirs[0], L"D:\\ws\\bazel-out");
    EXPECT_EQ(dirs[1], L"D:\\ws\\bazel-out\\cfg");
    EXPECT_EQ(dirs[2], L"D:\\ws\\bazel-out\\cfg\\bin");
    EXPECT_EQ(dirs[3], L"D:\\ws\\bazel-out\\cfg\\bin\\pkg");
    EXPECT_EQ(dirs[4], L"D:\\ws\\bazel-out\\cfg\\bin\\pkg\\sub");

    const std::vector<uint8_t> fakeManifest = {0xAA, 0xBB, 0xCC, 0xDD};
    const std::vector<uint8_t> wrapped = WrapManifestPayload(fakeManifest);
    ASSERT_EQ(wrapped.size(), 12u);
    uint32_t totalSize = 0;
    uint32_t handleCount = 99;
    std::memcpy(&totalSize, wrapped.data(), 4);
    std::memcpy(&handleCount, wrapped.data() + 4, 4);
    EXPECT_EQ(totalSize, 12u);
    EXPECT_EQ(handleCount, 0u);
    EXPECT_EQ(wrapped[8], 0xAAu);
    EXPECT_EQ(wrapped[11], 0xDDu);
}

TEST(OverlayStoreTest, SetupAndRemoveTreeRecursiveHandlesReadOnlyFilesAndNestedDirs) {
    wchar_t tmpBuf[MAX_PATH]{};
    ASSERT_GT(GetTempPathW(MAX_PATH, tmpBuf), 0u);
    std::wstring tmpRoot = ToAbsoluteOrDie(tmpBuf);
    while (tmpRoot.size() > 3 && tmpRoot.back() == L'\\') {
        tmpRoot.pop_back();
    }
    ScopedTempTree baseGuard{tmpRoot + L"\\bzlsbx_rm_unit_" +
                             std::to_wstring(GetCurrentProcessId())};
    RemoveTreeRecursive(baseGuard.path);

    ScopedTempTree wsGuard{tmpRoot + L"\\bzlsbx_fake_ws_" +
                           std::to_wstring(GetCurrentProcessId())};
    RemoveTreeRecursive(wsGuard.path);
    ASSERT_TRUE(CreateDirectoryW(wsGuard.path.c_str(), nullptr) ||
                GetLastError() == ERROR_ALREADY_EXISTS);

    WriteOverlayStore store = SetupWriteOverlayRoot(baseGuard.path, L"", wsGuard.path);
    ASSERT_FALSE(store.overlayRoot.empty());
    ASSERT_FALSE(store.cleanupWrapper.empty());
    EXPECT_TRUE(IsNonReparseDirectory(store.overlayRoot));

    const std::wstring nestedDir = store.overlayRoot + L"\\nested_a\\nested_b";
    ASSERT_TRUE(CreateDirectoryW((store.overlayRoot + L"\\nested_a").c_str(), nullptr));
    ASSERT_TRUE(CreateDirectoryW(nestedDir.c_str(), nullptr));
    const std::wstring roFile = nestedDir + L"\\readonly.txt";
    {
        HANDLE h = CreateFileW(roFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_READONLY, nullptr);
        ASSERT_NE(h, INVALID_HANDLE_VALUE);
        CloseHandle(h);
    }

    CleanupWriteOverlay(store.cleanupWrapper);
    EXPECT_EQ(GetFileAttributesW(store.cleanupWrapper.c_str()), INVALID_FILE_ATTRIBUTES);

    RemoveTreeRecursive(baseGuard.path);
    EXPECT_EQ(GetFileAttributesW(baseGuard.path.c_str()), INVALID_FILE_ATTRIBUTES);
}

TEST(LauncherManifestTest, CreatesOutputParentsBeforeAllocatingOverlayDirUnderUncreatedOutputParent) {
    wchar_t tmpBuf[MAX_PATH]{};
    ASSERT_GT(GetTempPathW(MAX_PATH, tmpBuf), 0u);
    std::wstring tmpRoot = ToAbsoluteOrDie(tmpBuf);
    while (tmpRoot.size() > 3 && tmpRoot.back() == L'\\') {
        tmpRoot.pop_back();
    }
    ScopedTempTree wsGuard{tmpRoot + L"\\bzlsbx_manifest_order_" +
                           std::to_wstring(GetCurrentProcessId())};
    RemoveTreeRecursive(wsGuard.path);
    ASSERT_TRUE(CreateDirectoryW(wsGuard.path.c_str(), nullptr));

    LauncherOptions opts;
    opts.workingDir = wsGuard.path;
    opts.writableFiles = {wsGuard.path + L"\\out\\result.obj"};
    opts.overlayDir = wsGuard.path + L"\\out\\scratch";
    opts.writeOverlay = true;

    // 1. Invalid -r scope fails BEFORE allocating the overlay directory on disk.
    LauncherOptions badOpts = opts;
    badOpts.readonlyFiles = {L"\\\\?\\"};
    WriteOverlayStore badStore;
    std::vector<uint8_t> badManifest;
    std::wstring badErr;
    EXPECT_FALSE(BuildSandboxManifest(
        badOpts, L"C:\\Windows\\System32\\cmd.exe", "C:\\fake\\DetoursServices.dll",
        L"", 0, badStore, /*createOutputDirsOnDisk=*/true, nullptr, nullptr,
        badManifest, badErr));
    EXPECT_TRUE(badStore.overlayRoot.empty());
    EXPECT_EQ(GetFileAttributesW((wsGuard.path + L"\\out").c_str()), INVALID_FILE_ATTRIBUTES);

    // 2. Valid invocation creates <ws>\out first, then allocates <ws>\out\scratch\bzlsbx-...
    WriteOverlayStore store;
    std::vector<uint8_t> manifest;
    std::wstring err;
    ASSERT_TRUE(BuildSandboxManifest(
        opts, L"C:\\Windows\\System32\\cmd.exe", "C:\\fake\\DetoursServices.dll",
        L"", 0, store, /*createOutputDirsOnDisk=*/true, nullptr, nullptr,
        manifest, err)) << err;
    EXPECT_FALSE(store.overlayRoot.empty());
    EXPECT_TRUE(IsNonReparseDirectory(store.overlayRoot));
    CleanupWriteOverlay(store.cleanupWrapper);
}

}  // namespace
}  // namespace bazelsandbox
