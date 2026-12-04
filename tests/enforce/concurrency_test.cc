// Concurrency & stress suite for BazelSandbox.
//
// Exercises multi-thread and multi-process contention across:
//   1. Copy-on-write failure propagation (sharing violations never truncate files)
//   2. Barrier-synchronized multi-thread simultaneous CoW copy-up
//   3. Event-synchronized cross-process simultaneous CoW copy-up & stage cleanup
//   4. Concurrent readers racing CoW copy-up + appends (never torn or empty)
//   5. Rapid multi-thread file/find/NT handle churn vs g_handleOverlayLock + HeapLock
//   6. Concurrent directory enumeration (distinct & shared handles) under overlay churn
//   7. Concurrent SetCurrentDirectoryW vs GetCurrentDirectoryW/A backing-path hiding
//   8. Multi-process -D denial log atomicity, concurrent -N Winsock checks, and
//      -T Job Object termination + drain on active grandchild process trees

#include "tests/enforce/enforce_harness.h"

#include <sstream>
#include <string>
#include <vector>

namespace bsx {
namespace {

using ConcurrencyTest = EnforceTest;

bool DirectoryIsEmpty(const std::wstring& dir) {
    std::error_code ec;
    if (!std::filesystem::exists(std::filesystem::path(dir), ec)) return true;
    return std::filesystem::is_empty(std::filesystem::path(dir), ec);
}

// 1. Regression guard for B1: when the lower-layer file is locked without
// FILE_SHARE_READ so copy-up cannot read it, OPEN_ALWAYS / write opens must
// surface the sharing error rather than silently creating a 0-byte upper file.
TEST_F(ConcurrencyTest, CopyUpSharingViolationSurfacesWithoutTruncatingFile) {
    const std::wstring ws = NewWorkspace();
    const std::wstring seed = Join(ws, L"seed.txt");

    // Hold seed.txt open exclusively (dwShareMode = 0) in the test host process.
    HANDLE lockHandle = CreateFileW(
        seed.c_str(), GENERIC_READ | GENERIC_WRITE,
        /*dwShareMode=*/0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    ASSERT_NE(lockHandle, INVALID_HANDLE_VALUE);

    const int rcOpenAlways = RunProbeRawTimed(
        {L"-W", ws, L"--write-overlay"},
        {L"openalwaysappend", seed, L"-extra"},
        12000);
    const int rcOpenExisting = RunProbeRawTimed(
        {L"-W", ws, L"--write-overlay"},
        {L"openexistingappend", seed, L"-extra"},
        12000);
    const int rcExactStatus = RunProbeRawTimed(
        {L"-W", ws, L"--write-overlay"},
        {L"expectsharingviolation", seed},
        12000);

    CloseHandle(lockHandle);

    EXPECT_EQ(rcOpenAlways, kOtherError);
    EXPECT_EQ(rcOpenExisting, kOtherError);
    EXPECT_EQ(rcExactStatus, kOk);
    EXPECT_EQ(ReadText(seed), "seed-data");

    // Once unlocked, copy-up + append succeeds and preserves "seed-data".
    EXPECT_EQ(
        RunProbeRawTimed(
            {L"-W", ws, L"--write-overlay"},
            {L"openalwaysappend", seed, L"-ok"},
            12000),
        kOk);
    EXPECT_EQ(ReadText(seed), "seed-data");
}

// 1b. Regression guard: failed TRUNCATE_EXISTING opens (invalid access or
// reader sharing collision) must never leave a 0-byte empty upper file visible,
// and concurrent no-replace hardlinks (Win32 + NT) must report exactly 1 winner.
TEST_F(ConcurrencyTest, TruncateFailurePreservesBytesAndHardLinkCollisionReportsSingleWinner) {
    const std::wstring ws = NewWorkspace();
    const std::wstring srcA = Join(ws, L"hl_src_a.txt");
    const std::wstring srcB = Join(ws, L"hl_src_b.txt");
    WriteText(srcA, "source-alpha");
    WriteText(srcB, "source-beta");

    for (int i = 0; i < 20; ++i) {
        WriteText(Join(ws, L"trunc_" + std::to_wstring(i) + L".txt"), "seed-data");
    }

    EXPECT_EQ(
        RunProbeRawTimed(
            {L"-W", ws, L"--write-overlay"},
            {L"mttruncatefail", ws, L"20"},
            15000),
        kOk);
    for (int i = 0; i < 20; ++i) {
        EXPECT_EQ(ReadText(Join(ws, L"trunc_" + std::to_wstring(i) + L".txt")), "seed-data");
    }

    EXPECT_EQ(
        RunProbeRawTimed(
            {L"-W", ws, L"--write-overlay"},
            {L"mthardlinkrace", ws, srcA, srcB, L"20"},
            15000),
        kOk);
    EXPECT_FALSE(Exists(Join(ws, L"hl_win32_0.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"hl_nt_0.txt")));
}

// 2. 8 threads released simultaneously on a Win32 SYNCHRONIZATION_BARRIER
// trigger CoW copy-up on a read-only lower file and append markers.
TEST_F(ConcurrencyTest, MultiThreadSimultaneousCopyUpPreservesSeedAndAllAppends) {
    const std::wstring ws = NewWorkspace();
    const std::wstring seed = Join(ws, L"seed.txt");

    // Mark lower file READONLY (matching Bazel's bazel-out artifacts).
    DWORD origAttrs = GetFileAttributesW(seed.c_str());
    ASSERT_NE(origAttrs, INVALID_FILE_ATTRIBUTES);
    ASSERT_TRUE(SetFileAttributesW(seed.c_str(), origAttrs | FILE_ATTRIBUTE_READONLY));

    const int rc = RunProbeRawTimed(
        {L"-W", ws, L"--write-overlay"},
        {L"mtappend", seed, L"8"},
        15000);

    SetFileAttributesW(seed.c_str(), origAttrs);

    EXPECT_EQ(rc, kOk);
    EXPECT_EQ(ReadText(seed), "seed-data");
}

// 3. 4 child processes synchronized on a named Win32 event simultaneously
// promote the same read-only lower file and create sibling files under an
// overlapping upper subdirectory.
TEST_F(ConcurrencyTest, CrossProcessSimultaneousCopyUpAndStageIsolation) {
    const std::wstring ws = NewWorkspace();
    const std::wstring seed = Join(ws, L"seed.txt");
    const std::wstring ovParent = Join(TempRoot().wstring(), L"ov_mp");
    MakeDirs(ovParent);

    DWORD origAttrs = GetFileAttributesW(seed.c_str());
    ASSERT_NE(origAttrs, INVALID_FILE_ATTRIBUTES);
    ASSERT_TRUE(SetFileAttributesW(seed.c_str(), origAttrs | FILE_ATTRIBUTE_READONLY));

    const int rc = RunProbeRawTimed(
        {L"-W", ws, L"--write-overlay", L"--overlay-dir", ovParent},
        {L"mtprocappend", seed, L"4"},
        15000);

    SetFileAttributesW(seed.c_str(), origAttrs);

    EXPECT_EQ(rc, kOk);
    EXPECT_EQ(ReadText(seed), "seed-data");
    EXPECT_FALSE(Exists(Join(ws, L"mp_shared_sub")));
    EXPECT_TRUE(DirectoryIsEmpty(ovParent));
}

// 4. Reader threads continuously open, read, and close a lower file while 4
// writer threads trigger copy-up and append 40 markers each; readers must never
// observe NOT_FOUND, 0 bytes, or partial markers.
TEST_F(ConcurrencyTest, ConcurrentReadsDuringCopyUpNeverObserveTornOrEmptyFile) {
    const std::wstring ws = NewWorkspace();
    const std::wstring seed = Join(ws, L"seed.txt");

    EXPECT_EQ(
        RunProbeRawTimed(
            {L"-W", ws, L"--write-overlay"},
            {L"mtreadwhilewrite", seed, L"4", L"40"},
            15000),
        kOk);
    EXPECT_EQ(ReadText(seed), "seed-data");
}

// 5. 8 threads × 800 iterations of CreateFileW/CloseHandle, FindFirstFileW/FindClose,
// and NtOpenFile/NtClose interleaved with heap allocations to guard against
// HeapLock <-> g_handleOverlayLock lock-order inversion deadlocks.
TEST_F(ConcurrencyTest, RapidMultiThreadHandleChurnDoesNotDeadlock) {
    const std::wstring ws = NewWorkspace();
    const std::wstring a = Join(ws, L"a.txt");

    EXPECT_EQ(
        RunProbeTimed(
            {L"-W", ws, L"--filter-inputs", L"--write-overlay", L"-r", a},
            {L"mthandlechurn", ws, L"8", L"800"},
            15000),
        kOk);
}

// 6. Concurrent directory enumeration (both distinct handles and a single shared
// directory handle) while writer threads create and delete overlay scratch files.
TEST_F(ConcurrencyTest, ConcurrentDirectoryEnumerationAndSharedHandleUnderOverlayChurn) {
    const std::wstring ws = NewWorkspace();
    const std::wstring a = Join(ws, L"a.txt");  // declared visible; src.txt is undeclared hidden

    EXPECT_EQ(
        RunProbeTimed(
            {L"-W", ws, L"--filter-inputs", L"--write-overlay", L"-r", a},
            {L"mtenumchurn", ws, L"a.txt", L"src.txt"},
            15000),
        kOk);
}

// 7. Regression guard for B3: toggling SetCurrentDirectoryW between shallow and
// deep overlay-only scratch directories while reader threads call
// GetCurrentDirectoryW/A never leaks raw bzlsbx-* backing paths.
TEST_F(ConcurrencyTest, ConcurrentCwdSwitchingNeverLeaksOverlayBackingPath) {
    const std::wstring ws = NewWorkspace();

    EXPECT_EQ(
        RunProbeTimed(
            {L"-W", ws, L"--filter-inputs", L"--write-overlay"},
            {L"mtcwd", ws},
            15000),
        kOk);
    EXPECT_FALSE(Exists(Join(ws, L"cwd_s")));
    EXPECT_FALSE(Exists(Join(ws, L"cwd_deep_alpha")));
}

// 8. Multi-process + multi-thread -D denial reporting atomicity, concurrent -N
// Winsock loopback/non-loopback enforcement, and -T Job Object fork-tree teardown.
TEST_F(ConcurrencyTest, ConcurrentDenialsWinsockAndTimeoutForkTreeDrain) {
    const std::wstring ws = NewWorkspace();
    const std::wstring denied = Join(ws, L"src.txt");
    const std::wstring dbgLog = Join(TempRoot().wstring(), L"mt_denials.log");

    // 8a. Concurrent denied reads across parent + 2 child processes under -D + --trace
    // (3 processes * 4 threads * 50 reads = 600 atomic UTF-16LE DENY lines).
    const std::wstring traceLog = Join(TempRoot().wstring(), L"mt_denials.trace");
    EXPECT_EQ(
        RunProbeTimed(
            {L"-W", ws, L"--filter-inputs", L"--write-overlay",
             L"-D", dbgLog, L"--trace", traceLog},
            {L"mtdenials", denied, L"4", L"50", L"2"},
            15000),
        kOk);
    const std::string logBytes = ReadText(dbgLog);
    EXPECT_NE(logBytes.find("denied accesses (1 unique, 600 total):"), std::string::npos)
        << logBytes;
    EXPECT_NE(logBytes.find("src.txt"), std::string::npos);

    const std::wstring traceWide = ReadWideText(traceLog);
    size_t denyLines = 0;
    size_t pos = 0;
    while (pos < traceWide.size()) {
        size_t nl = traceWide.find(L'\n', pos);
        if (nl == std::wstring::npos) nl = traceWide.size();
        std::wstring line = traceWide.substr(pos, nl - pos);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        if (!line.empty()) {
            EXPECT_EQ(line.rfind(L"[pid=", 0), 0u) << "Corrupted/merged UTF-16 report line";
            if (line.find(L"] DENY ") != std::wstring::npos) {
                ++denyLines;
            }
        }
        pos = nl + 1;
    }
    EXPECT_EQ(denyLines, 600u);

    // 8b. Concurrent -N loopback-only socket + ConnectEx + remote deny across 6 threads.
    EXPECT_EQ(
        RunProbeTimed(
            {L"-W", ws, L"-N"},
            {L"mtnet", L"6", L"10"},
            15000),
        kOk);

    // 8c. Rapid grandchild fork-tree killed cleanly by -T 1 with full overlay drain/cleanup.
    const std::wstring pidLog = Join(TempRoot().wstring(), L"fork_pids.txt");
    const std::wstring ovFork = Join(TempRoot().wstring(), L"ov_fork");
    MakeDirs(ovFork);

    const ULONGLONG t0 = GetTickCount64();
    const int forkRc = RunProbeTimed(
        {L"-W", ws, L"--write-overlay", L"--overlay-dir", ovFork,
         L"-w", pidLog, L"-T", L"1"},
        {L"forktree", pidLog, L"2"},
        18000);
    const ULONGLONG elapsedMs = GetTickCount64() - t0;

    EXPECT_EQ(forkRc, 1);
    EXPECT_LT(elapsedMs, 14000ULL);
    EXPECT_TRUE(DirectoryIsEmpty(ovFork));

    // Verify every recorded PID (including depth-0 grandchildren) is terminated
    // before RunProbeTimed returned.
    const std::string pidsRaw = ReadText(pidLog);
    EXPECT_FALSE(pidsRaw.empty());
    std::istringstream iss(pidsRaw);
    std::string line;
    int checkedPids = 0;
    int grandchildPids = 0;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        size_t colon = line.find(':');
        ASSERT_NE(colon, std::string::npos) << line;
        long depth = std::stol(line.substr(0, colon));
        DWORD pid = static_cast<DWORD>(std::stoul(line.substr(colon + 1)));
        if (pid == 0) continue;
        ++checkedPids;
        if (depth == 0) ++grandchildPids;
        HANDLE hp = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hp != nullptr) {
            DWORD w = WaitForSingleObject(hp, 0);
            CloseHandle(hp);
            // Either already signaled (terminated) or PID reused by an unrelated process;
            // verify via exit code if unsignaled that it isn't our probe image.
            if (w != WAIT_OBJECT_0) {
                HANDLE hp2 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                if (hp2 != nullptr) {
                    wchar_t img[MAX_PATH * 2]{};
                    DWORD sz = static_cast<DWORD>(sizeof(img) / sizeof(img[0]));
                    if (QueryFullProcessImageNameW(hp2, 0, img, &sz)) {
                        EXPECT_EQ(std::wstring(img, sz).find(L"probe"), std::wstring::npos);
                    }
                    CloseHandle(hp2);
                }
            }
        }
    }
    EXPECT_GE(checkedPids, 3);
    EXPECT_GE(grandchildPids, 1);
}

}  // namespace
}  // namespace bsx
