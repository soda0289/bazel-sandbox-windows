// Launcher features Bazel depends on: exact exit-code forwarding, -W working
// directory, -T/-t timeout+grace, @response-file expansion, -l/-L stdio
// redirection, relative-path scope resolution, -D/--trace/-S diagnostics, the
// std-handle repair a Bazel-style launch requires, the cross-bitness guard, the
// CLI error contract, and BuildChildCommandLine argument round-tripping.
//
// gtest port of tests/enforce/launcher.ps1.

#include <chrono>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

// Writes each token on its own line (CRLF), matching Set-Content -Encoding Ascii;
// the launcher's response-file parser reads one token per line.
void WriteRsp(const std::wstring& path, const std::vector<std::wstring>& lines) {
    std::wstring text;
    for (const auto& l : lines) {
        text += l;
        text += L"\r\n";
    }
    int n = WideCharToMultiByte(CP_ACP, 0, text.data(), (int)text.size(), nullptr, 0,
                                nullptr, nullptr);
    std::string bytes(n, '\0');
    WideCharToMultiByte(CP_ACP, 0, text.data(), (int)text.size(), bytes.data(), n,
                        nullptr, nullptr);
    EnforceTest::WriteText(path, bytes);
}

std::vector<std::string> NonEmptyLines(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == '\n' || c == '\r') {
            if (!cur.empty()) out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// Exit-code fidelity: the launcher forwards the child's exact exit code.
TEST_F(EnforceTest, ExitCodeForwarded7) {
    auto ws = NewWorkspace();
    EXPECT_EQ(7, RunProbe({L"-W", ws}, {L"exit", L"7"}));
}

TEST_F(EnforceTest, ExitCodeForwarded213) {
    auto ws = NewWorkspace();
    EXPECT_EQ(213, RunProbe({L"-W", ws}, {L"exit", L"213"}));
}

// -W sets the child's current directory.
TEST_F(EnforceTest, WorkingDirSetForChild) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws}, {L"cwdis", ws}));
}

// -T terminates a long-running child (exit 1); a short child under a generous
// timeout completes normally.
TEST_F(EnforceTest, TimeoutKillsLongChild) {
    auto ws = NewWorkspace();
    EXPECT_EQ(1, RunProbe({L"-W", ws, L"-T", L"1"}, {L"sleep", L"10000"}));
}

TEST_F(EnforceTest, GenerousTimeoutLetsChildFinish) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-T", L"30"}, {L"sleep", L"200"}));
}

// -t sends CTRL_BREAK_EVENT at -T and force-kills after the -t grace period if
// the child ignores the signal.
TEST_F(EnforceTest, GraceStillForceKillsAfterTimeout) {
    auto ws = NewWorkspace();
    auto start = std::chrono::steady_clock::now();
    int rc = RunProbe({L"-W", ws, L"-T", L"1", L"-t", L"3"},
                      {L"sleep_ignore_break", L"30000"});
    double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    EXPECT_EQ(1, rc);
    EXPECT_GE(sec, 2.5);
    EXPECT_LT(sec, 20.0);
}

// -t delivers CTRL_BREAK_EVENT to the child's process group at -T so tools with
// a console control handler can flush state and exit early without waiting out -t.
TEST_F(EnforceTest, GraceDeliversCtrlBreakForCleanShutdown) {
    auto ws = NewWorkspace();
    auto marker = Join(ws, L"ctrl_break_seen.txt");
    auto start = std::chrono::steady_clock::now();
    int rc = RunProbe({L"-W", ws, L"-w", ws, L"-T", L"1", L"-t", L"15"},
                      {L"wait_ctrl_break", marker, L"30000"});
    double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    EXPECT_EQ(1, rc);
    EXPECT_LT(sec, 10.0);
    ASSERT_TRUE(Exists(marker));
    EXPECT_EQ("CTRL_BREAK", ReadText(marker));
}

TEST_F(EnforceTest, GraceReturnsEarlyOnChildExit) {
    auto ws = NewWorkspace();
    auto start = std::chrono::steady_clock::now();
    int rc = RunProbe({L"-W", ws, L"-T", L"1", L"-t", L"30"}, {L"sleep", L"2500"});
    double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    EXPECT_EQ(1, rc);
    EXPECT_LT(sec, 15.0);
}

// Regression: when a root wrapper exits immediately upon CTRL_BREAK_EVENT while a
// same-group descendant takes ~400 ms to flush its output, the -t grace wait must
// drain the entire Job Object (not exit as soon as the root wrapper terminates).
TEST_F(EnforceTest, GraceWaitsForSameGroupDescendantFlushAfterRootExits) {
    auto ws = NewWorkspace();
    auto marker = Join(ws, L"descendant_ctrl_break.txt");
    auto start = std::chrono::steady_clock::now();
    int rc = RunProbe(
        {L"-W", ws, L"-w", ws, L"-T", L"1", L"-t", L"15"},
        {L"wrapper_fast_exit_slow_child", ProbePath(), marker, L"400"});
    double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    EXPECT_EQ(1, rc);
    EXPECT_LT(sec, 10.0);
    ASSERT_TRUE(Exists(marker));
    EXPECT_EQ("CTRL_BREAK_DELAYED", ReadText(marker));
}

// @response-file expansion: options read from a file are applied.
TEST_F(EnforceTest, ResponseFileAppliesReadScope) {
    auto ws = NewWorkspace();
    auto rsp = Join(ws, L"args.rsp");
    WriteRsp(rsp, {L"-W", ws, L"-r", ws});
    EXPECT_EQ(kOk, RunProbe({L"@" + rsp}, {L"read", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, ResponseFileWithoutReadKeepsDeny) {
    auto ws = NewWorkspace();
    auto rsp = Join(ws, L"args.rsp");
    WriteRsp(rsp, {L"-W", ws});
    EXPECT_EQ(kDenied, RunProbe({L"@" + rsp}, {L"read", Join(ws, L"a.txt")}));
}

// Relative scope paths resolve against the launcher's current directory.
TEST_F(EnforceTest, RelativeScopeResolvesToLauncherCwd) {
    auto ws = NewWorkspace();
    SetLaunchDir(ws);
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", L"a.txt"}, {L"read", Join(ws, L"a.txt")}));
}

// -l / -L route the child's stdout/stderr to the given files.
TEST_F(EnforceTest, StdioRedirectionCapturesStreams) {
    auto ws = NewWorkspace();
    auto lOut = Join(ws, L"l_out.txt");
    auto lErr = Join(ws, L"l_err.txt");
    EXPECT_EQ(kOk, RunProbe({L"-l", lOut, L"-L", lErr}, {L"stdio"}));
    EXPECT_TRUE(Exists(lOut));
    EXPECT_TRUE(Exists(lErr));
    EXPECT_EQ("o", ReadText(lOut));
    EXPECT_EQ("e", ReadText(lErr));
}

// Std-handle repair (regression): stdio_launcher reproduces Bazel's launch
// (STARTF_USESTDHANDLES, inheritable stdout/stderr, no stdin).
TEST_F(EnforceTest, StdHandlesValidUnderBazelStyleLaunch) {
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"stdio_out.txt");
    ASSERT_FALSE(StdioPath().empty()) << "stdio_launcher not resolved";
    EXPECT_EQ(kOk, RunExe(StdioPath(), {SandboxPath(), ProbePath(), scratch}));
}

// -D writes launcher diagnostics; --trace writes a per-access report. Neither
// changes enforcement.
TEST_F(EnforceTest, DebugAndTraceDoNotChangeEnforcement) {
    auto ws = NewWorkspace();
    auto dbgFile = Join(ws, L"debug.log");
    auto traceFile = Join(ws, L"trace.txt");
    auto aTxt = Join(ws, L"a.txt");
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-D", dbgFile, L"--trace", traceFile},
                            {L"read", aTxt}));
    ASSERT_TRUE(Exists(dbgFile));
    std::string dbg = ReadText(dbgFile);
    EXPECT_GT(dbg.size(), 0u);
    EXPECT_NE(dbg.find("denied accesses: none"), std::string::npos);
    EXPECT_NE(dbg.find("child exit code: 0"), std::string::npos);
    ASSERT_TRUE(Exists(traceFile));
    std::wstring trace = ReadWideText(traceFile);
    EXPECT_GT(trace.size(), 0u);
    EXPECT_NE(trace.find(L"ALLOW READ "), std::wstring::npos);
    EXPECT_NE(trace.find(L"a.txt"), std::wstring::npos);
}

// -D (`--sandbox_debug`) suppresses absent search-path misses inside -W while
// reporting genuine undeclared existing inputs and explicit -b blocks.
TEST_F(EnforceTest, DebugLogReportsUndeclaredReadAndExplicitBlockWithoutAbsentNoise) {
    auto ws = NewWorkspace();
    auto outDir = NewWorkspace();
    auto aTxt = Join(ws, L"a.txt");
    auto missingInWs = Join(ws, L"missing_header_candidate.h");

    // 1. Probing a genuinely absent path inside -W must NOT pollute -D with a
    //    false-positive denial entry (under default --filter-inputs).
    auto dbgAbsent = Join(outDir, L"dbg_absent.log");
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", aTxt, L"-D", dbgAbsent,
                          L"--", ProbePath(), L"read", missingInWs}));
    std::string absentLog = ReadText(dbgAbsent);
    EXPECT_NE(absentLog.find("denied accesses: none"), std::string::npos) << absentLog;

    // 2. Reading or probing an existing undeclared workspace file (masked as
    //    NOT_FOUND by default --filter-inputs) MUST be surfaced in -D across
    //    Win32 CreateFileW, GetFileAttributesW, and native NtCreateFile.
    auto dbgUndeclared = Join(outDir, L"dbg_undeclared.log");
    auto seedTxt = Join(ws, L"seed.txt");
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", aTxt, L"-D", dbgUndeclared,
                          L"--", ProbePath(), L"read", seedTxt}));
    std::string undeclaredLog = ReadText(dbgUndeclared);
    EXPECT_NE(undeclaredLog.find("denied accesses ("), std::string::npos) << undeclaredLog;
    EXPECT_NE(undeclaredLog.find("DENY READ "), std::string::npos) << undeclaredLog;
    EXPECT_NE(undeclaredLog.find("seed.txt"), std::string::npos) << undeclaredLog;

    auto dbgNtRead = Join(outDir, L"dbg_ntread.log");
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", aTxt, L"-D", dbgNtRead,
                          L"--", ProbePath(), L"ntread", seedTxt}));
    std::string ntReadLog = ReadText(dbgNtRead);
    EXPECT_NE(ntReadLog.find("denied accesses ("), std::string::npos) << ntReadLog;
    EXPECT_NE(ntReadLog.find("DENY READ "), std::string::npos) << ntReadLog;
    EXPECT_NE(ntReadLog.find("seed.txt"), std::string::npos) << ntReadLog;

    auto dbgStat = Join(outDir, L"dbg_stat.log");
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", aTxt, L"-D", dbgStat,
                          L"--", ProbePath(), L"stat", seedTxt}));
    std::string statLog = ReadText(dbgStat);
    EXPECT_NE(statLog.find("denied accesses ("), std::string::npos) << statLog;
    EXPECT_NE(statLog.find("DENY PROBE "), std::string::npos) << statLog;
    EXPECT_NE(statLog.find("seed.txt"), std::string::npos) << statLog;

    // 3. Read+write OPEN_EXISTING under --filter-inputs --write-overlay:
    //    - existing undeclared file fails only the read check -> must report
    //      `DENY READ` (not `DENY WRITE`);
    //    - genuinely absent file must still be suppressed as a search-path miss.
    auto dbgRwSeed = Join(outDir, L"dbg_rw_seed.log");
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", aTxt, L"-D", dbgRwSeed,
                          L"--", ProbePath(), L"openexistingrw", seedTxt}));
    std::string rwSeedLog = ReadText(dbgRwSeed);
    EXPECT_NE(rwSeedLog.find("DENY READ "), std::string::npos) << rwSeedLog;
    EXPECT_EQ(rwSeedLog.find("DENY WRITE "), std::string::npos) << rwSeedLog;
    EXPECT_NE(rwSeedLog.find("seed.txt"), std::string::npos) << rwSeedLog;

    auto dbgRwAbsent = Join(outDir, L"dbg_rw_absent.log");
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", aTxt, L"-D", dbgRwAbsent,
                          L"--", ProbePath(), L"openexistingrw", missingInWs}));
    std::string rwAbsentLog = ReadText(dbgRwAbsent);
    EXPECT_NE(rwAbsentLog.find("denied accesses: none"), std::string::npos) << rwAbsentLog;

    // 4. An explicit -b block MUST be logged in -D even when the target path
    //    does not exist on disk.
    auto dbgBlocked = Join(outDir, L"dbg_blocked.log");
    auto blockedAbsent = Join(outDir, L"blocked_nonexistent.cfg");
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-b", blockedAbsent, L"-D", dbgBlocked},
                       {L"read", blockedAbsent}));
    std::string blockedLog = ReadText(dbgBlocked);
    EXPECT_NE(blockedLog.find("DENY "), std::string::npos) << blockedLog;
    EXPECT_NE(blockedLog.find("blocked_nonexistent.cfg"), std::string::npos) << blockedLog;
}

// -D (`--sandbox_debug`) logs denied writes outside -W as well as denied
// renames/deletes/reparse-mutations of real lower entries inside --write-overlay.
TEST_F(EnforceTest, DebugLogReportsDeniedWritesAndOverlayLowerMutation) {
    auto ws = NewWorkspace();
    auto outside = NewWorkspace();
    auto logDir = NewWorkspace();

    // 1. Write outside -W / -w.
    auto dbgOutside = Join(logDir, L"dbg_outside_write.log");
    auto outsideTarget = Join(outside, L"escaped_out.txt");
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-D", dbgOutside},
                       {L"write", outsideTarget}));
    std::string outsideLog = ReadText(dbgOutside);
    EXPECT_NE(outsideLog.find("DENY WRITE "), std::string::npos) << outsideLog;
    EXPECT_NE(outsideLog.find("escaped_out.txt"), std::string::npos) << outsideLog;

    // 2. Rename of a real pre-existing workspace file under --write-overlay
    //    (denied via ResolveOverlayDelete == DenyAccess).
    auto dbgOverlayRename = Join(logDir, L"dbg_overlay_rename.log");
    auto seedTxt = Join(ws, L"seed.txt");
    auto movedTxt = Join(ws, L"seed_moved.txt");
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", seedTxt, L"-D", dbgOverlayRename},
                       {L"rename", seedTxt, movedTxt}));
    std::string overlayRenameLog = ReadText(dbgOverlayRename);
    EXPECT_NE(overlayRenameLog.find("DENY WRITE "), std::string::npos) << overlayRenameLog;
    EXPECT_NE(overlayRenameLog.find("seed.txt"), std::string::npos) << overlayRenameLog;

    // 3. FSCTL_SET_REPARSE_POINT on a real workspace directory under --write-overlay.
    auto dbgOverlayJunction = Join(logDir, L"dbg_overlay_junction.log");
    auto subDir = Join(ws, L"sub");
    EXPECT_EQ(kDenied,
              RunSandbox({L"-W", ws, L"-r", subDir, L"-D", dbgOverlayJunction,
                          L"--", ProbePath(), L"setjunction", subDir, outside}));
    std::string junctionLog = ReadText(dbgOverlayJunction);
    EXPECT_NE(junctionLog.find("DENY WRITE "), std::string::npos) << junctionLog;
    EXPECT_NE(junctionLog.find("sub"), std::string::npos) << junctionLog;
}

// Regression coverage for -D summary deduplication past the 200-entry display cap
// and strict `[pid=<N>] DENY ` prefix anchoring when filenames contain `] DENY `.
TEST_F(EnforceTest, DebugLogHandlesOmittedRepeatsAndCraftedFilenames) {
    auto ws = NewWorkspace();
    auto outside = NewWorkspace();
    auto logDir = NewWorkspace();

    // 1. 205 distinct denied writes + 2 repeats of the 205th (past the 200 cap)
    //    must not OOB-crash the launcher and must report exact unique/total counts.
    auto dbgMany = Join(logDir, L"dbg_many.log");
    EXPECT_EQ(kOk,
              RunProbe({L"-W", ws, L"-D", dbgMany},
                       {L"manydenials", outside}));
    std::string manyLog = ReadText(dbgMany);
    EXPECT_NE(manyLog.find("denied accesses (205 unique, 207 total):"), std::string::npos)
        << manyLog;
    EXPECT_NE(manyLog.find("5 more unique denied accesses omitted"), std::string::npos)
        << manyLog;

    // 2. An ALLOW record for a file literally named `ok] DENY fake.txt` under
    //    combined `-D` + `--trace` must NOT be misparsed as a denial.
    auto trickyFile = Join(ws, L"ok] DENY fake.txt");
    EXPECT_EQ(kOk,
              RunProbe({L"-W", ws, L"-w", ws}, {L"write", trickyFile}));
    auto dbgTricky = Join(logDir, L"dbg_tricky.log");
    auto traceTricky = Join(logDir, L"trace_tricky.log");
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", trickyFile, L"-D", dbgTricky,
                          L"--trace", traceTricky,
                          L"--", ProbePath(), L"read", trickyFile}));
    std::string trickyLog = ReadText(dbgTricky);
    EXPECT_NE(trickyLog.find("denied accesses: none"), std::string::npos) << trickyLog;
}

// -D (`--sandbox_debug`) logs denied Winsock and raw AFD operations across child
// processes under -N and -n.
TEST_F(EnforceTest, DebugLogReportsNetworkDenialsAcrossChildProcesses) {
    auto logDir = NewWorkspace();

    // 1. Grandchild external TCP connect under -N.
    auto dbgConnect = Join(logDir, L"dbg_net_connect.log");
    EXPECT_EQ(kDenied,
              RunProbe({L"-N", L"-D", dbgConnect},
                       {L"spawn", ProbePath(), L"connect", L"8.8.8.8", L"53"}));
    std::string connectLog = ReadText(dbgConnect);
    EXPECT_NE(connectLog.find("DENY NET connect 8.8.8.8:53"), std::string::npos)
        << connectLog;

    // 2. Non-local DNS resolution under -N.
    auto dbgDns = Join(logDir, L"dbg_net_dns.log");
    EXPECT_EQ(kDenied,
              RunProbe({L"-N", L"-D", dbgDns},
                       {L"checklocalname", L"127.leak.invalid"}));
    std::string dnsLog = ReadText(dbgDns);
    EXPECT_NE(dnsLog.find("DENY NET "), std::string::npos) << dnsLog;
    EXPECT_NE(dnsLog.find("127.leak.invalid"), std::string::npos) << dnsLog;

    // 3. Direct AFD device open under -n.
    auto dbgAfd = Join(logDir, L"dbg_net_afd.log");
    EXPECT_EQ(kDenied,
              RunProbe({L"-n", L"-D", dbgAfd}, {L"openafd"}));
    std::string afdLog = ReadText(dbgAfd);
    EXPECT_NE(afdLog.find("DENY NET "), std::string::npos) << afdLog;
    EXPECT_NE(afdLog.find("Afd"), std::string::npos) << afdLog;
}

// -S writes child resource-usage statistics as a tools.protos.ExecutionStatistics
// protobuf: it starts with the length-delimited resource_usage field (tag 0x0A)
// whose declared length matches the payload.
TEST_F(EnforceTest, StatsFileIsWellFormedProto) {
    auto ws = NewWorkspace();
    auto statsFile = Join(ws, L"stats.pb");
    auto aTxt = Join(ws, L"a.txt");
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-S", statsFile}, {L"read", aTxt}));
    ASSERT_TRUE(Exists(statsFile));
    auto b = ReadBytes(statsFile);
    ASSERT_GE(b.size(), 2u);
    EXPECT_EQ(0x0A, b[0]);
    EXPECT_LT(b[1], 0x80);  // single-byte varint length
    EXPECT_EQ(b.size() - 2, static_cast<size_t>(b[1]));
}

// Cross-bitness guard: the launcher refuses a non-x64 target UP FRONT (exit 3),
// reading its PE machine type without ever spawning it.
TEST_F(EnforceTest, NonX64TargetRefusedBeforeSpawn) {
    std::wstring w32 = SysWow64Whoami();
    if (w32.empty()) GTEST_SKIP() << "no 32-bit system binary (SysWOW64 absent)";
    auto ws = NewWorkspace();
    EXPECT_EQ(3, RunSandbox({L"-W", ws, L"--", w32}));
}

// CLI error contract: distinct, non-zero, never hanging.
TEST_F(EnforceTest, NonexistentTargetFailsSpawn) {
    auto ws = NewWorkspace();
    EXPECT_EQ(2, RunSandbox({L"-W", ws, L"--", Join(ws, L"does-not-exist.exe")}));
}

TEST_F(EnforceTest, NoCommandAfterSeparatorIsUsageError) {
    auto ws = NewWorkspace();
    EXPECT_EQ(1, RunSandbox({L"-W", ws, L"--"}));
}

TEST_F(EnforceTest, UnknownFlagRejected) {
    auto ws = NewWorkspace();
    EXPECT_EQ(1, RunSandbox({L"-Z", L"-W", ws, L"--", ProbePath(), L"read", ProbePath()}));
}

// BuildChildCommandLine escaped regime: a space-bearing token reaches the child
// intact as a single argument.
TEST_F(EnforceTest, EscapedRegimeSpaceArgStaysOneToken) {
    auto ws = NewWorkspace();
    auto outEsc = Join(ws, L"echo_escaped.txt");
    auto rspEsc = Join(ws, L"escaped.rsp");
    WriteRsp(rspEsc, {L"-W", ws, L"-l", outEsc, L"--", ProbePath(), L"echoargs", L"a b", L"c"});
    EXPECT_EQ(kOk, RunSandbox({L"@" + rspEsc}));
    ASSERT_TRUE(Exists(outEsc));
    auto lines = NonEmptyLines(ReadText(outEsc));
    ASSERT_EQ(2u, lines.size());
    EXPECT_EQ("a b", lines[0]);
    EXPECT_EQ("c", lines[1]);
}

// Verbatim regime: cmd.exe receives its tail unescaped, so real quotes survive.
TEST_F(EnforceTest, VerbatimRegimeCmdQuotesPreserved) {
    auto ws = NewWorkspace();
    auto outCmd = Join(ws, L"echo_cmd.txt");
    auto rspCmd = Join(ws, L"cmd.rsp");
    WriteRsp(rspCmd, {L"-W", ws, L"-l", outCmd, L"--", L"cmd.exe", L"/c", L"echo \"a b\""});
    EXPECT_EQ(kOk, RunSandbox({L"@" + rspCmd}));
    ASSERT_TRUE(Exists(outCmd));
    std::string out = ReadText(outCmd);
    // Trim trailing whitespace/newlines.
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' ||
                            out.back() == ' ' || out.back() == '\t'))
        out.pop_back();
    EXPECT_EQ("\"a b\"", out);
}

// Regression (response-file newline safety): a genrule's command is passed as a
// single `bash -c "<multi-line script>"` argument. Bazel's windows-sandbox runner
// spills only its own options into a @response-file and keeps that command tail
// INLINE after "--". The launcher must forward the inline tail verbatim, so an
// argument that embeds a newline arrives as exactly ONE operand (argcount -> 2).
// If it were split on the newline the child would see 3 operands and, for a real
// `bash -c`, run only the first physical line and exit 0 (declared output missing).
TEST_F(EnforceTest, InlineCommandTailPreservesEmbeddedNewlineArg) {
    auto ws = NewWorkspace();
    auto rsp = Join(ws, L"flags.rsp");
    WriteRsp(rsp, {L"-W", ws});  // only options spilled; command stays inline
    int rc = RunSandbox({L"@" + rsp, L"--", ProbePath(), L"argcount",
                         L"line-one\nline-two", L"tail"});
    EXPECT_EQ(2, rc) << "embedded-newline arg must stay one operand";
}

// Characterization: a @response-file is newline-delimited (one arg per line), so
// spilling a multi-line argument INTO the file shreds it. Here the two-line
// operand becomes two operands (argcount -> 3). This is exactly why the runner
// must keep the command tail inline (see InlineCommandTailPreservesEmbeddedNewlineArg).
TEST_F(EnforceTest, ResponseFileSplitsEmbeddedNewlineArg) {
    auto ws = NewWorkspace();
    auto rsp = Join(ws, L"whole.rsp");
    // The two physical lines "line-one" and "line-two" model one intended operand
    // that contained an embedded newline once written to the response file.
    WriteRsp(rsp, {L"-W", ws, L"--", ProbePath(), L"argcount",
                   L"line-one", L"line-two", L"tail"});
    int rc = RunSandbox({L"@" + rsp});
    EXPECT_EQ(3, rc) << "spilled newlines split one arg into several";
}

// Regression (Item 5): A relative tool path after `--` must resolve against `-W`
// (the sandbox working directory), not only the launcher's own CWD.
TEST_F(EnforceTest, RelativeToolResolvesAgainstWorkingDir) {
    auto ws = NewWorkspace();
    auto binDir = Join(ws, L"tools");
    MakeDirs(binDir);
    auto relTool = Join(binDir, L"local_probe.exe");
    ASSERT_TRUE(CopyFileW(ProbePath().c_str(), relTool.c_str(), FALSE));

    auto target = Join(ws, L"a.txt");
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", ws, L"--",
                          L"tools\\local_probe.exe", L"read", target}));
}

// Regression (#9): An extensionless command name must resolve only ".exe" (matching
// CreateProcessW) and bind lpApplicationName to the verified PE binary so a decoy
// ".bat" in workingDir cannot hijack manifest/PE checks, while explicit ".bat"
// invocations still execute through cmd.exe.
TEST_F(EnforceTest, ExtensionlessToolPrefersExeOverDecoyBatAndExplicitBatRuns) {
    auto ws = NewWorkspace();
    auto decoyBat = Join(ws, L"mytool.bat");
    auto decoyMarker = Join(ws, L"decoy_ran.txt");
    WriteText(decoyBat, "@echo hijacked> decoy_ran.txt\r\n@exit /b 99\r\n");

    auto realExe = Join(ws, L"mytool.exe");
    ASSERT_TRUE(CopyFileW(ProbePath().c_str(), realExe.c_str(), FALSE));

    // Extensionless "mytool" must launch mytool.exe (exit 0), NOT mytool.bat (exit 99).
    EXPECT_EQ(0, RunSandbox({L"-W", ws, L"-H", L"-w", ws, L"--", L"mytool", L"exit", L"0"}));
    EXPECT_FALSE(Exists(decoyMarker));

    // Explicit "mytool.bat" must still execute cleanly via CreateProcessW's batch support.
    EXPECT_EQ(99, RunSandbox({L"-W", ws, L"-H", L"-r", decoyBat, L"-w", ws, L"--", L"mytool.bat"}));
    EXPECT_TRUE(Exists(decoyMarker));
}

// Regression (Bazel self-build / rules_python PyWriteBuildData): When an action
// runs with use_default_shell_env=False (PATH unset), bare OS inbox tools under
// System32 subdirectories (e.g. "powershell.exe" in System32\WindowsPowerShell\v1.0)
// must still resolve cleanly without leaking a synthetic PATH into the child.
TEST_F(EnforceTest, BareInboxPowerShellResolvesWhenPathEnvIsUnset) {
    wchar_t sysDir[MAX_PATH]{};
    DWORD sysLen = GetSystemDirectoryW(sysDir, MAX_PATH);
    ASSERT_GT(sysLen, 0u);
    std::wstring psExe = std::wstring(sysDir, sysLen) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    if (!Exists(psExe)) GTEST_SKIP() << "WindowsPowerShell absent on host";

    wchar_t winDirBuf[MAX_PATH]{};
    DWORD winLen = GetSystemWindowsDirectoryW(winDirBuf, MAX_PATH);
    ASSERT_GT(winLen, 0u);
    std::wstring winDirPrefix(winDirBuf, winLen);
    if (!winDirPrefix.empty() && winDirPrefix.back() != L'\\') winDirPrefix += L'\\';

    // Check before unsetting PATH whether a non-%SystemRoot% host tool (git.exe)
    // is on the machine PATH so we can verify unset-PATH lookup does NOT leak it.
    wchar_t gitBuf[MAX_PATH]{};
    DWORD gitLen = SearchPathW(nullptr, L"git.exe", nullptr, MAX_PATH, gitBuf, nullptr);
    const bool hasExternalGitOnHostPath =
        gitLen > 0 && gitLen < MAX_PATH &&
        _wcsnicmp(gitBuf, winDirPrefix.c_str(), winDirPrefix.size()) != 0;

    auto ws = NewWorkspace();
    auto actionTmp = NewWorkspace();
    auto outMarker = Join(ws, L"path_check.txt");

    struct ScopedEnvVar {
        const wchar_t* name;
        std::wstring saved;
        bool hadVal = false;
        ScopedEnvVar(const wchar_t* n, const wchar_t* v) : name(n) {
            DWORD need = GetEnvironmentVariableW(name, nullptr, 0);
            if (need > 0) {
                saved.resize(need);
                DWORD got = GetEnvironmentVariableW(name, &saved[0], need);
                saved.resize(got);
                hadVal = true;
            }
            SetEnvironmentVariableW(name, v);
        }
        ~ScopedEnvVar() {
            SetEnvironmentVariableW(name, hadVal ? saved.c_str() : nullptr);
        }
    };
    ScopedEnvVar unsetPath(L"PATH", nullptr);
    // Grant a writable TMP/TEMP (matching Bazel's per-action temp dir) so
    // PowerShell's AppLocker/WDAC __PSScriptPolicyTest_*.ps1 probe can run in
    // FullLanguage mode on managed Windows hosts.
    ScopedEnvVar tmpEnv(L"TMP", actionTmp.c_str());
    ScopedEnvVar tempEnv(L"TEMP", actionTmp.c_str());

    EXPECT_EQ(0, RunSandbox({L"-W", ws, L"-w", actionTmp, L"-w", outMarker, L"--",
                             L"powershell.exe", L"-NoProfile", L"-NonInteractive",
                             L"-Command",
                             L"[IO.File]::WriteAllText('" + outMarker +
                                 L"', 'PATH=' + [string]$env:PATH)"}));
    ASSERT_TRUE(Exists(outMarker));
    EXPECT_EQ("PATH=", ReadText(outMarker));

    // Hermeticity check: non-%SystemRoot% entries in the machine PATH (e.g.
    // C:\Program Files\Git\cmd\git.exe) must NOT resolve when PATH is unset.
    if (hasExternalGitOnHostPath) {
        EXPECT_NE(0, RunSandbox({L"-W", ws, L"-w", actionTmp, L"--",
                                 L"git.exe", L"--version"}));
    }

    // Empty PATH="" must behave identically to unset PATH.
    auto outMarkerEmpty = Join(ws, L"path_empty_check.txt");
    SetEnvironmentVariableW(L"PATH", L"");
    EXPECT_EQ(0, RunSandbox({L"-W", ws, L"-w", actionTmp, L"-w", outMarkerEmpty, L"--",
                             L"powershell.exe", L"-NoProfile", L"-NonInteractive",
                             L"-Command",
                             L"[IO.File]::WriteAllText('" + outMarkerEmpty +
                                 L"', 'PATH=' + [string]$env:PATH)"}));
    ASSERT_TRUE(Exists(outMarkerEmpty));
    EXPECT_EQ("PATH=", ReadText(outMarkerEmpty));

    // When PATH IS explicitly set to a non-empty directory that omits PowerShell,
    // ResolveToolPath must honor that explicit PATH rather than overriding it.
    SetEnvironmentVariableW(L"PATH", actionTmp.c_str());
    EXPECT_NE(0, RunSandbox({L"-W", ws, L"-w", actionTmp, L"--",
                             L"powershell.exe", L"-NoProfile", L"-Command", L"exit 0"}));
}

// -e (--clear-env) and -E KEY=VALUE construct an isolated Unicode environment
// block for the child and drive ResolveToolPath's PATH lookup without mutating
// the launcher's parent environment.
TEST_F(EnforceTest, ClearEnvAndEnvOverridesIsolateChildEnvironmentAndPathLookup) {
    auto ws = NewWorkspace();
    auto customBin = NewWorkspace();
    auto customTool = Join(customBin, L"env_probe_tool.exe");
    ASSERT_TRUE(CopyFileW(ProbePath().c_str(), customTool.c_str(), FALSE));

    auto clearedDump = Join(ws, L"cleared_env.txt");
    EXPECT_EQ(kOk, RunSandbox({
        L"-W", ws,
        L"-w", ws,
        L"-r", customTool,
        L"-e",
        L"-E", L"PATH=" + customBin,
        L"-E", L"FOO=alpha",
        L"-E", L"foo=beta",
        L"-E", L"MULTI=1=2",
        L"--",
        L"env_probe_tool", L"dump_env", clearedDump
    }));
    ASSERT_TRUE(Exists(clearedDump));
    auto lines = NonEmptyLines(ReadText(clearedDump));
    ASSERT_EQ(3u, lines.size());
    EXPECT_EQ("foo=beta", lines[0]);
    EXPECT_EQ("MULTI=1=2", lines[1]);
    EXPECT_EQ("PATH=" + std::string(lines[2].begin() + 5, lines[2].end()), lines[2]);
    EXPECT_NE(lines[2].find("PATH="), std::string::npos);

    // Without -E PATH=..., -e clears PATH so customBin is NOT searched even if
    // the parent process has customBin on its own PATH.
    wchar_t prevPathBuf[32768]{};
    DWORD prevLen = GetEnvironmentVariableW(L"PATH", prevPathBuf, 32768);
    std::wstring prevPath(prevPathBuf, prevLen);
    SetEnvironmentVariableW(L"PATH", (customBin + L";" + prevPath).c_str());
    int rcNoPath = RunSandbox({
        L"-W", ws,
        L"-r", customTool,
        L"-e",
        L"--",
        L"env_probe_tool", L"exit", L"0"
    });
    SetEnvironmentVariableW(L"PATH", prevPath.c_str());
    EXPECT_EQ(2, rcNoPath);
}

}  // namespace
}  // namespace bsx
