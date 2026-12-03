// Read-enforcement MODE: permissive (default) vs hermetic (-H), plus
// --filter-inputs (undeclared inputs masked NOT_FOUND and hidden from
// enumeration) and output-parent-dir revelation.
//
// gtest port of tests/enforce/modes.ps1. Uses RunProbeRaw (no implicit -H) so
// each case controls the read mode explicitly.

#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

// --- Reads inside the working dir -------------------------------------------

TEST_F(EnforceTest, PermissiveUndeclaredReadInsideWorkdirAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws}, {L"read", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, HermeticUndeclaredReadInsideWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbeRaw({L"-H", L"-W", ws}, {L"read", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, HermeticReadInsideWorkdirWithScopeAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-H", L"-W", ws, L"-r", ws}, {L"read", Join(ws, L"a.txt")}));
}

// --- Absent-file probing tracks the mode ------------------------------------

TEST_F(EnforceTest, PermissiveAbsentReadInsideWorkdirReportsNotFound) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws}, {L"read", Join(ws, L"nope.txt")}));
}

TEST_F(EnforceTest, HermeticAbsentReadInsideWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbeRaw({L"-H", L"-W", ws}, {L"read", Join(ws, L"nope.txt")}));
}

// --- Writes are confined in BOTH modes --------------------------------------

TEST_F(EnforceTest, PermissiveUndeclaredWriteInsideWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws}, {L"write", Join(ws, L"w1.txt")}));
}

TEST_F(EnforceTest, PermissiveWriteInsideWorkdirWithScopeAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"-w", ws}, {L"write", Join(ws, L"w2.txt")}));
}

TEST_F(EnforceTest, HermeticUndeclaredWriteInsideWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbeRaw({L"-H", L"-W", ws}, {L"write", Join(ws, L"w3.txt")}));
}

// --- -b blocks reads even in permissive mode --------------------------------
TEST_F(EnforceTest, PermissiveBlockStillBlocksReads) {
    auto ws = NewWorkspace();
    auto blocked = Join(ws, L"sub");
    WriteText(Join(blocked, L"sfile.txt"), "secret");
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-b", blocked},
                                   {L"read", Join(blocked, L"sfile.txt")}));
}

// --- Reads OUTSIDE -W are allowed in both modes -----------------------------
TEST_F(EnforceTest, HermeticReadOutsideWorkdirAllowed) {
    auto ws = NewWorkspace();
    auto outside = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-H", L"-W", ws}, {L"read", Join(outside, L"a.txt")}));
}

// --- --filter-inputs: undeclared inputs are INVISIBLE (masked NOT_FOUND) -----
TEST_F(EnforceTest, FilterInputsDeclaredReadAllowed) {
    auto fi = NewWorkspace();
    auto vis = Join(fi, L"a.txt");
    EXPECT_EQ(kOk, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis}, {L"read", vis}));
}

TEST_F(EnforceTest, FilterInputsUndeclaredReadMasked) {
    auto fi = NewWorkspace();
    auto vis = Join(fi, L"a.txt");
    auto hidden = Join(fi, L"secret.txt");
    WriteText(hidden, "top secret");
    EXPECT_EQ(kNotFound, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis}, {L"read", hidden}));
}

TEST_F(EnforceTest, FilterInputsUndeclaredNtReadMasked) {
    auto fi = NewWorkspace();
    auto vis = Join(fi, L"a.txt");
    auto hidden = Join(fi, L"secret.txt");
    WriteText(hidden, "top secret");
    EXPECT_EQ(kNotFound, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis}, {L"ntread", hidden}));
}

// Consistency matrix: EVERY read/probe hook variant must mask IDENTICALLY. Each
// op exercises a different detoured hook that resolves a single path.
TEST_F(EnforceTest, FilterInputsReadProbeConsistencyMatrix) {
    auto fi = NewWorkspace();
    auto vis = Join(fi, L"a.txt");
    auto hidden = Join(fi, L"secret.txt");
    WriteText(hidden, "top secret");
    auto absent = Join(fi, L"absent.txt");
    auto absentNested = Join(fi, L"no\\such\\deep\\path");
    struct State {
        const wchar_t* name;
        std::wstring path;
        int want;
    };
    std::vector<State> states = {
        {L"undeclared-existing", hidden, kNotFound},
        {L"absent", absent, kNotFound},
        {L"absent-nested", absentNested, kNotFound},
        {L"declared-r-visible", vis, kOk},
    };
    const wchar_t* ops[] = {L"read",    L"ntread",     L"reada",   L"stat",
                            L"stata",   L"statex",     L"statbyname",
                            L"findfile", L"findfilea"};
    for (const wchar_t* op : ops) {
        for (const auto& st : states) {
            SCOPED_TRACE("op=" + std::filesystem::path(op).string());
            SCOPED_TRACE("state=" + std::filesystem::path(st.name).string());
            EXPECT_EQ(st.want, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis},
                                           {op, st.path}));
        }
    }
}

// Compound ops that perform a SOURCE READ must mask their source-read denial too.
TEST_F(EnforceTest, FilterInputsCompoundSourceReadMasked) {
    auto fi = NewWorkspace();
    auto vis = Join(fi, L"a.txt");
    auto hidden = Join(fi, L"secret.txt");
    WriteText(hidden, "top secret");
    auto cpdst = Join(fi, L"copydst");
    MakeDirs(cpdst);
    EXPECT_EQ(kNotFound, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis, L"-w", cpdst},
                                     {L"copy", hidden, Join(cpdst, L"o.txt")}));
    EXPECT_EQ(kNotFound, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis, L"-w", cpdst},
                                     {L"hardlink", Join(cpdst, L"lnk.txt"), hidden}));
    // Writes are NOT masked.
    EXPECT_EQ(kDenied, RunProbeRaw({L"--filter-inputs", L"-W", fi, L"-r", vis},
                                   {L"write", Join(fi, L"wx.txt")}));
    // Plain -H (no --filter-inputs) keeps ACCESS_DENIED for undeclared reads.
    EXPECT_EQ(kDenied, RunProbeRaw({L"-H", L"-W", fi}, {L"read", hidden}));
}

// Colocated UNDECLARED package.json is masked (hermetic/RBE parity).
TEST_F(EnforceTest, FilterInputsColocatedPackageJsonMasked) {
    auto fi = NewWorkspace();
    auto vis = Join(fi, L"a.txt");
    auto pkg = Join(fi, L"package.json");
    WriteText(pkg, "{\"type\":\"commonjs\"}");
    std::vector<std::wstring> grants = {L"--filter-inputs", L"-W", fi, L"-r", vis};
    EXPECT_EQ(kNotFound, RunProbeRaw(grants, {L"read", pkg}));
    EXPECT_EQ(kNotFound, RunProbeRaw(grants, {L"stat", pkg}));
    EXPECT_EQ(kNotFound, RunProbeRaw(grants, {L"statbyname", pkg}));
    EXPECT_EQ(kNotFound, RunProbeRaw(grants, {L"statex", pkg}));
    EXPECT_EQ(kNotFound, RunProbeRaw(grants, {L"enumfind", fi, L"package.json"}));
}

// Undeclared entries are hidden from directory ENUMERATION across all three
// enumeration code paths, for both plain and \\?\ directory forms.
TEST_F(EnforceTest, FilterInputsEnumerationHidesUndeclared) {
    auto en = NewWorkspace();
    MakeDirs(Join(en, L"sub"));    // ancestor of a declared input (seeded by NewWorkspace)
    MakeDirs(Join(en, L"other"));  // undeclared directory
    auto enVis = Join(en, L"a.txt");
    auto enDeep = Join(en, L"sub\\deep.txt");
    WriteText(enDeep, "deep");
    WriteText(Join(en, L"secret.txt"), "top secret");
    std::vector<std::wstring> grants = {L"--filter-inputs", L"-W", en, L"-r", enVis, L"-r", enDeep};
    const wchar_t* ops[] = {L"enumfind", L"enumfinda", L"enumfindnt", L"enumfindntdirect"};
    for (const std::wstring dir : {en, L"\\\\?\\" + en}) {
        for (const wchar_t* op : ops) {
            SCOPED_TRACE(std::filesystem::path(op).string());
            EXPECT_EQ(kOk, RunProbeRaw(grants, {op, dir, L"a.txt"}));
            EXPECT_EQ(kNotFound, RunProbeRaw(grants, {op, dir, L"secret.txt"}));
            EXPECT_EQ(kOk, RunProbeRaw(grants, {op, dir, L"sub"}));
            EXPECT_EQ(kNotFound, RunProbeRaw(grants, {op, dir, L"other"}));
        }
    }
}

// --- output parent directories (derived from -w, no CLI flag) ----------------
TEST_F(EnforceTest, OutputParentDirRevelation) {
    auto od = NewWorkspace();
    auto outdir = Join(od, L"bin");
    auto outfile = Join(outdir, L"gen.txt");
    auto deepfile = Join(od, L"a\\b\\c\\deep.txt");
    auto secret = Join(outdir, L"secret.txt");
    MakeDirs(outdir);
    WriteText(secret, "top secret");

    // Baseline: no -w touching the dir -> hidden, create denied (hard ACCESS_DENIED).
    EXPECT_EQ(kDenied, RunProbeRaw({L"--filter-inputs", L"-W", od}, {L"mkdir", outdir}));
    // -w on the declared output reveals + pre-creates the parent dir chain, so a
    // tool's mkdir reaches ALREADY_EXISTS (20) instead of ACCESS_DENIED.
    EXPECT_EQ(kOtherError, RunProbeRaw({L"--filter-inputs", L"-W", od, L"-w", outfile}, {L"mkdir", outdir}));
    EXPECT_EQ(kOtherError, RunProbeRaw({L"--filter-inputs", L"-W", od, L"-w", deepfile},
                                       {L"mkdir", Join(od, L"a\\b\\c")}));
    // The declared output write into the revealed dir succeeds.
    EXPECT_EQ(kOk, RunProbeRaw({L"--filter-inputs", L"-W", od, L"-w", outfile}, {L"write", outfile}));
    // Revealing the dir exposes the DIRECTORY only, not its contents.
    EXPECT_EQ(kNotFound, RunProbeRaw({L"--filter-inputs", L"-W", od, L"-w", outfile}, {L"read", secret}));
    EXPECT_EQ(kDenied, RunProbeRaw({L"--filter-inputs", L"-W", od, L"-w", outfile}, {L"write", secret}));
    EXPECT_EQ(kNotFound, RunProbeRaw({L"--filter-inputs", L"-W", od, L"-w", outfile},
                                     {L"enumfind", outdir, L"secret.txt"}));
}

// --- Bare CLI defaults (backend-agnostic Bazel invocation) -------------------
// With zero Detours-specific mode flags, BazelSandbox enables BOTH
// --filter-inputs and --write-overlay by default, and co-locates the overlay
// beside -S <stats> when outside -W.
TEST_F(EnforceTest, DefaultCliEnablesFilterInputsAndWriteOverlay) {
    auto ws = NewWorkspace();
    auto declaredIn = Join(ws, L"a.txt");
    auto undeclaredIn = Join(ws, L"secret.txt");
    auto declaredOut = Join(ws, L"declared.out");
    auto scratchOut = Join(ws, L"scratch.tmp");
    WriteText(undeclaredIn, "hidden");

    auto statsDir = NewWorkspace();
    auto statsFile = Join(statsDir, L"stats.out");
    auto dbgFile = Join(statsDir, L"debug.out");

    // Undeclared input is masked as NOT_FOUND (not ACCESS_DENIED).
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"--",
                          ProbePath(), L"read", undeclaredIn}));
    // Undeclared input is hidden from directory enumeration.
    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"--",
                          ProbePath(), L"enumfind", ws, L"secret.txt"}));
    // Declared input is readable.
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"--",
                          ProbePath(), L"read", declaredIn}));
    // Undeclared scratch write succeeds via write-overlay and leaves real ws clean.
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"-S", statsFile, L"-D", dbgFile,
                          L"--", ProbePath(), L"writeread", scratchOut}));
    EXPECT_FALSE(Exists(scratchOut));
    // Overlay root was co-located under statsDir (parent of -S outside -W).
    // SetupWriteOverlayRoot normalizes the overlay root via GetFinalPathNameByHandleW
    // and writes the debug log in UTF-8, so convert the canonicalized wide path
    // explicitly to UTF-8 (independent of the host's active ANSI code page).
    std::string dbg = ReadText(dbgFile);
    std::error_code ec;
    auto canonicalStatsDir = std::filesystem::canonical(statsDir, ec);
    std::wstring expectedWide = ec ? std::wstring(statsDir) : canonicalStatsDir.wstring();
    std::string statsDirUtf8;
    if (!expectedWide.empty()) {
        int u8Len = WideCharToMultiByte(CP_UTF8, 0, expectedWide.data(),
                                        static_cast<int>(expectedWide.size()),
                                        nullptr, 0, nullptr, nullptr);
        if (u8Len > 0) {
            statsDirUtf8.resize(static_cast<size_t>(u8Len));
            WideCharToMultiByte(CP_UTF8, 0, expectedWide.data(),
                                static_cast<int>(expectedWide.size()),
                                &statsDirUtf8[0], u8Len, nullptr, nullptr);
        }
    }
    EXPECT_NE(dbg.find("scope ov: " + statsDirUtf8), std::string::npos) << dbg;
    // Declared -w output writes in place to the real filesystem.
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"-w", declaredOut,
                          L"--", ProbePath(), L"write", declaredOut, L"real"}));
    EXPECT_TRUE(Exists(declaredOut));
}

// @response-file decodes UTF-8 paths (including non-ASCII characters and
// optional UTF-8 BOM) rather than the process ANSI codepage.
TEST_F(EnforceTest, ResponseFileDecodesUtf8NonAsciiPaths) {
    auto ws = NewWorkspace();
    auto unicodeIn = Join(ws, L"caf\u00E9_\u65E5\u672C.txt");
    auto secretIn = Join(ws, L"secret.txt");
    WriteText(unicodeIn, "utf8-ok");
    WriteText(secretIn, "hidden");

    auto toUtf8 = [](const std::wstring& w) -> std::string {
        int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                    nullptr, 0, nullptr, nullptr);
        std::string out(static_cast<size_t>(n), '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                            out.data(), n, nullptr, nullptr);
        return out;
    };

    auto rspDir = NewWorkspace();
    auto rspFile = Join(rspDir, L"sandbox_args.txt");
    WriteText(rspFile, "-W\n" + toUtf8(ws) + "\n-r\n" + toUtf8(unicodeIn) + "\n");

    EXPECT_EQ(kOk,
              RunSandbox({L"@" + rspFile, L"--", ProbePath(), L"read", unicodeIn}));
    EXPECT_EQ(kNotFound,
              RunSandbox({L"@" + rspFile, L"--", ProbePath(), L"read", secretIn}));

    // Also verify BOM-prefixed CRLF UTF-8 response files work identically.
    auto rspBom = Join(rspDir, L"sandbox_args_bom.txt");
    WriteText(rspBom, "\xEF\xBB\xBF-W\r\n" + toUtf8(ws) + "\r\n-r\r\n" + toUtf8(unicodeIn) + "\r\n");
    EXPECT_EQ(kOk,
              RunSandbox({L"@" + rspBom, L"--", ProbePath(), L"read", unicodeIn}));
}

// Regression (Item 2): Single-entry continuation batches (ReturnSingleEntry=TRUE,
// placing every entry at byte offset 0) and --trace mode must BOTH filter
// undeclared entries across all continuation calls.
TEST_F(EnforceTest, NtSingleEntryContinuationAndTraceFilterUndeclared) {
    auto ws = NewWorkspace();
    auto declaredIn = Join(ws, L"a.txt");
    auto hiddenIn = Join(ws, L"zzz_secret.txt");
    WriteText(hiddenIn, "secret");

    auto traceDir = NewWorkspace();
    auto traceFile = Join(traceDir, L"trace.log");

    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"--trace", traceFile,
                          L"--", ProbePath(), L"enumfindntsingle", ws, L"zzz_secret.txt"}));
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", declaredIn, L"--trace", traceFile,
                          L"--", ProbePath(), L"enumfindntsingle", ws, L"a.txt"}));
}

// Regression (Item 2): Enumerating via an unregistered DuplicateHandle directory
// handle with FileIdExtdDirectoryInformation (class 60) must still filter
// undeclared entries.
TEST_F(EnforceTest, DuplicateDirectoryHandleAndExtdClassFilterUndeclared) {
    auto ws = NewWorkspace();
    auto declaredIn = Join(ws, L"a.txt");
    auto hiddenIn = Join(ws, L"dup_secret.txt");
    WriteText(hiddenIn, "secret");

    EXPECT_EQ(kNotFound,
              RunSandbox({L"-W", ws, L"-r", declaredIn,
                          L"--", ProbePath(), L"enumfindntdup", ws, L"dup_secret.txt"}));
    EXPECT_EQ(kOk,
              RunSandbox({L"-W", ws, L"-r", declaredIn,
                          L"--", ProbePath(), L"enumfindntdup", ws, L"a.txt"}));
}

}  // namespace
}  // namespace bsx
