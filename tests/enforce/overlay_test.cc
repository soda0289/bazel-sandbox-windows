// Model W write-overlay (experimental): write/read redirection + directory-
// enumeration insertion. The overlay redirects undeclared writes in the
// execroot cone into a process-private backing store, so the real
// execroot is never mutated, yet overlay-only files still APPEAR when the tool
// lists the directory it "wrote" them into. Everything is gated by the
// --write-overlay kill-switch.
//
// gtest port of tests/enforce/overlay.ps1. Uses RunProbeRaw (no implicit -H).

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

// The DLL reads BAZEL_SANDBOX_OVERLAY_TEST_NAMES once per child process; each
// sandbox invocation is a fresh child, so setting it here re-takes effect.
void SetOverlayNames(const wchar_t* v) {
    SetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_TEST_NAMES", v);
}

bool StartsWithSeedData(const std::wstring& p) {
    std::string s = EnforceTest::ReadText(p);
    return s.rfind("seed-data", 0) == 0;
}

bool ContainsFileNamed(const std::wstring& dir, const std::wstring& name) {
    std::error_code ec;
    if (!std::filesystem::exists(std::filesystem::path(dir), ec)) return false;
    for (auto it = std::filesystem::recursive_directory_iterator(
             std::filesystem::path(dir), ec);
         !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
        if (it->is_regular_file(ec) && it->path().filename().wstring() == name) return true;
    }
    return false;
}

// --- Kill-switch: no insertion unless --write-overlay is passed ---------------
TEST_F(EnforceTest, OverlayKillSwitchSyntheticEntry) {
    SetOverlayNames(L"ghost.txt");
    auto ws = NewWorkspace();
    // Flag ON: the synthetic entry appears even though no such file exists.
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"enumfindntdirect", ws, L"ghost.txt"}));
    auto ws2 = NewWorkspace();
    // Flag OFF: identical env, but the shipped path is untouched - not found.
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws2}, {L"enumfindntdirect", ws2, L"ghost.txt"}));
}

TEST_F(EnforceTest, OverlayRealEntriesPreserved) {
    SetOverlayNames(L"ghost.txt");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"enumfindntdirect", ws, L"a.txt"}));
}

// Empty result after filtering: exhaustion branch still inserts.
TEST_F(EnforceTest, OverlayEmptyAfterFilterStillInserts) {
    SetOverlayNames(L"ghost.txt");
    auto ws = NewWorkspace();
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                                     {L"enumfindntdirect", ws, L"a.txt"}));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"enumfindntdirect", ws2, L"ghost.txt"}));
}

// No env var => nothing injected even with the flag on.
TEST_F(EnforceTest, OverlayNoNamesNothingInjected) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                     {L"enumfindntdirect", ws, L"ghost.txt"}));
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"enumfindntdirect", ws, L"a.txt"}));
}

// --- Write redirection: real execroot is never mutated ------------------------
TEST_F(EnforceTest, OverlayNewFileWriteRedirected) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"write", Join(ws, L"novel.txt"), L"x"}));
    EXPECT_FALSE(Exists(Join(ws, L"novel.txt")));
}

TEST_F(EnforceTest, OverlayWriteReadBack) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeread", Join(ws, L"rw.txt")}));
    EXPECT_FALSE(Exists(Join(ws, L"rw.txt")));
}

TEST_F(EnforceTest, OverlayNoClobberPreExisting) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"write", Join(ws, L"seed.txt"), L"x"}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

TEST_F(EnforceTest, OverlayEnumMap) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeenum", ws, L"mapped.txt"}));
    EXPECT_FALSE(Exists(Join(ws, L"mapped.txt")));
}

// Cross-process enumeration: a separate child sees the parent's overlay file.
TEST_F(EnforceTest, OverlayCrossProcessEnum) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writespawnenum", ws, L"xpenum.txt", ProbePath()}));
    EXPECT_FALSE(Exists(Join(ws, L"xpenum.txt")));
}

// Working directory that exists only in the overlay: a child can be launched with its
// cwd set to an overlay-only scratch dir (rules_go GoStdlib builder pattern). Without
// the CreateProcess working-directory overlay redirect this fails with ERROR_DIRECTORY
// (267). The scratch dir must not leak onto the real execroot.
TEST_F(EnforceTest, OverlaySpawnWithOverlayOnlyCwd) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"pkgout");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawncwd", scratch, ProbePath()}));
    EXPECT_FALSE(Exists(scratch));
}

// GetCurrentDirectory overlay reverse-map. A child spawned with its working directory
// set to a directory that exists ONLY in the overlay backing store (the parent's
// CreateProcess detour rewrites the overlay-only cwd to the concrete backing dir so the
// child can launch) must observe the VIRTUAL execroot path from GetCurrentDirectoryW,
// not the private backing-store path. This is the scenario that actually leaks the
// backing path - an inherited/injected child cwd - unlike an in-process
// SetCurrentDirectoryW (which stores the input string verbatim). Without the reverse-map
// hook the child sees the backing path and the probe returns kOtherError. Real execroot
// stays untouched.
TEST_F(EnforceTest, OverlayGetCurrentDirectoryReportsVirtualPath) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawncwdis", scratch, ProbePath(), scratch}));
    EXPECT_FALSE(Exists(scratch));
}

// ANSI counterpart of the above: the same overlay-only-cwd child instead reads its
// current directory via GetCurrentDirectoryA (the narrow-char API used by the CRT's
// _getcwd). The GetCurrentDirectoryA hook must apply the same backing->virtual
// reverse-map (by delegating to the wide hook) so ANSI callers are hermetic too.
TEST_F(EnforceTest, OverlayGetCurrentDirectoryAnsiReportsVirtualPath) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawncwdisa", scratch, ProbePath(), scratch}));
    EXPECT_FALSE(Exists(scratch));
}

// --- Relative-path resolution from an overlay-only cwd ------------------------
//
// A child launched with cwd = a directory that exists only in the overlay backing
// store must resolve RELATIVE paths against the VIRTUAL execroot, so that a
// relative reference to a real declared input ("..\seed.txt") reaches the shipped
// file via the overlay's real-fallback. Windows stores the BACKING path in the
// PEB CurrentDirectory.DosPath, and ntdll joins relative names against it BEFORE
// our hooks run. We can't reliably rewrite the PEB DosPath (ntdll caches the cwd
// length), so instead each hook REVERSE-MAPS the resulting backing-rooted absolute
// path back to its virtual execroot path before policy + overlay resolution run
// (ReverseMapWin32Path / ReverseMapOverlayBackingOpen). The loader's handle-less
// existence probe additionally needs the NtQueryAttributesFile /
// NtQueryFullAttributesFile hooks. seed.txt is a declared input ("seed-data").
TEST_F(EnforceTest, OverlayRelativeReadWWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relread_w", L"..\\seed.txt"}));
}

TEST_F(EnforceTest, OverlayRelativeReadAWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relread_a", L"..\\seed.txt"}));
}

TEST_F(EnforceTest, OverlayRelativeCreateFile2Works) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relread_2", L"..\\seed.txt"}));
}

TEST_F(EnforceTest, OverlayRelativeGetFileAttributesWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relstat_w", L"..\\seed.txt"}));
}

TEST_F(EnforceTest, OverlayRelativeGetFileAttributesExWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relstat_ex", L"..\\seed.txt"}));
}

TEST_F(EnforceTest, OverlayRelativeFindFirstFileWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relfind", L"..\\seed.txt"}));
}

// Stat/open consistency for the action's OWN backing content, accessed from an
// overlay-only cwd. The child writes a scratch file into its cwd (an overlay-only
// dir, physically the backing store), then STATs and OPENs it by relative name -
// both must agree it exists. Before the backing-reverse-map existence guard, an
// existing backing file's GetFileAttributes reverse-mapped to its undeclared virtual
// path and was masked to NOT_FOUND under --filter-inputs while the open still
// resolved to backing, so a JVM whose whole runtime is unzipped into an overlay
// scratch dir opened lib\modules but stat'd it as missing (broke CDS / SystemImage /
// jimage.dll dependent-library loading, failing the embedded-JDK genrule).
TEST_F(EnforceTest, OverlayRelativeScratchStatOpenConsistent) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relwritestat", L"scratch.bin"}));
    auto ws2 = NewWorkspace();
    auto scratch2 = Join(ws2, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"mkdirspawnrel", scratch2, ProbePath(), L"relwritestat", L"scratch.bin"}));
}

TEST_F(EnforceTest, OverlayRelativeLoadLibraryWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    // LOAD_LIBRARY_AS_DATAFILE still validates the PE header, so the relative
    // target must be a real image (a plain text seed yields ERROR_BAD_EXE_FORMAT
    // even once resolution succeeds). Copy the probe exe (a valid PE) in as a
    // declared input and load it via a path relative to the overlay-only cwd:
    // this exercises the loader's handle-less NtQueryAttributesFile existence
    // probe, which must resolve against the virtual execroot.
    std::error_code ec;
    std::filesystem::copy_file(ProbePath(), std::filesystem::path(ws) / L"seed.dll",
                               std::filesystem::copy_options::overwrite_existing, ec);
    ASSERT_FALSE(ec) << ec.message();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relloadlib", L"..\\seed.dll"}));
}

TEST_F(EnforceTest, OverlayRelativeGetFullPathNameWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relfullpathread", L"..\\seed.txt"}));
}

TEST_F(EnforceTest, OverlayRelativeSetFileAttributesWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel", scratch, ProbePath(), L"relsetattr", L"..\\seed.txt"}));
    // Overlay must protect the shipped input: real execroot copy is untouched.
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

// A RELATIVE delete of a visible lower input (resolved from an overlay-only cwd) must
// resolve to the virtual execroot and be DENIED, exactly like the absolute-path
// OverlayDeleteVisibleLowerFileDenied. kDenied (not kNotFound) proves the relative name
// resolved to the real visible input rather than missing in the backing store.
TEST_F(EnforceTest, OverlayRelativeDeleteVisibleInputDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                   {L"mkdirspawnrel", scratch, ProbePath(), L"reldelete", L"..\\seed.txt"}));
    // Real execroot input survives untouched.
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

TEST_F(EnforceTest, OverlayRelativeCopyFileSourceWorks) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel2", scratch, ProbePath(), L"relcopy",
                                L"..\\seed.txt", L"copied.txt"}));
}

// A RELATIVE move whose SOURCE is a visible lower input must resolve to the virtual
// execroot and be DENIED, like the absolute OverlayRenamePathReadonlyInputDenied.
// kDenied (not kNotFound) proves the relative source resolved to the real input.
TEST_F(EnforceTest, OverlayRelativeMoveVisibleInputDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                   {L"mkdirspawnrel2", scratch, ProbePath(), L"relmove",
                                    L"..\\seed.txt", L"moved.txt"}));
    // The real shipped input is never mutated.
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

// A RELATIVE write (from an overlay-only cwd) to an UNDECLARED in-cone path is
// redirected into the overlay backing store and reads straight back through the
// same relative name (backing-first), while the REAL execroot stays untouched.
// (This particular case converges with/without the reverse-map because the backing
// store is a 1:1 mirror of the virtual tree, so a relative write bound for the
// overlay lands at the same backing location either way; it is kept as a functional
// round-trip + no-real-leak guard. The reverse-map discriminator for writes is the
// -w write-through test below.)
TEST_F(EnforceTest, OverlayRelativeWriteUndeclaredRedirectedAndReadBack) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    // Child writes "..\gen.txt" (-> ws\gen.txt, undeclared) then reads it back.
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"mkdirspawnrel2", scratch, ProbePath(), L"relwriteread",
                                L"..\\gen.txt", L"RELDATA"}));
    // The undeclared relative write must NOT have leaked onto the real execroot.
    EXPECT_FALSE(Exists(Join(ws, L"gen.txt")))
        << "undeclared relative write leaked onto the real execroot";
}

// A RELATIVE write (from an overlay-only cwd) whose target resolves to a -w DECLARED
// OUTPUT must write THROUGH to the real execroot (not the overlay), and read back
// from there. This is the relative-path analog of
// OverlayDeclaredOutputFileWritesThroughToRealDisk.
TEST_F(EnforceTest, OverlayRelativeWriteDeclaredOutputWritesThroughToRealDisk) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto scratch = Join(ws, L"cwddir");
    auto out = Join(ws, L"wout.txt");  // declared -w output reached via "..\wout.txt"
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay", L"-w", out},
                               {L"mkdirspawnrel2", scratch, ProbePath(), L"relwriteread",
                                L"..\\wout.txt", L"RELDATA"}));
    // The declared -w output reached via a relative name must reach the real disk.
    EXPECT_TRUE(Exists(out))
        << "declared -w relative write was not written through to the real execroot";
}

// Multi-call enumeration cursor stress: each spliced overlay entry appears once.
TEST_F(EnforceTest, OverlayMultiCallEnum) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writeenummulti", ws, L"256", L"aa.txt", L"bbbbbbbb.txt",
                                L"c.txt", L"dddddddddddddddd.txt", L"ee.txt", L"f.txt"}));
}

// CREATE_NEW merged-view semantics.
TEST_F(EnforceTest, OverlayCreateNewBrandNew) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"createnew", Join(ws, L"fresh.txt")}));
    EXPECT_FALSE(Exists(Join(ws, L"fresh.txt")));
}

TEST_F(EnforceTest, OverlayCreateNewOverVisiblePreExistingFails) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kOtherError, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"createnew", Join(ws, L"seed.txt")}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

TEST_F(EnforceTest, OverlayCreateNewOverHiddenPreExistingSucceeds) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                               {L"createnew", Join(ws, L"seed.txt")}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

// Overlay-only directory: a file written into a subdir absent from real disk.
TEST_F(EnforceTest, OverlayOnlyDirEnum) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovdirenum", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovsub")));
}

TEST_F(EnforceTest, OverlayOnlyDirEnumFilter) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"}, {L"writeovdirenum", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovsub")));
}

// --- Delete/rename redirection (mw-delete-rename) -----------------------------
TEST_F(EnforceTest, OverlayDeleteOwnFile) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovdelete", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovdel.txt")));
}

TEST_F(EnforceTest, OverlayDeleteHiddenLowerFileNotFound) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                                     {L"delete", Join(ws, L"seed.txt")}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

// Create-then-delete over a HIDDEN undeclared input: writing the masked name lands
// in the overlay backing store; deleting that overlay copy must leave the merged
// view showing the name GONE. The subsequent read must return NOT_FOUND - it must
// NOT re-reveal the masked real file. Regression guard for the overlay created-set leak:
// once the backing copy is removed, HasOverlayBackingShadow must stop reporting a
// backing shadow so the read re-masks to the hidden real input.
TEST_F(EnforceTest, OverlayCreateThenDeleteHiddenStaysMaskedNotFound) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                                     {L"writedeleteread", Join(ws, L"seed.txt")}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

// Create-then-rename-away over a HIDDEN undeclared input: the overlay copy is moved
// off the masked name, so reading the ORIGINAL name must return NOT_FOUND (the real
// hidden input must not resurface under it). The rename-source companion to the
// create-then-delete guard above.
TEST_F(EnforceTest, OverlayCreateThenRenameAwayHiddenStaysMaskedNotFound) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                                     {L"writerenameawayread", Join(ws, L"seed.txt")}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

TEST_F(EnforceTest, OverlayDeleteVisibleLowerFileDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds seed.txt = "seed-data"
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"delete", Join(ws, L"seed.txt")}));
    EXPECT_TRUE(StartsWithSeedData(Join(ws, L"seed.txt")));
}

// Handle-based delete (SetFileInformationByHandle + FILE_DISPOSITION_INFO) of an
// overlay-created file must remove the backing copy without touching the real
// execroot (the sibling of writeovdelete on the handle path).
TEST_F(EnforceTest, OverlayDeleteByHandleOwnFile) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovdeleteh", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovdelh.txt")));
}

// A read-only (-r) input must NEVER be deletable via the handle path, even under the
// write overlay (mirrors the rename guarantee). The declared input carries a
// read-only scope; the overlay cone is writable (-w) as in Bazel Mode 2.
TEST_F(EnforceTest, OverlayDeleteByHandleReadonlyInputDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds a.txt = "x"
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-w", ws, L"-r", Join(ws, L"a.txt"), L"--write-overlay"},
                                   {L"deleteh", Join(ws, L"a.txt")}));
    EXPECT_TRUE(Exists(Join(ws, L"a.txt")));
}

TEST_F(EnforceTest, OverlayRenameOwnFile) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovrename", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovr_src.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"ovr_dst.txt")));
}

// Regression: rename an overlay-created file via a HANDLE (SetFileInformationByHandle
// + FILE_RENAME_INFO) - the path cmd's `ren`/`move` take. The move must stay inside
// the backing store (probe read-back of the dest succeeds -> kOk) and never leak
// either name onto the real execroot. Previously the destination NAME was left as the
// virtual path, so the handle-based move leaked the destination onto real disk.
TEST_F(EnforceTest, OverlayRenameByHandleOwnFile) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovrenameh", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovrh_src.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"ovrh_dst.txt")));
}

// A read-only (-r) input must NEVER be renamable, even under the write overlay. The
// handle-based rename opens the source for DELETE access, which the more-specific
// read-only scope denies up front, so the whole op is refused and the real input
// stays intact. The overlay cone is writable (-w) as in Bazel Mode 2; only the
// declared input a.txt carries the read-only scope. Guards against the overlay
// redirect ever being extended to real -r inputs (design §6.3.1).
TEST_F(EnforceTest, OverlayRenameByHandleReadonlyInputDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds a.txt = "x"
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-w", ws, L"-r", Join(ws, L"a.txt"), L"--write-overlay"},
                                   {L"renameh", Join(ws, L"a.txt"), Join(ws, L"a_renamed.txt")}));
    EXPECT_TRUE(Exists(Join(ws, L"a.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"a_renamed.txt")));
}

// The same guarantee for the path-based MoveFileEx rename (ResolveOverlayDelete's
// DenyAccess branch): a real -r input in a writable overlay cone cannot be moved.
TEST_F(EnforceTest, OverlayRenamePathReadonlyInputDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds a.txt = "x"
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-w", ws, L"-r", Join(ws, L"a.txt"), L"--write-overlay"},
                                   {L"rename", Join(ws, L"a.txt"), Join(ws, L"a_moved.txt")}));
    EXPECT_TRUE(Exists(Join(ws, L"a.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"a_moved.txt")));
}

// A file inside a declared-input (-r) directory cone is itself a declared input and is
// strictly read-only, even under --write-overlay: overwriting it is DENIED and the real
// bytes are untouched. Mirrors linux-sandbox, where materialized files under a declared
// input dir are read-only symlinks. (New scratch paths inside a -r input dir are likewise
// denied - the write-overlay bits are granted only to the execroot cone, not to declared
// inputs.)
TEST_F(EnforceTest, OverlayExistingFileInReadonlyDirConeReadOnly) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds an empty sub/ directory
    auto sub = Join(ws, L"sub");
    auto input = Join(sub, L"input.txt");
    {
        std::ofstream(std::filesystem::path(input), std::ios::binary) << "orig-input";
    }
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay", L"-r", sub},
                                   {L"write", input, L"x"}));
    EXPECT_EQ("orig-input", ReadText(input));
}

// --- Declared outputs (-w) under --write-overlay ------------------------------
// A DECLARED OUTPUT (-w) is how Bazel names the files/dirs an action is allowed
// to produce; Bazel collects them from the real execroot after the action. So a
// write to a -w path must NOT be redirected into the process-private overlay -
// it must write THROUGH to the real disk. Mechanically, -w grants
// Policy_AllowAll, which lacks the OverrideAllowWriteForExistingFiles bit that
// ShouldRedirectToOverlay keys on, so its more-specific scope suppresses the
// execroot cone's overlay redirect for that subtree. Undeclared writes elsewhere
// in the cone still land in the overlay. These pin that split for both a -w FILE
// and a -w DIRECTORY.

// A -w FILE writes through to the real execroot (and the launcher pre-creates its
// parent dirs, linux-sandbox parity), even under --write-overlay.
TEST_F(EnforceTest, OverlayDeclaredOutputFileWritesThroughToRealDisk) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto out = Join(ws, L"outdir\\out.txt");  // nested: also exercises parent auto-create
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay", L"-w", out},
                               {L"write", out}));
    EXPECT_TRUE(Exists(out)) << "declared -w output was not written through to the real execroot";
}

// With the SAME manifest, an UNDECLARED sibling write (no -w) is still redirected
// into the overlay - it must not appear on the real execroot. The contrast to the
// test above: the -w bit is what selects write-through vs. redirect.
TEST_F(EnforceTest, OverlayUndeclaredWriteAlongsideDeclaredOutputRedirected) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto out = Join(ws, L"outdir\\out.txt");
    auto stray = Join(ws, L"stray.txt");  // undeclared
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay", L"-w", out},
                               {L"write", stray}));
    EXPECT_FALSE(Exists(stray)) << "undeclared write leaked onto the real execroot";
}

// A -w DIRECTORY is a cone: files written anywhere under it write through to the
// real execroot, proving -w supports directories, not just individual files.
TEST_F(EnforceTest, OverlayDeclaredOutputDirWritesThroughToRealDisk) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto dir = Join(ws, L"odir");
    ASSERT_TRUE(CreateDirectoryW(dir.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS);
    auto f = Join(dir, L"f.txt");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay", L"-w", dir},
                               {L"write", f}));
    EXPECT_TRUE(Exists(f)) << "write inside a declared -w output directory did not reach the real execroot";
}

// --- Composite-op redirect (mw-composite-ops) ---------------------------------
TEST_F(EnforceTest, OverlayHardlink) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovhardlink", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovhl_tgt.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"ovhl_lnk.txt")));
}

TEST_F(EnforceTest, OverlaySymlink) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    int rc = RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovsymlink", ws});
    if (rc == kOtherError) GTEST_SKIP() << "symlink privilege unavailable";
    EXPECT_EQ(kOk, rc);
    EXPECT_FALSE(Exists(Join(ws, L"ovsl_tgt.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"ovsl_lnk.txt")));
}

TEST_F(EnforceTest, OverlayReplace) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovreplace", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovrep_dst.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"ovrep_src.txt")));
}

TEST_F(EnforceTest, OverlayRmdirOwnDir) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovrmdir", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovrmdir")));
}

TEST_F(EnforceTest, OverlayRmdirRealInConeDirDenied) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();  // seeds sub/ (empty dir)
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"rmdir", Join(ws, L"sub")}));
    EXPECT_TRUE(Exists(Join(ws, L"sub")));
}

// --- Metadata redirect (mw-metadata) ------------------------------------------
TEST_F(EnforceTest, OverlayMetadataStat) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovstat", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovstat.txt")));
}

TEST_F(EnforceTest, OverlayMetadataStatFilter) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"}, {L"writeovstat", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovstat.txt")));
}

// --- NT-layer redirect (mw-nt-layer) ------------------------------------------
TEST_F(EnforceTest, OverlayNtLayer) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"ntwriteread", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ntov.txt")));
}

TEST_F(EnforceTest, OverlayNtLayerFilter) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"}, {L"ntwriteread", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ntov.txt")));
}

// --- Configurable backing dir (--overlay-dir) ---------------------------------
TEST_F(EnforceTest, OverlayCustomBackingDir) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto ovDir = (TempRoot() / L"ov-custom").wstring();
    auto dbg = (TempRoot() / L"ovdbg.txt").wstring();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay", L"--overlay-dir", ovDir, L"-D", dbg},
                               {L"write", Join(ws, L"custom.txt"), L"x"}));
    EXPECT_FALSE(Exists(Join(ws, L"custom.txt")));
    EXPECT_TRUE(Exists(ovDir) && ContainsFileNamed(ovDir, L"custom.txt"));
}

// --- Enum-classes: overlay insertion across all enumeration APIs --------------
TEST_F(EnforceTest, OverlayEnumGfibhe) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeenumgfibhe", ws, L"egfibhe.txt"}));
    EXPECT_FALSE(Exists(Join(ws, L"egfibhe.txt")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumgfibhe", ws2, L"egfibhe.txt"}));
}

TEST_F(EnforceTest, OverlayEnumWin32Find) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeenumfind", ws, L"efind.txt"}));
    EXPECT_FALSE(Exists(Join(ws, L"efind.txt")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumfind", ws2, L"efind.txt"}));
}

// ANSI counterpart of OverlayEnumWin32Find: a file written into the overlay must be
// spliced into a narrow-char FindFirstFileA/FindNextFileA enumeration too, and must
// not leak onto the real execroot. ANSI Find* are passthroughs but funnel through the
// hooked NtQueryDirectoryFile, so the overlay entry insertion still applies.
TEST_F(EnforceTest, OverlayEnumWin32FindAnsi) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeenumfinda", ws, L"efinda.txt"}));
    EXPECT_FALSE(Exists(Join(ws, L"efinda.txt")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumfinda", ws2, L"efinda.txt"}));
}

// GetFinalPathNameByHandleA overlay reverse-map. A file created in the overlay is
// opened and its final path resolved via the ANSI GetFinalPathNameByHandleA; the hook
// must report the VIRTUAL execroot path (reverse-mapped from the backing store) just
// like the wide variant, so ANSI callers stay hermetic. The file must not leak onto
// the real execroot.
TEST_F(EnforceTest, OverlayGetFinalPathNameByHandleAnsiReportsVirtualPath) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writefinalpatha", ws, L"finala.txt"}));
    EXPECT_FALSE(Exists(Join(ws, L"finala.txt")));
}

TEST_F(EnforceTest, OverlayEnumNtEx) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeenumex", ws, L"eex.txt"}));
    EXPECT_FALSE(Exists(Join(ws, L"eex.txt")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumex", ws2, L"eex.txt"}));
}

// Synthetic-record metadata is real (file size + directory attribute).
TEST_F(EnforceTest, OverlayEnumMetadataReal) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeenummeta", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"meta.txt")));
    EXPECT_FALSE(Exists(Join(ws, L"metadir")));
}

// CreateDirectoryW redirect + parent splice.
TEST_F(EnforceTest, OverlayCreateDirParentSplice) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovsubdirenum", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovsubdir")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeovsubdirenum", ws2}));
}

// Enumerating INSIDE an overlay-only subdirectory.
TEST_F(EnforceTest, OverlayEnumInsideOverlayOnlySubdir) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"writeovsubdirinnerenum", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"ovinner")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeovsubdirinnerenum", ws2}));
}

// End-to-end JavaBuilder _javac scratch-tree flow (the full-Bazel regression class):
// a tool creates a nested scratch subdirectory inside the execroot, writes a file
// into it, enumerates the parent + the subdir to find its own entries, then
// recursively deletes them. This is exactly what SimpleJavaLibraryBuilder does with
// its _javac class-output directory. Under --write-overlay the fresh scratch dir is
// created in the process-private backing store (the execroot working-dir cone grants
// AllowCreateDirectory), stays visible to this action's own enumerations, and never
// leaks onto the real execroot. Runs in both the bare --write-overlay mode and the
// real windows-sandbox mode (--filter-inputs --write-overlay).
TEST_F(EnforceTest, OverlayScratchTreeJavaBuilder) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"scratchtree", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"d")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"scratchtree", ws2}));
    EXPECT_FALSE(Exists(Join(ws2, L"d")));
}

// Regression: probing a non-existent extension-less name inside an OVERLAY-ONLY
// scratch dir must report ERROR_FILE_NOT_FOUND (dir present, leaf missing), not
// ERROR_PATH_NOT_FOUND. Cygwin/msys .exe-completion (used by bash to run
// "<scratch>/bin/jlink" -> jlink.exe) only retries "<name>.exe" on the former;
// PATH_NOT_FOUND made a JDK-minimizing genrule fail with Exit 127. See
// DoScratchNoExt / ResolveOverlayOpenPath read-intent tail.
TEST_F(EnforceTest, OverlayScratchNoExtCygwinCompletion) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"}, {L"scratchnoext", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"d")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"scratchnoext", ws2}));
    EXPECT_FALSE(Exists(Join(ws2, L"d")));
}
TEST_F(EnforceTest, OverlayWildcardWin32Find) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writeenumfilterfind", ws, L"*.txt", L"foo.txt", L"bar.log"}));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumfilterfind", ws2, L"*.txt", L"foo.txt", L"bar.log"}));
}

TEST_F(EnforceTest, OverlayWildcardNtDirect) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writeenumfilternt", ws, L"*.txt", L"foo.txt", L"bar.log"}));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumfilternt", ws2, L"*.txt", L"foo.txt", L"bar.log"}));
}

// Narrow-filter FindFirstFile synthesis (gap #2).
TEST_F(EnforceTest, OverlaySynthWin32Find) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writeenumsynth", ws, L"*.log", L"only.log"}));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"writeenumsynth", ws2, L"*.log", L"only.log"}));
}

// Regression (Item 1): Under --filter-inputs + --write-overlay, opening an
// undeclared pre-existing file with OPEN_ALWAYS + GENERIC_READ|GENERIC_WRITE
// must NOT copy up the hidden lower file's secret bytes into the overlay!
TEST_F(EnforceTest, OverlayOpenAlwaysDoesNotCopyUpHiddenInput) {
    auto ws = NewWorkspace();
    auto secret = Join(ws, L"secret.txt");
    WriteText(secret, "TOP_SECRET_LOWER_PAYLOAD");

    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                               {L"openalwaysreadempty", secret}));
    // And the real lower file on disk must remain untouched.
    EXPECT_EQ("TOP_SECRET_LOWER_PAYLOAD", ReadText(secret));
}

// Regression (Item 1): Under --filter-inputs + --write-overlay, OPEN_EXISTING +
// GENERIC_READ|GENERIC_WRITE on a hidden file must fail with kNotFound rather
// than copying up the hidden file into the overlay.
TEST_F(EnforceTest, OverlayOpenExistingRwMasksHiddenInput) {
    auto ws = NewWorkspace();
    auto secret = Join(ws, L"secret.txt");
    WriteText(secret, "TOP_SECRET_LOWER_PAYLOAD");

    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                                     {L"openexistingrw", secret}));
    EXPECT_EQ("TOP_SECRET_LOWER_PAYLOAD", ReadText(secret));
}

// Regression (#2): Win32 GetFileInformationByHandleEx class 23 (FileCaseSensitiveInfo)
// must NOT be mismapped to NT directory enumeration class 63 when overlay entries exist.
TEST_F(EnforceTest, OverlayFileCaseSensitiveInfoNotMisroutedAsDirEnum) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"querycasesensitive", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"cs_probe_ov.txt")));
    auto ws2 = NewWorkspace();
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws2, L"--filter-inputs", L"--write-overlay"},
                               {L"querycasesensitive", ws2}));
}

// Regression (#6): Writing an NTFS alternate data stream (<file>:ads) on a visible
// lower file under --write-overlay must copy up the base file first (preserving
// its default stream bytes) and keep real disk untouched.
TEST_F(EnforceTest, OverlayWriteAdsPreservesVisibleLowerBaseStream) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto seed = Join(ws, L"seed.txt");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writeadskeepbase", seed}));
    EXPECT_TRUE(StartsWithSeedData(seed));
    EXPECT_FALSE(Exists(seed + L":ads"));
}

// Regression (#7): Opening a visible lower file with TRUNCATE_EXISTING + GENERIC_WRITE
// under --write-overlay must succeed (seeding a 0-byte overlay copy) without
// mutating the real lower file; on a hidden undeclared file under --filter-inputs
// it must return kNotFound.
TEST_F(EnforceTest, OverlayTruncateExistingOnLowerFile) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto seed = Join(ws, L"seed.txt");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"trunclower", seed}));
    EXPECT_TRUE(StartsWithSeedData(seed));

    auto wsHidden = NewWorkspace();
    auto hiddenSeed = Join(wsHidden, L"seed.txt");
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", wsHidden, L"--filter-inputs", L"--write-overlay"},
                                     {L"trunclower", hiddenSeed}));
    EXPECT_TRUE(StartsWithSeedData(hiddenSeed));
}

// Regression: explicit default NTFS stream syntax (file.txt::$DATA) must honor
// CREATE_NEW collision checks against visible lower files just like file.txt,
// while succeeding into the overlay when the lower file is masked by --filter-inputs.
TEST_F(EnforceTest, OverlayCreateNewExplicitDefaultStreamCollidesWithLowerFile) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto col = Join(ws, L"col.txt");
    WriteText(col, "LOWER-COLLIDE");

    EXPECT_EQ(kOtherError, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                       {L"createnew", col + L"::$DATA"}));
    EXPECT_EQ("LOWER-COLLIDE", ReadText(col));

    auto wsFiltered = NewWorkspace();
    auto hiddenCol = Join(wsFiltered, L"col.txt");
    WriteText(hiddenCol, "HIDDEN-LOWER");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", wsFiltered, L"--filter-inputs", L"--write-overlay"},
                               {L"createnew", hiddenCol + L"::$DATA"}));
    EXPECT_EQ("HIDDEN-LOWER", ReadText(hiddenCol));
}

// Regression: Bazel marks bazel-out lower artifacts FILE_ATTRIBUTE_READONLY.
// Staging a copy-up into \overlay must strip FILE_ATTRIBUTE_READONLY on the
// private shadow copy while leaving the real lower file read-only and intact.
TEST_F(EnforceTest, OverlayReadOnlyLowerFileCopiedUpStripsReadOnlyAttribute) {
    SetOverlayNames(L"");
    auto ws = NewWorkspace();
    auto ro = Join(ws, L"ro_seed.txt");
    WriteText(ro, "seed-data-readonly");
    ASSERT_TRUE(SetFileAttributesW(ro.c_str(), FILE_ATTRIBUTE_READONLY));

    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writeadskeepbase", ro}));
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"trunclower", ro}));
    DWORD attrs = GetFileAttributesW(ro.c_str());
    EXPECT_NE(INVALID_FILE_ATTRIBUTES, attrs);
    EXPECT_NE(0u, attrs & FILE_ATTRIBUTE_READONLY);
    EXPECT_EQ("seed-data-readonly", ReadText(ro));

    SetFileAttributesW(ro.c_str(), FILE_ATTRIBUTE_NORMAL);
}

// Regression (GitHub Actions CI RUNNER~1): When TEMP / --overlay-dir or -W uses a
// Windows 8.3 short path (e.g. C:\Users\RUNNER~1\AppData\Local\Temp), handle-based
// hooks resolve handles via Real_GetFinalPathNameByHandleW (which returns the long
// path). Launcher scope setup and DLL canonicalization must both expand 8.3 short
// names so handle-based delete, rename, and ANSI final-path reverse-mapping match.
TEST_F(EnforceTest, OverlayShortPath83BackingAndWorkspaceHandles) {
    SetOverlayNames(L"");

    struct ScopedDir {
        std::filesystem::path path;
        ~ScopedDir() {
            if (!path.empty()) {
                std::error_code ec;
                std::filesystem::remove_all(path, ec);
            }
        }
    } cleanup;

    auto tryMake83Root = [&](const std::filesystem::path& parent,
                             std::wstring& outLongRoot,
                             std::wstring& outShortRoot) -> bool {
        if (parent.empty()) return false;
        std::filesystem::path cand =
            parent / (L"runneradmin_83test_" + std::to_wstring(GetCurrentProcessId()) +
                      L"_" + std::to_wstring(GetTickCount64()));
        std::error_code ec;
        if (!std::filesystem::create_directories(cand, ec) || ec) return false;
        wchar_t sbuf[MAX_PATH]{};
        DWORD sn = GetShortPathNameW(cand.c_str(), sbuf, MAX_PATH);
        std::wstring shortCand = (sn > 0 && sn < MAX_PATH) ? std::wstring(sbuf, sn) : L"";
        if (shortCand.empty() || shortCand.find(L'~') == std::wstring::npos) {
            std::filesystem::remove_all(cand, ec);
            return false;
        }
        wchar_t lbuf[MAX_PATH]{};
        DWORD ln = GetLongPathNameW(cand.c_str(), lbuf, MAX_PATH);
        outLongRoot = (ln > 0 && ln < MAX_PATH) ? std::wstring(lbuf, ln) : cand.wstring();
        outShortRoot = std::move(shortCand);
        cleanup.path = cand;
        return true;
    };

    std::wstring longRoot;
    std::wstring shortRoot;
    if (!tryMake83Root(TempRoot(), longRoot, shortRoot)) {
        wchar_t localAppData[MAX_PATH]{};
        DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
        if (n == 0 || n >= MAX_PATH ||
            !tryMake83Root(std::filesystem::path(localAppData) / L"Temp", longRoot, shortRoot)) {
            GTEST_SKIP() << "no 8.3 short-name generation available on test or system volume";
        }
    }

    std::wstring longWs = Join(longRoot, L"workspace");
    std::wstring shortWs = Join(shortRoot, L"workspace");
    std::wstring shortOv = Join(shortRoot, L"overlay_backing");
    MakeDirs(longWs);
    WriteText(Join(longWs, L"a.txt"), "x");

    EXPECT_EQ(kOk, RunProbeRaw({L"-W", shortWs, L"--write-overlay", L"--overlay-dir", shortOv},
                               {L"writeovdeleteh", longWs}));
    EXPECT_FALSE(Exists(Join(longWs, L"ovdelh.txt")));

    EXPECT_EQ(kOk, RunProbeRaw({L"-W", shortWs, L"--write-overlay", L"--overlay-dir", shortOv},
                               {L"writeovrenameh", longWs}));
    EXPECT_FALSE(Exists(Join(longWs, L"ovrh_src.txt")));
    EXPECT_FALSE(Exists(Join(longWs, L"ovrh_dst.txt")));

    EXPECT_EQ(kOk, RunProbeRaw({L"-W", shortWs, L"--write-overlay", L"--overlay-dir", shortOv},
                               {L"writefinalpatha", longWs, L"finala.txt"}));
    EXPECT_FALSE(Exists(Join(longWs, L"finala.txt")));

    // Child accesses via 8.3 short workspace paths against a long -W scope must
    // also redirect into the overlay and succeed on handle-based delete/rename.
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay", L"--overlay-dir", shortOv},
                               {L"writeovdeleteh", shortWs}));
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay", L"--overlay-dir", shortOv},
                               {L"writeovrenameh", shortWs}));
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay", L"--overlay-dir", shortOv},
                               {L"writeread", Join(shortWs, L"short_rw.txt")}));
    EXPECT_FALSE(Exists(Join(longWs, L"short_rw.txt")));

    // Direct GetTempPathW() path (exact GitHub Actions CI setup): TMP and TEMP
    // point to an 8.3 short directory with NO --overlay-dir flag.
    std::wstring shortTmpEnv = Join(shortRoot, L"tmp_env");
    MakeDirs(Join(longRoot, L"tmp_env"));
    {
        struct ScopedEnvVar {
            const wchar_t* name;
            std::wstring prev;
            bool hadPrev = false;
            ScopedEnvVar(const wchar_t* n, const std::wstring& val) : name(n) {
                DWORD need = GetEnvironmentVariableW(n, nullptr, 0);
                if (need > 0) {
                    prev.resize(need);
                    DWORD got = GetEnvironmentVariableW(n, &prev[0], need);
                    prev.resize(got);
                    hadPrev = true;
                }
                SetEnvironmentVariableW(n, val.c_str());
            }
            ~ScopedEnvVar() {
                SetEnvironmentVariableW(name, hadPrev ? prev.c_str() : nullptr);
            }
        };
        ScopedEnvVar guardTmp(L"TMP", shortTmpEnv);
        ScopedEnvVar guardTemp(L"TEMP", shortTmpEnv);

        EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay"},
                                   {L"writeovdeleteh", longWs}));
        EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay"},
                                   {L"writeovrenameh", longWs}));
        EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay"},
                                   {L"writefinalpatha", longWs, L"finala_env.txt"}));
        EXPECT_FALSE(Exists(Join(longWs, L"finala_env.txt")));
    }

    // Junction --overlay-dir: handle-based hooks resolve to the physical target,
    // so SetupWriteOverlayRoot must align g_bazelWriteOverlayRoot while cleaning
    // up only the private bzlsbx-* wrapper and leaving the real backing parent intact.
    std::wstring realOv = Join(longRoot, L"real_ov_parent");
    std::wstring juncOv = Join(longRoot, L"junc_ov_parent");
    MakeDirs(realOv);
    if (RunExe(CmdExe(), {L"/c", L"mklink", L"/J", juncOv, realOv}) == 0) {
        EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay", L"--overlay-dir", juncOv},
                                   {L"writeovdeleteh", longWs}));
        EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay", L"--overlay-dir", juncOv},
                                   {L"writeovrenameh", longWs}));
        EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay", L"--overlay-dir", juncOv},
                                   {L"writefinalpatha", longWs, L"finala_junc.txt"}));
        EXPECT_TRUE(Exists(realOv));

        // -S stats path traversing a junction INTO workingDir must NOT co-locate
        // the write-overlay inside workingDir; it must fall back to %TMP%.
        std::wstring inWsStatsTarget = Join(longWs, L"stats_inside_ws");
        std::wstring extStatsJunc = Join(longRoot, L"junc_stats_to_ws");
        MakeDirs(inWsStatsTarget);
        if (RunExe(CmdExe(), {L"/c", L"mklink", L"/J", extStatsJunc, inWsStatsTarget}) == 0) {
            EXPECT_EQ(kOk, RunProbeRaw({L"-W", longWs, L"--write-overlay",
                                        L"-S", Join(extStatsJunc, L"stats.pb")},
                                       {L"writeread", Join(longWs, L"no_coloc.txt")}));
            EXPECT_FALSE(ContainsFileNamed(inWsStatsTarget, L"no_coloc.txt"));
            RemoveDirectoryW(extStatsJunc.c_str());
        }
        RemoveDirectoryW(juncOv.c_str());
    }
}

TEST_F(EnforceTest, NtCreateFileDirectoryWithoutWriteBitsStaysInOverlayAndEnforcesPolicy) {
    SetOverlayNames(L"");
    std::wstring ws = NewWorkspace();
    std::wstring roDir = NewWorkspace();
    std::wstring seedFile = Join(ws, L"seed_lower.txt");
    WriteText(seedFile, "keep-me");

    // 1. Inside --write-overlay: MSYS2-style NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE)
    //    without write bits in DesiredAccess must create in the overlay (not real disk),
    //    allowing nested directory rename + rmdir + rename without split-brain pollution.
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"ntmkdirmvrm", ws}));
    EXPECT_FALSE(Exists(Join(ws, L"target_jdk")));
    EXPECT_FALSE(Exists(Join(ws, L"target_jdk_tmp")));

    // 2. Outside -w (under -H): NtCreateFile directory creation must be denied!
    std::wstring blockedDir = Join(roDir, L"escape_dir");
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"ntmkdir", blockedDir}));
    EXPECT_FALSE(Exists(blockedDir));

    // 3. Existing readable directory probed via NtCreateFile(FILE_CREATE, FILE_DIRECTORY_FILE)
    //    outside -w (like `mkdir -p` walking existing ancestors) must return
    //    STATUS_OBJECT_NAME_COLLISION cleanly without polluting -D denial log.
    std::wstring denyLog = Join(ws, L"safe_probe_denials.log");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir, L"-D", denyLog},
                               {L"ntmkdirexists", roDir}));
    if (Exists(denyLog)) {
        EXPECT_EQ(std::string::npos, ReadText(denyLog).find("DENIED"))
            << "mkdir -p probe of existing readable ancestor should not record a denial";
    }

    // 4. NtCreateFile(FILE_CREATE, FILE_NON_DIRECTORY_FILE) without write bits in
    //    DesiredAccess: denied outside -w under -H, redirected to overlay inside --write-overlay.
    std::wstring blockedFile = Join(roDir, L"escape_file.txt");
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"ntcreatefilenowrite", blockedFile}));
    EXPECT_FALSE(Exists(blockedFile));

    std::wstring ovNoWriteFile = Join(ws, L"ov_nowrite_create.txt");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"ntcreatefilenowrite", ovNoWriteFile}));
    EXPECT_FALSE(Exists(ovNoWriteFile));

    // 5. WRITE_DAC (chmod-style ACL open without GENERIC_WRITE): denied on read-only
    //    inputs under -H, allowed via overlay copy-up under --write-overlay.
    std::wstring roFile = Join(roDir, L"ro_seed.txt");
    WriteText(roFile, "readonly");
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"openwritedac", roFile}));
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"openwritedac", seedFile}));

    // 6. FILE_FLAG_DELETE_ON_CLOSE (Win32) and FILE_DELETE_ON_CLOSE (NT) on a real
    //    lower file under --write-overlay must be denied without deleting the real file,
    //    whereas deleting an overlay-created scratch file via FILE_FLAG_DELETE_ON_CLOSE succeeds.
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                   {L"delonclose", seedFile}));
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                   {L"ntdelonclose", seedFile}));
    EXPECT_TRUE(Exists(seedFile));
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"ntdelonclose", roDir}));
    EXPECT_TRUE(Exists(roDir));

    std::wstring scratchDoc = Join(ws, L"scratch_delonclose.txt");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                               {L"writedelonclose", scratchDoc}));
    EXPECT_FALSE(Exists(scratchDoc));

    // 7. Under --filter-inputs --write-overlay, creating a directory whose real lower
    //    counterpart is undeclared/hidden must create in the overlay and never expose
    //    undeclared lower children.
    std::wstring hiddenDir = Join(ws, L"hidden_lower_dir");
    MakeDirs(hiddenDir);
    WriteText(Join(hiddenDir, L"secret.txt"), "top-secret");
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                                     {L"ntmkdirthenenum", hiddenDir, L"secret.txt"}));

    // 8. Directory ACL/delete opens (Fix #1): WRITE_DAC and DELETE on existing read-only
    //    or visible lower directories are denied, while FILE_WRITE_ATTRIBUTES (tar/unzip
    //    directory mtime touch) redirects harmlessly to the overlay without altering the
    //    real lower directory's timestamp.
    std::wstring realSubDir = Join(ws, L"real_sub_dir");
    MakeDirs(realSubDir);
    std::wstring realSubSeed = Join(realSubDir, L"sub_seed.txt");
    WriteText(realSubSeed, "sub");
    WIN32_FILE_ATTRIBUTE_DATA beforeDirAttr{};
    ASSERT_TRUE(GetFileAttributesExW(realSubDir.c_str(), GetFileExInfoStandard, &beforeDirAttr));

    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"diropenwritedac", roDir}));
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"ntdiropenwritedac", roDir}));
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                                   {L"ntdiropendelete", roDir}));

    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-r", realSubSeed, L"--write-overlay"},
                                   {L"diropenwritedac", realSubDir}));
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-r", realSubSeed, L"--write-overlay"},
                                   {L"ntdiropenwritedac", realSubDir}));
    EXPECT_EQ(kDenied, RunProbeRaw({L"-W", ws, L"-r", realSubSeed, L"--write-overlay"},
                                   {L"ntdiropendelete", realSubDir}));
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"-r", realSubSeed, L"--write-overlay"},
                               {L"dirtouchmtime", realSubDir}));
    WIN32_FILE_ATTRIBUTE_DATA afterDirAttr{};
    ASSERT_TRUE(GetFileAttributesExW(realSubDir.c_str(), GetFileExInfoStandard, &afterDirAttr));
    EXPECT_EQ(beforeDirAttr.ftLastWriteTime.dwLowDateTime, afterDirAttr.ftLastWriteTime.dwLowDateTime);
    EXPECT_EQ(beforeDirAttr.ftLastWriteTime.dwHighDateTime, afterDirAttr.ftLastWriteTime.dwHighDateTime);

    // 9. Create + DELETE_ON_CLOSE over an undeclared hidden lower file (Fix #2):
    //    succeeds in the overlay and leaves the hidden lower file untouched.
    std::wstring hiddenTmp = Join(ws, L"hidden_otemporary.txt");
    WriteText(hiddenTmp, "undeclared-original");
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"--filter-inputs", L"--write-overlay"},
                               {L"createdelonclosehidden", hiddenTmp}));
    EXPECT_EQ("undeclared-original", ReadText(hiddenTmp));

    // 10. Rejected TRUNCATE_EXISTING without GENERIC_WRITE (Fix #3) must not shadow
    //     a visible lower file with a 0-byte backing file.
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"-r", seedFile, L"--write-overlay"},
                               {L"badtruncpreserve", seedFile}));
    EXPECT_EQ("keep-me", ReadText(seedFile));

    // 11. Explicit not-found routing (Fix #4): no collision even if a scratch file
    //     uses the old __bsx_nonexistent_leaf__ sentinel name.
    EXPECT_EQ(kNotFound, RunProbeRaw({L"-W", ws, L"--write-overlay"},
                                     {L"nosyntheticcollision", ws}));

    // 12. Read-only OPEN_ALWAYS / FILE_OPEN_IF TOCTOU downgrade (Fix #5) preserves
    //     ERROR_ALREADY_EXISTS and FILE_OPENED on existing read-only inputs.
    EXPECT_EQ(kOk, RunProbeRaw({L"-W", ws, L"-H", L"-r", roDir},
                               {L"openalwaysexistingro", roFile}));
}

}  // namespace
}  // namespace bsx
