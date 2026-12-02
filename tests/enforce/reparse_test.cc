// Reparse-point handling. Bazel's execroot is full of junctions (external/ ->
// repo cache) and, with --windows_enable_symlinks, file symlinks. Enforcement is
// a hybrid: the path AS REQUESTED is checked first (a declared -r/-w link is
// allowed without resolving the target); if that is denied, a handle-resolution
// fallback resolves the final target and re-checks THAT against the policy. So an
// undeclared link is allowed iff its resolved target is itself a DECLARED input,
// and denied iff the target lands in a denied region or is only readable via the
// whole-filesystem root baseline.
//
// gtest port of tests/enforce/reparse.ps1.

#include <string>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

// --- Directory junctions (no privilege required) ---------------------------

TEST_F(EnforceTest, ReadThroughDeclaredJunctionAllowed) {
    auto ws = NewWorkspace();
    auto exec = Join(ws, L"jexec");
    auto real = Join(exec, L"jreal");
    auto link = Join(exec, L"link");
    MakeDirs(real);
    WriteText(Join(real, L"f.txt"), "payload");
    ASSERT_TRUE(MakeJunction(link, real));
    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", link}, {L"read", Join(link, L"f.txt")}));
}

TEST_F(EnforceTest, ReadThroughUndeclaredJunctionToGrantedTargetAllowed) {
    auto ws = NewWorkspace();
    auto exec = Join(ws, L"jexec");
    auto grant = Join(exec, L"jgrant");
    auto glink = Join(exec, L"glink");
    MakeDirs(grant);
    WriteText(Join(grant, L"f.txt"), "payload");
    ASSERT_TRUE(MakeJunction(glink, grant));
    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant}, {L"read", Join(glink, L"f.txt")}));
}

TEST_F(EnforceTest, ReadThroughUndeclaredJunctionToDeniedTargetDenied) {
    auto ws = NewWorkspace();
    auto exec = Join(ws, L"jexec");
    auto real = Join(exec, L"jreal");
    auto link = Join(exec, L"link");
    MakeDirs(real);
    WriteText(Join(real, L"f.txt"), "payload");
    ASSERT_TRUE(MakeJunction(link, real));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec}, {L"read", Join(link, L"f.txt")}));
}

// Handle-less + Win32 stat parity (GetFileInformationByName, GetFileAttributesW,
// GetFileAttributesExW, and exact FindFirstFileExW).
TEST_F(EnforceTest, StatByNameThroughUndeclaredJunctionToGrantedTargetAllowed) {
    auto ws = NewWorkspace();
    auto exec = Join(ws, L"jexec");
    auto grant = Join(exec, L"jgrant");
    auto glink = Join(exec, L"glink");
    MakeDirs(grant);
    WriteText(Join(grant, L"f.txt"), "payload");
    ASSERT_TRUE(MakeJunction(glink, grant));
    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant}, {L"statbyname", Join(glink, L"f.txt")}));
    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant}, {L"stat", Join(glink, L"f.txt")}));
    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant}, {L"statex", Join(glink, L"f.txt")}));
    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant}, {L"findfile", Join(glink, L"f.txt")}));
}

TEST_F(EnforceTest, StatByNameThroughUndeclaredJunctionToDeniedTargetDenied) {
    auto ws = NewWorkspace();
    auto exec = Join(ws, L"jexec");
    auto real = Join(exec, L"jreal");
    auto link = Join(exec, L"link");
    MakeDirs(real);
    WriteText(Join(real, L"f.txt"), "payload");
    ASSERT_TRUE(MakeJunction(link, real));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec}, {L"statbyname", Join(link, L"f.txt")}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec}, {L"stat", Join(link, L"f.txt")}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec}, {L"statex", Join(link, L"f.txt")}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec}, {L"findfile", Join(link, L"f.txt")}));
}

// An undeclared junction whose target resolves OUTSIDE every -W deny scope, and is
// therefore readable ONLY via the whole-filesystem root baseline (not a declared
// input), is DENIED.
TEST_F(EnforceTest, ReadThroughUndeclaredJunctionToRootBaselineTargetDenied) {
    auto ws = NewWorkspace();
    auto outside = Join(ws, L"outside");
    auto exec = Join(ws, L"exec");
    MakeDirs(outside);
    MakeDirs(exec);
    WriteText(Join(outside, L"f.txt"), "payload");
    auto olink = Join(exec, L"olink");
    ASSERT_TRUE(MakeJunction(olink, outside));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec}, {L"read", Join(olink, L"f.txt")}));
}

// Regression (#1, privilege-free junction variant): CopyFileW, CopyFile2, and
// CreateHardLinkW through an un-granted directory junction whose target IS a
// declared input (-r) must succeed end-to-end (post-check honors pre-op rescue).
TEST_F(EnforceTest, CompoundCopyAndHardlinkThroughUndeclaredJunctionToGrantedTargetAllowed) {
    auto ws = NewWorkspace();
    auto exec = Join(ws, L"jexec");
    auto grant = Join(exec, L"jgrant");
    auto glink = Join(exec, L"glink");
    MakeDirs(grant);
    WriteText(Join(grant, L"f.txt"), "junction-rescued");
    ASSERT_TRUE(MakeJunction(glink, grant));

    auto srcViaJunction = Join(glink, L"f.txt");
    auto outCopy = Join(exec, L"out_copy.txt");
    auto outCopy2 = Join(exec, L"out_copy2.txt");
    auto outHl = Join(exec, L"out_hl.txt");

    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant, L"-w", outCopy},
                            {L"copy", srcViaJunction, outCopy}));
    EXPECT_EQ("junction-rescued", ReadText(outCopy));

    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant, L"-w", outCopy2},
                            {L"copy2", srcViaJunction, outCopy2}));
    EXPECT_EQ("junction-rescued", ReadText(outCopy2));

    EXPECT_EQ(kOk, RunProbe({L"-W", exec, L"-r", grant, L"-w", outHl},
                            {L"hardlink", outHl, srcViaJunction}));
    EXPECT_EQ("junction-rescued", ReadText(outHl));
}

// Regression: an explicit -b block (--sandbox_block_path) on a directory junction
// must NEVER be rescued by reparse-target resolution even when the junction's
// backing target is a declared -r input.
TEST_F(EnforceTest, ExplicitBlockOnJunctionNeverRescuedByDeclaredTarget) {
    auto root = NewWorkspace();
    auto exec = Join(root, L"exec");
    auto grant = Join(root, L"grant");
    MakeDirs(exec);
    MakeDirs(grant);
    WriteText(Join(grant, L"f.txt"), "should-stay-blocked");

    auto glink = Join(exec, L"glink");
    ASSERT_TRUE(MakeJunction(glink, grant));

    auto srcViaJunction = Join(glink, L"f.txt");
    auto outCopy = Join(exec, L"out_copy.txt");

    EXPECT_EQ(kDenied, RunProbe({L"-W", exec, L"-r", grant, L"-b", glink},
                                {L"read", srcViaJunction}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec, L"-r", grant, L"-b", glink},
                                {L"stat", srcViaJunction}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec, L"-r", grant, L"-b", glink},
                                {L"statex", srcViaJunction}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec, L"-r", grant, L"-b", glink},
                                {L"statbyname", srcViaJunction}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec, L"-r", grant, L"-b", glink},
                                {L"findfile", srcViaJunction}));
    EXPECT_EQ(kDenied, RunProbe({L"-W", exec, L"-r", grant, L"-b", glink, L"-w", outCopy},
                                {L"copy", srcViaJunction, outCopy}));
    EXPECT_FALSE(Exists(outCopy));
}

// --- File symlinks (require SeCreateSymbolicLinkPrivilege) ------------------

class ReparseSymlinkTest : public EnforceTest {
   protected:
    void SetUp() override {
        EnforceTest::SetUp();
        if (!HasSymlinkPrivilege())
            GTEST_SKIP() << "SeCreateSymbolicLinkPrivilege not held";
    }
};

TEST_F(ReparseSymlinkTest, ReadDeclaredFileSymlinkOnLinkAllowed) {
    auto ws = NewWorkspace();
    auto target = Join(ws, L"target.txt");
    WriteText(target, "payload");
    auto linkdir = Join(ws, L"lnk");
    MakeDirs(linkdir);
    auto flink = Join(linkdir, L"flink.txt");
    if (!MakeFileSymlink(flink, target))
        GTEST_SKIP() << "symlink creation failed at runtime";
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", flink}, {L"read", flink}));
}

TEST_F(ReparseSymlinkTest, ReadDeclaredFileSymlinkOnDirAllowed) {
    auto ws = NewWorkspace();
    auto target = Join(ws, L"target.txt");
    WriteText(target, "payload");
    auto linkdir = Join(ws, L"lnk");
    MakeDirs(linkdir);
    auto flink = Join(linkdir, L"flink.txt");
    if (!MakeFileSymlink(flink, target))
        GTEST_SKIP() << "symlink creation failed at runtime";
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", linkdir}, {L"read", flink}));
}

TEST_F(ReparseSymlinkTest, ReadUndeclaredFileSymlinkDenied) {
    auto ws = NewWorkspace();
    auto target = Join(ws, L"target.txt");
    WriteText(target, "payload");
    auto linkdir = Join(ws, L"lnk");
    MakeDirs(linkdir);
    auto flink = Join(linkdir, L"flink.txt");
    if (!MakeFileSymlink(flink, target))
        GTEST_SKIP() << "symlink creation failed at runtime";
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", flink}));
}

TEST_F(ReparseSymlinkTest, WriteDeclaredFileSymlinkOnLinkAllowed) {
    auto ws = NewWorkspace();
    auto target = Join(ws, L"target.txt");
    WriteText(target, "payload");
    auto linkdir = Join(ws, L"lnk");
    MakeDirs(linkdir);
    auto flink = Join(linkdir, L"flink.txt");
    if (!MakeFileSymlink(flink, target))
        GTEST_SKIP() << "symlink creation failed at runtime";
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-w", flink}, {L"write", flink}));
}

// --- Directory symlinks (mklink /D, distinct from a junction) ---------------

TEST_F(ReparseSymlinkTest, ReadThroughDeclaredDirSymlinkAllowed) {
    auto ws = NewWorkspace();
    auto realdir = Join(ws, L"realdir");
    MakeDirs(realdir);
    WriteText(Join(realdir, L"f.txt"), "payload");
    auto dlink = Join(ws, L"dlink");
    if (!MakeDirSymlink(dlink, realdir))
        GTEST_SKIP() << "dir symlink creation failed at runtime";
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", dlink}, {L"read", Join(dlink, L"f.txt")}));
}

TEST_F(ReparseSymlinkTest, ReadThroughUndeclaredDirSymlinkDenied) {
    auto ws = NewWorkspace();
    auto realdir = Join(ws, L"realdir");
    MakeDirs(realdir);
    WriteText(Join(realdir, L"f.txt"), "payload");
    auto dlink = Join(ws, L"dlink");
    if (!MakeDirSymlink(dlink, realdir))
        GTEST_SKIP() << "dir symlink creation failed at runtime";
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", Join(dlink, L"f.txt")}));
}

TEST_F(ReparseSymlinkTest, WriteThroughDeclaredDirSymlinkAllowed) {
    auto ws = NewWorkspace();
    auto realdir = Join(ws, L"realdir");
    MakeDirs(realdir);
    WriteText(Join(realdir, L"f.txt"), "payload");
    auto dlink = Join(ws, L"dlink");
    if (!MakeDirSymlink(dlink, realdir))
        GTEST_SKIP() << "dir symlink creation failed at runtime";
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-w", dlink}, {L"write", Join(dlink, L"g.txt")}));
}

// Regression (Item 3): CreateSymbolicLinkW and DeviceIoControl(FSCTL_SET_REPARSE_POINT)
// must be denied in read-only scopes before mutating the host filesystem.
TEST_F(EnforceTest, SetJunctionInReadOnlyScopeDenied) {
    auto ws = NewWorkspace();
    auto mountDir = Join(ws, L"mount_here");
    auto targetDir = Join(ws, L"sub");
    MakeDirs(mountDir);
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws}, {L"setjunction", mountDir, targetDir}));
}

TEST_F(ReparseSymlinkTest, CreateSymlinkInReadOnlyScopeDenied) {
    auto ws = NewWorkspace();
    auto linkPath = Join(ws, L"ro_link.txt");
    auto targetPath = Join(ws, L"a.txt");
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws}, {L"symlink", linkPath, targetPath}));
    EXPECT_FALSE(Exists(linkPath));
}

// Regression (#1): Compound file ops (CopyFileW, CopyFile2, CreateHardLinkW) whose
// source is an un-granted symlink/junction pointing to a DECLARED input (-r) must
// keep the pre-op rescue through post-check and succeed into a declared -w output!
TEST_F(ReparseSymlinkTest, CompoundCopyAndHardlinkFromSymlinkToDeclaredInputAllowed) {
    auto ws = NewWorkspace();
    auto target = Join(ws, L"declared_target.txt");
    WriteText(target, "rescued-payload");
    auto linkdir = Join(ws, L"ungranted_lnk");
    MakeDirs(linkdir);
    auto flink = Join(linkdir, L"flink.txt");
    if (!MakeFileSymlink(flink, target))
        GTEST_SKIP() << "symlink creation failed at runtime";

    auto outCopy = Join(ws, L"out_copy.txt");
    auto outCopy2 = Join(ws, L"out_copy2.txt");
    auto outHl = Join(ws, L"out_hl.txt");

    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", target, L"-w", outCopy},
                            {L"copy", flink, outCopy}));
    EXPECT_EQ("rescued-payload", ReadText(outCopy));

    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", target, L"-w", outCopy2},
                            {L"copy2", flink, outCopy2}));
    EXPECT_EQ("rescued-payload", ReadText(outCopy2));

    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", target, L"-w", outHl},
                            {L"hardlink", outHl, flink}));
    EXPECT_EQ("rescued-payload", ReadText(outHl));
}

// Conversely, when the symlink points to an UNDECLARED file, CopyFileW / CopyFile2 /
// CreateHardLinkW must be denied BEFORE creating or mutating the destination.
TEST_F(ReparseSymlinkTest, CompoundCopyAndHardlinkFromSymlinkToUndeclaredTargetDenied) {
    auto ws = NewWorkspace();
    auto secret = Join(ws, L"undeclared_secret.txt");
    WriteText(secret, "secret");
    auto linkdir = Join(ws, L"ungranted_lnk");
    MakeDirs(linkdir);
    auto slink = Join(linkdir, L"slink.txt");
    if (!MakeFileSymlink(slink, secret))
        GTEST_SKIP() << "symlink creation failed at runtime";

    auto outCopy = Join(ws, L"denied_copy.txt");
    auto outCopy2 = Join(ws, L"denied_copy2.txt");
    auto outHl = Join(ws, L"denied_hl.txt");

    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-w", outCopy}, {L"copy", slink, outCopy}));
    EXPECT_FALSE(Exists(outCopy));

    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-w", outCopy2}, {L"copy2", slink, outCopy2}));
    EXPECT_FALSE(Exists(outCopy2));

    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-w", outHl}, {L"hardlink", outHl, slink}));
    EXPECT_FALSE(Exists(outHl));
}

}  // namespace
}  // namespace bsx
