// overlay_paths_test.cpp - Unit tests for pure write-overlay lexical path helpers.

#include "overlay_paths.h"

#include <gtest/gtest.h>

#include <string>

namespace bazelsandbox {
namespace {

TEST(OverlayPathsTest, SplitNtfsStreamSuffixHandlesDrivesAndStreams)
{
    std::wstring base;
    std::wstring stream;

    SplitNtfsStreamSuffix(L"C:\\ws\\dir\\file.txt", base, stream);
    EXPECT_EQ(base, L"C:\\ws\\dir\\file.txt");
    EXPECT_TRUE(stream.empty());

    SplitNtfsStreamSuffix(L"C:", base, stream);
    EXPECT_EQ(base, L"C:");
    EXPECT_TRUE(stream.empty());

    SplitNtfsStreamSuffix(L"C:\\ws\\file.txt:Zone.Identifier", base, stream);
    EXPECT_EQ(base, L"C:\\ws\\file.txt");
    EXPECT_EQ(stream, L":Zone.Identifier");

    SplitNtfsStreamSuffix(L"C:\\ws\\file.txt:custom:$DATA", base, stream);
    EXPECT_EQ(base, L"C:\\ws\\file.txt");
    EXPECT_EQ(stream, L":custom:$DATA");

    // Default unnamed stream normalizes to empty suffix across casing.
    SplitNtfsStreamSuffix(L"C:\\ws\\file.txt::$DATA", base, stream);
    EXPECT_EQ(base, L"C:\\ws\\file.txt");
    EXPECT_TRUE(stream.empty());

    SplitNtfsStreamSuffix(L"C:\\ws\\file.txt::$data", base, stream);
    EXPECT_EQ(base, L"C:\\ws\\file.txt");
    EXPECT_TRUE(stream.empty());
}

TEST(OverlayPathsTest, ComputeOverlayStagePathBuildsSiblingStageDir)
{
    EXPECT_EQ(
        ComputeOverlayStagePath(L"C:\\Temp\\bzlsbx-123-456\\overlay"),
        L"\\\\?\\C:\\Temp\\bzlsbx-123-456\\stage");
    EXPECT_EQ(
        ComputeOverlayStagePath(L"C:\\Temp\\bzlsbx-123-456\\overlay\\"),
        L"\\\\?\\C:\\Temp\\bzlsbx-123-456\\stage");
    EXPECT_EQ(
        ComputeOverlayStagePath(L"\\\\filesrv\\share\\bzlsbx-1\\overlay"),
        L"\\\\?\\UNC\\filesrv\\share\\bzlsbx-1\\stage");
    EXPECT_EQ(
        ComputeOverlayExeStageDir(L"C:\\Temp\\bzlsbx-123-456\\overlay"),
        L"C:\\Temp\\bzlsbx-123-456\\exe_stage");

    // Non-"overlay" leaf or bare root uses dedicated .bzlsbx_* suffixes so custom
    // --overlay-dir paths never collide with pre-existing "stage"/"exe_stage" folders.
    EXPECT_EQ(
        ComputeOverlayStagePath(L"C:\\Users\\dev\\my_ov"),
        L"\\\\?\\C:\\Users\\dev\\my_ov.bzlsbx_stage");
    EXPECT_EQ(
        ComputeOverlayExeStageDir(L"C:\\Users\\dev\\my_ov"),
        L"C:\\Users\\dev\\my_ov.bzlsbx_exe_stage");
    EXPECT_EQ(
        ComputeOverlayStagePath(L"C:\\overlay"),
        L"\\\\?\\C:\\overlay.bzlsbx_stage");
    EXPECT_EQ(
        ComputeOverlayExeStageDir(L"C:\\overlay"),
        L"C:\\overlay.bzlsbx_exe_stage");

    std::wstring virtExe;
    ASSERT_TRUE(ReverseMapOverlayExeStageToVirtual(
        L"\\\\?\\C:\\Users\\dev\\my_ov.bzlsbx_exe_stage\\123-1\\bazel-out\\cfg\\bin\\app.exe",
        L"D:\\ws\\execroot",
        L"C:\\Users\\dev\\my_ov",
        virtExe));
    EXPECT_EQ(virtExe, L"\\\\?\\D:\\ws\\execroot\\bazel-out\\cfg\\bin\\app.exe");

    EXPECT_TRUE(ComputeOverlayStagePath(L"").empty());
}

TEST(OverlayPathsTest, MapVirtualToOverlayBackingStripsSourceRootOnSegmentBoundary)
{
    const std::wstring src = L"D:\\execroot\\_main\\";
    const std::wstring backing = L"C:\\Temp\\bzlsbx\\overlay\\";

    // Exact source root match.
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"D:\\execroot\\_main", src, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay");

    // Case-insensitive subpath match.
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"d:\\EXECROOT\\_MAIN\\pkg\\out.o", src, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\pkg\\out.o");

    // Sibling prefix ("_main2") must NOT match "_main"; falls back to drive mirror.
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"D:\\execroot\\_main2\\pkg\\out.o", src, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\D\\execroot\\_main2\\pkg\\out.o");

    // Named ADS preserved; default ::$DATA stripped.
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"D:\\execroot\\_main\\a.txt:ads", src, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\a.txt:ads");
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"D:\\execroot\\_main\\a.txt::$DATA", src, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\a.txt");
}

TEST(OverlayPathsTest, MapVirtualToOverlayBackingSupportsUncSourceRootAndRejectsOutsideUnc)
{
    const std::wstring uncSrc = L"\\\\buildsrv\\ws\\repo";
    const std::wstring backing = L"C:\\Temp\\bzlsbx\\overlay";

    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"\\\\buildsrv\\ws\\repo\\src\\a.cc", uncSrc, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\src\\a.cc");
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"UNC\\buildsrv\\ws\\repo\\src\\a.cc", uncSrc, backing),
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\src\\a.cc");
    EXPECT_TRUE(
        MapVirtualToOverlayBacking(L"\\\\othersrv\\ws\\repo\\src\\a.cc", uncSrc, backing).empty());
}

TEST(OverlayPathsTest, ReverseMapOverlayBackingToVirtualPreservesPrefixesAndBoundaries)
{
    const std::wstring src = L"D:\\ws\\execroot\\";
    const std::wstring backing = L"C:\\Temp\\bzlsbx\\overlay\\";
    std::wstring out;

    ASSERT_TRUE(ReverseMapOverlayBackingToVirtual(
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay\\sub\\Class.class", src, backing, out));
    EXPECT_EQ(out, L"\\\\?\\D:\\ws\\execroot\\sub\\Class.class");

    ASSERT_TRUE(ReverseMapOverlayBackingToVirtual(
        L"\\??\\c:\\temp\\bzlsbx\\OVERLAY", src, backing, out));
    EXPECT_EQ(out, L"\\??\\D:\\ws\\execroot");

    ASSERT_TRUE(ReverseMapOverlayBackingToVirtual(
        L"C:\\Temp\\bzlsbx\\overlay\\file.txt", src, backing, out));
    EXPECT_EQ(out, L"D:\\ws\\execroot\\file.txt");

    // Segment boundary check: "overlay_other" must not match "overlay".
    EXPECT_FALSE(ReverseMapOverlayBackingToVirtual(
        L"\\\\?\\C:\\Temp\\bzlsbx\\overlay_other\\file.txt", src, backing, out));
}

TEST(OverlayPathsTest, IsPathUnderRootAndStripExtendedPrefixForChild)
{
    EXPECT_TRUE(IsPathUnderRootOrdinalCi(L"\\\\?\\C:\\Temp\\ov\\sub", L"c:\\temp\\ov\\"));
    EXPECT_TRUE(IsPathUnderRootOrdinalCi(L"\\??\\C:\\Temp\\ov", L"C:\\Temp\\ov"));
    EXPECT_FALSE(IsPathUnderRootOrdinalCi(L"C:\\Temp\\ov2\\sub", L"C:\\Temp\\ov"));

    EXPECT_EQ(StripExtendedPrefixForChild(L"\\\\?\\C:\\Temp\\ov\\sub"), L"C:\\Temp\\ov\\sub");
    EXPECT_EQ(StripExtendedPrefixForChild(L"\\\\?\\UNC\\srv\\share\\sub"), L"\\\\srv\\share\\sub");

    // Paths >= MAX_PATH (260) keep their \\?\ prefix so Win32 APIs don't reject them.
    std::wstring deep = L"\\\\?\\C:\\" + std::wstring(260, L'a');
    EXPECT_EQ(StripExtendedPrefixForChild(deep), deep);

    EXPECT_EQ(JoinDirectoryAndName(L"C:\\dir\\\\", L"child.txt"), L"C:\\dir\\child.txt");

    // Drive-root source root and UNC reverse mapping / containment edge cases.
    EXPECT_EQ(
        MapVirtualToOverlayBacking(L"D:\\sub\\a.txt", L"D:\\", L"C:\\Temp\\ov"),
        L"\\\\?\\C:\\Temp\\ov\\sub\\a.txt");
    std::wstring uncOut;
    ASSERT_TRUE(ReverseMapOverlayBackingToVirtual(
        L"\\\\?\\UNC\\srv\\share\\ov\\dir\\f.txt", L"D:\\ws", L"\\\\srv\\share\\ov", uncOut));
    EXPECT_EQ(uncOut, L"\\\\?\\D:\\ws\\dir\\f.txt");
    EXPECT_TRUE(IsPathUnderRootOrdinalCi(L"\\\\?\\UNC\\srv\\share\\ov\\sub", L"\\\\srv\\share\\ov"));
}

TEST(OverlayPathsTest, IsPreDllMainLoaderSiblingClassifiesExtensions)
{
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"foo.dll"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"FOO.DLL"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"app.exe.manifest"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"app.exe.local"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"tool.exe.config"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"plugin.ocx"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"driver.drv"));
    EXPECT_TRUE(IsPreDllMainLoaderSibling(L"applet.cpl"));

    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"compile.exe"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"asm.EXE"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"tool.pdb"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"libfoo.a"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"esm.mjs"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"dll"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L".dll"));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L"foo.dll."));
    EXPECT_FALSE(IsPreDllMainLoaderSibling(L""));
}

}  // namespace
}  // namespace bazelsandbox
