// Filesystem operation enforcement across the intercepted API surface: mutations
// (delete/mkdir/rename/rename-by-handle/copy/rmdir/hardlink), attribute and ANSI
// variants, GetTempFileName, the native NtCreateFile path, and the absent-file
// read-only-vs-writable distinction.
//
// gtest port of tests/enforce/filesystem.ps1 (one It -> one TEST_F).

#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

using WS = std::vector<std::wstring>;  // arg list helper

// --- delete / mkdir / rmdir -------------------------------------------------

TEST_F(EnforceTest, DeleteInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"delete", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, DeleteInWritableWorkdirAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"delete", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, MkdirInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"mkdir", Join(ws, L"newdir")}));
}

TEST_F(EnforceTest, MkdirInWritableWorkdirAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"mkdir", Join(ws, L"newdir")}));
}

TEST_F(EnforceTest, RmdirInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"rmdir", Join(ws, L"sub")}));
}

TEST_F(EnforceTest, RmdirInWritableWorkdirAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"rmdir", Join(ws, L"sub")}));
}

// --- rename (Win32 and handle-based) ---------------------------------------

TEST_F(EnforceTest, RenameWithinWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws},
                            {L"rename", Join(ws, L"src.txt"), Join(ws, L"dst.txt")}));
}

TEST_F(EnforceTest, RenameToBlockedDestDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-w", ws, L"-b", Join(ws, L"dst.txt")},
                       {L"rename", Join(ws, L"src.txt"), Join(ws, L"dst.txt")}));
}

// Handle-based rename (SetFileInformationByHandle + FILE_RENAME_INFO) is the
// path Bazel's own filesystem uses; it must enforce like a plain rename.
TEST_F(EnforceTest, HandleRenameWithinWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws},
                            {L"renameh", Join(ws, L"src.txt"), Join(ws, L"dsth.txt")}));
}

TEST_F(EnforceTest, HandleRenameToBlockedDestDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-w", ws, L"-b", Join(ws, L"dsth.txt")},
                       {L"renameh", Join(ws, L"src.txt"), Join(ws, L"dsth.txt")}));
}

// --- copy / hardlink --------------------------------------------------------

TEST_F(EnforceTest, CopyToBlockedDestDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-w", ws, L"-b", Join(ws, L"cpy.txt")},
                       {L"copy", Join(ws, L"src.txt"), Join(ws, L"cpy.txt")}));
}

TEST_F(EnforceTest, CopyToWritableDestAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-w", ws},
                            {L"copy", Join(ws, L"src.txt"), Join(ws, L"cpy.txt")}));
}

// probe usage is: hardlink <newlink> <existing>.
TEST_F(EnforceTest, HardlinkWithinWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-w", ws},
                            {L"hardlink", Join(ws, L"hl.txt"), Join(ws, L"src.txt")}));
}

// --- alternate deletion / mutation mechanisms -------------------------------
// Beyond DeleteFileW, modern runtimes delete through other APIs the engine hooks
// separately. Each must enforce like a plain write: denied under a read-only -r
// scope, allowed under -w.

// Handle-based delete (SetFileInformationByHandle + FILE_DISPOSITION_INFO) - the
// path .NET's File.Delete uses.
TEST_F(EnforceTest, HandleDeleteUnderReadonlyDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-r", ws}, {L"deleteh", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, HandleDeleteUnderWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"deleteh", Join(ws, L"a.txt")}));
}

// Delete-on-close (CreateFile with FILE_FLAG_DELETE_ON_CLOSE).
TEST_F(EnforceTest, DeleteOnCloseUnderReadonlyDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-r", ws}, {L"delonclose", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, DeleteOnCloseUnderWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"delonclose", Join(ws, L"a.txt")}));
}

// Atomic replace (ReplaceFileW) - editors/tools use it for safe saves.
TEST_F(EnforceTest, ReplaceToBlockedTargetDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-w", ws, L"-b", Join(ws, L"keep.txt")},
                       {L"replace", Join(ws, L"keep.txt"), Join(ws, L"src.txt")}));
}

TEST_F(EnforceTest, ReplaceWithinWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws, L"-w", ws},
                            {L"replace", Join(ws, L"keep.txt"), Join(ws, L"src.txt")}));
}

// Directory rename (MoveFileExW on a directory).
TEST_F(EnforceTest, DirectoryRenameWithinWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws},
                            {L"rename", Join(ws, L"sub"), Join(ws, L"subx")}));
}

TEST_F(EnforceTest, DirectoryRenameUnderReadonlyDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-r", ws},
                                {L"rename", Join(ws, L"sub"), Join(ws, L"subx")}));
}

// --- attribute queries, ANSI variants, native NtCreateFile -----------------

TEST_F(EnforceTest, StatInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"stat", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, StatUnderReadonlyAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws}, {L"stat", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, StatAnsiInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"stata", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, ReadAnsiInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"reada", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, ReadAnsiUnderReadonlyAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws}, {L"reada", Join(ws, L"a.txt")}));
}

// The native NtCreateFile syscall (bypassing the Win32 wrapper) is enforced
// identically - the engine hooks the Nt* layer, not just kernel32.
TEST_F(EnforceTest, NativeNtCreateFileInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"ntread", Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, NativeNtCreateFileUnderReadonlyAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws}, {L"ntread", Join(ws, L"a.txt")}));
}

// --- GetTempFileName --------------------------------------------------------

TEST_F(EnforceTest, GetTempFileNameInWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"tempfile", ws}));
}

TEST_F(EnforceTest, GetTempFileNameInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"tempfile", ws}));
}

// ANSI counterpart: GetTempFileNameA creates the temp file, so it is subject to the
// same write policy as the wide variant (its path input widens+delegates to the wide
// hooks). Allowed with -w, denied without.
TEST_F(EnforceTest, GetTempFileNameAnsiInWritableAllowed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-w", ws}, {L"tempfilea", ws}));
}

TEST_F(EnforceTest, GetTempFileNameAnsiInDeniedWorkdirDenied) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"tempfilea", ws}));
}

// --- GetVolumePathNameW -----------------------------------------------------
// Smoke test: resolving the volume mount point that contains a workspace path must
// succeed under the sandbox (the hook widens+passes through; it is a read-only query
// that must not be blocked).
TEST_F(EnforceTest, GetVolumePathNameSucceedsUnderSandbox) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", ws}, {L"volumepath", ws}));
}

// --- absent-file probing ----------------------------------------------------
// Opening a NON-existent file for read reports FILE_NOT_FOUND (not-found, 11)
// under BOTH read-only and writable scopes (Policy_AllowReadIfNonExistent),
// matching the linux default sandbox: probing an absent optional input yields
// ENOENT, not a spurious ACCESS_DENIED.

TEST_F(EnforceTest, ReadAbsentFileUnderReadonlyReportsNotFound) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kNotFound, RunProbe({L"-W", ws, L"-r", ws}, {L"read", Join(ws, L"nope.txt")}));
}

TEST_F(EnforceTest, ReadAbsentFileUnderWritableReportsNotFound) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kNotFound, RunProbe({L"-W", ws, L"-w", ws}, {L"read", Join(ws, L"nope.txt")}));
}

// Regression (Item 3): Compound CopyFileW / CreateHardLinkW / ReplaceFileW with
// a blocked source must fail pre-op WITHOUT clobbering an existing writable
// destination file.
TEST_F(EnforceTest, CompoundSourceDeniedDoesNotClobberWritableDestination) {
    auto ws = NewWorkspace();
    auto src = Join(ws, L"secret_src.txt");
    auto outDir = Join(ws, L"out");
    MakeDirs(outDir);
    auto dst = Join(outDir, L"existing_dst.txt");
    WriteText(src, "SECRET");
    WriteText(dst, "KEEP_ME");

    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-b", src, L"-w", outDir}, {L"copy", src, dst}));
    EXPECT_EQ("KEEP_ME", ReadText(dst));

    auto linkDst = Join(outDir, L"hardlink_dst.txt");
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-b", src, L"-w", outDir}, {L"hardlink", linkDst, src}));
    EXPECT_FALSE(Exists(linkDst));

    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-b", src, L"-w", outDir}, {L"replace", dst, src}));
    EXPECT_EQ("KEEP_ME", ReadText(dst));
}

// NtQueryAttributesFile / NtQueryFullAttributesFile enforce read policy without
// leaking file metadata into the caller's output buffer on denied/masked probes,
// and rescue probes of undeclared junctions whose target is a declared -r input.
TEST_F(EnforceTest, NtQueryAttributesEnforcesPolicyWithoutBufferLeakAndRescuesJunctions) {
    auto ws = NewWorkspace();
    auto externalDir = NewWorkspace();
    auto declaredTarget = Join(externalDir, L"real_lib.txt");
    WriteText(declaredTarget, "declared-payload");
    auto undeclaredFile = Join(ws, L"secret.txt");
    WriteText(undeclaredFile, "top-secret");

    auto juncDir = Join(ws, L"junc_to_ext");
    ASSERT_TRUE(MakeJunction(juncDir, externalDir));
    auto viaJunction = Join(juncDir, L"real_lib.txt");

    for (const wchar_t* verb : {L"ntqueryattr", L"ntqueryfullattr"}) {
        // 1. Undeclared file under --filter-inputs -> kNotFound, zero buffer leak.
        EXPECT_EQ(kNotFound, RunSandbox({
            L"-H", L"--filter-inputs", L"--no-write-overlay",
            L"-W", ws,
            L"--", ProbePath(), verb, undeclaredFile
        })) << verb;

        // 2. Undeclared file under --no-filter-inputs -> kDenied, zero buffer leak.
        EXPECT_EQ(kDenied, RunSandbox({
            L"-H", L"--no-filter-inputs", L"--no-write-overlay",
            L"-W", ws,
            L"--", ProbePath(), verb, undeclaredFile
        })) << verb;

        // 3. Declared file -> kOk.
        EXPECT_EQ(kOk, RunSandbox({
            L"-H", L"--filter-inputs", L"--no-write-overlay",
            L"-W", ws, L"-r", undeclaredFile,
            L"--", ProbePath(), verb, undeclaredFile
        })) << verb;

        // 4. Undeclared junction pointing to declared -r target -> rescued -> kOk!
        EXPECT_EQ(kOk, RunSandbox({
            L"-H", L"--filter-inputs", L"--no-write-overlay",
            L"-W", ws, L"-r", declaredTarget,
            L"--", ProbePath(), verb, viaJunction
        })) << verb;
    }

    // 5. Misaligned, null, and PAGE_NOACCESS caller buffers return exact NTSTATUS
    //    (STATUS_DATATYPE_MISALIGNMENT / STATUS_ACCESS_VIOLATION) without crashing.
    EXPECT_EQ(kOk, RunSandbox({
        L"-H", L"--filter-inputs", L"--no-write-overlay",
        L"-W", ws, L"-r", undeclaredFile,
        L"--", ProbePath(), L"ntqueryattr_badbuf", undeclaredFile
    }));
}

// CreateProcessAsUserW and CreateProcessAsUserA enforce image read policy, inject
// Detours into the child process, and honor VFS/sandbox rules inside the child.
TEST_F(EnforceTest, CreateProcessAsUserEnforcesPolicyAndInjectsChildDetours) {
    auto ws = NewWorkspace();
    auto undeclaredExe = Join(ws, L"undeclared_child.exe");
    auto declaredExe = Join(ws, L"declared_child.exe");
    ASSERT_TRUE(CopyFileW(ProbePath().c_str(), undeclaredExe.c_str(), FALSE));
    ASSERT_TRUE(CopyFileW(ProbePath().c_str(), declaredExe.c_str(), FALSE));
    auto secretTxt = Join(ws, L"secret.txt");
    WriteText(secretTxt, "hidden");
    auto allowedTxt = Join(ws, L"allowed.txt");
    WriteText(allowedTxt, "visible");

    // 1. Undeclared child image via CreateProcessAsUserW (even with self token) is
    //    blocked by pre-spawn image read policy before kernel token checks.
    EXPECT_EQ(kNotFound, RunSandbox({
        L"-H", L"--filter-inputs", L"--no-write-overlay",
        L"-W", ws,
        L"--", ProbePath(), L"spawn_as_user_w", L"self", undeclaredExe, L"exit", L"0"
    }));
    EXPECT_EQ(kDenied, RunSandbox({
        L"-H", L"--no-filter-inputs", L"--no-write-overlay",
        L"-W", ws,
        L"--", ProbePath(), L"spawn_as_user_w", L"self", undeclaredExe, L"exit", L"0"
    }));

    // 2. Declared child image via CreateProcessAsUserW (and CreateProcessAsUserA)
    //    runs with Detours injected: grandchild is blocked on undeclared `secretTxt`
    //    and allowed on declared `allowedTxt`!
    EXPECT_EQ(kNotFound, RunSandbox({
        L"-H", L"--filter-inputs", L"--no-write-overlay",
        L"-W", ws, L"-r", declaredExe, L"-r", allowedTxt,
        L"--", ProbePath(), L"spawn_as_user_w", L"null", declaredExe, L"read", secretTxt
    }));
    EXPECT_EQ(kOk, RunSandbox({
        L"-H", L"--filter-inputs", L"--no-write-overlay",
        L"-W", ws, L"-r", declaredExe, L"-r", allowedTxt,
        L"--", ProbePath(), L"spawn_as_user_w", L"null", declaredExe, L"read", allowedTxt
    }));
    EXPECT_EQ(kNotFound, RunSandbox({
        L"-H", L"--filter-inputs", L"--no-write-overlay",
        L"-W", ws, L"-r", declaredExe, L"-r", allowedTxt,
        L"--", ProbePath(), L"spawn_as_user_a", declaredExe, L"read", secretTxt
    }));
    EXPECT_EQ(kOk, RunSandbox({
        L"-H", L"--filter-inputs", L"--no-write-overlay",
        L"-W", ws, L"-r", declaredExe, L"-r", allowedTxt,
        L"--", ProbePath(), L"spawn_as_user_a", declaredExe, L"read", allowedTxt
    }));

    // 3. CreateProcessA and CreateProcessAsUserA with EXTENDED_STARTUPINFO_PRESENT
    //    preserve STARTUPINFOEXA::lpAttributeList (PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
    //    while still enforcing child Detours policy.
    for (const wchar_t* mode : {L"direct", L"as_user"}) {
        EXPECT_EQ(kOk, RunSandbox({
            L"-H", L"--filter-inputs", L"--no-write-overlay",
            L"-W", ws, L"-r", declaredExe, L"-r", allowedTxt,
            L"--", ProbePath(), L"spawn_ext_a", mode, declaredExe, allowedTxt
        })) << mode;
        EXPECT_EQ(kNotFound, RunSandbox({
            L"-H", L"--filter-inputs", L"--no-write-overlay",
            L"-W", ws, L"-r", declaredExe, L"-r", allowedTxt,
            L"--", ProbePath(), L"spawn_ext_a", mode, declaredExe, secretTxt
        })) << mode;
    }
}

}  // namespace
}  // namespace bsx
