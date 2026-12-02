// Path-form canonicalization. The engine canonicalizes every access before
// matching policy, so a file in a denied scope must stay denied however its path
// is spelled. These guard against a future rewrite reintroducing a
// canonicalization gap.
//
// gtest port of tests/enforce/pathforms.ps1.

#include <string>

#include "gtest/gtest.h"
#include "tests/enforce/enforce_harness.h"

namespace bsx {
namespace {

TEST_F(EnforceTest, DenyNotBypassedByForwardSlashes) {
    auto ws = NewWorkspace();
    std::wstring denied = Join(ws, L"a.txt");
    std::wstring fwd = denied;
    for (auto& c : fwd)
        if (c == L'\\') c = L'/';
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", fwd}));
}

TEST_F(EnforceTest, DenyNotBypassedByDotComponent) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", ws + L"\\.\\a.txt"}));
}

TEST_F(EnforceTest, DenyNotBypassedByDotDotComponent) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", ws + L"\\sub\\..\\a.txt"}));
}

TEST_F(EnforceTest, DenyNotBypassedByExtendedLengthPrefix) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", L"\\\\?\\" + Join(ws, L"a.txt")}));
}

TEST_F(EnforceTest, DenyNotBypassedByUpperCase) {
    auto ws = NewWorkspace();
    std::wstring upper = Join(ws, L"a.txt");
    for (auto& c : upper) c = towupper(c);
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", upper}));
}

TEST_F(EnforceTest, DenyNotBypassedByAlternateDataStream) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", Join(ws, L"a.txt") + L"::$DATA"}));
}

// The NUL device is not a real file and must not be sandboxed.
TEST_F(EnforceTest, NulDeviceNotSandboxed) {
    auto ws = NewWorkspace();
    EXPECT_EQ(kOk, RunProbe({L"-W", ws}, {L"read", L"NUL"}));
}

// Non-ASCII (Unicode) path handling: café / я / 文. Windows paths are UTF-16 end
// to end, so a non-ASCII path must be enforced exactly like an ASCII one when the
// case matches. (Case-INsensitive matching of non-ASCII is a separate,
// characterized gap - see limitations_test.cc.)
TEST_F(EnforceTest, NonAsciiPathAllowedWhenDeclared) {
    auto ws = NewWorkspace();
    std::wstring uniDir = Join(ws, std::wstring(L"caf\u00E9_\u044F_\u6587"));
    MakeDirs(uniDir);
    std::wstring uniFile = Join(uniDir, L"data.txt");
    WriteText(uniFile, "payload");
    EXPECT_EQ(kOk, RunProbe({L"-W", ws, L"-r", uniDir}, {L"read", uniFile}));
}

TEST_F(EnforceTest, NonAsciiPathDeniedWhenUndeclared) {
    auto ws = NewWorkspace();
    std::wstring uniDir = Join(ws, std::wstring(L"caf\u00E9_\u044F_\u6587"));
    MakeDirs(uniDir);
    std::wstring uniFile = Join(uniDir, L"data.txt");
    WriteText(uniFile, "payload");
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws}, {L"read", uniFile}));
}

TEST_F(EnforceTest, NonAsciiExactBlockHolds) {
    auto ws = NewWorkspace();
    std::wstring uniDir = Join(ws, std::wstring(L"caf\u00E9_\u044F_\u6587"));
    MakeDirs(uniDir);
    std::wstring uniFile = Join(uniDir, L"data.txt");
    WriteText(uniFile, "payload");
    EXPECT_EQ(kDenied, RunProbe({L"-W", ws, L"-r", ws, L"-b", uniFile}, {L"read", uniFile}));
}

// Regression (Item 6): NTFS alternate data streams (:ads and ::$DATA) must
// enforce the base file's policy rather than getting an AllowAll special-case!
TEST_F(EnforceTest, AlternateDataStreamsEnforceBaseFilePolicy) {
    auto ws = NewWorkspace();
    auto blocked = Join(ws, L"a.txt");
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-b", blocked},
                       {L"read", blocked + L"::$DATA"}));
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws},
                       {L"write", blocked + L":secret_ads"}));
}

// Regression (Item 6): Native NT device paths (\Device\HarddiskVolumeN\...),
// Volume{GUID} aliases, GLOBALROOT aliases, and unregistered DuplicateHandle
// RootDirectory opens must all enforce sandbox policy!
TEST_F(EnforceTest, NativeDeviceVolumeGlobalrootAndDupRootEnforced) {
    auto ws = NewWorkspace();
    auto secret = Join(ws, L"a.txt");

    // 1. \Device\HarddiskVolumeN\... via NtCreateFile.
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-b", secret}, {L"ntdevread", secret}));
    EXPECT_EQ(kOk,
              RunProbe({L"-W", ws, L"-r", ws}, {L"ntdevread", secret}));

    // 2. Unregistered DuplicateHandle RootDirectory + relative ObjectName.
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-b", secret},
                       {L"ntrootdupread", ws, L"a.txt"}));
    EXPECT_EQ(kOk,
              RunProbe({L"-W", ws, L"-r", ws},
                       {L"ntrootdupread", ws, L"a.txt"}));

    // 3. \\?\GLOBALROOT\Device\HarddiskVolumeN\... and \\?\Volume{GUID}\...
    wchar_t driveRoot[4] = {secret[0], L':', L'\\', L'\0'};
    wchar_t volGuid[MAX_PATH]{};
    if (GetVolumeNameForVolumeMountPointW(driveRoot, volGuid, _countof(volGuid))) {
        std::wstring volPath = volGuid; // ends with backslash
        volPath += secret.substr(3);
        EXPECT_EQ(kDenied,
                  RunProbe({L"-W", ws, L"-r", ws, L"-b", secret}, {L"read", volPath}));
        EXPECT_EQ(kOk,
                  RunProbe({L"-W", ws, L"-r", ws}, {L"read", volPath}));
    }

    wchar_t driveDev[3] = {secret[0], L':', L'\0'};
    wchar_t devName[MAX_PATH * 2]{};
    if (QueryDosDeviceW(driveDev, devName, _countof(devName)) != 0) {
        std::wstring globalRootPath = L"\\\\?\\GLOBALROOT";
        globalRootPath += devName;
        globalRootPath += secret.substr(2);
        EXPECT_EQ(kDenied,
                  RunProbe({L"-W", ws, L"-r", ws, L"-b", secret}, {L"read", globalRootPath}));
        EXPECT_EQ(kOk,
                  RunProbe({L"-W", ws, L"-r", ws}, {L"read", globalRootPath}));
    }

    // Regression (#13): Raw volume device aliases (\\.\X:, \\?\X:) must NOT be
    // granted unconditional Policy_AllowAll bypass.
    std::wstring rawVol = L"\\\\.\\";
    rawVol += secret[0];
    rawVol += L':';
    std::wstring rootSlash;
    rootSlash += secret[0];
    rootSlash += L":\\";
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-b", rootSlash}, {L"read", rawVol}));
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws}, {L"write", rawVol}));
}

// Regression: Object Manager DosDevices aliases such as \\?\Global\X:\... and
// \\?\BootPartition\... must normalize to their backing drive letter rather than
// receiving blanket device Policy_AllowAll.
TEST_F(EnforceTest, DosDeviceGlobalAndPartitionAliasesEnforced) {
    auto ws = NewWorkspace();
    auto secret = Join(ws, L"a.txt");
    auto out = Join(ws, L"global_out.txt");

    std::wstring globalSecret = L"\\\\?\\Global\\" + secret;
    std::wstring globalOut = L"\\\\?\\Global\\" + out;

    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws, L"-b", secret}, {L"read", globalSecret}));
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws}, {L"read", globalSecret}));
    EXPECT_EQ(kNotFound,
              RunProbe({L"--filter-inputs", L"-W", ws}, {L"read", globalSecret}));
    EXPECT_EQ(kOk,
              RunProbe({L"-W", ws, L"-r", secret}, {L"read", globalSecret}));
    EXPECT_EQ(kDenied,
              RunProbe({L"-W", ws, L"-r", ws}, {L"write", globalOut}));
    EXPECT_FALSE(Exists(out));
    EXPECT_EQ(kOk,
              RunProbe({L"-W", ws, L"-w", out}, {L"write", globalOut}));
    EXPECT_TRUE(Exists(out));

    // Verify \\?\BootPartition\Windows\win.ini obeys -b when BootPartition maps
    // to %SystemDrive%.
    wchar_t sysDir[MAX_PATH]{};
    if (GetWindowsDirectoryW(sysDir, _countof(sysDir)) >= 3 && sysDir[1] == L':') {
        wchar_t sysDrive[3] = {sysDir[0], L':', L'\0'};
        wchar_t sysDev[MAX_PATH * 2]{};
        wchar_t bootDev[MAX_PATH * 2]{};
        if (QueryDosDeviceW(sysDrive, sysDev, _countof(sysDev)) != 0 &&
            QueryDosDeviceW(L"BootPartition", bootDev, _countof(bootDev)) != 0 &&
            _wcsicmp(sysDev, bootDev) == 0) {
            std::wstring winIni = std::wstring(sysDir) + L"\\win.ini";
            if (Exists(winIni)) {
                std::wstring bootWinIni = L"\\\\?\\BootPartition" + winIni.substr(2);
                EXPECT_EQ(kDenied,
                          RunProbe({L"-W", ws, L"-b", winIni}, {L"read", bootWinIni}));
                EXPECT_EQ(kOk,
                          RunProbe({L"-W", ws}, {L"read", bootWinIni}));
            }
        }
    }
}


}  // namespace
}  // namespace bsx
