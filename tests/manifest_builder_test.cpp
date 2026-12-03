// Lightweight, framework-free unit tests for the native FileAccessManifest
// serializer (src/manifest_builder.cpp). Returns 0 if all checks pass, non-zero
// (and prints the first failure) otherwise. Built and run as the
// "manifest_unit" cc_test.

#include "manifest_builder.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using namespace bazelsandbox;

static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            wprintf(L"FAIL: %S (line %d): %S\n", __func__, __LINE__,       \
                    #cond);                                                \
            ++g_failures;                                                  \
        }                                                                  \
    } while (false)

namespace {

uint32_t ReadU32LE(const std::vector<uint8_t>& b, size_t at) {
    return static_cast<uint32_t>(b[at]) | (static_cast<uint32_t>(b[at + 1]) << 8) |
           (static_cast<uint32_t>(b[at + 2]) << 16) |
           (static_cast<uint32_t>(b[at + 3]) << 24);
}

ManifestBuilder MakeBuilder(uint32_t flags = Flag_ReportFileAccesses |
                                             Flag_ReportUnexpectedFileAccesses) {
    return ManifestBuilder(flags, /*extraFlags*/ 0, "x86.dll", "x64.dll");
}

// The hash must match DetoursServices.dll's NormalizeAndHashPath byte-for-byte;
// these golden values pin the FNV-1 constants, code-unit byte order, and the
// towupper normalization. A regression here is exactly what caused a past
// fail-fast, so keep the goldens.
void TestHashGoldens() {
    struct Case {
        const wchar_t* in;
        const wchar_t* normalized;
        uint32_t hash;
    } cases[] = {
        {L"C:", L"C:", 0x128E58F2u},
        {L"users", L"USERS", 0x3E58B87Fu},
        {L"Writable", L"WRITABLE", 0x34AAE547u},
        {L"a.txt", L"A.TXT", 0x5C8EE5E8u},
    };
    for (const auto& c : cases) {
        std::wstring normalized;
        uint32_t h = testing::HashFragment(c.in, normalized);
        CHECK(normalized == c.normalized);
        CHECK(h == c.hash);
    }
    // Hashing is case-insensitive: lower and upper inputs collide.
    std::wstring n1, n2;
    CHECK(testing::HashFragment(L"users", n1) ==
          testing::HashFragment(L"USERS", n2));
}

// The blob starts with the two flag words. These are the fields
// ParseFileAccessManifest reads first.
void TestHeaderLayout() {
    ManifestBuilder mb = MakeBuilder(Flag_ReportFileAccesses);
    mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
    std::vector<uint8_t> blob = mb.Build();

    CHECK(blob.size() > 16);
    CHECK(ReadU32LE(blob, 0) == static_cast<uint32_t>(Flag_ReportFileAccesses));  // flags word
    CHECK(ReadU32LE(blob, 4) == 0u);  // extra flags word
}

// Building twice with identical inputs must be byte-for-byte deterministic.
void TestDeterministic() {
    std::vector<uint8_t> a, b;
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        mb.AddScope(L"C:\\Windows", Policy_MaskAll, Policy_AllowRead);
        a = mb.Build();
    }
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        mb.AddScope(L"C:\\Windows", Policy_MaskAll, Policy_AllowRead);
        b = mb.Build();
    }
    CHECK(a == b);
}

// Adding a path scope must grow the serialized tree (new nodes are emitted).
void TestScopeGrowsTree() {
    std::vector<uint8_t> bare, withScope;
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        bare = mb.Build();
    }
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        CHECK(mb.AddScope(L"C:\\Users\\test\\out", Policy_MaskAll,
                          Policy_AllowAll));
        withScope = mb.Build();
    }
    CHECK(withScope.size() > bare.size());
}

// Different flags must produce different bytes (flags are actually serialized).
void TestFlagsAffectBlob() {
    std::vector<uint8_t> a, b;
    {
        ManifestBuilder mb = MakeBuilder(Flag_ReportFileAccesses);
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        a = mb.Build();
    }
    {
        ManifestBuilder mb =
            MakeBuilder(Flag_ReportFileAccesses | Flag_ReportUnexpectedFileAccesses);
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        b = mb.Build();
    }
    CHECK(a != b);
}

// A report path must be serialized (growing the blob) and, critically, must keep
// the whole blob 4-byte aligned for ANY path length -- otherwise the manifest
// tree that follows shifts off alignment and its child offsets collide with the
// low bits the DLL reuses as bucket chain flags (a silent tree-corruption bug).
// Exercising all four length residues would trip the SerializeNode assert if the
// report field were not padded.
void TestReportPath() {
    std::vector<uint8_t> bare;
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        mb.AddScope(L"C:\\Users\\test\\out", Policy_MaskAll, Policy_AllowAll);
        bare = mb.Build();
    }
    CHECK(bare.size() % 4 == 0);

    for (int extra = 0; extra < 4; ++extra) {
        std::wstring path = L"C:\\tmp\\trace";
        path.append(extra, L'x');
        path += L".txt";
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        CHECK(mb.AddScope(L"C:\\Users\\test\\out", Policy_MaskAll, Policy_AllowAll));
        mb.SetReportPath(path);
        std::vector<uint8_t> blob = mb.Build();
        CHECK(blob.size() % 4 == 0);      // alignment preserved for any length
        CHECK(blob.size() > bare.size()); // report path is actually serialized
    }
}

// AddNodeScope must set the exact-path (node) policy WITHOUT opening the subtree
// (cone) policy, so it serializes differently from the equivalent cone AddScope.
// This is what lets an output parent dir be revealed/creatable while its
// undeclared children stay Deny. Both forms still grow the tree over bare.
void TestNodeScopeDiffersFromConeScope() {
    const wchar_t* kDir = L"C:\\Users\\test\\out\\bin";
    const uint32_t grant = Policy_AllowRead | Policy_AllowReadIfNonExistent |
                           Policy_AllowWrite | Policy_AllowCreateDirectory;
    std::vector<uint8_t> bare, cone, node;
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_Deny);
        bare = mb.Build();
    }
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_Deny);
        CHECK(mb.AddScope(kDir, Policy_MaskAll, grant));
        cone = mb.Build();
    }
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_Deny);
        CHECK(mb.AddNodeScope(kDir, Policy_MaskAll, grant));
        node = mb.Build();
    }
    //Both grow the tree, but the node-only grant leaves the cone policy Deny
    // while the cone grant sets both -> the two blobs must differ.
    CHECK(cone.size() > bare.size());
    CHECK(node.size() > bare.size());
    CHECK(cone != node);
}

// A subsequent AddScope(..., Policy_MaskAll, Policy_Deny) on the exact same
// path must clear prior grant bits (Policy_MaskAll == 0 clears existing bits),
// matching a tree that added Policy_Deny directly.
void TestBlockOverridesSamePathGrant() {
    const wchar_t* kPath = L"C:\\Users\\test\\ws\\secret.txt";
    const uint32_t grant = Policy_AllowRead | Policy_AllowWrite;
    std::vector<uint8_t> grantThenDeny, denyOnly;
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        CHECK(mb.AddScope(kPath, Policy_MaskAll, grant));
        CHECK(mb.AddScope(kPath, Policy_MaskAll, Policy_Deny));
        grantThenDeny = mb.Build();
    }
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_AllowRead);
        CHECK(mb.AddScope(kPath, Policy_MaskAll, Policy_Deny));
        denyOnly = mb.Build();
    }
    CHECK(grantThenDeny == denyOnly);
}

// Non-ASCII case folding must hash lowercase and uppercase Unicode path atoms
// identically via invariant-locale LCMapStringEx.
void TestNonAsciiCaseFoldingIdentical() {
    std::vector<uint8_t> lower, upper;
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_Deny);
        CHECK(mb.AddScope(L"C:\\ws\\caf\u00E9\\\u00FCber.txt", Policy_MaskAll, Policy_AllowRead));
        lower = mb.Build();
    }
    {
        ManifestBuilder mb = MakeBuilder();
        mb.AddRootScope(Policy_MaskAll, Policy_Deny);
        CHECK(mb.AddScope(L"C:\\ws\\CAF\u00C9\\\u00DCBER.TXT", Policy_MaskAll, Policy_AllowRead));
        upper = mb.Build();
    }
    CHECK(lower == upper);
}

// Network extra flags must serialize deterministically into the manifest header.
void TestNetworkExtraFlags() {
    ManifestBuilder mbNone(Flag_ReportFileAccesses, 0, "", "x64.dll");
    ManifestBuilder mbLoop(Flag_ReportFileAccesses, ExtraFlag_NetworkLoopbackOnly, "", "x64.dll");
    ManifestBuilder mbBlock(Flag_ReportFileAccesses, ExtraFlag_NetworkBlockAll, "", "x64.dll");

    auto bNone = mbNone.Build();
    auto bLoop = mbLoop.Build();
    auto bBlock = mbBlock.Build();
    CHECK(bNone != bLoop);
    CHECK(bLoop != bBlock);
    CHECK(bNone != bBlock);
}

// ~-bearing 8.3 short paths (including non-existent leaf segments, \??\ prefixes,
// and NTFS :stream suffixes) must expand to match their long-path manifest bytes.
void TestShortPath83Expansion() {
    // No-tilde fast path leaves non-existent paths untouched.
    std::wstring plain = L"C:\\nonexistent_root_xyz\\sub\\file.txt";
    bazelsandbox::ExpandShortDrivePathBestEffort(plain);
    CHECK(plain == L"C:\\nonexistent_root_xyz\\sub\\file.txt");

    // Probe a standard system directory (e.g. C:\Program Files -> C:\PROGRA~1)
    // when 8.3 short names exist on the host volume.
    const wchar_t* kProbeDir = L"C:\\Program Files";
    if (GetFileAttributesW(kProbeDir) == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    wchar_t shortBuf[MAX_PATH]{};
    DWORD sn = GetShortPathNameW(kProbeDir, shortBuf, MAX_PATH);
    if (sn == 0 || sn >= MAX_PATH) {
        return;
    }
    std::wstring shortDir(shortBuf, sn);
    if (shortDir.find(L'~') == std::wstring::npos) {
        return;
    }
    wchar_t longBuf[MAX_PATH]{};
    DWORD ln = GetLongPathNameW(shortDir.c_str(), longBuf, MAX_PATH);
    CHECK(ln > 0 && ln < MAX_PATH);
    std::wstring longDir(longBuf, ln);

    // Existing dir + non-existent nested suffix + ADS stream + \??\ prefix:
    // expands the '~' prefix while preserving trailing MixedCase_Sub\New_Out.CPP verbatim.
    std::wstring ntShortLeaf = L"\\??\\" + shortDir + L"\\MixedCase_Sub\\New_Out.CPP:ads";
    bazelsandbox::ExpandShortDrivePathBestEffort(ntShortLeaf);
    CHECK(ntShortLeaf == L"\\??\\" + longDir + L"\\MixedCase_Sub\\New_Out.CPP:ads");

    // Trailing backslash preservation (GetTempPathW shape).
    std::wstring trailingShort = shortDir + L"\\";
    bazelsandbox::ExpandShortDrivePathBestEffort(trailingShort);
    CHECK(trailingShort == longDir + L"\\");

    // ManifestBuilder::AddScope produces byte-identical trees for short vs long.
    ManifestBuilder mbShort = MakeBuilder();
    mbShort.AddRootScope(Policy_MaskAll, Policy_Deny);
    CHECK(mbShort.AddScope(shortDir + L"\\missing_sub\\out.txt", Policy_MaskAll, Policy_AllowAll));

    ManifestBuilder mbLong = MakeBuilder();
    mbLong.AddRootScope(Policy_MaskAll, Policy_Deny);
    CHECK(mbLong.AddScope(longDir + L"\\missing_sub\\out.txt", Policy_MaskAll, Policy_AllowAll));
    CHECK(mbShort.Build() == mbLong.Build());
}

}  // namespace

int main() {
    TestHashGoldens();
    TestHeaderLayout();
    TestDeterministic();
    TestScopeGrowsTree();
    TestNodeScopeDiffersFromConeScope();
    TestBlockOverridesSamePathGrant();
    TestNonAsciiCaseFoldingIdentical();
    TestNetworkExtraFlags();
    TestShortPath83Expansion();
    TestFlagsAffectBlob();
    TestReportPath();

    if (g_failures == 0) {
        wprintf(L"manifest_builder_test: all checks passed\n");
        return 0;
    }
    wprintf(L"manifest_builder_test: %d check(s) failed\n", g_failures);
    return 1;
}
