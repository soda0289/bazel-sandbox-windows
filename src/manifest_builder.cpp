#include "manifest_builder.h"

#include <cassert>
#include <cwctype>

namespace bazelsandbox {
namespace {

// Bucket offset flags (CODESYNC: DataTypes.h FileAccessBucketOffsetFlag).
constexpr uint32_t kChainStart = 0x01;
constexpr uint32_t kChainContinuation = 0x02;

wchar_t UppercasePathChar(wchar_t c) noexcept {
    if (c < 0x80) {
        return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - (L'a' - L'A')) : c;
    }
    wchar_t upper = c;
    if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, &c, 1, &upper, 1,
                      nullptr, nullptr, 0) == 1) {
        return upper;
    }
    return c;
}

// Reimplements StringOperations.cpp's NormalizeAndHashPath exactly, so the path
// hash-tree the launcher serializes matches DetoursServices.dll's runtime
// lookups byte-for-byte. The DLL hashes each path fragment as 32-bit FNV-1 over
// its NormalizePathChar'd (Windows OS invariant uppercase) UTF-16 code units,
// folding each code unit low byte first then high byte; it also stores the
// normalized (upper-cased) code units in the tree. We reproduce both here so
// the launcher depends only on Detours, not on any BuildXL code.
uint32_t NormalizeAndHashFragment(const std::wstring& fragment,
                                  std::wstring& normalizedOut) {
    constexpr uint32_t kFnv1Basis = 2166136261u;
    constexpr uint32_t kFnv1Prime = 16777619u;
    uint32_t hash = kFnv1Basis;
    normalizedOut.clear();
    normalizedOut.reserve(fragment.size());
    for (wchar_t ch : fragment) {
        wchar_t c = UppercasePathChar(ch);
        normalizedOut.push_back(c);
        hash = (hash * kFnv1Prime) ^ static_cast<uint8_t>(c & 0xFF);
        hash = (hash * kFnv1Prime) ^ static_cast<uint8_t>((c >> 8) & 0xFF);
    }
    return hash;
}

bool IsSep(wchar_t c) { return c == L'\\' || c == L'/'; }

void PutU32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

void PatchU32(std::vector<uint8_t>& out, size_t at, uint32_t v) {
    out[at + 0] = static_cast<uint8_t>(v & 0xFF);
    out[at + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    out[at + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    out[at + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

// PaddedByteString(ASCII): ((len+4) & ~3) bytes, NUL-filled + terminated,
// 4-byte aligned. Matches FileAccessManifest.cs PaddedByteString.
uint32_t PaddedAnsiLength(const std::string& s) {
    return static_cast<uint32_t>((s.size() + 4) & ~static_cast<size_t>(3));
}

void PutPaddedAnsi(std::vector<uint8_t>& out, const std::string& s) {
    uint32_t total = PaddedAnsiLength(s);
    for (size_t i = 0; i < total; i++) {
        out.push_back(i < s.size() ? static_cast<uint8_t>(s[i]) : 0);
    }
}

bool IsAsciiAlpha(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

bool IsPathSep(wchar_t c) { return c == L'\\' || c == L'/'; }

bool TryGetLongDriveBody(const std::wstring& driveBody, std::wstring& out) {
    std::wstring ext = L"\\\\?\\";
    ext += driveBody;

    wchar_t stackBuf[MAX_PATH + 8];
    DWORD n = GetLongPathNameW(ext.c_str(), stackBuf,
                               static_cast<DWORD>(std::size(stackBuf)));
    if (n == 0) {
        return false;
    }
    std::wstring raw;
    if (n < std::size(stackBuf)) {
        raw.assign(stackBuf, n);
    } else {
        std::vector<wchar_t> big(n);
        DWORD n2 = GetLongPathNameW(ext.c_str(), big.data(), n);
        if (n2 == 0 || n2 >= n) {
            return false;
        }
        raw.assign(big.data(), n2);
    }
    if (raw.compare(0, 4, L"\\\\?\\") == 0) {
        raw.erase(0, 4);
    }
    out = std::move(raw);
    return !out.empty();
}

}  // namespace

void ExpandShortDrivePathBestEffort(std::wstring& path) {
    if (path.find(L'~') == std::wstring::npos) {
        return;
    }

    size_t prefixLen = 0;
    if (path.size() >= 7 && path[0] == L'\\' &&
        (path[1] == L'\\' || path[1] == L'?') &&
        (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\' &&
        IsAsciiAlpha(path[4]) && path[5] == L':' && IsPathSep(path[6])) {
        prefixLen = 4;
    } else if (!(path.size() >= 3 && IsAsciiAlpha(path[0]) &&
                 path[1] == L':' && IsPathSep(path[2]))) {
        return;
    }

    const DWORD savedLastError = GetLastError();
    std::wstring prefix = path.substr(0, prefixLen);
    std::wstring body = path.substr(prefixLen);
    for (wchar_t& ch : body) {
        if (ch == L'/') ch = L'\\';
    }

    // Split off any NTFS alternate data stream suffix (":stream") in the final
    // component before querying GetLongPathNameW, then re-append it unchanged.
    std::wstring streamSuffix;
    const size_t lastSlash = body.rfind(L'\\');
    const size_t searchFrom = (lastSlash == std::wstring::npos) ? 2 : (lastSlash + 1);
    const size_t colonPos = body.find(L':', searchFrom);
    if (colonPos != std::wstring::npos) {
        streamSuffix = body.substr(colonPos);
        body.erase(colonPos);
    }

    bool hadTrailingSlash = false;
    while (body.size() > 3 && body.back() == L'\\') {
        hadTrailingSlash = true;
        body.pop_back();
    }

    const size_t firstTilde = body.find(L'~');
    if (firstTilde != std::wstring::npos) {
        std::wstring expanded;
        if (TryGetLongDriveBody(body, expanded)) {
            body = std::move(expanded);
        } else {
            size_t cut = body.rfind(L'\\');
            while (cut != std::wstring::npos && cut > 2 && firstTilde < cut) {
                std::wstring anc = body.substr(0, cut);
                std::wstring expandedAnc;
                if (TryGetLongDriveBody(anc, expandedAnc)) {
                    body = expandedAnc + body.substr(cut);
                    break;
                }
                cut = body.rfind(L'\\', cut - 1);
            }
        }
    }

    if (hadTrailingSlash && !body.empty() && body.back() != L'\\') {
        body.push_back(L'\\');
    }
    path = std::move(prefix);
    path += body;
    path += streamSuffix;
    SetLastError(savedLastError);
}

namespace {

// Canonicalizes an absolute path the way the DLL does before tree traversal,
// and returns the string used for tree fragments (type prefix stripped).
bool CanonicalizeForTree(const std::wstring& path, std::wstring& out) {
    // Win32-NT style (\\?\ or \??\): text after the 4-char prefix is already an
    // absolute path; the tree does not contain the prefix.
    if (path.size() >= 4 && (path[0] == L'\\') &&
        (path[1] == L'\\' || path[1] == L'?') &&
        (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\') {
        out = path.substr(4);
        ExpandShortDrivePathBestEffort(out);
        return !out.empty();
    }

    wchar_t buf[MAX_PATH];
    DWORD n = GetFullPathNameW(path.c_str(), MAX_PATH, buf, nullptr);
    if (n == 0) {
        return false;
    }
    if (n < MAX_PATH) {
        out.assign(buf, n);
    } else {
        std::vector<wchar_t> big(n);
        DWORD n2 = GetFullPathNameW(path.c_str(), n, big.data(), nullptr);
        if (n2 == 0 || n2 >= n) {
            return false;
        }
        out.assign(big.data(), n2);
    }
    // Strip a local-device prefix (\\.\) for tree traversal; keep drive paths.
    if (out.size() >= 4 && out[0] == L'\\' && out[1] == L'\\' &&
        out[2] == L'.' && out[3] == L'\\') {
        out = out.substr(4);
    }
    ExpandShortDrivePathBestEffort(out);
    return true;
}

}  // namespace

ManifestBuilder::ManifestBuilder(uint32_t flags,
                                 uint32_t extraFlags,
                                 std::string dllX86Ansi,
                                 std::string dllX64Ansi)
    : flags_(flags),
      extraFlags_(extraFlags),
      dllX86_(std::move(dllX86Ansi)),
      dllX64_(std::move(dllX64Ansi)) {}

void ManifestBuilder::SetReportPath(std::wstring reportPath) {
    reportPath_ = std::move(reportPath);
}

void ManifestBuilder::SetWriteOverlayRoot(std::wstring root) {
    ExpandShortDrivePathBestEffort(root);
    writeOverlayRoot_ = std::move(root);
}

void ManifestBuilder::SetOverlaySourceRoot(std::wstring root) {
    ExpandShortDrivePathBestEffort(root);
    overlaySourceRoot_ = std::move(root);
}

void ManifestBuilder::AddRootScope(uint32_t mask, uint32_t values) {
    // ApplyConeFileAccess on the root node: composing ((p & m1) | v1) followed
    // by ((. & m2) | v2) yields mask = m1 & m2, values = (v1 & m2) | v2 so a
    // later Policy_MaskAll scope (e.g. -b) clears previously accumulated bits.
    root_.coneMask = mask & root_.coneMask;
    root_.coneValues = (root_.coneValues & mask) | values;
}

ManifestBuilder::Node* ManifestBuilder::AddPathFragments(
    const std::wstring& canonicalPath) {
    Node* node = &root_;
    size_t i = 0;
    const size_t len = canonicalPath.size();
    while (i < len) {
        // Skip leading separators (matches GetPartialPathAndRemainder).
        while (i < len && IsSep(canonicalPath[i])) {
            i++;
        }
        size_t start = i;
        while (i < len && !IsSep(canonicalPath[i])) {
            i++;
        }
        if (i == start) {
            break;  // trailing separators only
        }
        std::wstring fragment = canonicalPath.substr(start, i - start);

        // Normalize + hash exactly as DetoursServices.dll does at runtime.
        std::wstring normalized;
        DWORD hash = NormalizeAndHashFragment(fragment, normalized);

        auto it = node->children.find(normalized);
        if (it == node->children.end()) {
            auto child = std::make_unique<Node>();
            child->normalizedFragment = normalized;
            child->hash = hash;
            Node* raw = child.get();
            node->children.emplace(normalized, std::move(child));
            node = raw;
        } else {
            node = it->second.get();
        }
    }
    return node;
}

bool ManifestBuilder::AddScope(const std::wstring& path,
                               uint32_t mask,
                               uint32_t values) {
    std::wstring canonical;
    if (!CanonicalizeForTree(path, canonical)) {
        return false;
    }
    Node* leaf = AddPathFragments(canonical);
    // ApplyConeFileAccess on the leaf: mask existing coneValues so a later
    // Policy_MaskAll scope (such as -b on the same path as -r/-w) revokes
    // earlier grants rather than OR-ing zero into them.
    leaf->coneMask = mask & leaf->coneMask;
    leaf->coneValues = (leaf->coneValues & mask) | values;
    return true;
}

bool ManifestBuilder::AddNodeScope(const std::wstring& path,
                                   uint32_t mask,
                                   uint32_t values) {
    std::wstring canonical;
    if (!CanonicalizeForTree(path, canonical)) {
        return false;
    }
    Node* leaf = AddPathFragments(canonical);
    // ApplyNodeFileAccess on the leaf: touch only the node policy accumulators so
    // the cone policy (inherited by the subtree) is left untouched. Finalize()
    // computes nodePolicy = (conePolicy & nodeMask) | nodeValues.
    leaf->nodeMask = mask & leaf->nodeMask;
    leaf->nodeValues = (leaf->nodeValues & mask) | values;
    return true;
}

void ManifestBuilder::Finalize(Node* node, uint32_t parentPolicy) {
    node->conePolicy = (parentPolicy & node->coneMask) | node->coneValues;
    node->nodePolicy = (node->conePolicy & node->nodeMask) | node->nodeValues;
    for (auto& kv : node->children) {
        Finalize(kv.second.get(), node->conePolicy);
    }
}

void ManifestBuilder::SerializeNode(const Node* node,
                                    std::vector<uint8_t>& out) const {
    const size_t nodeStart = out.size();

    PutU32(out, node->hash);
    PutU32(out, node->conePolicy);
    PutU32(out, node->nodePolicy);

    const uint32_t childCount = static_cast<uint32_t>(node->children.size());
    // bucketCount = childCount == 0 ? 0 : (uint)(childCount / 0.7)
    const uint32_t bucketCount =
        childCount == 0 ? 0u
                        : static_cast<uint32_t>(static_cast<double>(childCount) / 0.7);
    PutU32(out, bucketCount);

    const size_t offsetsPos = out.size();
    for (uint32_t i = 0; i < bucketCount; i++) {
        PutU32(out, 0);  // placeholder, patched below
    }

    // Fragment (normalized UTF-16 incl. terminating NUL, padded to 4 bytes).
    // The root has an empty fragment -> a single uint32 0 (invalid fragment).
    if (node->normalizedFragment.empty()) {
        PutU32(out, 0);
    } else {
        for (wchar_t c : node->normalizedFragment) {
            out.push_back(static_cast<uint8_t>(c & 0xFF));
            out.push_back(static_cast<uint8_t>((c >> 8) & 0xFF));
        }
        out.push_back(0);  // NUL terminator (2 bytes)
        out.push_back(0);
        while ((out.size() & 0x3) != 0) {
            out.push_back(0);
        }
    }

    if (bucketCount == 0) {
        return;
    }

    std::vector<uint32_t> offsets(bucketCount, 0);
    for (const auto& kv : node->children) {
        const Node* child = kv.second.get();
        uint32_t index = child->hash % bucketCount;
        if (offsets[index] != 0) {
            offsets[index] |= kChainStart;
            index = (index + 1) % bucketCount;
            while (offsets[index] != 0) {
                offsets[index] |= kChainContinuation;
                index = (index + 1) % bucketCount;
            }
        }
        const uint32_t childOffset = static_cast<uint32_t>(out.size() - nodeStart);
        assert((childOffset & (kChainStart | kChainContinuation)) == 0);
        offsets[index] = childOffset;
        SerializeNode(child, out);
    }

    for (uint32_t i = 0; i < bucketCount; i++) {
        PatchU32(out, offsetsPos + static_cast<size_t>(i) * 4, offsets[i]);
    }
}

std::vector<uint8_t> ManifestBuilder::Build() {
    Finalize(&root_, Policy_Deny);

    std::vector<uint8_t> out;

    // 1. Flags
    PutU32(out, flags_);
    // 2. Extra flags
    PutU32(out, extraFlags_);
    // 3. Report block. Empty path => size 0 (no report block, pure enforcement).
    // Otherwise a report *path* block: Size = padded byte length of the field
    // holding a NUL-terminated WCHAR path. The path region is padded up to a
    // 4-byte multiple so every following block (and the whole manifest tree)
    // stays 4-aligned; serialized child offsets otherwise pick up low bits that
    // the DLL reuses as bucket chain flags (kChainStart/kChainContinuation) ->
    // tree corruption. CODESYNC: ManifestReport in DataTypes.h.
    if (reportPath_.empty()) {
        PutU32(out, 0);
    } else {
        const uint32_t rawBytes =
            static_cast<uint32_t>((reportPath_.size() + 1) * sizeof(wchar_t));
        const uint32_t paddedBytes = (rawBytes + 3u) & ~3u;
        PutU32(out, paddedBytes);
        const auto* pb = reinterpret_cast<const uint8_t*>(reportPath_.c_str());
        out.insert(out.end(), pb, pb + rawBytes);
        out.insert(out.end(), paddedBytes - rawBytes, 0u);
    }
    // 4. Dll block
    {
        uint32_t l0 = PaddedAnsiLength(dllX86_);
        uint32_t l1 = PaddedAnsiLength(dllX64_);
        PutU32(out, l0 + l1);  // total size
        PutU32(out, 2);        // dll count
        PutU32(out, 0);        // offset[0]
        PutU32(out, l0);       // offset[1]
        PutPaddedAnsi(out, dllX86_);
        PutPaddedAnsi(out, dllX64_);
    }
    // 10. Model W write-overlay backing-store root (Bazel fork). Padded WCHAR
    // block laid out exactly like the report block (block 9): a size word (padded
    // byte count of the NUL-terminated WCHAR path region) followed by the path +
    // padding, so the following manifest tree stays 4-byte aligned. Empty root =>
    // size 0 (no overlay). Carried in the payload rather than an environment
    // variable so it reaches every child robustly. CODESYNC:
    // g_bazelWriteOverlayRoot / ParseFileAccessManifest in the DLL.
    if (writeOverlayRoot_.empty()) {
        PutU32(out, 0);
    } else {
        const uint32_t rawBytes =
            static_cast<uint32_t>((writeOverlayRoot_.size() + 1) * sizeof(wchar_t));
        const uint32_t paddedBytes = (rawBytes + 3u) & ~3u;
        PutU32(out, paddedBytes);
        const auto* pb = reinterpret_cast<const uint8_t*>(writeOverlayRoot_.c_str());
        out.insert(out.end(), pb, pb + rawBytes);
        out.insert(out.end(), paddedBytes - rawBytes, 0u);
    }
    // 11.6 Model W write-overlay SOURCE root (Bazel fork). Same padded WCHAR block
    // layout as block 11.5, serialized right after it so the manifest tree stays
    // 4-byte aligned. Empty root => size 0 (no source root). CODESYNC:
    // g_bazelOverlaySourceRoot / ParseFileAccessManifest in the DLL.
    if (overlaySourceRoot_.empty()) {
        PutU32(out, 0);
    } else {
        const uint32_t rawBytes =
            static_cast<uint32_t>((overlaySourceRoot_.size() + 1) * sizeof(wchar_t));
        const uint32_t paddedBytes = (rawBytes + 3u) & ~3u;
        PutU32(out, paddedBytes);
        const auto* pb = reinterpret_cast<const uint8_t*>(overlaySourceRoot_.c_str());
        out.insert(out.end(), pb, pb + rawBytes);
        out.insert(out.end(), paddedBytes - rawBytes, 0u);
    }
    SerializeNode(&root_, out);

    return out;
}

namespace testing {
uint32_t HashFragment(const std::wstring& fragment, std::wstring& normalizedOut) {
    return NormalizeAndHashFragment(fragment, normalizedOut);
}
}  // namespace testing

}  // namespace bazelsandbox
