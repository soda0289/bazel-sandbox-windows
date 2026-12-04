// dir_enum_records_test.cpp - Unit tests for pure NT directory-record buffers.

#include "dir_enum_records.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace bazelsandbox {
namespace {

constexpr uint32_t AlignUp8(uint32_t v) noexcept
{
    return (v + 7u) & ~7u;
}

std::vector<uint8_t> BuildPackedRecords(
    uint32_t infoClass,
    const std::vector<std::wstring>& names)
{
    uint32_t nameLenOff = 0;
    uint32_t nameOff = 0;
    if (!TryGetDirInfoLayout(infoClass, nameLenOff, nameOff) || names.empty())
    {
        return {};
    }

    std::vector<uint8_t> buf;
    uint32_t prevOff = 0;
    uint32_t writeOff = 0;
    for (size_t i = 0; i < names.size(); ++i)
    {
        const uint32_t nameBytes = static_cast<uint32_t>(names[i].size() * sizeof(wchar_t));
        const uint32_t recSize = nameOff + nameBytes;
        const uint32_t endOff = (i + 1 < names.size()) ? AlignUp8(writeOff + recSize) : (writeOff + recSize);
        buf.resize(endOff, 0);

        uint8_t* rec = buf.data() + writeOff;
        std::memcpy(rec + nameLenOff, &nameBytes, sizeof(nameBytes));
        if (nameBytes > 0)
        {
            std::memcpy(rec + nameOff, names[i].data(), nameBytes);
        }
        // Stamp a distinct sentinel byte in the fixed header (offset 4 = FileIndex)
        // to verify memmove preserves non-name fields intact.
        const uint32_t fileIndex = static_cast<uint32_t>(0x100u + i);
        std::memcpy(rec + 4, &fileIndex, sizeof(fileIndex));

        if (i > 0)
        {
            const uint32_t delta = writeOff - prevOff;
            std::memcpy(buf.data() + prevOff, &delta, sizeof(delta));
        }
        prevOff = writeOff;
        writeOff = endOff;
    }
    return buf;
}

struct ParsedRecord {
    std::wstring name;
    uint32_t fileIndex = 0;
    uint32_t offset = 0;
};

std::vector<ParsedRecord> ParsePackedRecords(
    const uint8_t* data,
    uint32_t len,
    uint32_t infoClass)
{
    uint32_t nameLenOff = 0;
    uint32_t nameOff = 0;
    std::vector<ParsedRecord> out;
    if (!TryGetDirInfoLayout(infoClass, nameLenOff, nameOff) || data == nullptr || len < nameOff)
    {
        return out;
    }

    uint32_t off = 0;
    for (;;)
    {
        if (off > len || len - off < nameOff)
        {
            break;
        }
        const uint8_t* rec = data + off;
        uint32_t next = 0;
        uint32_t nameBytes = 0;
        uint32_t fileIndex = 0;
        std::memcpy(&next, rec, sizeof(next));
        std::memcpy(&fileIndex, rec + 4, sizeof(fileIndex));
        std::memcpy(&nameBytes, rec + nameLenOff, sizeof(nameBytes));
        if (nameBytes == 0 && next == 0 && out.empty() && fileIndex == 0)
        {
            break;
        }
        const wchar_t* wname = reinterpret_cast<const wchar_t*>(rec + nameOff);
        out.push_back(ParsedRecord{
            std::wstring(wname, nameBytes / sizeof(wchar_t)),
            fileIndex,
            off,
        });
        if (next == 0)
        {
            break;
        }
        off += next;
    }
    return out;
}

bool AllowSetPredicate(void* ctx, const wchar_t* name, size_t chars)
{
    const auto* allowed = static_cast<const std::set<std::wstring>*>(ctx);
    return allowed->count(std::wstring(name, chars)) > 0;
}

TEST(DirEnumRecordsTest, LayoutTableMatchesIndependentNtSpecificationOracle)
{
    struct ExpectedLayout {
        uint32_t infoClass;
        uint32_t expectedLenOff;
        uint32_t expectedNameOff;
    };
    const ExpectedLayout kOracle[] = {
        {1,  60,  64},  // FILE_DIRECTORY_INFORMATION
        {2,  60,  68},  // FILE_FULL_DIR_INFORMATION
        {3,  60,  94},  // FILE_BOTH_DIR_INFORMATION
        {12,  8,  12},  // FILE_NAMES_INFORMATION
        {37, 60, 104},  // FILE_ID_BOTH_DIR_INFORMATION
        {38, 60,  80},  // FILE_ID_FULL_DIR_INFORMATION
        {60, 60,  88},  // FILE_ID_EXTD_DIR_INFORMATION
        {63, 60, 114},  // FILE_ID_EXTD_BOTH_DIR_INFORMATION
    };
    for (const auto& e : kOracle)
    {
        uint32_t lenOff = 0;
        uint32_t nameOff = 0;
        ASSERT_TRUE(TryGetDirInfoLayout(e.infoClass, lenOff, nameOff)) << "class " << e.infoClass;
        EXPECT_EQ(lenOff, e.expectedLenOff) << "class " << e.infoClass;
        EXPECT_EQ(nameOff, e.expectedNameOff) << "class " << e.infoClass;
    }
    uint32_t lenOff = 0;
    uint32_t nameOff = 0;
    EXPECT_FALSE(TryGetDirInfoLayout(0, lenOff, nameOff));
    EXPECT_FALSE(TryGetDirInfoLayout(99, lenOff, nameOff));
}

TEST(DirEnumRecordsTest, CompactsAcrossAllSupportedClassesIncludingLeadingDrop)
{
    const uint32_t kSupported[] = {1, 2, 3, 12, 37, 38, 60, 63};
    const std::vector<std::wstring> input = {
        L"secret_first.txt",
        L"a.h",             // odd UTF-16 length (3 chars = 6 bytes) to test 8-byte alignment
        L"undeclared.cc",
        L"declared_long_name.cpp",
        L"trailing_hidden.obj",
    };
    const std::set<std::wstring> allowed = {L"a.h", L"declared_long_name.cpp"};

    for (uint32_t cls : kSupported)
    {
        std::vector<uint8_t> buf = BuildPackedRecords(cls, input);
        uint32_t compactedBytes = 0;
        const size_t kept = CompactDirectoryRecords(
            buf.data(),
            cls,
            static_cast<uint32_t>(buf.size()),
            &AllowSetPredicate,
            const_cast<std::set<std::wstring>*>(&allowed),
            &compactedBytes);

        ASSERT_EQ(kept, 2u) << "class " << cls;
        ASSERT_GT(compactedBytes, 0u);
        ASSERT_LE(compactedBytes, buf.size());

        const auto parsed = ParsePackedRecords(buf.data(), compactedBytes, cls);
        ASSERT_EQ(parsed.size(), 2u);
        EXPECT_EQ(parsed[0].offset, 0u);
        EXPECT_EQ(parsed[0].name, L"a.h");
        EXPECT_EQ(parsed[0].fileIndex, 0x101u);
        EXPECT_EQ(parsed[1].offset % 8u, 0u);
        EXPECT_EQ(parsed[1].name, L"declared_long_name.cpp");
        EXPECT_EQ(parsed[1].fileIndex, 0x103u);

        // Final record must terminate with NextEntryOffset == 0 and exact unpadded end length.
        uint32_t finalNext = 999;
        std::memcpy(&finalNext, buf.data() + parsed[1].offset, sizeof(finalNext));
        EXPECT_EQ(finalNext, 0u) << "class " << cls;
        uint32_t lenOff = 0;
        uint32_t nameOff = 0;
        ASSERT_TRUE(TryGetDirInfoLayout(cls, lenOff, nameOff));
        EXPECT_EQ(
            compactedBytes,
            parsed[1].offset + nameOff +
                static_cast<uint32_t>(parsed[1].name.size() * sizeof(wchar_t)));
    }
}

TEST(DirEnumRecordsTest, HidingAllEntriesZeroesHeaderAndReportsZeroBytes)
{
    const std::vector<std::wstring> input = {L"hidden1.txt", L"hidden2.txt"};
    const std::set<std::wstring> allowed;
    std::vector<uint8_t> buf = BuildPackedRecords(37, input);
    uint32_t compactedBytes = 999;

    const size_t kept = CompactDirectoryRecords(
        buf.data(), 37, static_cast<uint32_t>(buf.size()),
        &AllowSetPredicate, const_cast<std::set<std::wstring>*>(&allowed),
        &compactedBytes);

    EXPECT_EQ(kept, 0u);
    EXPECT_EQ(compactedBytes, 0u);
    for (size_t i = 0; i < 104; ++i)
    {
        EXPECT_EQ(buf[i], 0u);
    }
}

TEST(DirEnumRecordsTest, BoundsMalformedNextOffsetAndTruncatedNameWithoutOverread)
{
    // Build a single FileNamesInformation (class 12: len@8, name@12) record whose
    // FileNameLength claims 200 bytes while only 6 bytes (3 chars) exist in buffer,
    // and whose NextEntryOffset points past the buffer.
    std::vector<uint8_t> buf(18, 0);
    const uint32_t bogusNext = 4096;
    const uint32_t bogusNameBytes = 200;
    std::memcpy(buf.data(), &bogusNext, sizeof(bogusNext));
    std::memcpy(buf.data() + 8, &bogusNameBytes, sizeof(bogusNameBytes));
    std::memcpy(buf.data() + 12, L"abc", 6);

    const std::set<std::wstring> allowed = {L"abc"};
    uint32_t compacted = 0;
    const size_t kept = CompactDirectoryRecords(
        buf.data(), 12, static_cast<uint32_t>(buf.size()),
        &AllowSetPredicate, const_cast<std::set<std::wstring>*>(&allowed),
        &compacted);
    EXPECT_EQ(kept, 1u);
    EXPECT_EQ(compacted, 18u);
}

TEST(DirEnumRecordsTest, EmitSyntheticRecordsPaginatesSmallBuffersAndWritesMetadata)
{
    const std::vector<std::wstring> names = {
        L"skip_me.tmp",
        L"alpha.txt",
        L"beta_dir",
        L"gamma.txt",
    };

    auto filterTxtOrDir = +[](void*, const std::wstring& nm) -> bool {
        return nm != L"skip_me.tmp";
    };
    auto fillMeta = +[](void*, const std::wstring& nm, SyntheticDirEntryMetadata& m) {
        m.hasAttributes = true;
        m.fileSize = (nm == L"beta_dir") ? 0 : 5000;
        m.fileAttributes = (nm == L"beta_dir") ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
        m.fileId = SynthOverlayFileId(L"C:\\ov\\" + nm);
    };

    // Class 37 (FileIdBothDirectoryInformation): nameOff = 104.
    // Give buffer capacity 248 bytes -> fits "alpha.txt" (104 + 18 = 122, aligned 128)
    // plus "beta_dir" (128 + 104 + 16 = 248), leaving "gamma.txt" for the second call!
    std::vector<uint8_t> buf(248, 0xCC);
    size_t cursor = 0;

    const uint32_t written1 = EmitSyntheticDirectoryRecords(
        buf.data(), static_cast<uint32_t>(buf.size()), 37, /*singleEntry=*/false,
        names, cursor, filterTxtOrDir, nullptr, fillMeta, nullptr);
    ASSERT_EQ(written1, 248u);
    EXPECT_EQ(cursor, 3u);  // advanced past skip_me.tmp, alpha.txt, beta_dir

    auto batch1 = ParsePackedRecords(buf.data(), written1, 37);
    ASSERT_EQ(batch1.size(), 2u);
    EXPECT_EQ(batch1[0].name, L"alpha.txt");
    EXPECT_EQ(batch1[1].name, L"beta_dir");

    // Verify metadata fields in batch1[0] (size=5000, alloc=8192, FileId@96) and batch1[1] (DIRECTORY).
    int64_t endOfFile0 = 0;
    int64_t allocSize0 = 0;
    int64_t fileId0 = 0;
    uint32_t attrs1 = 0;
    std::memcpy(&endOfFile0, buf.data() + 40, sizeof(endOfFile0));
    std::memcpy(&allocSize0, buf.data() + 48, sizeof(allocSize0));
    std::memcpy(&fileId0, buf.data() + 96, sizeof(fileId0));
    std::memcpy(&attrs1, buf.data() + batch1[1].offset + 56, sizeof(attrs1));
    EXPECT_EQ(endOfFile0, 5000);
    EXPECT_EQ(allocSize0, 8192);
    EXPECT_EQ(fileId0, SynthOverlayFileId(L"c:\\OV\\ALPHA.TXT"));
    EXPECT_GT(fileId0, 0);
    EXPECT_EQ(attrs1, static_cast<uint32_t>(FILE_ATTRIBUTE_DIRECTORY));

    // Second call emits "gamma.txt".
    const uint32_t written2 = EmitSyntheticDirectoryRecords(
        buf.data(), static_cast<uint32_t>(buf.size()), 37, /*singleEntry=*/false,
        names, cursor, filterTxtOrDir, nullptr, fillMeta, nullptr);
    ASSERT_EQ(written2, 104u + 18u);
    EXPECT_EQ(cursor, 4u);

    // Third call at exhaustion returns 0.
    const uint32_t written3 = EmitSyntheticDirectoryRecords(
        buf.data(), static_cast<uint32_t>(buf.size()), 37, /*singleEntry=*/false,
        names, cursor, filterTxtOrDir, nullptr, fillMeta, nullptr);
    EXPECT_EQ(written3, 0u);
}

TEST(DirEnumRecordsTest, EmitSyntheticRecordsRespectsSingleEntryBufferUnderflowAndSkipsClass12Metadata)
{
    const std::vector<std::wstring> names = {L"one.txt", L"two.txt"};
    int metaCalls = 0;
    auto countMeta = +[](void* ctx, const std::wstring&, SyntheticDirEntryMetadata& m) {
        ++(*static_cast<int*>(ctx));
        m.hasAttributes = true;
    };

    // Buffer too small for a single record -> returns 0 without advancing cursor.
    std::vector<uint8_t> tiny(16, 0);
    size_t cursor = 0;
    EXPECT_EQ(
        EmitSyntheticDirectoryRecords(
            tiny.data(), static_cast<uint32_t>(tiny.size()), 12, /*singleEntry=*/false,
            names, cursor, nullptr, nullptr, countMeta, &metaCalls),
        0u);
    EXPECT_EQ(cursor, 0u);
    EXPECT_EQ(metaCalls, 0);

    // Class 12 (FileNamesInformation) with singleEntry=true emits exactly one entry
    // and never invokes the metadata callback.
    std::vector<uint8_t> buf(256, 0xAB);
    const uint32_t written = EmitSyntheticDirectoryRecords(
        buf.data(), static_cast<uint32_t>(buf.size()), 12, /*singleEntry=*/true,
        names, cursor, nullptr, nullptr, countMeta, &metaCalls);
    EXPECT_EQ(written, 12u + 14u);
    EXPECT_EQ(cursor, 1u);
    EXPECT_EQ(metaCalls, 0);

    // Malformed NextEntryOffset smaller than header size must terminate without looping.
    std::vector<uint8_t> selfLoop(32, 0);
    const uint32_t badDelta = 4;  // < nameOff (12)
    const uint32_t nameBytes = 6;
    std::memcpy(selfLoop.data(), &badDelta, sizeof(badDelta));
    std::memcpy(selfLoop.data() + 8, &nameBytes, sizeof(nameBytes));
    std::memcpy(selfLoop.data() + 12, L"abc", 6);
    const std::set<std::wstring> allowed = {L"abc"};
    uint32_t compacted = 0;
    EXPECT_EQ(
        CompactDirectoryRecords(
            selfLoop.data(), 12, static_cast<uint32_t>(selfLoop.size()),
            &AllowSetPredicate, const_cast<std::set<std::wstring>*>(&allowed), &compacted),
        1u);
}

}  // namespace
}  // namespace bazelsandbox
