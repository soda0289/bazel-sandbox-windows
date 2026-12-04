// dir_enum_records.cpp - Pure NT directory-information buffer compaction & synthesis.
//
// Licensed under the MIT License (see LICENSE).

#include "dir_enum_records.h"

#include <cstring>

namespace bazelsandbox {
namespace {

constexpr uint32_t AlignUp8(uint32_t v) noexcept
{
    return (v + 7u) & ~7u;
}

void WriteSyntheticMetadataHeader(
    uint8_t* rec,
    uint32_t infoClass,
    const SyntheticDirEntryMetadata& meta) noexcept
{
    if (infoClass == 12 || !meta.hasAttributes)
    {
        return;  // FileNamesInformation has no metadata header.
    }

    auto putTime = [&](uint32_t off, const FILETIME& ft) noexcept {
        LARGE_INTEGER li;
        li.LowPart = ft.dwLowDateTime;
        li.HighPart = static_cast<LONG>(ft.dwHighDateTime);
        std::memcpy(rec + off, &li.QuadPart, sizeof(li.QuadPart));
    };

    putTime(8, meta.creationTime);
    putTime(16, meta.lastAccessTime);
    putTime(24, meta.lastWriteTime);
    putTime(32, meta.lastWriteTime);  // ChangeTime ~ LastWriteTime (best effort)

    const int64_t endOfFile = static_cast<int64_t>(meta.fileSize);
    const int64_t allocSize = (endOfFile + 4095LL) & ~4095LL;
    std::memcpy(rec + 40, &endOfFile, sizeof(endOfFile));
    std::memcpy(rec + 48, &allocSize, sizeof(allocSize));
    std::memcpy(rec + 56, &meta.fileAttributes, sizeof(meta.fileAttributes));

    if (infoClass == 37)
    {
        std::memcpy(rec + 96, &meta.fileId, sizeof(meta.fileId));
    }
    else if (infoClass == 38 || infoClass == 60 || infoClass == 63)
    {
        std::memcpy(rec + 72, &meta.fileId, sizeof(meta.fileId));
    }
}

}  // namespace

bool TryGetDirInfoLayout(
    uint32_t infoClass,
    uint32_t& fileNameLengthOffset,
    uint32_t& fileNameOffset) noexcept
{
    static_assert(offsetof(FILE_ID_BOTH_DIR_INFO, FileNameLength) == 60, "FILE_ID_BOTH_DIR_INFO layout");
    static_assert(offsetof(FILE_ID_BOTH_DIR_INFO, FileName) == 104, "FILE_ID_BOTH_DIR_INFO layout");
    static_assert(offsetof(FILE_ID_EXTD_DIR_INFO, FileNameLength) == 60, "FILE_ID_EXTD_DIR_INFO layout");
    static_assert(offsetof(FILE_ID_EXTD_DIR_INFO, FileName) == 88, "FILE_ID_EXTD_DIR_INFO layout");

    switch (infoClass)
    {
    case 1:  fileNameLengthOffset = 60; fileNameOffset = 64;  return true;  // FileDirectoryInformation
    case 2:  fileNameLengthOffset = 60; fileNameOffset = 68;  return true;  // FileFullDirectoryInformation
    case 3:  fileNameLengthOffset = 60; fileNameOffset = 94;  return true;  // FileBothDirectoryInformation
    case 12: fileNameLengthOffset = 8;  fileNameOffset = 12;  return true;  // FileNamesInformation
    case 37: fileNameLengthOffset = 60; fileNameOffset = 104; return true;  // FileIdBothDirectoryInformation
    case 38: fileNameLengthOffset = 60; fileNameOffset = 80;  return true;  // FileIdFullDirectoryInformation
    case 60: fileNameLengthOffset = 60; fileNameOffset = 88;  return true;  // FileIdExtdDirectoryInformation
    case 63: fileNameLengthOffset = 60; fileNameOffset = 114; return true;  // FileIdExtdBothDirectoryInformation
    default: return false;
    }
}

bool TryMapHandleDirInfoClass(
    FILE_INFO_BY_HANDLE_CLASS handleClass,
    uint32_t& ntInfoClass,
    FILE_INFO_BY_HANDLE_CLASS& continueClass) noexcept
{
    switch (static_cast<int>(handleClass))
    {
    case 10:  // FileIdBothDirectoryInfo
    case 11:  // FileIdBothDirectoryRestartInfo
        ntInfoClass = 37;
        continueClass = static_cast<FILE_INFO_BY_HANDLE_CLASS>(10);
        return true;
    case 14:  // FileFullDirectoryInfo
    case 15:  // FileFullDirectoryRestartInfo
        ntInfoClass = 2;
        continueClass = static_cast<FILE_INFO_BY_HANDLE_CLASS>(14);
        return true;
    case 19:  // FileIdExtdDirectoryInfo
    case 20:  // FileIdExtdDirectoryRestartInfo
        ntInfoClass = 60;
        continueClass = static_cast<FILE_INFO_BY_HANDLE_CLASS>(19);
        return true;
    default:
        return false;
    }
}

size_t CompactDirectoryRecords(
    void* buffer,
    uint32_t infoClass,
    uint32_t bufferLen,
    DirRecordVisibleFn isVisible,
    void* context,
    uint32_t* compactedBytesOut)
{
    if (compactedBytesOut != nullptr)
    {
        *compactedBytesOut = 0;
    }

    uint32_t nameLenOff = 0;
    uint32_t nameOff = 0;
    if (!TryGetDirInfoLayout(infoClass, nameLenOff, nameOff))
    {
        return SIZE_MAX;
    }

    if (buffer == nullptr || bufferLen == 0)
    {
        return 0;
    }

    uint32_t headerMin = static_cast<uint32_t>(sizeof(uint32_t));
    if (nameLenOff + static_cast<uint32_t>(sizeof(uint32_t)) > headerMin)
    {
        headerMin = nameLenOff + static_cast<uint32_t>(sizeof(uint32_t));
    }
    if (nameOff > headerMin)
    {
        headerMin = nameOff;
    }

    uint8_t* base = static_cast<uint8_t*>(buffer);
    uint32_t offset = 0;
    uint32_t writeOffset = 0;
    uint8_t* lastKept = nullptr;
    uint32_t lastKeptOffset = 0;
    size_t kept = 0;

    for (;;)
    {
        if (offset > bufferLen || bufferLen - offset < headerMin)
        {
            break;
        }

        uint8_t* rec = base + offset;
        uint32_t next = 0;
        uint32_t nameLen = 0;
        std::memcpy(&next, rec, sizeof(next));
        std::memcpy(&nameLen, rec + nameLenOff, sizeof(nameLen));
        const wchar_t* name = reinterpret_cast<const wchar_t*>(rec + nameOff);

        const uint32_t availNameBytes = bufferLen - offset - nameOff;
        if (nameLen > availNameBytes)
        {
            nameLen = availNameBytes;
        }
        const size_t nameChars = nameLen / sizeof(wchar_t);

        uint32_t rawRecBytes = nameOff + nameLen;
        if (next != 0 && next <= bufferLen - offset && next > rawRecBytes)
        {
            rawRecBytes = next;
        }

        const bool visible = (isVisible == nullptr) || isVisible(context, name, nameChars);
        if (visible)
        {
            uint32_t alignedWrite = AlignUp8(writeOffset);
            if (alignedWrite > offset)
            {
                alignedWrite = offset;
            }
            uint8_t* dst = base + alignedWrite;
            if (dst != rec)
            {
                std::memmove(dst, rec, rawRecBytes);
            }
            if (lastKept != nullptr)
            {
                const uint32_t delta = alignedWrite - lastKeptOffset;
                std::memcpy(lastKept, &delta, sizeof(delta));
            }
            lastKept = dst;
            lastKeptOffset = alignedWrite;
            writeOffset = alignedWrite + (nameOff + nameLen);
            kept++;
        }

        if (next == 0 || next < headerMin || next > bufferLen - offset)
        {
            break;
        }
        offset += next;
    }

    if (lastKept != nullptr)
    {
        const uint32_t zero = 0;
        std::memcpy(lastKept, &zero, sizeof(zero));
        if (compactedBytesOut != nullptr)
        {
            *compactedBytesOut = writeOffset;
        }
    }
    else
    {
        std::memset(base, 0, bufferLen < headerMin ? bufferLen : headerMin);
    }

    return kept;
}

int64_t SynthOverlayFileId(std::wstring_view path) noexcept
{
    uint64_t h = 1469598103934665603ULL;
    for (wchar_t c : path)
    {
        const wchar_t lc = (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
        h ^= static_cast<uint64_t>(static_cast<uint16_t>(lc));
        h *= 1099511628211ULL;
    }
    return static_cast<int64_t>(h & 0x7fffffffffffffffULL);
}

uint32_t EmitSyntheticDirectoryRecords(
    void* buffer,
    uint32_t bufferCapacity,
    uint32_t infoClass,
    bool singleEntry,
    const std::vector<std::wstring>& names,
    size_t& cursor,
    DirRecordFilterMatchFn matchesFilter,
    void* filterContext,
    DirRecordMetadataFn queryMetadata,
    void* metadataContext)
{
    uint32_t nameLenOff = 0;
    uint32_t nameOff = 0;
    if (buffer == nullptr || bufferCapacity == 0 ||
        !TryGetDirInfoLayout(infoClass, nameLenOff, nameOff))
    {
        return 0;
    }

    uint8_t* base = static_cast<uint8_t*>(buffer);
    uint8_t* prevRec = nullptr;
    uint32_t prevOff = 0;
    uint32_t writeOff = 0;
    uint32_t lastWrittenEnd = 0;

    while (cursor < names.size())
    {
        const std::wstring& nm = names[cursor];
        if (matchesFilter != nullptr && !matchesFilter(filterContext, nm))
        {
            cursor++;
            continue;
        }

        const uint32_t nameBytes = static_cast<uint32_t>(nm.size() * sizeof(wchar_t));
        const uint32_t recSize = nameOff + nameBytes;
        if (static_cast<size_t>(writeOff) + recSize > bufferCapacity)
        {
            break;
        }

        uint8_t* rec = base + writeOff;
        std::memset(rec, 0, nameOff);
        std::memcpy(rec + nameLenOff, &nameBytes, sizeof(nameBytes));
        if (nameBytes > 0)
        {
            std::memcpy(rec + nameOff, nm.data(), nameBytes);
        }

        // FileNamesInformation (class 12) has no attribute/timestamp/size/FileId fields;
        // skip the metadata callback so name-only enumeration avoids per-entry stat I/O.
        if (queryMetadata != nullptr && infoClass != 12)
        {
            SyntheticDirEntryMetadata meta{};
            queryMetadata(metadataContext, nm, meta);
            WriteSyntheticMetadataHeader(rec, infoClass, meta);
        }

        if (prevRec != nullptr)
        {
            const uint32_t delta = writeOff - prevOff;
            std::memcpy(prevRec, &delta, sizeof(delta));
        }

        prevRec = rec;
        prevOff = writeOff;
        lastWrittenEnd = writeOff + recSize;
        cursor++;

        writeOff = AlignUp8(writeOff + recSize);

        if (singleEntry)
        {
            break;
        }
    }

    return lastWrittenEnd;
}

}  // namespace bazelsandbox
