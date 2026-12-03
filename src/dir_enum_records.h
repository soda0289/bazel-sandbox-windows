// dir_enum_records.h - Pure NT directory-information buffer compaction & synthesis.
//
// Operates directly on packed FILE_*_INFORMATION byte buffers across all eight
// supported NtQueryDirectoryFile information classes (1, 2, 3, 12, 37, 38, 60, 63),
// with zero dependency on Detours, PolicyResult, or OS handles so buffer edge cases
// can be tested directly in-process (and under AddressSanitizer).
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>

namespace bazelsandbox {

// Returns the byte offsets of `FileNameLength` and `FileName` within a packed
// FILE_*_INFORMATION record for `infoClass` (natural x64 layout).
// Supported classes:
//   1  = FileDirectoryInformation
//   2  = FileFullDirectoryInformation
//   3  = FileBothDirectoryInformation
//   12 = FileNamesInformation
//   37 = FileIdBothDirectoryInformation
//   38 = FileIdFullDirectoryInformation
//   60 = FileIdExtdDirectoryInformation
//   63 = FileIdExtdBothDirectoryInformation
// Returns false for unsupported classes.
bool TryGetDirInfoLayout(
    uint32_t infoClass,
    uint32_t& fileNameLengthOffset,
    uint32_t& fileNameOffset) noexcept;

// Maps a Win32 GetFileInformationByHandleEx directory info class to its matching
// NtQueryDirectoryFile info class and non-restarting continuation class.
bool TryMapHandleDirInfoClass(
    FILE_INFO_BY_HANDLE_CLASS handleClass,
    uint32_t& ntInfoClass,
    FILE_INFO_BY_HANDLE_CLASS& continueClass) noexcept;

// Predicate deciding whether an entry name (UTF-16, not null-terminated) should
// remain visible in a directory enumeration buffer.
using DirRecordVisibleFn = bool (*)(void* context, const wchar_t* name, size_t nameChars);

// Compacts a packed chain of FILE_*_INFORMATION records in-place, removing entries
// rejected by `isVisible`, moving surviving records forward starting at offset 0
// (8-byte aligned), relinking `NextEntryOffset`, and zeroing the leading header if
// every record was hidden.
// Returns SIZE_MAX when `infoClass` is unsupported; otherwise returns the number of
// surviving records and (if non-null) writes the compacted byte span to
// `*compactedBytesOut`.
size_t CompactDirectoryRecords(
    void* buffer,
    uint32_t infoClass,
    uint32_t bufferLen,
    DirRecordVisibleFn isVisible,
    void* context,
    uint32_t* compactedBytesOut = nullptr);

// Deterministic positive 64-bit FileId synthesized from a path (case-insensitive
// FNV-1a over UTF-16 code units with top bit cleared).
int64_t SynthOverlayFileId(std::wstring_view path) noexcept;

// Metadata written into the fixed header of a synthesized FILE_*_INFORMATION record.
struct SyntheticDirEntryMetadata {
    bool hasAttributes = false;
    FILETIME creationTime{};
    FILETIME lastAccessTime{};
    FILETIME lastWriteTime{};
    uint64_t fileSize = 0;
    uint32_t fileAttributes = 0;
    int64_t fileId = 0;
};

using DirRecordFilterMatchFn = bool (*)(void* context, const std::wstring& name);
using DirRecordMetadataFn = void (*)(
    void* context,
    const std::wstring& name,
    SyntheticDirEntryMetadata& outMeta);

// Writes synthesized FILE_*_INFORMATION records from `names[cursor..]` into `buffer`
// (capacity `bufferCapacity` bytes), advancing `cursor` past non-matching and emitted
// entries while leaving `cursor` pointing at the first matching entry that did not
// fit in `bufferCapacity`.
// Returns the number of valid bytes written to `buffer` (0 if no record was emitted
// or `infoClass` is unsupported).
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
    void* metadataContext);

}  // namespace bazelsandbox
