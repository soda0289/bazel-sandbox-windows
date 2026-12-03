// denial_summary.h - UTF-16LE sandbox denial log parser & temporary report setup.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <cstddef>
#include <cstdio>
#include <string>

namespace bazelsandbox {

using DenialByteReaderFn = bool (*)(void* context, void* dst, size_t maxBytes, size_t& bytesRead);

// Parses a stream of UTF-16LE report chunks (handling arbitrary odd-byte split
// boundaries), extracts `[pid=<digits>] DENY ...` records, deduplicates up to
// `maxUnique` entries in first-seen order, and returns the formatted summary block.
std::wstring FormatDenialSummaryFromReader(
    DenialByteReaderFn readBytes,
    void* readerContext,
    size_t maxUnique = 200);

// Appends the formatted denial summary for `reportPath` to `dbgFp` (-D debug log).
void AppendDenialSummary(FILE* dbgFp, const std::wstring& reportPath);

// Creates a temporary per-invocation denial report file outside `workingDir`
// (preferring the parent directory of `debugPath`, else %TMP%).
std::wstring CreateTempDenialReportFile(
    const std::wstring& debugPath,
    const std::wstring& workingDir);

}  // namespace bazelsandbox
