// denial_summary.cpp - UTF-16LE sandbox denial log parser & temporary report setup.
//
// Licensed under the MIT License (see LICENSE).

#include "denial_summary.h"

#include "launcher_paths.h"

#include <windows.h>

#include <string_view>
#include <unordered_map>
#include <vector>

namespace bazelsandbox {
namespace {

bool ReadHandleChunk(void* context, void* dst, size_t maxBytes, size_t& bytesRead) {
    HANDLE h = static_cast<HANDLE>(context);
    DWORD got = 0;
    if (!ReadFile(h, dst, static_cast<DWORD>(maxBytes), &got, nullptr)) {
        bytesRead = 0;
        return false;
    }
    bytesRead = static_cast<size_t>(got);
    return true;
}

}  // namespace

std::wstring FormatDenialSummaryFromReader(
    DenialByteReaderFn readBytes,
    void* readerContext,
    size_t maxUnique) {
    struct DenialEntry {
        std::wstring text;
        size_t count = 0;
    };
    std::vector<DenialEntry> entries;
    std::unordered_map<std::wstring, size_t> indexByText;
    size_t totalDenials = 0;
    size_t omittedUnique = 0;

    auto processLine = [&](std::wstring_view line) {
        if (!line.empty() && line.back() == L'\r') {
            line.remove_suffix(1);
        }
        // Must match `^[pid=<digits>] DENY ` immediately after the PID prefix
        // so an ALLOW/DBG record whose path contains `] DENY ` never matches.
        if (line.size() <= 13 || line.substr(0, 5) != L"[pid=") {
            return;
        }
        size_t p = 5;
        while (p < line.size() && line[p] >= L'0' && line[p] <= L'9') {
            ++p;
        }
        constexpr std::wstring_view kDenyTag = L"] DENY ";
        if (p == 5 || line.substr(p, kDenyTag.size()) != kDenyTag) {
            return;
        }

        std::wstring body(line.substr(p + 2));
        ++totalDenials;
        auto it = indexByText.find(body);
        if (it != indexByText.end()) {
            if (it->second != SIZE_MAX) {
                ++entries[it->second].count;
            }
        } else if (entries.size() < maxUnique) {
            indexByText.emplace(body, entries.size());
            entries.push_back(DenialEntry{std::move(body), 1});
        } else {
            indexByText.emplace(std::move(body), SIZE_MAX);
            ++omittedUnique;
        }
    };

    constexpr size_t kChunkWchars = 32768;
    std::vector<wchar_t> chunk(kChunkWchars);
    std::wstring carry;
    unsigned char oddByte = 0;
    bool hasOddByte = false;
    bool readFailed = false;

    for (;;) {
        char* dst = reinterpret_cast<char*>(chunk.data());
        size_t maxBytes = kChunkWchars * sizeof(wchar_t);
        if (hasOddByte) {
            dst[0] = static_cast<char>(oddByte);
            dst += 1;
            maxBytes -= 1;
        }
        size_t bytesRead = 0;
        if (!readBytes(readerContext, dst, maxBytes, bytesRead)) {
            readFailed = true;
            break;
        }
        const size_t totalBytes = bytesRead + (hasOddByte ? 1u : 0u);
        if (bytesRead == 0) {
            break;
        }
        hasOddByte = (totalBytes & 1u) != 0;
        if (hasOddByte) {
            oddByte = reinterpret_cast<const unsigned char*>(chunk.data())[totalBytes - 1];
        }
        const size_t cch = totalBytes / sizeof(wchar_t);
        size_t segStart = 0;
        for (size_t i = 0; i < cch; ++i) {
            if (chunk[i] != L'\n') continue;
            if (carry.empty()) {
                processLine(std::wstring_view(chunk.data() + segStart, i - segStart));
            } else {
                carry.append(chunk.data() + segStart, i - segStart);
                processLine(carry);
                carry.clear();
            }
            segStart = i + 1;
        }
        if (segStart < cch) {
            carry.append(chunk.data() + segStart, cch - segStart);
        }
    }

    if (!carry.empty()) {
        processLine(carry);
    }

    if (readFailed && totalDenials == 0) {
        return L"denied accesses: unavailable\n";
    }
    if (totalDenials == 0) {
        return L"denied accesses: none\n";
    }

    const size_t totalUnique = entries.size() + omittedUnique;
    std::wstring out = L"denied accesses (" + std::to_wstring(totalUnique) +
                       L" unique, " + std::to_wstring(totalDenials) + L" total):\n";
    for (const auto& e : entries) {
        out += L"  " + e.text;
        if (e.count > 1) {
            out += L" (x" + std::to_wstring(e.count) + L")";
        }
        out += L"\n";
    }
    if (omittedUnique > 0) {
        out += L"  ... (" + std::to_wstring(omittedUnique) +
               L" more unique denied accesses omitted; pass --trace <file> for full log)\n";
    }
    return out;
}

void AppendDenialSummary(FILE* dbgFp, const std::wstring& reportPath) {
    if (dbgFp == nullptr || reportPath.empty()) return;

    HANDLE h = CreateFileW(reportPath.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        fputws(L"denied accesses: unavailable\n", dbgFp);
        return;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(h, &fileSize)) {
        CloseHandle(h);
        fputws(L"denied accesses: unavailable\n", dbgFp);
        return;
    }
    if (fileSize.QuadPart == 0) {
        CloseHandle(h);
        fputws(L"denied accesses: none\n", dbgFp);
        return;
    }

    const std::wstring summary = FormatDenialSummaryFromReader(&ReadHandleChunk, h);
    CloseHandle(h);
    fputws(summary.c_str(), dbgFp);
}

std::wstring CreateTempDenialReportFile(
    const std::wstring& debugPath,
    const std::wstring& workingDir) {
    std::wstring base;
    if (!debugPath.empty()) {
        const std::wstring dbgDir = ParentDir(debugPath);
        if (!dbgDir.empty() && !IsSameOrUnder(dbgDir, workingDir) &&
            GetFileAttributesW(dbgDir.c_str()) != INVALID_FILE_ATTRIBUTES) {
            base = dbgDir;
        }
    }
    if (base.empty()) {
        const DWORD needed = GetTempPathW(0, nullptr);
        if (needed > 0) {
            std::vector<wchar_t> tmp(needed + 1);
            const DWORD n = GetTempPathW(static_cast<DWORD>(tmp.size()), tmp.data());
            if (n > 0 && n < tmp.size()) {
                TryToAbsolute(std::wstring(tmp.data(), n), base);
            }
        }
    }
    if (base.empty()) return std::wstring();
    if (base.back() != L'\\') base.push_back(L'\\');

    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    for (uint32_t attempt = 0; attempt < 256; ++attempt) {
        std::wstring candidate = base + L"bzlsbx-denials-" + std::to_wstring(pid) +
                                 L"-" + std::to_wstring(tick);
        if (attempt > 0) candidate += L"-" + std::to_wstring(attempt);
        candidate += L".tmp";
        HANDLE h = CreateFileW(candidate.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                               nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            return candidate;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            break;
        }
    }
    return std::wstring();
}

}  // namespace bazelsandbox
