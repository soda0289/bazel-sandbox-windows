// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "stdafx.h"

#include <memory>
#include <string>

#include "DataTypes.h"
#include "DebuggingHelpers.h"
#include "DetouredScope.h"
#include "DetoursHelpers.h"
#include "FileAccessHelpers.h"
#include "SendReport.h"
#include "PolicyResult.h"
#include "buildXL_mem.h"
#include "globals.h"

namespace {

void WriteReportLine(_In_z_ const wchar_t* line, size_t cch)
{
    if (g_reportFileHandle == NULL || g_reportFileHandle == INVALID_HANDLE_VALUE || cch == 0) {
        return;
    }

    OVERLAPPED overlapped{};
    overlapped.Offset = 0xFFFFFFFF;
    overlapped.OffsetHigh = 0xFFFFFFFF;

    DWORD bytesWritten = 0;
    const DWORD lastError = GetLastError();
    if (!WriteFile(g_reportFileHandle, line, static_cast<DWORD>(cch * sizeof(wchar_t)),
                   &bytesWritten, &overlapped))
    {
        const DWORD error = GetLastError();
        std::wstring errorMsg = DebugStringFormat(
            L"WriteReportLine: Failed to write report line (error code: 0x%08X)",
            static_cast<int>(error));
        HandleDetoursInjectionAndCommunicationErrors(
            DETOURS_PIPE_WRITE_ERROR_4, errorMsg.c_str(), DETOURS_WINDOWS_LOG_MESSAGE_4);
    }
    SetLastError(lastError);
}

void AppendEscapedSingleLine(const wchar_t* text, std::wstring& out)
{
    if (text == nullptr) {
        return;
    }
    for (const wchar_t* p = text; *p != L'\0'; ++p) {
        if (*p == L'\r') {
            out.append(L"\\r");
        } else if (*p == L'\n') {
            out.append(L"\\n");
        } else {
            out.push_back(*p);
        }
    }
}

const wchar_t* DescribeRequestedAccess(RequestedAccess access) noexcept
{
    if ((access & RequestedAccess::Write) != RequestedAccess::None) {
        return L"WRITE";
    }
    if ((access & RequestedAccess::Read) != RequestedAccess::None) {
        return L"READ";
    }
    if ((access & RequestedAccess::Enumerate) != RequestedAccess::None) {
        return L"ENUM";
    }
    if ((access & (RequestedAccess::Probe | RequestedAccess::EnumerationProbe |
                   RequestedAccess::Lookup)) != RequestedAccess::None) {
        return L"PROBE";
    }
    return L"ACCESS";
}

// True if `path` (normalized without `\??\` / `\\?\` prefix) is confirmed absent
// on the real filesystem (so a denied read/probe in `-D` denial-only mode is just
// an ordinary search-path miss rather than a hidden undeclared workspace file).
// Any attribute result or permission/sharing error counts as existent so real
// undeclared files are always surfaced.
bool IsAbsentOnRealDisk(const wchar_t* path) noexcept
{
    if (path == nullptr || path[0] == L'\0') {
        return false;
    }
    std::wstring extPath;
    if (wcsncmp(path, L"\\\\?\\", 4) == 0 || wcsncmp(path, L"\\\\.\\", 4) == 0) {
        extPath.assign(path);
    } else if (wcsncmp(path, L"\\??\\", 4) == 0) {
        extPath = L"\\\\?\\" + std::wstring(path + 4);
    } else if (_wcsnicmp(path, L"UNC\\", 4) == 0) {
        extPath = L"\\\\?\\" + std::wstring(path);
    } else if (wcsncmp(path, L"\\\\", 2) == 0) {
        extPath = L"\\\\?\\UNC\\" + std::wstring(path + 2);
    } else if (((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
               path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        extPath = L"\\\\?\\" + std::wstring(path);
    } else {
        // Non-canonical / relative syntax: treat as unknown (never suppress).
        return false;
    }

    DetouredScope scope;
    const DWORD savedErr = GetLastError();
    const DWORD attrs = (Real_GetFileAttributesW != nullptr)
                            ? Real_GetFileAttributesW(extPath.c_str())
                            : GetFileAttributesW(extPath.c_str());
    const DWORD attrErr = GetLastError();
    SetLastError(savedErr);
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    return attrErr == ERROR_FILE_NOT_FOUND ||
           attrErr == ERROR_PATH_NOT_FOUND ||
           attrErr == ERROR_DIRECTORY;
}

} // namespace

void ReportFileAccess(
    FileOperationContext const& fileOperationContext,
    FileAccessStatus status,
    PolicyResult const& policyResult,
    AccessCheckResult const& accessCheckResult,
    DWORD error,
    wchar_t const* filter)
{
    ReportFileAccess(fileOperationContext, status, policyResult, accessCheckResult, error, kUnknownRawError, filter);
}

void ReportFileAccess(
    FileOperationContext const& fileOperationContext,
    FileAccessStatus status,
    PolicyResult const& policyResult,
    AccessCheckResult const& accessCheckResult,
    DWORD error,
    DWORD rawError,
    wchar_t const* filter)
{
    if (g_reportFileHandle == NULL || g_reportFileHandle == INVALID_HANDLE_VALUE) {
        return;
    }

    const wchar_t* fileName = policyResult.IsIndeterminate()
                                  ? fileOperationContext.NoncanonicalPath
                                  : policyResult.GetTranslatedPathWithoutTypePrefix();
    if (fileName == nullptr) {
        fileName = L"";
    }
    std::wstring uncDisplay;
    if (_wcsnicmp(fileName, L"UNC\\", 4) == 0) {
        uncDisplay = L"\\\\" + std::wstring(fileName + 4);
        fileName = uncDisplay.c_str();
    }

    const bool isDenied = (status != FileAccessStatus::FileAccessStatus_Allowed);
    // In `-D` denial-only mode (`Flag_ReportUnexpectedFileAccesses` set without
    // `Flag_ReportFileAccesses`), tools routinely probe dozens of non-existent
    // search-path candidates inside `-W`. Suppress read/probe denials for paths
    // confirmed absent on disk unless explicitly blocked via `-b`, while always
    // surfacing policy-indeterminate failures, `-b` blocks, and real undeclared
    // existing files.
    if (isDenied &&
        status != FileAccessStatus::FileAccessStatus_CannotDeterminePolicy &&
        accessCheckResult.Access != RequestedAccess::None &&
        !CheckReportAllFileAccesses(g_fileAccessManifestFlags) &&
        accessCheckResult.IsReadOnlyAccess() &&
        !policyResult.IsExplicitlyBlocked())
    {
        bool absent = false;
        if (rawError == ERROR_SUCCESS) {
            absent = false;
        } else if (rawError == ERROR_FILE_NOT_FOUND || rawError == ERROR_PATH_NOT_FOUND) {
            absent = true;
        } else {
            absent = IsAbsentOnRealDisk(fileName);
        }
        if (absent) {
            return;
        }
    }

    const wchar_t* verdict = isDenied ? L"DENY" : L"ALLOW";
    const wchar_t* kind = DescribeRequestedAccess(accessCheckResult.Access);
    const wchar_t* op = (fileOperationContext.Operation != nullptr &&
                         fileOperationContext.Operation[0] != L'\0')
                            ? fileOperationContext.Operation
                            : L"FileOp";

    wchar_t header[128];
    const int headerLen = swprintf_s(header, L"[pid=%lu] %s %s %s ",
                                     static_cast<unsigned long>(g_currentProcessId),
                                     verdict, kind, op);
    if (headerLen <= 0) {
        return;
    }

    std::wstring line;
    line.reserve(static_cast<size_t>(headerLen) + wcslen(fileName) + 32);
    line.append(header, static_cast<size_t>(headerLen));
    AppendEscapedSingleLine(fileName, line);

    if (filter != nullptr && filter[0] != L'\0' &&
        accessCheckResult.Access == RequestedAccess::Enumerate)
    {
        line.append(L" (filter=");
        AppendEscapedSingleLine(filter, line);
        line.push_back(L')');
    }

    if (isDenied) {
        wchar_t errSuffix[32];
        const int errLen = swprintf_s(errSuffix, L" (err=%lu)", static_cast<unsigned long>(error));
        if (errLen > 0) {
            line.append(errSuffix, static_cast<size_t>(errLen));
        }
    }

    line.append(L"\r\n");
    WriteReportLine(line.c_str(), line.size());
}

void ReportNetworkDenial(
    const wchar_t* operation,
    const wchar_t* target,
    unsigned long error)
{
    if (g_reportFileHandle == NULL || g_reportFileHandle == INVALID_HANDLE_VALUE) {
        return;
    }
    if (!CheckReportAllFileUnexpectedAccesses(g_fileAccessManifestFlags)) {
        return;
    }

    const wchar_t* op = (operation != nullptr && operation[0] != L'\0') ? operation : L"socket";
    const wchar_t* tgt = (target != nullptr && target[0] != L'\0') ? target : L"<unspecified>";

    wchar_t header[128];
    const int headerLen = swprintf_s(header, L"[pid=%lu] DENY NET %s ",
                                     static_cast<unsigned long>(g_currentProcessId), op);
    if (headerLen <= 0) {
        return;
    }

    std::wstring line;
    line.reserve(static_cast<size_t>(headerLen) + wcslen(tgt) + 32);
    line.append(header, static_cast<size_t>(headerLen));
    AppendEscapedSingleLine(tgt, line);

    wchar_t errSuffix[32];
    const int errLen = swprintf_s(errSuffix, L" (err=%lu)\r\n", error);
    if (errLen > 0) {
        line.append(errSuffix, static_cast<size_t>(errLen));
    } else {
        line.append(L"\r\n");
    }

    WriteReportLine(line.c_str(), line.size());
}
