// overlay_enumeration.cpp - Directory-enumeration input filtering + write-overlay splice.
//
// Project-owned runtime adapters connecting Detours directory-enumeration hooks to
// PolicyResult, HandleOverlay, and the pure record-buffer engine in dir_enum_records.h.
//
// Licensed under the MIT License (see LICENSE).

#include "stdafx.h"

#include "overlay_enumeration.h"

#include "dir_enum_records.h"
#include "overlay_engine.h"
#include "overlay_paths.h"

#include "DetouredScope.h"
#include "DetoursHelpers.h"
#include "FileAccessHelpers.h"
#include "HandleOverlay.h"
#include "PolicyResult.h"
#include "globals.h"

#include <algorithm>
#include <cstring>

#ifndef SL_RESTART_SCAN
#define SL_RESTART_SCAN 0x00000001
#endif
#ifndef SL_RETURN_SINGLE_ENTRY
#define SL_RETURN_SINGLE_ENTRY 0x00000002
#endif

// ---------------------------------------------------------------------------
// Bazel directory-enumeration input filtering (see docs/architecture.md §5.3).
// ---------------------------------------------------------------------------

bool IsEnumChildVisible(const PolicyResult& directoryPolicyResult, const wchar_t* name, size_t nameChars)
{
    if ((nameChars == 1 && name[0] == L'.') ||
        (nameChars == 2 && name[0] == L'.' && name[1] == L'.'))
    {
        return true;
    }

    std::wstring childName(name, nameChars);
    if (IsMappedBazelOutRoot(directoryPolicyResult))
    {
        for (const std::wstring& cfg : *g_bazelMappedConfigs)
        {
            if (CompareStringOrdinal(childName.c_str(), -1, cfg.c_str(), -1, TRUE) == CSTR_EQUAL)
            {
                return false;
            }
        }
        if (!ShouldFilterDirectoryEnumeration())
        {
            return true;
        }
    }

    PolicyResult childPolicy = directoryPolicyResult.GetPolicyForSubpath(childName.c_str());

    if (childPolicy.IsIndeterminate())
    {
        return true;
    }

    return childPolicy.AllowRead()
        || childPolicy.HasManifestChildNodes()
        || (childPolicy.OverrideAllowWriteForExistingFiles() && childPolicy.HasOverlayBackingShadow());
}

bool IsEnumChildVisible(const PolicyResult& directoryPolicyResult, const wchar_t* name)
{
    return IsEnumChildVisible(directoryPolicyResult, name, wcslen(name));
}

bool TryMapHandleDirInfoClass(
    FILE_INFO_BY_HANDLE_CLASS handleClass,
    ULONG& ntInfoClass,
    FILE_INFO_BY_HANDLE_CLASS& continueClass)
{
    uint32_t ntClass = 0;
    if (!bazelsandbox::TryMapHandleDirInfoClass(handleClass, ntClass, continueClass))
    {
        return false;
    }
    ntInfoClass = static_cast<ULONG>(ntClass);
    return true;
}

namespace {

bool IsEnumChildVisibleCallback(void* context, const wchar_t* name, size_t nameChars)
{
    const PolicyResult* dirPolicy = static_cast<const PolicyResult*>(context);
    return IsEnumChildVisible(*dirPolicy, name, nameChars);
}

size_t FilterDirectoryInformationImpl(
    PVOID buffer,
    ULONG infoClass,
    ULONG bufferLen,
    const PolicyResult& directoryPolicyResult,
    ULONG* compactedBytesOut)
{
    uint32_t compacted = 0;
    const size_t kept = bazelsandbox::CompactDirectoryRecords(
        buffer,
        static_cast<uint32_t>(infoClass),
        static_cast<uint32_t>(bufferLen),
        &IsEnumChildVisibleCallback,
        const_cast<PolicyResult*>(&directoryPolicyResult),
        &compacted);
    if (compactedBytesOut != nullptr)
    {
        *compactedBytesOut = static_cast<ULONG>(compacted);
    }
    return kept;
}

// Supplemental TEST-ONLY source of names to inject into every enumerated directory.
// Parsed once from BAZEL_SANDBOX_OVERLAY_TEST_NAMES (empty by default => contributes
// nothing). Used by enforce_overlay_cc to exercise synthetic record construction,
// chain relinking, and emit-once cursor semantics directly.
const std::vector<std::wstring>& GetOverlayTestSyntheticNames()
{
    static const std::vector<std::wstring> names = []() {
        std::vector<std::wstring> v;
        wchar_t buf[2048];
        DWORD n = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_TEST_NAMES", buf, ARRAYSIZE(buf));
        if (n > 0 && n < ARRAYSIZE(buf))
        {
            std::wstring s(buf, n);
            size_t start = 0;
            while (start <= s.size())
            {
                size_t sep = s.find(L';', start);
                size_t len = (sep == std::wstring::npos) ? std::wstring::npos : sep - start;
                std::wstring tok = s.substr(start, len);
                if (!tok.empty()) v.push_back(tok);
                if (sep == std::wstring::npos) break;
                start = sep + 1;
            }
        }
        return v;
    }();
    return names;
}

typedef BOOLEAN(NTAPI* RtlIsNameInExpression_t)(PUNICODE_STRING, PUNICODE_STRING, BOOLEAN, PWCH);
typedef WCHAR(NTAPI* RtlUpcaseUnicodeChar_t)(WCHAR);

bool OverlayNameMatchesFilter(const std::wstring& name, const std::wstring& expr)
{
    if (expr.empty() || expr == L"*" || expr == L"*.*")
    {
        return true;
    }

    static RtlIsNameInExpression_t s_pRtlIsNameInExpression = []() -> RtlIsNameInExpression_t {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<RtlIsNameInExpression_t>(
                           GetProcAddress(ntdll, "RtlIsNameInExpression"))
                     : nullptr;
    }();
    static RtlUpcaseUnicodeChar_t s_pRtlUpcaseUnicodeChar = []() -> RtlUpcaseUnicodeChar_t {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<RtlUpcaseUnicodeChar_t>(
                           GetProcAddress(ntdll, "RtlUpcaseUnicodeChar"))
                     : nullptr;
    }();

    if (s_pRtlIsNameInExpression == nullptr)
    {
        return true;
    }

    std::wstring up = expr;
    for (wchar_t& c : up)
    {
        if (s_pRtlUpcaseUnicodeChar != nullptr)
        {
            c = s_pRtlUpcaseUnicodeChar(c);
        }
        else if (c >= L'a' && c <= L'z')
        {
            c = static_cast<wchar_t>(c - 32);
        }
    }

    UNICODE_STRING uExpr;
    uExpr.Buffer = const_cast<wchar_t*>(up.c_str());
    uExpr.Length = static_cast<USHORT>(up.size() * sizeof(wchar_t));
    uExpr.MaximumLength = static_cast<USHORT>((up.size() + 1) * sizeof(wchar_t));

    UNICODE_STRING uName;
    uName.Buffer = const_cast<wchar_t*>(name.c_str());
    uName.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    uName.MaximumLength = static_cast<USHORT>((name.size() + 1) * sizeof(wchar_t));

    return s_pRtlIsNameInExpression(&uExpr, &uName, TRUE, nullptr) != FALSE;
}

bool OverlayFilterCallback(void* context, const std::wstring& name)
{
    const std::wstring* expr = static_cast<const std::wstring*>(context);
    return OverlayNameMatchesFilter(name, *expr);
}

void QueryBackingEntryMetadataCallback(
    void* context,
    const std::wstring& name,
    bazelsandbox::SyntheticDirEntryMetadata& outMeta)
{
    const std::wstring* enumDir = static_cast<const std::wstring*>(context);
    const std::wstring backingFullPath = ResolveOverlayEnumEntryPath(*enumDir, name);
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(backingFullPath.c_str(), GetFileExInfoStandard, &fad))
    {
        outMeta.hasAttributes = false;
        return;
    }
    outMeta.hasAttributes = true;
    outMeta.creationTime = fad.ftCreationTime;
    outMeta.lastAccessTime = fad.ftLastAccessTime;
    outMeta.lastWriteTime = fad.ftLastWriteTime;
    ULARGE_INTEGER sz;
    sz.LowPart = fad.nFileSizeLow;
    sz.HighPart = fad.nFileSizeHigh;
    outMeta.fileSize = sz.QuadPart;
    outMeta.fileAttributes = fad.dwFileAttributes;
    outMeta.fileId = bazelsandbox::SynthOverlayFileId(backingFullPath);
}

}  // namespace

size_t FilterDirectoryInformation(
    PVOID buffer,
    ULONG infoClass,
    ULONG bufferLen,
    const PolicyResult& directoryPolicyResult)
{
    return FilterDirectoryInformationImpl(buffer, infoClass, bufferLen, directoryPolicyResult, nullptr);
}

void ApplyEnumerationFilterNt(
    QueryDirectoryFileFn realFn,
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName,
    PVOID buffer, ULONG bufferSize,
    const PolicyResult& directoryPolicyResult,
    NTSTATUS& result, DWORD& reportedError, DWORD& lastError)
{
    const NTSTATUS kStatusPending = static_cast<NTSTATUS>(0x00000103L);
    for (;;)
    {
        if (!NT_SUCCESS(result) || result == kStatusPending)
        {
            break;
        }

        ULONG validLen = Length;
        if (IoStatusBlock != nullptr && IoStatusBlock->Information > 0 && IoStatusBlock->Information < Length)
        {
            validLen = static_cast<ULONG>(IoStatusBlock->Information);
        }
        ULONG compactedBytes = 0;
        size_t kept = FilterDirectoryInformationImpl(
            FileInformation, static_cast<ULONG>(FileInformationClass), validLen, directoryPolicyResult, &compactedBytes);
        if (kept == SIZE_MAX)
        {
            break;
        }
        if (kept > 0)
        {
            if (IoStatusBlock != nullptr)
            {
                IoStatusBlock->Information = compactedBytes;
            }
            break;
        }

        result = realFn(
            FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
            buffer, bufferSize, FileInformationClass, ReturnSingleEntry, FileName,
            FALSE /* RestartScan: continue from where we left off */);
        reportedError = RtlNtStatusToDosError(result);
        lastError = GetLastError();

        if (buffer != FileInformation && NT_SUCCESS(result) && result != kStatusPending)
        {
            memcpy_s(FileInformation, Length, buffer, Length);
        }
    }
}

void ApplyEnumerationFilterNtEx(
    QueryDirectoryFileExFn realFn,
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags,
    PUNICODE_STRING FileName,
    PVOID buffer, ULONG bufferSize,
    const PolicyResult& directoryPolicyResult,
    NTSTATUS& result, DWORD& reportedError, DWORD& lastError)
{
    const NTSTATUS kStatusPending = static_cast<NTSTATUS>(0x00000103L);
    for (;;)
    {
        if (!NT_SUCCESS(result) || result == kStatusPending)
        {
            break;
        }

        ULONG validLen = Length;
        if (IoStatusBlock != nullptr && IoStatusBlock->Information > 0 && IoStatusBlock->Information < Length)
        {
            validLen = static_cast<ULONG>(IoStatusBlock->Information);
        }
        ULONG compactedBytes = 0;
        size_t kept = FilterDirectoryInformationImpl(
            FileInformation, static_cast<ULONG>(FileInformationClass), validLen, directoryPolicyResult, &compactedBytes);
        if (kept == SIZE_MAX)
        {
            break;
        }
        if (kept > 0)
        {
            if (IoStatusBlock != nullptr)
            {
                IoStatusBlock->Information = compactedBytes;
            }
            break;
        }

        ULONG continueFlags = QueryFlags & ~static_cast<ULONG>(SL_RESTART_SCAN);
        result = realFn(
            FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
            buffer, bufferSize, FileInformationClass, continueFlags, FileName);
        reportedError = RtlNtStatusToDosError(result);
        lastError = GetLastError();

        if (buffer != FileInformation && NT_SUCCESS(result) && result != kStatusPending)
        {
            memcpy_s(FileInformation, Length, buffer, Length);
        }
    }
}

std::wstring JoinDirAndName(const std::wstring& dir, const std::wstring& name)
{
    return bazelsandbox::JoinDirectoryAndName(dir, name);
}

static std::wstring NormalizeVirtualEnumDir(const std::wstring& enumDir)
{
    if (enumDir.empty())
    {
        return enumDir;
    }
    std::wstring virt;
    if (ReverseOverlayFinalPath(enumDir, virt))
    {
        if (virt.compare(0, 4, L"\\\\?\\") == 0 || virt.compare(0, 4, L"\\??\\") == 0)
        {
            virt.erase(0, 4);
        }
        return virt;
    }
    return enumDir;
}

void EnsureOverlayEnumSnapshot(const std::wstring& rawEnumDir, HandleOverlayRef& overlay)
{
    if (overlay->OverlayEnumStarted)
    {
        return;
    }
    const std::wstring enumDir = NormalizeVirtualEnumDir(rawEnumDir);
    std::vector<std::wstring>& names = overlay->OverlayEnumSnapshot;
    names.clear();

    const bool isCfgVirtualDir = !enumDir.empty() && IsBazelCfgVirtualPath(enumDir);
    if (!enumDir.empty() && !isCfgVirtualDir && !OverlayIsDirectory(L"\\\\?\\" + enumDir))
    {
        overlay->OverlayEnumStarted = true;
        return;
    }
    if (!enumDir.empty())
    {
        if (isCfgVirtualDir)
        {
            if (overlay->OpenedFromOverlayBacking)
            {
                // The open OS handle is enumerating the Layer 0 backing directory, so
                // splice in visible lower <C_i> entries not already shadowed in Layer 0.
                ListLowerMappedChildren(enumDir, names);
            }
            else
            {
                // The open OS handle was redirected directly to a lower <C_k> directory
                // (e.g. a reparse-point directory), so the OS already emits the lower
                // entries; only splice any Layer 0 overlay entries.
                ListBackingChildren(enumDir, names);
            }
        }
        else
        {
            ListBackingChildren(enumDir, names);
        }
    }
    const std::wstring cfgBackingDir = isCfgVirtualDir ? OverlayBackingPath(enumDir) : std::wstring();
    for (const std::wstring& e : GetOverlayTestSyntheticNames())
    {
        bool dup = false;
        for (const std::wstring& n : names)
        {
            if (_wcsicmp(n.c_str(), e.c_str()) == 0)
            {
                dup = true;
                break;
            }
        }
        if (!dup && isCfgVirtualDir && !cfgBackingDir.empty() &&
            OverlayPathExists(JoinDirAndName(cfgBackingDir, e)))
        {
            dup = true;
        }
        if (!dup)
        {
            names.push_back(e);
        }
    }
    if (!enumDir.empty() && !isCfgVirtualDir)
    {
        std::wstring base = enumDir;
        while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) base.pop_back();
        std::vector<std::wstring> kept;
        kept.reserve(names.size());
        for (std::wstring& nm : names)
        {
            std::wstring full = base + L"\\" + nm;
            if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES)
            {
                kept.push_back(std::move(nm));
            }
        }
        names.swap(kept);
    }
    std::sort(names.begin(), names.end(),
        [](const std::wstring& a, const std::wstring& b) { return _wcsicmp(a.c_str(), b.c_str()) < 0; });
    overlay->OverlayEnumStarted = true;
}

bool NextOverlayFindDataW(const std::wstring& rawEnumDir, HandleOverlayRef& overlay, LPWIN32_FIND_DATAW data)
{
    const std::wstring enumDir = NormalizeVirtualEnumDir(rawEnumDir);
    EnsureOverlayEnumSnapshot(enumDir, overlay);
    const std::vector<std::wstring>& names = overlay->OverlayEnumSnapshot;

    while (overlay->OverlayEnumCursor < names.size() &&
           !OverlayNameMatchesFilter(names[overlay->OverlayEnumCursor], overlay->OverlayEnumFilter))
    {
        overlay->OverlayEnumCursor++;
    }
    if (overlay->OverlayEnumCursor >= names.size())
    {
        return false;
    }
    const std::wstring& nm = names[overlay->OverlayEnumCursor];
    const std::wstring backing = ResolveOverlayEnumEntryPath(enumDir, nm);

    memset(data, 0, sizeof(*data));
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(backing.c_str(), GetFileExInfoStandard, &fad))
    {
        data->dwFileAttributes = fad.dwFileAttributes;
        data->ftCreationTime = fad.ftCreationTime;
        data->ftLastAccessTime = fad.ftLastAccessTime;
        data->ftLastWriteTime = fad.ftLastWriteTime;
        data->nFileSizeHigh = fad.nFileSizeHigh;
        data->nFileSizeLow = fad.nFileSizeLow;
    }
    else
    {
        data->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
    }
    size_t n = nm.size();
    if (n > MAX_PATH - 1)
    {
        n = MAX_PATH - 1;
    }
    memcpy(data->cFileName, nm.c_str(), n * sizeof(wchar_t));
    data->cFileName[n] = L'\0';
    data->cAlternateFileName[0] = L'\0';
    overlay->OverlayEnumCursor++;
    return true;
}

void CaptureOverlayEnumFilter(HandleOverlayRef& overlay, PUNICODE_STRING FileName, bool restartScan)
{
    if (overlay == nullptr)
    {
        return;
    }
    if (restartScan)
    {
        overlay->OverlayEnumFilterSet = false;
        overlay->OverlayEnumFilter.clear();
    }
    if (!overlay->OverlayEnumFilterSet && FileName != nullptr && FileName->Length > 0)
    {
        overlay->OverlayEnumFilter.assign(FileName->Buffer, FileName->Length / sizeof(wchar_t));
        overlay->OverlayEnumFilterSet = true;
    }
}

void InsertOverlayEntries(
    PVOID FileInformation,
    ULONG Length,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG infoClass,
    BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan,
    const std::wstring& enumDir,
    HandleOverlayRef& overlay,
    NTSTATUS& result)
{
    if (overlay == nullptr)
    {
        return;
    }

    uint32_t nameLenOff = 0;
    uint32_t nameOff = 0;
    if (!bazelsandbox::TryGetDirInfoLayout(static_cast<uint32_t>(infoClass), nameLenOff, nameOff))
    {
        return;
    }

    const std::wstring effectiveEnumDir = NormalizeVirtualEnumDir(enumDir);
    if (!effectiveEnumDir.empty())
    {
        const std::wstring realWideDir = L"\\\\?\\" + effectiveEnumDir;
        if (!OverlayIsDirectory(realWideDir) && !IsBazelCfgVirtualPath(effectiveEnumDir))
        {
            return;
        }
    }

    if (RestartScan)
    {
        overlay->OverlayEnumStarted = false;
        overlay->OverlayEnumCursor = 0;
        overlay->OverlayEnumSnapshot.clear();
    }

    EnsureOverlayEnumSnapshot(effectiveEnumDir, overlay);

    const std::vector<std::wstring>& names = overlay->OverlayEnumSnapshot;
    if (names.empty() || overlay->OverlayEnumCursor >= names.size())
    {
        return;
    }

    const NTSTATUS kStatusSuccess = static_cast<NTSTATUS>(0x00000000);
    const NTSTATUS kStatusNoMoreFiles = static_cast<NTSTATUS>(0x80000006);
    const NTSTATUS kStatusNoSuchFile = static_cast<NTSTATUS>(0xC000000F);

    if (NT_SUCCESS(result))
    {
        return;  // Real records still flowing: defer synthetics until exhaustion.
    }
    if (result != kStatusNoMoreFiles && result != kStatusNoSuchFile)
    {
        return;  // Genuine error: leave untouched.
    }

    const uint32_t writtenBytes = bazelsandbox::EmitSyntheticDirectoryRecords(
        FileInformation,
        static_cast<uint32_t>(Length),
        static_cast<uint32_t>(infoClass),
        ReturnSingleEntry != FALSE,
        names,
        overlay->OverlayEnumCursor,
        &OverlayFilterCallback,
        &overlay->OverlayEnumFilter,
        &QueryBackingEntryMetadataCallback,
        const_cast<std::wstring*>(&effectiveEnumDir));

    if (writtenBytes > 0)
    {
        result = kStatusSuccess;
        if (IoStatusBlock != nullptr)
        {
            IoStatusBlock->Status = kStatusSuccess;
            IoStatusBlock->Information = writtenBytes;
        }
    }
}

HANDLE TrySynthesizeOverlayFindFirstW(
    const std::wstring& dirPath,
    const std::wstring& filterExpr,
    AccessCheckResult const& dirAccessCheck,
    PolicyResult const& dirPolicy,
    LPWIN32_FIND_DATAW lpFindFileData,
    FINDEX_INFO_LEVELS fInfoLevelId,
    FINDEX_SEARCH_OPS fSearchOp,
    DWORD dwAdditionalFlags)
{
    std::wstring base = dirPath;
    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) base.pop_back();
    if (base.empty())
    {
        return INVALID_HANDLE_VALUE;
    }

    const bool isCfgVirtualDir = IsBazelCfgVirtualPath(base);
    std::wstring handleOpenDir = base;
    bool openedFromBacking = false;
    if (isCfgVirtualDir)
    {
        if (!ResolveOverlayFindDirectory(base, handleOpenDir, &openedFromBacking))
        {
            return INVALID_HANDLE_VALUE;
        }
    }

    std::vector<std::wstring> children;
    if (isCfgVirtualDir && openedFromBacking)
    {
        ListLowerMappedChildren(base, children);
    }
    else
    {
        ListBackingChildren(base, children);
    }
    bool anyMatch = false;
    for (const std::wstring& nm : children)
    {
        if (!isCfgVirtualDir)
        {
            std::wstring realFull = base + L"\\" + nm;
            if (GetFileAttributesW(realFull.c_str()) != INVALID_FILE_ATTRIBUTES)
            {
                continue;
            }
        }
        if (OverlayNameMatchesFilter(nm, filterExpr))
        {
            anyMatch = true;
            break;
        }
    }
    if (!anyMatch)
    {
        return INVALID_HANDLE_VALUE;
    }

    std::wstring wildAll = JoinDirAndName(handleOpenDir, L"*");
    WIN32_FIND_DATAW scratch;
    memset(&scratch, 0, sizeof(scratch));
    HANDLE h = Real_FindFirstFileExW(
        wildAll.c_str(), fInfoLevelId, &scratch, fSearchOp, nullptr, dwAdditionalFlags);
    if (h == INVALID_HANDLE_VALUE)
    {
        return INVALID_HANDLE_VALUE;
    }

    RegisterHandleOverlay(h, dirAccessCheck, dirPolicy, HandleType::Find, openedFromBacking);
    HandleOverlayRef ov = TryLookupHandleOverlay(h);
    if (ov == nullptr)
    {
        FindClose(h);
        return INVALID_HANDLE_VALUE;
    }
    {
        HandleOverlayEnumLock enumGuard(*ov);
        ov->OverlayEnumFilter = filterExpr;
        ov->OverlayEnumFilterSet = true;
    }

    bool haveReal = true;
    while (haveReal && !OverlayNameMatchesFilter(scratch.cFileName, filterExpr))
    {
        haveReal = (Real_FindNextFileW(h, &scratch) != FALSE);
    }
    if (haveReal)
    {
        *lpFindFileData = scratch;
        ScrubShortFileName(lpFindFileData);
        return h;
    }

    {
        HandleOverlayEnumLock enumGuard(*ov);
        if (NextOverlayFindDataW(base, ov, lpFindFileData))
        {
            return h;
        }
    }
    FindClose(h);
    return INVALID_HANDLE_VALUE;
}

bool TryAppendOverlayFindDataW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData)
{
    if (!ShouldWriteOverlay())
    {
        return false;
    }

    const DWORD savedError = GetLastError();

    HandleOverlayRef ov = TryLookupHandleOverlay(hFindFile);
    if (ov == nullptr || ov->Type != HandleType::Find)
    {
        SetLastError(savedError);
        return false;
    }

    std::wstring enumDir(ov->Policy.GetTranslatedPathWithoutTypePrefix());
    HandleOverlayEnumLock enumGuard(*ov);
    if (NextOverlayFindDataW(enumDir, ov, lpFindFileData))
    {
        SetLastError(ERROR_SUCCESS);
        return true;
    }

    SetLastError(savedError);
    return false;
}
