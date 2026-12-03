// overlay_enumeration.h - Directory-enumeration input filtering + write-overlay splice.
//
// Project-owned runtime adapters connecting Detours directory-enumeration hooks to
// PolicyResult visibility rules, HandleOverlay state, and the pure record-buffer
// engine in src/dir_enum_records.{h,cpp}.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <memory>
#include <string>

#include "FileAccessHelpers.h"
#include "PolicyResult.h"

struct HandleOverlay;
typedef std::shared_ptr<HandleOverlay> HandleOverlayRef;

// Real NtQueryDirectoryFile / NtQueryDirectoryFileEx signatures (the hooks pass the
// captured Real_ pointer so the filter can re-issue the query on a private buffer).
typedef NTSTATUS(NTAPI* QueryDirectoryFileFn)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);
typedef NTSTATUS(NTAPI* QueryDirectoryFileExFn)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, ULONG, PUNICODE_STRING);

bool IsEnumChildVisible(const PolicyResult& directoryPolicyResult, const wchar_t* name, size_t nameChars);
bool IsEnumChildVisible(const PolicyResult& directoryPolicyResult, const wchar_t* name);
bool TryMapHandleDirInfoClass(
    FILE_INFO_BY_HANDLE_CLASS handleClass,
    ULONG& ntInfoClass,
    FILE_INFO_BY_HANDLE_CLASS& continueClass);
size_t FilterDirectoryInformation(
    PVOID buffer,
    ULONG infoClass,
    ULONG bufferLen,
    const PolicyResult& directoryPolicyResult);
void ApplyEnumerationFilterNt(
    QueryDirectoryFileFn realFn,
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName, PVOID buffer, ULONG bufferSize,
    const PolicyResult& directoryPolicyResult,
    NTSTATUS& result, DWORD& reportedError, DWORD& lastError);
void ApplyEnumerationFilterNtEx(
    QueryDirectoryFileExFn realFn,
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags,
    PUNICODE_STRING FileName, PVOID buffer, ULONG bufferSize,
    const PolicyResult& directoryPolicyResult,
    NTSTATUS& result, DWORD& reportedError, DWORD& lastError);
std::wstring JoinDirAndName(const std::wstring& dir, const std::wstring& name);
void EnsureOverlayEnumSnapshot(const std::wstring& enumDir, HandleOverlayRef& overlay);
bool NextOverlayFindDataW(const std::wstring& enumDir, HandleOverlayRef& overlay, LPWIN32_FIND_DATAW data);
void CaptureOverlayEnumFilter(HandleOverlayRef& overlay, PUNICODE_STRING FileName, bool restartScan);
void InsertOverlayEntries(
    PVOID FileInformation, ULONG Length, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG infoClass, BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan,
    const std::wstring& enumDir, HandleOverlayRef& overlay, NTSTATUS& result);
HANDLE TrySynthesizeOverlayFindFirstW(
    const std::wstring& dirPath, const std::wstring& filterExpr,
    AccessCheckResult const& dirAccessCheck, PolicyResult const& dirPolicy,
    LPWIN32_FIND_DATAW lpFindFileData, FINDEX_INFO_LEVELS fInfoLevelId,
    FINDEX_SEARCH_OPS fSearchOp, DWORD dwAdditionalFlags);
bool TryAppendOverlayFindDataW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData);
