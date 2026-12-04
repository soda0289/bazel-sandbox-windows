// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#pragma once

#include "stdafx.h"

#include "DetouredFunctions.h"
#include "DetouredScope.h"
#include "HandleOverlay.h"
#include "NtFileTypes.h"
#include "SendReport.h"
#include "StringOperations.h"
#include "UnicodeConverter.h"

#include "network_detours.h"
#include "overlay_engine.h"
#include "overlay_enumeration.h"

#include <Pathcch.h>
#include <algorithm>

using std::vector;
using std::wstring;

#if _MSC_VER >= 1200
#pragma warning(disable:26812)
#endif

#ifndef IMPLEMENTED
#define IMPLEMENTED(x)
#endif
#define RETRY_DETOURING_PROCESS_COUNT 5
#define RETRY_DETOURING_PROCESS_SLEEP_MS 1000
#define DETOURS_STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#define INITIAL_REPARSE_DATA_BUILDXL_DETOURS_BUFFER_SIZE_FOR_FILE_NAMES 1024
#define SYMLINK_FLAG_RELATIVE 0x00000001

#define _MAX_EXTENDED_PATH_LENGTH 32768
#define _MAX_EXTENDED_DIR_LENGTH (_MAX_EXTENDED_PATH_LENGTH - _MAX_DRIVE - _MAX_FNAME - _MAX_EXT - 4)
#define NTQUERYDIRECTORYFILE_MIN_BUFFER_SIZE 4096

extern bool g_isAttached;

// Shared internal helpers implemented in HooksSupport.cpp:
bool IsReparsePoint(_In_ LPCWSTR lpFileName, _In_ HANDLE hFile);
DWORD DetourGetFinalPathByHandle(_In_ HANDLE hFile, _Inout_ std::wstring& fullPath);
bool GetFileAttributesByPath(_In_ LPCWSTR lpFileName, _Out_ DWORD& attributes);
bool GetFileAttributesByHandle(_In_ HANDLE hFile, _Out_ DWORD& attributes);
bool IsDirectoryFromAttributes(_In_ DWORD attributes, _In_ bool treatReparsePointAsFile);
DWORD GetAttributesForFileOrDirectory(bool isDirectory);
bool IsHandleOrPathToDirectory(
    _In_  HANDLE  hFile,
    _In_  LPCWSTR lpFileName,
    _In_  bool    treatReparsePointAsFile,
    _Out_ DWORD&  fileOrDirectoryAttribute);
bool ValidateMoveDirectory(
    _In_     LPCWSTR sourceContext,
    _In_     LPCWSTR destinationContext,
    _In_     LPCWSTR lpExistingFileName,
    _In_opt_ LPCWSTR lpNewFileName);
bool TryGetFileNameFromFileInformation(
    _In_  PWCHAR        fileName,
    _In_  ULONG         fileNameLength,
    _In_  HANDLE        rootDirectory,
    _In_  bool          isNtApi,
    _Out_ std::wstring& result);
void TryRescueProbeViaDeclaredTarget(
    LPCWSTR path,
    const PolicyResult& literalPolicy,
    const FileReadContext& fileReadContext,
    AccessCheckResult& inOutCheck);
AccessCheckResult CheckCompoundSourceReadPreOp(
    LPCWSTR effectiveSourcePath,
    const PolicyResult& sourcePolicyResult,
    bool followReparse,
    FileReadContext& outReadContext,
    bool* outRescuedByDeclaredTarget = nullptr);
AccessCheckResult CreateDirectoryAsSafeProbe(
    FileOperationContext& opContext,
    const PolicyResult& policyResult,
    const AccessCheckResult& writeAccessCheck);
