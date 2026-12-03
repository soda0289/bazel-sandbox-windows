// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#pragma once

#include <windows.h>

#include "DataTypes.h"
#include "PolicyResult.h"
#include "globals.h"

// ----------------------------------------------------------------------------
// FUNCTION DECLARATIONS
// ----------------------------------------------------------------------------

// Sentinel indicating the caller did not observe an unmasked OS error code from
// a direct underlying open/probe of the target path.
constexpr DWORD kUnknownRawError = MAXDWORD;

void ReportFileAccess(
    FileOperationContext const& fileOperationContext,
    FileAccessStatus status,
    PolicyResult const& policyResult,
    AccessCheckResult const& accessCheckResult,
    DWORD error,
    wchar_t const* filter = nullptr);

void ReportFileAccess(
    FileOperationContext const& fileOperationContext,
    FileAccessStatus status,
    PolicyResult const& policyResult,
    AccessCheckResult const& accessCheckResult,
    DWORD error,
    DWORD rawError,
    wchar_t const* filter = nullptr);

// Emits a human-readable network-isolation denial line (`DENY NET <op> <target>`)
// when unexpected-access reporting (`-D` or `--trace`) is active.
void ReportNetworkDenial(
    const wchar_t* operation,
    const wchar_t* target,
    unsigned long error);
