// overlay_engine.h - Bazel write-overlay (Model W) redirect + input-filter helpers.
//
// Project-owned code. Implements the write-overlay backing-store redirection
// and the input-filter visibility predicates used by the file-system hooks in
// src/enforcement/Hooks*.cpp. See docs/architecture.md.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <memory>
#include <string>
#include <vector>

#include "FileAccessHelpers.h"
#include "PolicyResult.h"

// HandleOverlayRef is std::shared_ptr<HandleOverlay>. HandleOverlay.h has no include
// guard, so this widely-included header forward-declares the struct instead of
// including it (the .cpp pulls the full definition). The typedef matches the one in
// HandleOverlay.h; an identical typedef redeclaration is legal.
struct HandleOverlay;
typedef std::shared_ptr<HandleOverlay> HandleOverlayRef;

// How a delete / rename-source of an in-cone path must be handled so the real
// execroot is never mutated. See ResolveOverlayDelete (src/overlay_engine.cpp).
enum class OverlayDeleteAction { PassThrough, RedirectToBacking, DenyAccess, NotFound };

// Outcome of resolving a CreateFile / NtCreateFile open against the write-overlay.
enum class OverlayOpenAction {
    PassThrough,      // Hand the caller's original path to the OS unchanged.
    Redirect,         // Hand `backingOut` to the OS instead of the virtual path.
    FailFileNotFound, // Fail immediately with ERROR_FILE_NOT_FOUND / STATUS_OBJECT_NAME_NOT_FOUND.
    FailPathNotFound, // Fail immediately with ERROR_PATH_NOT_FOUND / STATUS_OBJECT_PATH_NOT_FOUND.
    FailAccessDenied, // Fail immediately with ERROR_ACCESS_DENIED / STATUS_ACCESS_DENIED.
    FailWithError,    // Fail immediately with `*failErrorOut` (e.g. ERROR_SHARING_VIOLATION on failed copy-up).
};

// Model W write-overlay redirect + input-filter helpers. All policy/reporting runs
// on the VIRTUAL path; these only compute the path handed to the Real_ call and the
// filter-visibility of a real file. Everything is gated by ShouldWriteOverlay() /
// ShouldDeniedReadsAsNotFound(). (OverlayBackingExists is declared in PolicyResult.h.)
bool ShouldRedirectToOverlay(const PolicyResult& pr);
bool IsPathInWriteOverlayBacking(const std::wstring& path);
bool IsBazelCfgVirtualPath(const std::wstring& virtualPathNoPrefix, std::wstring* subPathOut = nullptr);
bool IsMappedBazelOutRoot(const PolicyResult& directoryPolicyResult);
std::wstring OverlayBackingPath(const std::wstring& virtualPath);
bool ReverseOverlayFinalPath(const std::wstring& finalPath, std::wstring& out);
bool CanonicalizeVirtualHandleFinalPath(const std::wstring& finalPath, std::wstring& out);
bool ReverseMapOverlayBackingOpen(const wchar_t* incoming, std::wstring& outNt);
bool ReverseMapWin32Path(const wchar_t* lpFileName, std::wstring& out);
void EnsureBackingParentDirs(const std::wstring& backingPath);
bool OverlayPathExists(const std::wstring& p);
bool OverlayIsDirectory(const std::wstring& p);
bool ResolveLowerMappedPath(
    const std::wstring& baseVirtual,
    std::wstring& lowerExtOut,
    bool* outIsDirectory = nullptr,
    bool* outHiddenOnly = nullptr,
    bool* outIsOrTraversesReparse = nullptr);
bool ResolveVirtualOnlyDirectoryToBacking(const std::wstring& dirVirtual, std::wstring& backingDirOut);
bool ResolveOverlayFindDirectory(
    const std::wstring& dirVirtual,
    std::wstring& searchDirOut,
    bool* outOpenedFromBacking = nullptr);
bool OverlayVisibleLowerExists(const PolicyResult& policyResult, bool* outIsDirectory = nullptr);
void ListBackingChildren(const std::wstring& virtualDir, std::vector<std::wstring>& out);
void ListLowerMappedChildren(const std::wstring& virtualDir, std::vector<std::wstring>& out);
std::wstring ResolveOverlayEnumEntryPath(const std::wstring& enumDir, const std::wstring& childName);
std::wstring MaybeStageChildExecutableWithSiblings(
    const PolicyResult& imagePolicy,
    const std::wstring& resolvedOverlayOrLowerImage,
    bool* outStageFailed = nullptr);
bool OverlayRealFileHiddenByFilter(const PolicyResult& policyResult);
bool StageOverlayCopyFromReal(
    const std::wstring& realSourcePath,
    const std::wstring& destBacking,
    bool allowReplace = false,
    bool acceptExistingWinner = true);
OverlayOpenAction ResolveOverlayOpen(
    const PolicyResult& policyResult,
    DWORD dwDesiredAccess,
    DWORD dwCreationDisposition,
    std::wstring& backingOut,
    DWORD* failErrorOut = nullptr,
    bool* constrainMaxAllowedOut = nullptr);
std::wstring ResolveOverlayOpenPath(const PolicyResult& policyResult, DWORD dwDesiredAccess, DWORD dwCreationDisposition);
// Strips a leading \\?\ extended-length prefix from an overlay backing path so it can be
// handed to a CHILD process (as its image path or working directory). The \\?\ form is
// required for our own long-path file opens, but it must not leak into a child: it
// disables Win32 path normalization, so a launched JVM derives application.home=\\?\...
// and then fails to build <home>/lib/modules (crash "jimage file name is null"); cmd.exe
// likewise rejects a \\?\ current directory. Returns the plain drive-letter form when it
// fits within MAX_PATH, otherwise the original \\?\ path unchanged (too long to de-prefix
// safely). A path without the prefix is returned unchanged.
std::wstring PlainOverlayChildPath(const std::wstring& backing);

// Resolves a child process's working directory through the write-overlay. When
// `workingDirectory` names a process-private overlay scratch dir that has no counterpart
// on the real execroot, returns the concrete backing directory (so CreateProcess does
// not fail with ERROR_DIRECTORY / 267). When `workingDirectory` is NULL, the child would
// inherit this process's current directory; if that is the \\?\-prefixed overlay backing
// path (this action cd'd into an overlay-only scratch dir), returns the de-prefixed
// backing path so a cmd.exe child does not reject it and degrade to C:\Windows. The
// returned path is de-prefixed to a plain form when it fits within MAX_PATH. Returns ""
// when the directory exists on the real disk, is outside the overlay cone, or the overlay
// is disabled (leave the caller's lpCurrentDirectory untouched).
std::wstring ResolveOverlayWorkingDirectory(const wchar_t* workingDirectory);
OverlayDeleteAction ResolveOverlayDelete(PolicyResult& policyResult, std::wstring& backingOut);
std::wstring ResolveOverlayRenameDest(PolicyResult& policyResult);
std::wstring ResolveOverlayProbePath(PolicyResult& policyResult);

