// overlay_store.cpp - Per-invocation write-overlay backing store setup & cleanup.
//
// Licensed under the MIT License (see LICENSE).

#include "overlay_store.h"

#include "launcher_paths.h"

#include <windows.h>

#include <cstdint>
#include <cwctype>
#include <iterator>
#include <vector>

namespace bazelsandbox {

bool TryResolveFinalDriveDir(const std::wstring& dir, std::wstring& out) {
    std::wstring ext = ToExtendedPath(dir);
    HANDLE h = CreateFileW(
        ext.c_str(), 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    wchar_t finalBuf[MAX_PATH + 8];
    const DWORD cap = static_cast<DWORD>(std::size(finalBuf));
    DWORD fn = GetFinalPathNameByHandleW(
        h, finalBuf, cap, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    std::wstring resolved;
    if (fn > 0 && fn < cap) {
        resolved.assign(finalBuf, fn);
    } else if (fn >= cap) {
        std::vector<wchar_t> big(fn);
        DWORD fn2 = GetFinalPathNameByHandleW(
            h, big.data(), fn, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (fn2 > 0 && fn2 < fn) {
            resolved.assign(big.data(), fn2);
        }
    }
    CloseHandle(h);
    if (resolved.size() < 7 ||
        resolved.compare(0, 4, L"\\\\?\\") != 0 ||
        !((resolved[4] >= L'A' && resolved[4] <= L'Z') ||
          (resolved[4] >= L'a' && resolved[4] <= L'z')) ||
        resolved[5] != L':' || resolved[6] != L'\\') {
        return false;
    }
    resolved.erase(0, 4);
    while (resolved.size() > 3 && resolved.back() == L'\\') {
        resolved.pop_back();
    }
    out = std::move(resolved);
    return true;
}

bool IsNonReparseDirectory(const std::wstring& dir) {
    std::wstring ext = ToExtendedPath(dir);
    HANDLE h = CreateFileW(
        ext.c_str(), 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    return ok &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

WriteOverlayStore SetupWriteOverlayRoot(
    const std::wstring& explicitDir,
    const std::wstring& statsPath,
    const std::wstring& workingDir) {
    std::wstring resolvedWorkingDir;
    TryResolveFinalDriveDir(workingDir, resolvedWorkingDir);

    auto isInsideWorkingDir = [&](const std::wstring& candidate) -> bool {
        if (IsSameOrUnder(candidate, workingDir)) return true;
        if (!resolvedWorkingDir.empty() &&
            IsSameOrUnder(candidate, resolvedWorkingDir)) {
            return true;
        }
        return false;
    };

    std::wstring chosenDir = explicitDir;
    if (chosenDir.empty()) {
        DWORD needed = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_DIR", nullptr, 0);
        if (needed > 1) {
            std::vector<wchar_t> envDir(needed);
            DWORD en = GetEnvironmentVariableW(L"BAZEL_SANDBOX_OVERLAY_DIR", envDir.data(), needed);
            if (en > 0 && en < needed) {
                chosenDir = ToAbsoluteOrDie(std::wstring(envDir.data(), en));
            }
        }
    }
    if (chosenDir.empty() && !statsPath.empty()) {
        std::wstring statsDir = ParentDir(statsPath);
        if (!statsDir.empty() &&
            !isInsideWorkingDir(statsDir) &&
            GetFileAttributesW(ToExtendedPath(statsDir).c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::wstring resolvedStatsDir;
            if (!TryResolveFinalDriveDir(statsDir, resolvedStatsDir) ||
                !isInsideWorkingDir(resolvedStatsDir)) {
                chosenDir = statsDir;
            }
        }
    }

    std::wstring base;
    if (chosenDir.empty()) {
        DWORD needed = GetTempPathW(0, nullptr);
        if (needed == 0) return {};
        std::vector<wchar_t> tmp(needed + 1);
        DWORD n = GetTempPathW(static_cast<DWORD>(tmp.size()), tmp.data());
        if (n == 0 || n >= tmp.size()) return {};
        base = ToAbsoluteOrDie(std::wstring(tmp.data(), n));
    } else {
        base = chosenDir;
        std::wstring extBase = ToExtendedPath(base);
        if (!CreateDirectoryW(extBase.c_str(), nullptr) &&
            GetLastError() != ERROR_ALREADY_EXISTS) {
            return {};
        }
    }
    if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');

    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG tick = GetTickCount64();
    std::wstring wrapper;
    std::wstring wrapperLeaf;
    for (uint32_t attempt = 0; attempt < 256; ++attempt) {
        std::wstring leaf = L"bzlsbx-" + std::to_wstring(pid) + L"-" +
                            std::to_wstring(tick);
        if (attempt > 0) {
            leaf += L"-" + std::to_wstring(attempt);
        }
        std::wstring candidate = base + leaf;
        if (CreateDirectoryW(ToExtendedPath(candidate).c_str(), nullptr)) {
            wrapper = std::move(candidate);
            wrapperLeaf = std::move(leaf);
            break;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            return {};
        }
    }
    if (wrapper.empty()) {
        return {};
    }

    std::wstring root = wrapper + L"\\overlay";
    std::wstring stage = wrapper + L"\\stage";
    if (!CreateDirectoryW(ToExtendedPath(root).c_str(), nullptr) ||
        !CreateDirectoryW(ToExtendedPath(stage).c_str(), nullptr) ||
        !IsNonReparseDirectory(wrapper) ||
        !IsNonReparseDirectory(root)) {
        SetFileAttributesW(ToExtendedPath(stage).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(stage).c_str());
        SetFileAttributesW(ToExtendedPath(root).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(root).c_str());
        SetFileAttributesW(ToExtendedPath(wrapper).c_str(), FILE_ATTRIBUTE_NORMAL);
        RemoveDirectoryW(ToExtendedPath(wrapper).c_str());
        return {};
    }

    std::wstring resolvedWrapper;
    if (wrapper.size() >= 3 && wrapper[1] == L':' &&
        TryResolveFinalDriveDir(wrapper, resolvedWrapper) &&
        resolvedWrapper.size() > wrapperLeaf.size() + 1 &&
        towupper(resolvedWrapper[0]) == towupper(wrapper[0]) &&
        resolvedWrapper[resolvedWrapper.size() - wrapperLeaf.size() - 1] == L'\\' &&
        PathEqualsOrdinalIgnoreCase(
            std::wstring_view(resolvedWrapper).substr(resolvedWrapper.size() - wrapperLeaf.size()),
            wrapperLeaf) &&
        !isInsideWorkingDir(resolvedWrapper)) {
        root = resolvedWrapper + L"\\overlay";
    }

    return WriteOverlayStore{std::move(root), std::move(wrapper)};
}

void RemoveTreeRecursive(const std::wstring& dir) {
    const std::wstring extDir = ToExtendedPath(dir);
    const DWORD rootAttrs = GetFileAttributesW(extDir.c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    if (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        SetFileAttributesW(extDir.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (rootAttrs & FILE_ATTRIBUTE_DIRECTORY) {
            RemoveDirectoryW(extDir.c_str());
        } else {
            DeleteFileW(extDir.c_str());
        }
        return;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((extDir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            const std::wstring child = dir + L"\\" + name;
            const std::wstring extChild = ToExtendedPath(child);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                    SetFileAttributesW(extChild.c_str(), FILE_ATTRIBUTE_NORMAL);
                    RemoveDirectoryW(extChild.c_str());
                } else {
                    RemoveTreeRecursive(child);
                }
            } else {
                SetFileAttributesW(extChild.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(extChild.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    SetFileAttributesW(extDir.c_str(), FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(extDir.c_str());
}

void CleanupWriteOverlay(const std::wstring& wrapperDir) {
    if (wrapperDir.empty()) return;
    RemoveTreeRecursive(wrapperDir);
}

}  // namespace bazelsandbox
