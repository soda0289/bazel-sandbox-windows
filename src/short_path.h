#pragma once

#include <windows.h>

#include <cwchar>
#include <iterator>
#include <string>
#include <vector>

namespace bazelsandbox {
namespace detail {

inline bool IsShortPathAsciiAlpha(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

inline bool IsShortPathSep(wchar_t c) noexcept {
    return c == L'\\' || c == L'/';
}

inline bool TryGetLongDriveBody(const std::wstring& driveBody, std::wstring& out) {
    std::wstring ext = L"\\\\?\\";
    ext += driveBody;

    wchar_t stackBuf[MAX_PATH + 8];
    const DWORD stackCap = static_cast<DWORD>(std::size(stackBuf));
    DWORD n = GetLongPathNameW(ext.c_str(), stackBuf, stackCap);
    if (n == 0) {
        return false;
    }
    std::wstring raw;
    if (n < stackCap) {
        raw.assign(stackBuf, n);
    } else {
        std::vector<wchar_t> big(n);
        DWORD n2 = GetLongPathNameW(ext.c_str(), big.data(), n);
        if (n2 == 0 || n2 >= n) {
            return false;
        }
        raw.assign(big.data(), n2);
    }
    if (raw.compare(0, 4, L"\\\\?\\") == 0) {
        raw.erase(0, 4);
    }
    out = std::move(raw);
    return !out.empty();
}

// Returns 0 for `X:\Users\<seg>`, 1 for `X:\<seg>`, or -1 if `p` is deeper and
// therefore not an immutable system/profile root safe to memoize across deletes.
inline int ClassifyCacheableShortRoot(const std::wstring& p) noexcept {
    if (p.size() <= 3) return -1;
    const size_t secondSlash = p.find(L'\\', 3);
    if (secondSlash == std::wstring::npos) {
        return 1;  // e.g. C:\PROGRA~1
    }
    if (secondSlash == 8 && p.size() > 9 &&
        CompareStringOrdinal(p.c_str() + 3, 5, L"Users", 5, TRUE) == CSTR_EQUAL &&
        p.find(L'\\', 9) == std::wstring::npos) {
        return 0;  // e.g. C:\Users\RUNNER~1
    }
    return -1;
}

struct ShortRootCacheSlot {
    wchar_t shortRoot[128];
    size_t shortLen;
    wchar_t longRoot[MAX_PATH];
    size_t longLen;
};

inline bool TryExpandWithRootCache(const std::wstring& prefix, std::wstring& out) {
    // POD __declspec(thread) slots avoid dynamic TLS init/atexit hazards in
    // injected DLLs while caching `C:\Users\RUNNER~1` and `C:\PROGRA~1` with
    // zero synchronization and zero syscalls after first touch on each thread.
    static __declspec(thread) ShortRootCacheSlot tlsSlots[2];

    const int slotIdx = ClassifyCacheableShortRoot(prefix);
    if (slotIdx >= 0) {
        const ShortRootCacheSlot& slot = tlsSlots[slotIdx];
        if (slot.shortLen == prefix.size() && slot.longLen > 0 &&
            CompareStringOrdinal(slot.shortRoot, static_cast<int>(slot.shortLen),
                                 prefix.c_str(), static_cast<int>(prefix.size()),
                                 TRUE) == CSTR_EQUAL) {
            out.assign(slot.longRoot, slot.longLen);
            return true;
        }
    }

    if (!TryGetLongDriveBody(prefix, out)) {
        return false;
    }

    if (slotIdx >= 0 &&
        prefix.size() < std::size(tlsSlots[slotIdx].shortRoot) &&
        out.size() < std::size(tlsSlots[slotIdx].longRoot)) {
        ShortRootCacheSlot& slot = tlsSlots[slotIdx];
        wmemcpy(slot.shortRoot, prefix.data(), prefix.size());
        slot.shortLen = prefix.size();
        wmemcpy(slot.longRoot, out.data(), out.size());
        slot.longLen = out.size();
    }
    return true;
}

}  // namespace detail

// Shared implementation for launcher and DLL 8.3 short-path expansion on
// drive-rooted paths (`X:\...`, `\\?\X:\...`, `\??\X:\...`, `\\.\X:\...`).
// Fast no-op when `path` contains no '~'. Truncates GetLongPathNameW queries at
// the last '~'-bearing component so non-existent trailing subdirectories/leaves
// neither trigger O(depth) retries nor alter the caller's trailing casing.
// Callers inside DetoursServices.dll must suppress detours before invoking.
inline void ExpandShortDrivePathCore(std::wstring& path) {
    if (path.find(L'~') == std::wstring::npos) {
        return;
    }

    size_t prefixLen = 0;
    if (path.size() >= 7 && path[0] == L'\\' &&
        (path[1] == L'\\' || path[1] == L'?') &&
        (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\' &&
        detail::IsShortPathAsciiAlpha(path[4]) && path[5] == L':' &&
        detail::IsShortPathSep(path[6])) {
        prefixLen = 4;
    } else if (!(path.size() >= 3 && detail::IsShortPathAsciiAlpha(path[0]) &&
                 path[1] == L':' && detail::IsShortPathSep(path[2]))) {
        return;
    }

    const DWORD savedLastError = GetLastError();
    std::wstring prefix = path.substr(0, prefixLen);
    std::wstring body = path.substr(prefixLen);
    for (wchar_t& ch : body) {
        if (ch == L'/') ch = L'\\';
    }

    // Split off any NTFS alternate data stream suffix (":stream") in the final
    // component before querying GetLongPathNameW, then re-append it unchanged.
    std::wstring streamSuffix;
    const size_t lastSlash = body.rfind(L'\\');
    const size_t searchFrom = (lastSlash == std::wstring::npos) ? 2 : (lastSlash + 1);
    const size_t colonPos = body.find(L':', searchFrom);
    if (colonPos != std::wstring::npos) {
        streamSuffix = body.substr(colonPos);
        body.erase(colonPos);
    }

    bool hadTrailingSlash = false;
    while (body.size() > 3 && body.back() == L'\\') {
        hadTrailingSlash = true;
        body.pop_back();
    }

    const size_t firstTilde = body.find(L'~');
    if (firstTilde != std::wstring::npos) {
        // Only expand up through the last '~'-bearing component; leave any
        // subsequent '~'-free suffix untouched (avoids O(depth) retries on deep
        // non-existent paths under C:\Users\RUNNER~1\... and preserves suffix case).
        const size_t lastTilde = body.rfind(L'~');
        const size_t tildeEnd = body.find(L'\\', lastTilde);
        std::wstring tildePrefix =
            (tildeEnd == std::wstring::npos) ? body : body.substr(0, tildeEnd);
        const std::wstring untouchedTail =
            (tildeEnd == std::wstring::npos) ? std::wstring() : body.substr(tildeEnd);

        std::wstring expanded;
        if (detail::TryExpandWithRootCache(tildePrefix, expanded)) {
            body = std::move(expanded);
            body += untouchedTail;
        } else {
            size_t cut = tildePrefix.rfind(L'\\');
            while (cut != std::wstring::npos && cut > 2 && firstTilde < cut) {
                std::wstring anc = tildePrefix.substr(0, cut);
                std::wstring expandedAnc;
                if (detail::TryExpandWithRootCache(anc, expandedAnc)) {
                    body = std::move(expandedAnc);
                    body.append(tildePrefix, cut, std::wstring::npos);
                    body += untouchedTail;
                    break;
                }
                cut = tildePrefix.rfind(L'\\', cut - 1);
            }
        }
    }

    if (hadTrailingSlash && !body.empty() && body.back() != L'\\') {
        body.push_back(L'\\');
    }
    path = std::move(prefix);
    path += body;
    path += streamSuffix;
    SetLastError(savedLastError);
}

}  // namespace bazelsandbox
