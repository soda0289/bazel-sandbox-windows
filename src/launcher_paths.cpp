// launcher_paths.cpp - Path normalization and prefix predicates for BazelSandbox.exe.
//
// Licensed under the MIT License (see LICENSE).

#include "launcher_paths.h"

#include "short_path.h"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <vector>

namespace bazelsandbox {

[[noreturn]] void LauncherDie(const std::wstring& msg) {
    fwprintf(stderr, L"BazelSandbox: %s\n", msg.c_str());
    std::exit(1);
}

bool TryToAbsolute(const std::wstring& path, std::wstring& out) {
    if (path.empty()) {
        return false;
    }
    wchar_t buf[MAX_PATH];
    DWORD n = GetFullPathNameW(path.c_str(), MAX_PATH, buf, nullptr);
    if (n == 0) {
        return false;
    }
    if (n < MAX_PATH) {
        out.assign(buf, n);
    } else {
        std::vector<wchar_t> big(n);
        DWORD n2 = GetFullPathNameW(path.c_str(), n, big.data(), nullptr);
        if (n2 == 0 || n2 >= n) {
            return false;
        }
        out.assign(big.data(), n2);
    }
    ExpandShortDrivePathCore(out);
    return true;
}

std::wstring ToAbsoluteOrDie(const std::wstring& path) {
    std::wstring abs;
    if (!TryToAbsolute(path, abs)) {
        LauncherDie(L"cannot resolve path: " + path);
    }
    return abs;
}

bool PathEqualsOrdinalIgnoreCase(std::wstring_view a, std::wstring_view b) {
    size_t alen = a.size();
    size_t blen = b.size();
    if (alen > 3 && (a[alen - 1] == L'\\' || a[alen - 1] == L'/')) alen -= 1;
    if (blen > 3 && (b[blen - 1] == L'\\' || b[blen - 1] == L'/')) blen -= 1;
    if (alen != blen) return false;
    if (alen == 0) return true;
    return CompareStringOrdinal(a.data(), static_cast<int>(alen),
                                b.data(), static_cast<int>(blen),
                                TRUE) == CSTR_EQUAL;
}

bool IsStrictlyUnder(std::wstring_view path, std::wstring_view root) {
    if (root.empty()) return false;
    size_t rlen = root.size();
    if (root[rlen - 1] == L'\\' || root[rlen - 1] == L'/') rlen -= 1;
    if (path.size() <= rlen) return false;
    if (rlen > 0 &&
        CompareStringOrdinal(path.data(), static_cast<int>(rlen),
                             root.data(), static_cast<int>(rlen),
                             TRUE) != CSTR_EQUAL) {
        return false;
    }
    wchar_t sep = path[rlen];
    return sep == L'\\' || sep == L'/';
}

bool IsSameOrUnder(std::wstring_view path, std::wstring_view root) {
    return PathEqualsOrdinalIgnoreCase(path, root) || IsStrictlyUnder(path, root);
}

std::wstring ParentDir(std::wstring_view path) {
    size_t end = path.size();
    while (end > 3 && (path[end - 1] == L'\\' || path[end - 1] == L'/')) {
        end -= 1;
    }
    if (end == 0) return std::wstring();
    size_t pos = path.substr(0, end).find_last_of(L"\\/");
    if (pos == std::wstring_view::npos) return std::wstring();
    if (pos == 2 && path[1] == L':') return std::wstring(path.substr(0, 3));
    return std::wstring(path.substr(0, pos));
}

std::wstring ToExtendedPath(std::wstring_view path) {
    if (path.size() >= 4 && path[0] == L'\\' &&
        (path[1] == L'\\' || path[1] == L'?') &&
        (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\') {
        return std::wstring(path);
    }
    if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\') {
        return L"\\\\?\\UNC\\" + std::wstring(path.substr(2));
    }
    return L"\\\\?\\" + std::wstring(path);
}

std::string ToAnsi(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()),
                                nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.c_str(), static_cast<int>(w.size()), &s[0],
                        n, nullptr, nullptr);
    return s;
}

std::wstring ExeDir() {
    std::vector<wchar_t> buf(MAX_PATH);
    while (true) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) LauncherDie(L"GetModuleFileNameW failed");
        if (n < buf.size()) {
            std::wstring path(buf.data(), n);
            size_t slash = path.find_last_of(L"\\/");
            return slash == std::wstring::npos ? L"." : path.substr(0, slash);
        }
        buf.resize(buf.size() * 2);
    }
}

}  // namespace bazelsandbox
