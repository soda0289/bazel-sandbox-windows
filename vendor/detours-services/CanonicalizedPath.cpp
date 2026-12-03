// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "CanonicalizedPath.h"
#include "DetouredScope.h"
#include <vector>

namespace {

struct DriveAliasEntry {
    wchar_t driveLetter;
    std::wstring ntDevice;   // e.g. "\Device\HarddiskVolume3" (no trailing '\')
    std::wstring volumeGuid; // e.g. "Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (no trailing '\')
};

const std::vector<DriveAliasEntry>& GetDriveAliases()
{
    static const std::vector<DriveAliasEntry> aliases = []() {
        std::vector<DriveAliasEntry> out;
        DWORD mask = GetLogicalDrives();
        for (int i = 0; i < 26; ++i) {
            if ((mask & (1u << i)) == 0) continue;
            wchar_t letter = static_cast<wchar_t>(L'A' + i);
            wchar_t dosDrive[3] = { letter, L':', L'\0' };
            wchar_t mountPoint[4] = { letter, L':', L'\\', L'\0' };

            DriveAliasEntry entry{};
            entry.driveLetter = letter;

            wchar_t targetBuf[1024];
            DWORD qlen = QueryDosDeviceW(dosDrive, targetBuf, ARRAYSIZE(targetBuf));
            if (qlen > 0) {
                entry.ntDevice.assign(targetBuf);
                while (!entry.ntDevice.empty() && entry.ntDevice.back() == L'\\') {
                    entry.ntDevice.pop_back();
                }
            }

            wchar_t volBuf[128];
            if (GetVolumeNameForVolumeMountPointW(mountPoint, volBuf, ARRAYSIZE(volBuf))) {
                std::wstring v(volBuf);
                if (v.compare(0, 4, L"\\\\?\\") == 0 || v.compare(0, 4, L"\\??\\") == 0) {
                    v.erase(0, 4);
                }
                while (!v.empty() && v.back() == L'\\') {
                    v.pop_back();
                }
                entry.volumeGuid = std::move(v);
            }

            if (!entry.ntDevice.empty() || !entry.volumeGuid.empty()) {
                out.push_back(std::move(entry));
            }
        }
        return out;
    }();
    return aliases;
}

bool HasCiSegmentPrefix(const std::wstring& s, const std::wstring& pfx)
{
    if (pfx.empty() || s.size() < pfx.size()) return false;
    if (CompareStringOrdinal(s.c_str(), (int)pfx.size(), pfx.c_str(), (int)pfx.size(), TRUE) != CSTR_EQUAL) {
        return false;
    }
    return s.size() == pfx.size() || IsDirectorySeparator(s[pfx.size()]);
}

// Rewrites NT device paths (\Device\HarddiskVolumeN\...), volume GUID paths
// (\\?\Volume{GUID}\..., \??\Volume{GUID}\...), and GLOBALROOT aliases
// (\\?\GLOBALROOT\Device\HarddiskVolumeN\...) to their mapped drive-letter Win32Nt
// form (\??\X:\... or \\?\X:\...) when backed by a mounted drive letter.
bool TryNormalizeVolumeOrDeviceAlias(PCWSTR raw, std::wstring& rewritten)
{
    if (raw == nullptr || raw[0] == L'\0') return false;

    std::wstring input(raw);
    for (wchar_t& ch : input) {
        if (ch == L'/') ch = L'\\';
    }

    std::wstring outPrefix = L"\\\\?\\";
    std::wstring body;
    if (input.compare(0, 4, L"\\\\?\\") == 0) {
        outPrefix = L"\\\\?\\";
        body = input.substr(4);
    } else if (input.compare(0, 4, L"\\??\\") == 0) {
        outPrefix = L"\\??\\";
        body = input.substr(4);
    } else if (input.compare(0, 4, L"\\\\.\\") == 0) {
        outPrefix = L"\\\\?\\";
        body = input.substr(4);
    } else if (input.size() >= 8 && CompareStringOrdinal(input.c_str(), 8, L"\\Device\\", 8, TRUE) == CSTR_EQUAL) {
        outPrefix = L"\\??\\";
        body = input; // keep leading '\'
    } else {
        return false;
    }

    // Unwrap any leading Global\ aliases (\GLOBAL?? mounted inside itself).
    bool strippedGlobal = false;
    while (body.size() >= 7 && CompareStringOrdinal(body.c_str(), 7, L"Global\\", 7, TRUE) == CSTR_EQUAL) {
        body.erase(0, 7);
        strippedGlobal = true;
    }
    if (strippedGlobal && body.size() >= 2 && IsDriveLetter(body[0]) && body[1] == L':' &&
        (body.size() == 2 || body[2] == L'\\')) {
        rewritten = outPrefix + body;
        return true;
    }

    // Unwrap GLOBALROOT\... -> \...
    if (body.size() >= 10 && CompareStringOrdinal(body.c_str(), 10, L"GLOBALROOT", 10, TRUE) == CSTR_EQUAL &&
        (body.size() == 10 || body[10] == L'\\')) {
        body = body.substr(10);
        if (body.empty() || body[0] != L'\\') {
            body.insert(body.begin(), L'\\');
        }
    }

    // Resolve partition DosDevice symlinks (BootPartition / SystemPartition -> \Device\HarddiskVolumeN).
    for (PCWSTR partAlias : { L"BootPartition", L"SystemPartition" }) {
        std::wstring pfx(partAlias);
        if (HasCiSegmentPrefix(body, pfx)) {
            wchar_t targetBuf[1024];
            if (QueryDosDeviceW(partAlias, targetBuf, ARRAYSIZE(targetBuf)) > 0) {
                std::wstring ntTarget(targetBuf);
                while (!ntTarget.empty() && ntTarget.back() == L'\\') ntTarget.pop_back();
                body = ntTarget + body.substr(pfx.size());
            }
            break;
        }
    }

    // Map symlinked DosDevice HarddiskVolumeN\... -> \Device\HarddiskVolumeN\...
    if (body.size() >= 14 && CompareStringOrdinal(body.c_str(), 14, L"HarddiskVolume", 14, TRUE) == CSTR_EQUAL) {
        body = L"\\Device\\" + body;
    }

    const auto& aliases = GetDriveAliases();
    if (!body.empty() && body[0] == L'\\') {
        for (const auto& e : aliases) {
            if (HasCiSegmentPrefix(body, e.ntDevice)) {
                std::wstring rest = body.substr(e.ntDevice.size());
                if (rest.empty()) rest = L"\\";
                rewritten = outPrefix;
                rewritten.push_back(e.driveLetter);
                rewritten.push_back(L':');
                rewritten += rest;
                return true;
            }
        }
        return false;
    }

    if (body.size() >= 7 && CompareStringOrdinal(body.c_str(), 7, L"Volume{", 7, TRUE) == CSTR_EQUAL) {
        for (const auto& e : aliases) {
            if (HasCiSegmentPrefix(body, e.volumeGuid)) {
                std::wstring rest = body.substr(e.volumeGuid.size());
                if (rest.empty()) rest = L"\\";
                rewritten = outPrefix;
                rewritten.push_back(e.driveLetter);
                rewritten.push_back(L':');
                rewritten += rest;
                return true;
            }
        }
    }

    return false;
}

} // namespace

// Applies GetFullPathnameW to 'path'. This function should not be used on \\?\ or \??\ style paths.
static DWORD GetFullPath(__in PCWSTR path, std::wstring& fullPath)
{
    // First, we try with a fixed-sized buffer, which should be good enough for all practical cases

    WCHAR wszBuffer[MAX_PATH];
    DWORD nBufferLength = sizeof(wszBuffer) / sizeof(WCHAR);

    DWORD result = GetFullPathNameW(path, nBufferLength, wszBuffer, NULL);

    if (result == 0)
    {
        return GetLastError();
    }

    if (result < nBufferLength)
    {
        // The buffer was big enough. The return value indicates the length of the full path, NOT INCLUDING the terminating null character.
        // http://msdn.microsoft.com/en-us/library/windows/desktop/aa364963(v=vs.85).aspx
        fullPath = std::wstring(wszBuffer, static_cast<size_t>(result));
    }
    else
    {
        // Second, if that buffer wasn't big enough, we try again with a dynamically allocated buffer with sufficient size

        // Note that in this case, the return value indicates the required buffer length, INCLUDING the terminating null character.
        // http://msdn.microsoft.com/en-us/library/windows/desktop/aa364963(v=vs.85).aspx
        unique_ptr<wchar_t[]> buffer(new wchar_t[result]);
        assert(buffer.get());

        DWORD result2 = GetFullPathNameW(path, result, buffer.get(), NULL);

        if (result2 == 0)
        {
            return GetLastError();
        }

        if (result2 < result)
        {
            fullPath = std::wstring(buffer.get(), result2);
        }
        else
        {
            return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    return ERROR_SUCCESS;
}

namespace {

bool TryGetLongDriveBodyUnintercepted(const std::wstring& driveBody, std::wstring& out)
{
    std::wstring ext = L"\\\\?\\";
    ext += driveBody;

    wchar_t stackBuf[MAX_PATH + 8];
    DWORD n = GetLongPathNameW(ext.c_str(), stackBuf, ARRAYSIZE(stackBuf));
    if (n == 0) {
        return false;
    }
    std::wstring raw;
    if (n < ARRAYSIZE(stackBuf)) {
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

}  // namespace

void CanonicalizedPath::ExpandShortDrivePathBestEffort(std::wstring& path)
{
    if (path.find(L'~') == std::wstring::npos) {
        return;
    }

    size_t prefixLen = 0;
    if (path.size() >= 7 && path[0] == L'\\' &&
        (path[1] == L'\\' || path[1] == L'?') &&
        (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\' &&
        IsDriveLetter(path[4]) && path[5] == L':' && IsDirectorySeparator(path[6])) {
        prefixLen = 4;
    } else if (!(path.size() >= 3 && IsDriveLetter(path[0]) &&
                 path[1] == L':' && IsDirectorySeparator(path[2]))) {
        return;
    }

    const DWORD savedLastError = GetLastError();
    // Detoured_IsDisabled() checks `gt_DetouredCount != 1`. Two nested scopes
    // guarantee gt_DetouredCount >= 2 whether called from inside a top-level
    // detour (1 -> 3) or outside any detour (0 -> 2), so GetLongPathNameW's
    // internal directory queries bypass detours without recursion or reports.
    DetouredScope suppressDetoursOuter;
    DetouredScope suppressDetoursInner;

    std::wstring prefix = path.substr(0, prefixLen);
    std::wstring body = path.substr(prefixLen);
    for (wchar_t& ch : body) {
        if (ch == L'/') ch = L'\\';
    }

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
        std::wstring expanded;
        if (TryGetLongDriveBodyUnintercepted(body, expanded)) {
            body = std::move(expanded);
        } else {
            size_t cut = body.rfind(L'\\');
            while (cut != std::wstring::npos && cut > 2 && firstTilde < cut) {
                std::wstring anc = body.substr(0, cut);
                std::wstring expandedAnc;
                if (TryGetLongDriveBodyUnintercepted(anc, expandedAnc)) {
                    body = expandedAnc + body.substr(cut);
                    break;
                }
                cut = body.rfind(L'\\', cut - 1);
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

CanonicalizedPath CanonicalizedPath::Canonicalize(wchar_t const* noncanonicalPath) {
    PathType pathType;
    std::wstring fullPath;
    std::wstring rewrittenAlias;
    if (TryNormalizeVolumeOrDeviceAlias(noncanonicalPath, rewrittenAlias)) {
        noncanonicalPath = rewrittenAlias.c_str();
    }
    if (IsWin32NtPathName(noncanonicalPath)) {
        // Normalize any "." / ".." segments and forward slashes inside \\?\ / \??\ paths
        // when they carry a drive root so \??\C:\ws\sub\..\secret.txt or Volume-GUID/NT-device
        // aliases rewritten above cannot evade manifest lookup via dot segments.
        std::wstring ntPath(noncanonicalPath);
        if (ntPath.size() >= 7 && IsDriveLetter(ntPath[4]) && ntPath[5] == L':' && IsDirectorySeparator(ntPath[6])) {
            bool needsResolve = false;
            for (size_t i = 4; i < ntPath.size(); ++i) {
                if (ntPath[i] == L'/') {
                    ntPath[i] = L'\\';
                }
                if (ntPath[i] == L'.' && (i == 4 || ntPath[i - 1] == L'\\') &&
                    (i + 1 == ntPath.size() || ntPath[i + 1] == L'\\' ||
                     (ntPath[i + 1] == L'.' && (i + 2 == ntPath.size() || ntPath[i + 2] == L'\\')))) {
                    needsResolve = true;
                }
            }
            if (needsResolve) {
                std::wstring plainResolved;
                if (GetFullPath(ntPath.c_str() + 4, plainResolved) == ERROR_SUCCESS) {
                    ntPath = ntPath.substr(0, 4) + plainResolved;
                }
            }
        }
        pathType = PathType::Win32Nt;
        fullPath = std::move(ntPath);
    }
    else {
        // The path is not a Win32-NT pathname so it is subject to GetFullPathName canonicalization by the kernel.
        // So, C:\foo\..\bar becomes C:\bar. But also \\.\C:\foo\..\bar becomes \\.\C:\bar ; note that the local device (\\.\)
        // prefix is preserved. That's fine for reporting (we keep it as m_canonicalizedPath), but for computing special cases
        // and traversing the manifest tree, we should further canonicalize to the plain C:\bar (C: is in the tree, \\.\ isn't understood). 
        // Note that even non-drive-letter devices like \\.\nul, \\.\Harddisk0Partition1, etc. can safely become nul and Harddisk0Partition1 respectively; 
        // imagine the manifest tree root as implicitly \??\ (the session's DosDevices namespace).

        DWORD error = GetFullPath(noncanonicalPath, fullPath);
        if (error != ERROR_SUCCESS) {
            return CanonicalizedPath();
        }

        // Note that GetFullPath("nul") == "\\.\nul" (similar for other classic devices), so we check for the local device type after that step.
        pathType = IsLocalDevicePathName(fullPath.c_str()) ? PathType::LocalDevice : PathType::Win32;
    }

    ExpandShortDrivePathBestEffort(fullPath);
    return CanonicalizedPath(pathType, std::move(fullPath));
}

CanonicalizedPath CanonicalizedPath::Extend(wchar_t const* additionalComponents, size_t* extensionStartIndex) const {
    assert(additionalComponents);
    assert(!IsNull() && m_value);
    while (IsDirectorySeparator(additionalComponents[0])) {
        additionalComponents++;
    }

    std::wstring extended{};
    extended.reserve(wcslen(additionalComponents) + Length() + 1);
    extended.append(*m_value);

    if (!extended.empty() && !IsDirectorySeparator(extended.back())) {
        extended.push_back(NT_DIRECTORY_SEPARATOR);
    }

    if (extensionStartIndex != nullptr) {
        *extensionStartIndex = extended.size();
    }

    extended.append(additionalComponents);
    if (extensionStartIndex == nullptr && wcschr(additionalComponents, L'~') != nullptr) {
        ExpandShortDrivePathBestEffort(extended);
    }

    return CanonicalizedPath(Type, std::move(extended));
}

wchar_t const* CanonicalizedPath::GetLastComponent() const {
    if (IsNull()) {
        return nullptr;
    }
    else {
        wchar_t const* str = GetPathString();
        size_t lastPathSeparatorOrNullIndex = FindFinalPathSeparator(str);

        if (str[lastPathSeparatorOrNullIndex] == L'\0') {
            return &str[lastPathSeparatorOrNullIndex];
        }
        else {
            return &str[lastPathSeparatorOrNullIndex + 1];
        }
    }
}

CanonicalizedPath CanonicalizedPath::RemoveLastComponent() const {
    assert(!IsNull() && m_value);

    // If the last path separator is at zero-based index N, we want the preceding N characters.
    // If there are no path separators (or a path separator at index 0), we want a zero length string.
    size_t lastSeparatorIndex = FindFinalPathSeparator(m_value->c_str());
    size_t rootLength = GetRootLength(m_value->c_str());
    size_t length = lastSeparatorIndex < rootLength ? rootLength : lastSeparatorIndex;

    return CanonicalizedPath(Type, m_value->substr(0, length));
}
