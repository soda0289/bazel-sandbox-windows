#include <windows.h>

#include <string>

#include "tests/vfs_static_dll.h"

namespace {

bool EqualsOrdinalCi(const std::wstring& a, const std::wstring& b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring NarrowToWide(const char* s) {
    if (s == nullptr || *s == '\0') return std::wstring();
    int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 1) return std::wstring();
    std::wstring w(static_cast<size_t>(n), L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, s, -1, w.data(), n) <= 0) {
        return std::wstring();
    }
    w.resize(static_cast<size_t>(n - 1));
    return w;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (VfsStaticDllMagic() != 42) {
        return 21;
    }

    if (argc >= 3 && EqualsOrdinalCi(argv[1], L"checkmodule")) {
        const std::wstring expectedExe(argv[2]);

        wchar_t exeBufW[2048] = {};
        DWORD gotW = GetModuleFileNameW(nullptr, exeBufW, ARRAYSIZE(exeBufW));
        if (gotW == 0 || gotW >= ARRAYSIZE(exeBufW)) return 22;
        if (!EqualsOrdinalCi(std::wstring(exeBufW, gotW), expectedExe)) return 23;

        char exeBufA[2048] = {};
        DWORD gotA = GetModuleFileNameA(nullptr, exeBufA, ARRAYSIZE(exeBufA));
        if (gotA == 0 || gotA >= ARRAYSIZE(exeBufA)) return 24;
        if (!EqualsOrdinalCi(NarrowToWide(exeBufA), expectedExe)) return 25;

        // Verify small-buffer truncation semantics (ERROR_INSUFFICIENT_BUFFER).
        wchar_t tinyW[4] = {};
        SetLastError(ERROR_SUCCESS);
        DWORD truncW = GetModuleFileNameW(nullptr, tinyW, ARRAYSIZE(tinyW));
        if (truncW != ARRAYSIZE(tinyW) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || tinyW[3] != L'\0') {
            return 26;
        }

        if (argc >= 4) {
            const std::wstring expectedDll(argv[3]);
            HMODULE hDll = GetModuleHandleW(L"vfs_static_dll.dll");
            if (hDll == nullptr) return 27;
            wchar_t dllBufW[2048] = {};
            DWORD dllGotW = GetModuleFileNameW(hDll, dllBufW, ARRAYSIZE(dllBufW));
            if (dllGotW == 0 || dllGotW >= ARRAYSIZE(dllBufW)) return 28;
            if (!EqualsOrdinalCi(std::wstring(dllBufW, dllGotW), expectedDll)) return 29;
        }
    }

    return 0;
}
