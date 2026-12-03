#include "tests/probe/probe_registry.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>

#include <cstdint>
#include <cwchar>
#include <string>
#include <vector>

#include "tests/probe/probe_support.h"

#ifndef FILE_OPEN
#define FILE_OPEN 0x00000001
#endif
#ifndef FILE_OPEN_IF
#define FILE_OPEN_IF 0x00000003
#endif

namespace probe {
namespace {

int DoConnect(const wchar_t* host, const wchar_t* portStr) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    char hostA[256];
    WideCharToMultiByte(CP_ACP, 0, host, -1, hostA, sizeof(hostA), nullptr, nullptr);
    unsigned short port = static_cast<unsigned short>(_wtoi(portStr));

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (InetPtonA(AF_INET, hostA, &addr.sin_addr) != 1) {
        closesocket(s);
        WSACleanup();
        return kBadUsage;
    }

    int r = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    int e = (r == 0) ? 0 : WSAGetLastError();
    closesocket(s);
    WSACleanup();

    if (r == 0) return kOk;
    return (e == WSAEACCES) ? kDenied : kOk;
}

int DoConnectEx(const wchar_t* host, const wchar_t* portStr) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
        int e = WSAGetLastError();
        closesocket(s);
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    struct GuidPod {
        uint32_t Data1;
        uint16_t Data2;
        uint16_t Data3;
        uint8_t Data4[8];
    };
    static const GuidPod kConnectExGuid = {
        0x25a207b9, 0xddf3, 0x4660, {0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e}};
    using ConnectExFn = BOOL(PASCAL*)(SOCKET, const sockaddr*, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED);
    ConnectExFn pConnectEx = nullptr;
    DWORD bytes = 0;
    constexpr DWORD kSioGetExtFnPtr = 0xC8000006;
    if (WSAIoctl(s, kSioGetExtFnPtr,
                 const_cast<GuidPod*>(&kConnectExGuid), sizeof(kConnectExGuid),
                 &pConnectEx, sizeof(pConnectEx), &bytes, nullptr, nullptr) != 0 ||
        pConnectEx == nullptr) {
        int e = WSAGetLastError();
        closesocket(s);
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }

    char hostA[256]{};
    WideCharToMultiByte(CP_ACP, 0, host, -1, hostA, sizeof(hostA), nullptr, nullptr);
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(static_cast<unsigned short>(_wtoi(portStr)));
    if (InetPtonA(AF_INET, hostA, &remote.sin_addr) != 1) {
        closesocket(s);
        WSACleanup();
        return kBadUsage;
    }

    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    BOOL ok = pConnectEx(s, reinterpret_cast<sockaddr*>(&remote), sizeof(remote),
                         nullptr, 0, nullptr, &ov);
    int e = ok ? 0 : WSAGetLastError();
    if (!ok && e == ERROR_IO_PENDING) {
        WaitForSingleObject(ov.hEvent, 200);
        e = 0;
    }
    CloseHandle(ov.hEvent);
    closesocket(s);
    WSACleanup();
    return (e == WSAEACCES || e == ERROR_ACCESS_DENIED) ? kDenied : kOk;
}

int DoClearEnvSpawnConnect(const wchar_t* childExe, const wchar_t* host, const wchar_t* portStr) {
    SetEnvironmentVariableW(L"BAZEL_SANDBOX_NETWORK", nullptr);
    SetEnvironmentVariableW(L"BAZEL_SANDBOX_NET", L"allow");
    std::wstring cmd = L"\"";
    cmd += childExe;
    cmd += L"\" connect ";
    cmd += host;
    cmd += L" ";
    cmd += portStr;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(L'\0');
    if (!CreateProcessW(childExe, mutableCmd.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &si, &pi)) {
        return MapLastError();
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = kOtherError;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

int DoOpenAfd() {
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
    if (ntCreateFile == nullptr) return kOtherError;

    const wchar_t* kAfd = L"\\Device\\Afd\\Endpoint";
    UNICODE_STRING us;
    us.Buffer = const_cast<wchar_t*>(kAfd);
    us.Length = static_cast<USHORT>(wcslen(kAfd) * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>(us.Length + sizeof(wchar_t));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE h = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, nullptr,
        0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, nullptr, 0);
    if (st == 0 && h != nullptr) CloseHandle(h);
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    return kOk;
}

int DoOpenAfdRelative() {
    using NtOpenDirectoryObjectFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    using NtCreateFileFn = NTSTATUS(NTAPI*)(
        PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
        PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntOpenDir = reinterpret_cast<NtOpenDirectoryObjectFn>(
        GetProcAddress(ntdll, "NtOpenDirectoryObject"));
    auto ntCreateFile = reinterpret_cast<NtCreateFileFn>(
        GetProcAddress(ntdll, "NtCreateFile"));
    if (ntOpenDir == nullptr || ntCreateFile == nullptr) return kOtherError;

    const wchar_t kDevDir[] = L"\\Device";
    UNICODE_STRING usDir{};
    usDir.Buffer = const_cast<wchar_t*>(kDevDir);
    usDir.Length = sizeof(kDevDir) - sizeof(wchar_t);
    usDir.MaximumLength = sizeof(kDevDir);
    OBJECT_ATTRIBUTES oaDir;
    InitializeObjectAttributes(&oaDir, &usDir, OBJ_CASE_INSENSITIVE, nullptr, nullptr);

    HANDLE hDevDir = nullptr;
    NTSTATUS stDir = ntOpenDir(&hDevDir, 0x0003, &oaDir);
    if (stDir != 0 || hDevDir == nullptr) return kOtherError;

    const wchar_t kRelAfd[] = L"Afd\\Endpoint";
    UNICODE_STRING usRel{};
    usRel.Buffer = const_cast<wchar_t*>(kRelAfd);
    usRel.Length = sizeof(kRelAfd) - sizeof(wchar_t);
    usRel.MaximumLength = sizeof(kRelAfd);
    OBJECT_ATTRIBUTES oaRel;
    InitializeObjectAttributes(&oaRel, &usRel, OBJ_CASE_INSENSITIVE, hDevDir, nullptr);

    HANDLE hAfd = nullptr;
    IO_STATUS_BLOCK iosb{};
    NTSTATUS st = ntCreateFile(
        &hAfd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oaRel, &iosb,
        nullptr, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF, 0, nullptr, 0);
    if (hAfd != nullptr) CloseHandle(hAfd);
    CloseHandle(hDevDir);
    if (st == static_cast<NTSTATUS>(0xC0000022L)) return kDenied;
    return kOk;
}

int DoConnect6(const wchar_t* host6, const wchar_t* portStr) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }
    DWORD v6only = 0;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));

    sockaddr_in6 addr6{};
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons(static_cast<unsigned short>(_wtoi(portStr)));
    if (InetPtonW(AF_INET6, host6, &addr6.sin6_addr) != 1) {
        closesocket(s);
        WSACleanup();
        return kBadUsage;
    }
    int r = connect(s, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6));
    int e = (r == 0) ? 0 : WSAGetLastError();
    closesocket(s);
    WSACleanup();
    if (r == 0) return kOk;
    return (e == WSAEACCES) ? kDenied : kOk;
}

int DoCheckLocalName(const wchar_t* nodename) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return (WSAGetLastError() == WSAEACCES) ? kDenied : kOtherError;
    }
    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    PADDRINFOW res = nullptr;
    int gai = GetAddrInfoW(nodename, L"9", &hints, &res);
    if (res != nullptr) FreeAddrInfoW(res);

    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        int e = WSAGetLastError();
        WSACleanup();
        return (e == WSAEACCES) ? kDenied : kOtherError;
    }
    DWORD v6only = 0;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
    wchar_t nodeMut[256]{};
    wcsncpy_s(nodeMut, nodename, _TRUNCATE);
    wchar_t portMut[] = L"9";
    SOCKADDR_STORAGE localAddr{}, remoteAddr{};
    DWORD localLen = sizeof(localAddr), remoteLen = sizeof(remoteAddr);
    timeval tv{0, 100000};
    BOOL cbn = WSAConnectByNameW(
        s, nodeMut, portMut, &localLen, reinterpret_cast<LPSOCKADDR>(&localAddr),
        &remoteLen, reinterpret_cast<LPSOCKADDR>(&remoteAddr), &tv, nullptr);
    int cbnErr = cbn ? 0 : WSAGetLastError();
    closesocket(s);
    WSACleanup();

    if (cbnErr == WSAEACCES) return kDenied;
    if (gai == 0) return kOk;
    return (gai == WSAHOST_NOT_FOUND) ? kNotFound : kOtherError;
}

}  // namespace

void RegisterNetworkProbes(ProbeRegistry& reg) {
    reg.Register2(L"connect", DoConnect, L"usage: probe connect <host> <port>");
    reg.Register2(L"connectex", DoConnectEx);
    reg.Register3(L"clearenvconnect", DoClearEnvSpawnConnect);
    reg.Register0(L"openafd", DoOpenAfd);
    reg.Register0(L"openafdrel", DoOpenAfdRelative);
    reg.Register2(L"connect6", DoConnect6);
    reg.Register1(L"checklocalname", DoCheckLocalName);
}

}  // namespace probe
