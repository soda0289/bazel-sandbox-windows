// Winsock detours implementing BazelSandbox's -N / -n network sandboxing.
//
// This translation unit is compiled WITHOUT the vendored stdafx.h force-include
// so that <winsock2.h> is included before <windows.h> (the reverse order is a
// hard compile error). Everything Winsock-typed stays local to this file; the
// public interface in network_detours.h uses only plain types.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>

#include <windows.h>
#include <detours.h>

#include <atomic>
#include <cstring>
#include <cwchar>

#include "network_detours.h"

namespace bazelsandbox {
namespace {

// The policy in effect for this process. Written once during attach (before any
// child code runs) and only read afterwards, so no synchronization is needed.
NetworkPolicy g_policy = NetworkPolicy::Allow;
NetworkDenialCallback g_onDeny = nullptr;
bool g_attached = false;

// ---- real function pointers -------------------------------------------------
using Connect_t = decltype(&::connect);
using WSAConnect_t = decltype(&::WSAConnect);
using WSAConnectByNameW_t = decltype(&::WSAConnectByNameW);
using WSAConnectByNameA_t = decltype(&::WSAConnectByNameA);
using WSAConnectByList_t = decltype(&::WSAConnectByList);
using Sendto_t = decltype(&::sendto);
using WSASendTo_t = decltype(&::WSASendTo);
using WSASendMsg_t = decltype(&::WSASendMsg);
using WSAIoctl_t = decltype(&::WSAIoctl);
using Bind_t = decltype(&::bind);
using Getaddrinfo_t = decltype(&::getaddrinfo);
using GetAddrInfoW_t = decltype(&::GetAddrInfoW);
using GetAddrInfoExW_t = decltype(&::GetAddrInfoExW);
using GetAddrInfoExA_t = decltype(&::GetAddrInfoExA);
using Gethostbyname_t = decltype(&::gethostbyname);

Connect_t Real_connect = ::connect;
WSAConnect_t Real_WSAConnect = ::WSAConnect;
WSAConnectByNameW_t Real_WSAConnectByNameW = ::WSAConnectByNameW;
WSAConnectByNameA_t Real_WSAConnectByNameA = ::WSAConnectByNameA;
WSAConnectByList_t Real_WSAConnectByList = ::WSAConnectByList;
Sendto_t Real_sendto = ::sendto;
WSASendTo_t Real_WSASendTo = ::WSASendTo;
WSASendMsg_t Real_WSASendMsg = ::WSASendMsg;
WSAIoctl_t Real_WSAIoctl = ::WSAIoctl;
Bind_t Real_bind = ::bind;
Getaddrinfo_t Real_getaddrinfo = ::getaddrinfo;
GetAddrInfoW_t Real_GetAddrInfoW = ::GetAddrInfoW;
GetAddrInfoExW_t Real_GetAddrInfoExW = ::GetAddrInfoExW;
GetAddrInfoExA_t Real_GetAddrInfoExA = ::GetAddrInfoExA;
Gethostbyname_t Real_gethostbyname = ::gethostbyname;

// Provider extension pointers retrieved dynamically via WSAIoctl
// (SIO_GET_EXTENSION_FUNCTION_POINTER) by async runtimes (Go, Rust/tokio,
// Node/libuv, .NET).
std::atomic<LPFN_CONNECTEX> g_realConnectEx{nullptr};
std::atomic<LPFN_WSASENDMSG> g_realExtWSASendMsg{nullptr};

// ---- policy helpers ---------------------------------------------------------

// A destination address is "loopback" if it is 127.0.0.0/8 (IPv4) or ::1 (IPv6).
// Non-IP families (AF_UNIX and friends) are treated as local and allowed.
bool IsLoopbackAddr(const sockaddr* sa, int len) {
    if (sa == nullptr || len < static_cast<int>(sizeof(sa->sa_family))) {
        // No address to inspect (e.g. connectionless send with null dest).
        return true;
    }
    if (sa->sa_family == AF_INET) {
        if (len < static_cast<int>(sizeof(sockaddr_in))) return false;
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(sa);
        // 127.0.0.0/8 -> high-order octet == 127.
        return (ntohl(s4->sin_addr.s_addr) >> 24) == 127;
    }
    if (sa->sa_family == AF_INET6) {
        if (len < static_cast<int>(sizeof(sockaddr_in6))) return false;
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
        if (IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr) != 0) return true;
        // Dual-stack sockets (Java, .NET DualMode, Node) connect to IPv4
        // loopback using IPv4-mapped IPv6 addresses (::ffff:127.x.y.z).
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) != 0) {
            return s6->sin6_addr.u.Byte[12] == 127;
        }
        return false;
    }
    // AF_UNIX / AF_BTH / etc.: local transports, not "the network".
    return true;
}

// Whether an outbound connection/send/bind to the given address is permitted.
bool AddrAllowed(const sockaddr* sa, int len) {
    switch (g_policy) {
        case NetworkPolicy::Allow:
            return true;
        case NetworkPolicy::BlockAll:
            return false;  // even loopback is blocked (-n has no loopback)
        case NetworkPolicy::LoopbackOnly:
        default:
            return IsLoopbackAddr(sa, len);
    }
}

// A host name is "local" if it resolves within the machine: literal loopback
// addresses or the well-known localhost aliases. Used to keep localhost name
// resolution working under -N while blocking outbound DNS.
bool IsLocalNameW(const wchar_t* name) {
    if (name == nullptr || name[0] == L'\0') {
        // Null/empty node (AI_PASSIVE bind lookups) is local.
        return true;
    }
    if (_wcsicmp(name, L"localhost") == 0) return true;
    if (_wcsicmp(name, L"ip6-localhost") == 0) return true;
    in_addr a4{};
    if (InetPtonW(AF_INET, name, &a4) == 1) {
        return (ntohl(a4.s_addr) >> 24) == 127;
    }
    in6_addr a6{};
    if (InetPtonW(AF_INET6, name, &a6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&a6) != 0 ||
               (IN6_IS_ADDR_V4MAPPED(&a6) != 0 && a6.u.Byte[12] == 127);
    }
    return false;
}

bool IsLocalNameA(const char* name) {
    if (name == nullptr || name[0] == '\0') return true;
    if (_stricmp(name, "localhost") == 0) return true;
    if (_stricmp(name, "ip6-localhost") == 0) return true;
    in_addr a4{};
    if (InetPtonA(AF_INET, name, &a4) == 1) {
        return (ntohl(a4.s_addr) >> 24) == 127;
    }
    in6_addr a6{};
    if (InetPtonA(AF_INET6, name, &a6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&a6) != 0 ||
               (IN6_IS_ADDR_V4MAPPED(&a6) != 0 && a6.u.Byte[12] == 127);
    }
    return false;
}

bool NameResolutionAllowed(bool isLocalName) {
    switch (g_policy) {
        case NetworkPolicy::Allow:
            return true;
        case NetworkPolicy::BlockAll:
            return false;  // no DNS, not even localhost
        case NetworkPolicy::LoopbackOnly:
        default:
            return isLocalName;
    }
}

void ReportSockaddrDenied(const wchar_t* op, const sockaddr* sa, int len,
                          unsigned long err) {
    if (g_onDeny == nullptr) return;
    wchar_t buf[128];
    buf[0] = L'\0';
    if (sa == nullptr || len < static_cast<int>(sizeof(sa->sa_family))) {
        wcscpy_s(buf, L"<unspecified>");
    } else if (sa->sa_family == AF_INET &&
               len >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(sa);
        wchar_t ip[INET_ADDRSTRLEN] = {};
        if (InetNtopW(AF_INET, &s4->sin_addr, ip, INET_ADDRSTRLEN) != nullptr) {
            swprintf_s(buf, L"%s:%u", ip,
                       static_cast<unsigned>(ntohs(s4->sin_port)));
        } else {
            wcscpy_s(buf, L"af_inet");
        }
    } else if (sa->sa_family == AF_INET6 &&
               len >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
        wchar_t ip[INET6_ADDRSTRLEN] = {};
        if (InetNtopW(AF_INET6, &s6->sin6_addr, ip, INET6_ADDRSTRLEN) != nullptr) {
            swprintf_s(buf, L"[%s]:%u", ip,
                       static_cast<unsigned>(ntohs(s6->sin6_port)));
        } else {
            wcscpy_s(buf, L"af_inet6");
        }
    } else if (sa->sa_family == AF_UNIX) {
        wcscpy_s(buf, L"af_unix");
    } else {
        swprintf_s(buf, L"af=%u", static_cast<unsigned>(sa->sa_family));
    }
    g_onDeny(op, buf, err);
}

void ReportHostDeniedW(const wchar_t* op, const wchar_t* host,
                       const wchar_t* service, unsigned long err) {
    if (g_onDeny == nullptr) return;
    wchar_t buf[256];
    const wchar_t* h = (host != nullptr && host[0] != L'\0') ? host : L"<local>";
    if (service != nullptr && service[0] != L'\0') {
        _snwprintf_s(buf, _TRUNCATE, L"%s:%s", h, service);
    } else {
        _snwprintf_s(buf, _TRUNCATE, L"%s", h);
    }
    g_onDeny(op, buf, err);
}

void ReportHostDeniedA(const wchar_t* op, const char* host, const char* service,
                       unsigned long err) {
    if (g_onDeny == nullptr) return;
    wchar_t whost[192] = {};
    wchar_t wsvc[64] = {};
    if (host != nullptr && host[0] != '\0') {
        MultiByteToWideChar(CP_ACP, 0, host, -1, whost, 191);
    }
    if (service != nullptr && service[0] != '\0') {
        MultiByteToWideChar(CP_ACP, 0, service, -1, wsvc, 63);
    }
    ReportHostDeniedW(op, whost[0] != L'\0' ? whost : nullptr,
                      wsvc[0] != L'\0' ? wsvc : nullptr, err);
}

// ---- detour implementations -------------------------------------------------

int WSAAPI Detoured_connect(SOCKET s, const sockaddr* name, int namelen) {
    if (!AddrAllowed(name, namelen)) {
        ReportSockaddrDenied(L"connect", name, namelen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return Real_connect(s, name, namelen);
}

int WSAAPI Detoured_WSAConnect(SOCKET s, const sockaddr* name, int namelen,
                               LPWSABUF lpCallerData, LPWSABUF lpCalleeData,
                               LPQOS lpSQOS, LPQOS lpGQOS) {
    if (!AddrAllowed(name, namelen)) {
        ReportSockaddrDenied(L"WSAConnect", name, namelen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return Real_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS,
                           lpGQOS);
}

int WSAAPI Detoured_sendto(SOCKET s, const char* buf, int len, int flags,
                           const sockaddr* to, int tolen) {
    if (!AddrAllowed(to, tolen)) {
        ReportSockaddrDenied(L"sendto", to, tolen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return Real_sendto(s, buf, len, flags, to, tolen);
}

int WSAAPI Detoured_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                              LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
                              const sockaddr* lpTo, int iTolen,
                              LPWSAOVERLAPPED lpOverlapped,
                              LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (!AddrAllowed(lpTo, iTolen)) {
        ReportSockaddrDenied(L"WSASendTo", lpTo, iTolen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return Real_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent,
                          dwFlags, lpTo, iTolen, lpOverlapped,
                          lpCompletionRoutine);
}

int WSAAPI Detoured_bind(SOCKET s, const sockaddr* name, int namelen) {
    if (g_policy == NetworkPolicy::Allow) {
        return Real_bind(s, name, namelen);
    }
    if (g_policy == NetworkPolicy::BlockAll) {
        ReportSockaddrDenied(L"bind", name, namelen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    // LoopbackOnly (-N): real runtimes (.NET ConnectAsync/TcpListener, Java
    // ServerSocket, Go net.Listen, Node http.Server, Python socket) routinely
    // bind wildcard INADDR_ANY (0.0.0.0) or in6addr_any (::) before ConnectEx
    // or listen(). Rewrite single-stack wildcard binds to loopback (avoiding
    // LAN exposure and Windows Defender Firewall prompts), and permit dual-stack
    // [::] (IPV6_V6ONLY == 0) so both 127.0.0.1 and ::1 reach local test servers.
    if (name != nullptr && namelen >= static_cast<int>(sizeof(sockaddr_in)) &&
        name->sa_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const sockaddr_in*>(name);
        if (s4->sin_addr.s_addr == htonl(INADDR_ANY)) {
            sockaddr_in loop4 = *s4;
            loop4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            return Real_bind(s, reinterpret_cast<const sockaddr*>(&loop4),
                             sizeof(loop4));
        }
    } else if (name != nullptr &&
               namelen >= static_cast<int>(sizeof(sockaddr_in6)) &&
               name->sa_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr) != 0) {
            DWORD v6only = 1;
            int optlen = sizeof(v6only);
            if (getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY,
                           reinterpret_cast<char*>(&v6only), &optlen) == 0 &&
                v6only == 0) {
                return Real_bind(s, name, namelen);
            }
            sockaddr_in6 loop6 = *s6;
            loop6.sin6_addr = in6addr_loopback;
            return Real_bind(s, reinterpret_cast<const sockaddr*>(&loop6),
                             sizeof(loop6));
        }
    }
    if (!AddrAllowed(name, namelen)) {
        ReportSockaddrDenied(L"bind", name, namelen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return Real_bind(s, name, namelen);
}

int WSAAPI Detoured_getaddrinfo(PCSTR pNodeName, PCSTR pServiceName,
                                const ADDRINFOA* pHints, PADDRINFOA* ppResult) {
    if (!NameResolutionAllowed(IsLocalNameA(pNodeName))) {
        if (ppResult != nullptr) *ppResult = nullptr;
        ReportHostDeniedA(L"getaddrinfo", pNodeName, pServiceName, WSAHOST_NOT_FOUND);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return Real_getaddrinfo(pNodeName, pServiceName, pHints, ppResult);
}

int WSAAPI Detoured_GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName,
                                 const ADDRINFOW* pHints, PADDRINFOW* ppResult) {
    if (!NameResolutionAllowed(IsLocalNameW(pNodeName))) {
        if (ppResult != nullptr) *ppResult = nullptr;
        ReportHostDeniedW(L"GetAddrInfoW", pNodeName, pServiceName, WSAHOST_NOT_FOUND);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return Real_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
}

BOOL WSAAPI Detoured_WSAConnectByNameW(SOCKET s, LPWSTR nodename,
                                       LPWSTR servicename, LPDWORD LocalAddressLength,
                                       LPSOCKADDR LocalAddress,
                                       LPDWORD RemoteAddressLength,
                                       LPSOCKADDR RemoteAddress,
                                       const struct timeval* timeout,
                                       LPWSAOVERLAPPED Reserved) {
    if (!NameResolutionAllowed(IsLocalNameW(nodename))) {
        ReportHostDeniedW(L"WSAConnectByNameW", nodename, servicename, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return FALSE;
    }
    return Real_WSAConnectByNameW(s, nodename, servicename, LocalAddressLength,
                                  LocalAddress, RemoteAddressLength,
                                  RemoteAddress, timeout, Reserved);
}

BOOL WSAAPI Detoured_WSAConnectByNameA(SOCKET s, LPCSTR nodename,
                                       LPCSTR servicename, LPDWORD LocalAddressLength,
                                       LPSOCKADDR LocalAddress,
                                       LPDWORD RemoteAddressLength,
                                       LPSOCKADDR RemoteAddress,
                                       const struct timeval* timeout,
                                       LPWSAOVERLAPPED Reserved) {
    if (!NameResolutionAllowed(IsLocalNameA(nodename))) {
        ReportHostDeniedA(L"WSAConnectByNameA", nodename, servicename, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return FALSE;
    }
    return Real_WSAConnectByNameA(s, nodename, servicename, LocalAddressLength,
                                  LocalAddress, RemoteAddressLength,
                                  RemoteAddress, timeout, Reserved);
}

BOOL WSAAPI Detoured_WSAConnectByList(SOCKET s, PSOCKET_ADDRESS_LIST SocketAddress,
                                      LPDWORD LocalAddressLength,
                                      LPSOCKADDR LocalAddress,
                                      LPDWORD RemoteAddressLength,
                                      LPSOCKADDR RemoteAddress,
                                      const struct timeval* timeout,
                                      LPWSAOVERLAPPED Reserved) {
    if (SocketAddress == nullptr || SocketAddress->iAddressCount <= 0) {
        if (g_policy == NetworkPolicy::BlockAll) {
            ReportSockaddrDenied(L"WSAConnectByList", nullptr, 0, WSAEACCES);
            WSASetLastError(WSAEACCES);
            return FALSE;
        }
    } else {
        for (INT i = 0; i < SocketAddress->iAddressCount; i++) {
            const SOCKET_ADDRESS& a = SocketAddress->Address[i];
            if (!AddrAllowed(a.lpSockaddr, a.iSockaddrLength)) {
                ReportSockaddrDenied(L"WSAConnectByList", a.lpSockaddr,
                                     a.iSockaddrLength, WSAEACCES);
                WSASetLastError(WSAEACCES);
                return FALSE;
            }
        }
    }
    return Real_WSAConnectByList(s, SocketAddress, LocalAddressLength, LocalAddress,
                                 RemoteAddressLength, RemoteAddress, timeout,
                                 Reserved);
}

int WSAAPI Detoured_WSASendMsg(SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags,
                               LPDWORD lpNumberOfBytesSent,
                               LPWSAOVERLAPPED lpOverlapped,
                               LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (g_policy == NetworkPolicy::BlockAll ||
        (lpMsg != nullptr && lpMsg->name != nullptr &&
         !AddrAllowed(lpMsg->name, lpMsg->namelen))) {
        if (g_onDeny != nullptr) {
            ReportSockaddrDenied(L"WSASendMsg",
                                 lpMsg != nullptr ? lpMsg->name : nullptr,
                                 lpMsg != nullptr ? lpMsg->namelen : 0, WSAEACCES);
        }
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    return Real_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent, lpOverlapped,
                           lpCompletionRoutine);
}

BOOL PASCAL Detoured_ConnectEx(SOCKET s, const sockaddr* name, int namelen,
                               PVOID lpSendBuffer, DWORD dwSendDataLength,
                               LPDWORD lpdwBytesSent, LPOVERLAPPED lpOverlapped) {
    if (!AddrAllowed(name, namelen)) {
        ReportSockaddrDenied(L"ConnectEx", name, namelen, WSAEACCES);
        WSASetLastError(WSAEACCES);
        return FALSE;
    }
    LPFN_CONNECTEX realFn = g_realConnectEx.load(std::memory_order_acquire);
    if (realFn == nullptr) {
        WSASetLastError(WSAEOPNOTSUPP);
        return FALSE;
    }
    return realFn(s, name, namelen, lpSendBuffer, dwSendDataLength,
                  lpdwBytesSent, lpOverlapped);
}

INT PASCAL Detoured_ExtWSASendMsg(SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags,
                                  LPDWORD lpNumberOfBytesSent,
                                  LPWSAOVERLAPPED lpOverlapped,
                                  LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (g_policy == NetworkPolicy::BlockAll ||
        (lpMsg != nullptr && lpMsg->name != nullptr &&
         !AddrAllowed(lpMsg->name, lpMsg->namelen))) {
        if (g_onDeny != nullptr) {
            ReportSockaddrDenied(L"WSASendMsg",
                                 lpMsg != nullptr ? lpMsg->name : nullptr,
                                 lpMsg != nullptr ? lpMsg->namelen : 0, WSAEACCES);
        }
        WSASetLastError(WSAEACCES);
        return SOCKET_ERROR;
    }
    LPFN_WSASENDMSG realFn = g_realExtWSASendMsg.load(std::memory_order_acquire);
    if (realFn == nullptr) {
        WSASetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    }
    return realFn(s, lpMsg, dwFlags, lpNumberOfBytesSent, lpOverlapped,
                  lpCompletionRoutine);
}

int WSAAPI Detoured_WSAIoctl(SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer,
                             DWORD cbInBuffer, LPVOID lpvOutBuffer,
                             DWORD cbOutBuffer, LPDWORD lpcbBytesReturned,
                             LPWSAOVERLAPPED lpOverlapped,
                             LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    int rc = Real_WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer,
                           lpvOutBuffer, cbOutBuffer, lpcbBytesReturned,
                           lpOverlapped, lpCompletionRoutine);
    if (rc == 0 && dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER &&
        lpvInBuffer != nullptr && cbInBuffer >= sizeof(GUID) &&
        lpvOutBuffer != nullptr) {
        GUID guid{};
        std::memcpy(&guid, lpvInBuffer, sizeof(GUID));
        const GUID kConnectExGuid = WSAID_CONNECTEX;
        const GUID kWSASendMsgGuid = WSAID_WSASENDMSG;
        if (IsEqualGUID(guid, kConnectExGuid) &&
            cbOutBuffer >= sizeof(LPFN_CONNECTEX)) {
            LPFN_CONNECTEX realFn = nullptr;
            std::memcpy(&realFn, lpvOutBuffer, sizeof(realFn));
            if (realFn != nullptr && realFn != &Detoured_ConnectEx) {
                g_realConnectEx.store(realFn, std::memory_order_release);
                LPFN_CONNECTEX hookFn = &Detoured_ConnectEx;
                std::memcpy(lpvOutBuffer, &hookFn, sizeof(hookFn));
            }
        } else if (IsEqualGUID(guid, kWSASendMsgGuid) &&
                   cbOutBuffer >= sizeof(LPFN_WSASENDMSG)) {
            LPFN_WSASENDMSG realFn = nullptr;
            std::memcpy(&realFn, lpvOutBuffer, sizeof(realFn));
            if (realFn != nullptr && realFn != &Detoured_ExtWSASendMsg) {
                g_realExtWSASendMsg.store(realFn, std::memory_order_release);
                LPFN_WSASENDMSG hookFn = &Detoured_ExtWSASendMsg;
                std::memcpy(lpvOutBuffer, &hookFn, sizeof(hookFn));
            }
        }
    }
    return rc;
}

INT WSAAPI Detoured_GetAddrInfoExW(PCWSTR pName, PCWSTR pServiceName,
                                   DWORD dwNameSpace, LPGUID lpNspId,
                                   const ADDRINFOEXW* hints,
                                   PADDRINFOEXW* ppResult,
                                   struct timeval* timeout,
                                   LPOVERLAPPED lpOverlapped,
                                   LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
                                   LPHANDLE lpNameHandle) {
    if (!NameResolutionAllowed(IsLocalNameW(pName))) {
        if (ppResult != nullptr) *ppResult = nullptr;
        ReportHostDeniedW(L"GetAddrInfoExW", pName, pServiceName, WSAHOST_NOT_FOUND);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return Real_GetAddrInfoExW(pName, pServiceName, dwNameSpace, lpNspId, hints,
                               ppResult, timeout, lpOverlapped,
                               lpCompletionRoutine, lpNameHandle);
}

INT WSAAPI Detoured_GetAddrInfoExA(PCSTR pName, PCSTR pServiceName,
                                   DWORD dwNameSpace, LPGUID lpNspId,
                                   const ADDRINFOEXA* hints,
                                   PADDRINFOEXA* ppResult,
                                   struct timeval* timeout,
                                   LPOVERLAPPED lpOverlapped,
                                   LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
                                   LPHANDLE lpNameHandle) {
    if (!NameResolutionAllowed(IsLocalNameA(pName))) {
        if (ppResult != nullptr) *ppResult = nullptr;
        ReportHostDeniedA(L"GetAddrInfoExA", pName, pServiceName, WSAHOST_NOT_FOUND);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return Real_GetAddrInfoExA(pName, pServiceName, dwNameSpace, lpNspId, hints,
                               ppResult, timeout, lpOverlapped,
                               lpCompletionRoutine, lpNameHandle);
}

hostent* WSAAPI Detoured_gethostbyname(const char* name) {
    if (!NameResolutionAllowed(IsLocalNameA(name))) {
        ReportHostDeniedA(L"gethostbyname", name, nullptr, WSAHOST_NOT_FOUND);
        WSASetLastError(WSAHOST_NOT_FOUND);
        return nullptr;
    }
    return Real_gethostbyname(name);
}

}  // namespace

// ---- public API -------------------------------------------------------------

NetworkPolicy GetNetworkPolicy() { return g_policy; }

bool IsAfdDeviceName(const wchar_t* ntPath) {
    if (ntPath == nullptr) return false;
    // Strip a leading NT prefix: "\Device\" or "\??\".
    const wchar_t* p = ntPath;
    if (_wcsnicmp(p, L"\\Device\\", 8) == 0) {
        p += 8;
    } else if (_wcsnicmp(p, L"\\??\\", 4) == 0) {
        p += 4;
    } else {
        return false;
    }
    // Must name the "Afd" device, either exactly or as "Afd\..." (e.g. Endpoint).
    if (_wcsnicmp(p, L"Afd", 3) != 0) return false;
    return p[3] == L'\0' || p[3] == L'\\';
}

bool InitializeAndAttachNetworkDetours(NetworkPolicy policy,
                                       NetworkDenialCallback onDeny) {
    g_policy = policy;
    g_onDeny = onDeny;

    // No restriction -> attach nothing (zero overhead in the common case).
    if (g_policy == NetworkPolicy::Allow || g_attached) {
        return true;
    }

    // Attach the Winsock detours in their own transaction, independent of the
    // file-access detours. ws2_32.dll is guaranteed present because this DLL
    // imports it (the network_detours target links ws2_32), so the Real_*
    // pointers resolved above are valid at attach time. Fail closed if any
    // attach or commit fails.
    if (DetourTransactionBegin() != NO_ERROR) {
        return false;
    }
    DetourUpdateThread(GetCurrentThread());
    bool ok = true;
    auto attach = [&](PVOID* ppPointer, PVOID pDetour) {
        if (ok && DetourAttach(ppPointer, pDetour) != NO_ERROR) {
            ok = false;
        }
    };
    attach(&reinterpret_cast<PVOID&>(Real_connect), Detoured_connect);
    attach(&reinterpret_cast<PVOID&>(Real_WSAConnect), Detoured_WSAConnect);
    attach(&reinterpret_cast<PVOID&>(Real_WSAConnectByNameW), Detoured_WSAConnectByNameW);
    attach(&reinterpret_cast<PVOID&>(Real_WSAConnectByNameA), Detoured_WSAConnectByNameA);
    attach(&reinterpret_cast<PVOID&>(Real_WSAConnectByList), Detoured_WSAConnectByList);
    attach(&reinterpret_cast<PVOID&>(Real_sendto), Detoured_sendto);
    attach(&reinterpret_cast<PVOID&>(Real_WSASendTo), Detoured_WSASendTo);
    attach(&reinterpret_cast<PVOID&>(Real_WSASendMsg), Detoured_WSASendMsg);
    attach(&reinterpret_cast<PVOID&>(Real_WSAIoctl), Detoured_WSAIoctl);
    attach(&reinterpret_cast<PVOID&>(Real_bind), Detoured_bind);
    attach(&reinterpret_cast<PVOID&>(Real_getaddrinfo), Detoured_getaddrinfo);
    attach(&reinterpret_cast<PVOID&>(Real_GetAddrInfoW), Detoured_GetAddrInfoW);
    attach(&reinterpret_cast<PVOID&>(Real_GetAddrInfoExW), Detoured_GetAddrInfoExW);
    attach(&reinterpret_cast<PVOID&>(Real_GetAddrInfoExA), Detoured_GetAddrInfoExA);
    attach(&reinterpret_cast<PVOID&>(Real_gethostbyname), Detoured_gethostbyname);
    if (!ok || DetourTransactionCommit() != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    g_attached = true;
    return true;
}

}  // namespace bazelsandbox
