#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>

#include "tests/probe/probe_registry.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <thread>
#include <vector>

#include "tests/probe/probe_support.h"

#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE 0x00000001
#endif
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#endif

namespace probe {
namespace {

using NtOpenFileFn = NTSTATUS(NTAPI*)(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions);

using NtCloseFn = NTSTATUS(NTAPI*)(HANDLE Handle);

using NtQueryDirectoryFileFn = NTSTATUS(NTAPI*)(
    HANDLE FileHandle,
    HANDLE Event,
    PIO_APC_ROUTINE ApcRoutine,
    PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass,
    BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName,
    BOOLEAN RestartScan);

#pragma pack(push, 4)
struct ProbeFileNamesInfo {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    ULONG FileNameLength;
    WCHAR FileName[1];
};
#pragma pack(pop)

struct ScopedSyncBarrier {
    SYNCHRONIZATION_BARRIER barrier{};
    bool initialized = false;

    explicit ScopedSyncBarrier(LONG totalThreads) {
        initialized = InitializeSynchronizationBarrier(&barrier, totalThreads, -1) != FALSE;
    }
    ~ScopedSyncBarrier() {
        if (initialized) {
            DeleteSynchronizationBarrier(&barrier);
        }
    }
    void Wait() {
        EnterSynchronizationBarrier(&barrier, 0);
    }
};

std::wstring QuoteArg(const std::wstring& a) {
    std::wstring out = L"\"";
    for (wchar_t c : a) {
        if (c == L'"') out.push_back(L'\\');
        out.push_back(c);
    }
    out.push_back(L'"');
    return out;
}

std::wstring SelfExePath() {
    wchar_t buf[MAX_PATH * 4]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    return std::wstring(buf, n);
}

bool ReadWholeFileBytes(const wchar_t* path, std::string& out) {
    HANDLE h = CreateFileW(
        path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > (16LL << 20)) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    BOOL ok = out.empty() ? TRUE : ReadFile(h, &out[0], static_cast<DWORD>(out.size()), &got, nullptr);
    CloseHandle(h);
    if (!ok || got != out.size()) return false;
    return true;
}

bool AppendMarkerAtomic(const wchar_t* path, const std::string& marker, DWORD creationDisposition) {
    HANDLE h = CreateFileW(
        path, FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, creationDisposition, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    OVERLAPPED ov{};
    ov.Offset = 0xFFFFFFFF;
    ov.OffsetHigh = 0xFFFFFFFF;
    DWORD written = 0;
    BOOL ok = WriteFile(h, marker.data(), static_cast<DWORD>(marker.size()), &written, &ov);
    CloseHandle(h);
    return ok && written == marker.size();
}

// 1. OpenExistingWrite / OpenAlwaysWrite: deterministic single-op copy-up checks.
int DoOpenDispositionAppend(const wchar_t* path, const wchar_t* text, DWORD disposition) {
    int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return kBadUsage;
    std::string utf8(static_cast<size_t>(needed - 1), '\0');
    if (!utf8.empty()) {
        WideCharToMultiByte(CP_UTF8, 0, text, -1, &utf8[0], needed - 1, nullptr, nullptr);
    }
    if (!AppendMarkerAtomic(path, utf8, disposition)) {
        return MapLastError();
    }
    return kOk;
}

int DoOpenAlwaysAppend(const wchar_t* path, const wchar_t* text) {
    return DoOpenDispositionAppend(path, text, OPEN_ALWAYS);
}

int DoOpenExistingAppend(const wchar_t* path, const wchar_t* text) {
    return DoOpenDispositionAppend(path, text, OPEN_EXISTING);
}

// 2. mtappend <file> <numThreads>
// Synchronizes N threads on a Win32 barrier so all threads simultaneously open
// `file` for append (triggering first-writer-wins copy-up) and write unique markers.
int DoMtAppend(const wchar_t* path, const wchar_t* threadsStr) {
    long n = wcstol(threadsStr, nullptr, 10);
    if (n < 1 || n > 32) return kBadUsage;

    ScopedSyncBarrier barrier(n);
    if (!barrier.initialized) return kOtherError;

    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(n));
    for (long i = 0; i < n; ++i) {
        threads.emplace_back([&, i]() {
            char buf[32];
            snprintf(buf, sizeof(buf), "[T%ld]\n", i);
            std::string marker(buf);
            barrier.Wait();
            if (!AppendMarkerAtomic(path, marker, OPEN_EXISTING)) {
                failures.fetch_add(1);
            }
        });
    }
    for (auto& t : threads) t.join();
    if (failures.load() != 0) return kOtherError;

    std::string content;
    if (!ReadWholeFileBytes(path, content)) return kOtherError;
    if (content.rfind("seed-data", 0) != 0) return kOtherError;
    for (long i = 0; i < n; ++i) {
        char buf[32];
        snprintf(buf, sizeof(buf), "[T%ld]\n", i);
        if (content.find(buf) == std::string::npos) return kOtherError;
    }
    return kOk;
}

// 3. waitappend <file> <readyEvent> <goEvent> <marker>
// Child helper for cross-process simultaneous copy-up.
int DoWaitAppend(const wchar_t* path,
                 const wchar_t* readyEventName,
                 const wchar_t* goEventName,
                 const wchar_t* markerW) {
    HANDLE readyEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, readyEventName);
    HANDLE goEv = OpenEventW(SYNCHRONIZE, FALSE, goEventName);
    if (readyEv == nullptr || goEv == nullptr) {
        if (readyEv) CloseHandle(readyEv);
        if (goEv) CloseHandle(goEv);
        return kOtherError;
    }

    int needed = WideCharToMultiByte(CP_UTF8, 0, markerW, -1, nullptr, 0, nullptr, nullptr);
    std::string marker(needed > 1 ? static_cast<size_t>(needed - 1) : 0, '\0');
    if (!marker.empty()) {
        WideCharToMultiByte(CP_UTF8, 0, markerW, -1, &marker[0], needed - 1, nullptr, nullptr);
    }
    marker.push_back('\n');

    SetEvent(readyEv);
    DWORD wr = WaitForSingleObject(goEv, 10000);
    CloseHandle(readyEv);
    CloseHandle(goEv);
    if (wr != WAIT_OBJECT_0) return kOtherError;

    if (!AppendMarkerAtomic(path, marker, OPEN_EXISTING)) {
        return MapLastError();
    }

    // Also create a sibling file under an overlapping upper subdirectory.
    std::wstring parent(path);
    size_t slash = parent.find_last_of(L"\\/");
    std::wstring sibDir = (slash != std::wstring::npos ? parent.substr(0, slash) : L".") + L"\\mp_shared_sub";
    CreateDirectoryW(sibDir.c_str(), nullptr);
    std::wstring sibFile = sibDir + L"\\child_" + markerW + L".txt";
    if (!AppendMarkerAtomic(sibFile.c_str(), marker, CREATE_ALWAYS)) {
        return MapLastError();
    }
    return kOk;
}

// 4. mtprocappend <file> <numChildren>
// Spawns N child probe processes, waits until every child reaches its pre-open
// barrier, releases them simultaneously via a single manual-reset event, and
// verifies seed preservation + all N markers + all N sibling files.
int DoMtProcAppend(const wchar_t* path, const wchar_t* childrenStr) {
    long n = wcstol(childrenStr, nullptr, 10);
    if (n < 1 || n > 16) return kBadUsage;

    const std::wstring self = SelfExePath();
    const std::wstring baseEv = L"Local\\bzlsbx_mp_" +
        std::to_wstring(GetCurrentProcessId()) + L"_" +
        std::to_wstring(GetTickCount64());
    const std::wstring goName = baseEv + L"_go";

    HANDLE goEv = CreateEventW(nullptr, TRUE, FALSE, goName.c_str());
    if (goEv == nullptr) return kOtherError;

    std::vector<HANDLE> readyEvents(static_cast<size_t>(n), nullptr);
    std::vector<HANDLE> childProcs(static_cast<size_t>(n), nullptr);

    bool launchOk = true;
    for (long i = 0; i < n; ++i) {
        std::wstring readyName = baseEv + L"_r" + std::to_wstring(i);
        readyEvents[static_cast<size_t>(i)] = CreateEventW(nullptr, TRUE, FALSE, readyName.c_str());
        if (readyEvents[static_cast<size_t>(i)] == nullptr) {
            launchOk = false;
            break;
        }
        std::wstring marker = L"P" + std::to_wstring(i);
        std::wstring cmd = QuoteArg(self) + L" waitappend " + QuoteArg(path) +
                           L" " + QuoteArg(readyName) + L" " + QuoteArg(goName) +
                           L" " + QuoteArg(marker);
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            launchOk = false;
            break;
        }
        CloseHandle(pi.hThread);
        childProcs[static_cast<size_t>(i)] = pi.hProcess;
    }

    int rc = kOk;
    if (!launchOk) {
        rc = kOtherError;
    } else {
        DWORD wr = WaitForMultipleObjects(static_cast<DWORD>(n), readyEvents.data(), TRUE, 10000);
        if (wr != WAIT_OBJECT_0) {
            rc = kOtherError;
        } else {
            SetEvent(goEv);
            DWORD pwr = WaitForMultipleObjects(static_cast<DWORD>(n), childProcs.data(), TRUE, 10000);
            if (pwr != WAIT_OBJECT_0) {
                rc = kOtherError;
            } else {
                for (long i = 0; i < n; ++i) {
                    DWORD code = 1;
                    GetExitCodeProcess(childProcs[static_cast<size_t>(i)], &code);
                    if (code != 0) rc = kOtherError;
                }
            }
        }
    }

    for (HANDLE h : childProcs) {
        if (h != nullptr) {
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
    for (HANDLE h : readyEvents) {
        if (h != nullptr) CloseHandle(h);
    }
    CloseHandle(goEv);

    if (rc != kOk) return rc;

    std::string content;
    if (!ReadWholeFileBytes(path, content)) return kOtherError;
    if (content.rfind("seed-data", 0) != 0) return kOtherError;

    std::wstring parent(path);
    size_t slash = parent.find_last_of(L"\\/");
    std::wstring sibDir = (slash != std::wstring::npos ? parent.substr(0, slash) : L".") + L"\\mp_shared_sub";

    for (long i = 0; i < n; ++i) {
        std::string expected = "P" + std::to_string(i) + "\n";
        if (content.find(expected) == std::string::npos) return kOtherError;
        std::wstring sibFile = sibDir + L"\\child_P" + std::to_wstring(i) + L".txt";
        std::string sibContent;
        if (!ReadWholeFileBytes(sibFile.c_str(), sibContent) || sibContent != expected) {
            return kOtherError;
        }
    }
    return kOk;
}

// 5. mtreadwhilewrite <file> <numWriters> <itersPerWriter>
// Readers continuously open+read+close `file` while writers trigger copy-up and
// append fixed-width 6-byte markers ("[W00]\n"). Verifies no reader ever sees
// NOT_FOUND, an empty file, missing "seed-data" prefix, or a torn marker length.
int DoMtReadWhileWrite(const wchar_t* path,
                       const wchar_t* writersStr,
                       const wchar_t* itersStr) {
    long numWriters = wcstol(writersStr, nullptr, 10);
    long iters = wcstol(itersStr, nullptr, 10);
    if (numWriters < 1 || numWriters > 16 || iters < 1 || iters > 500) return kBadUsage;

    constexpr long kReaders = 2;
    ScopedSyncBarrier barrier(numWriters + kReaders);
    if (!barrier.initialized) return kOtherError;

    std::atomic<bool> writersDone{false};
    std::atomic<int> errors{0};

    std::vector<std::thread> readers;
    for (long r = 0; r < kReaders; ++r) {
        readers.emplace_back([&]() {
            barrier.Wait();
            long reads = 0;
            while (!writersDone.load(std::memory_order_acquire) || reads < 10) {
                std::string data;
                if (!ReadWholeFileBytes(path, data)) {
                    errors.fetch_add(1);
                    break;
                }
                if (data.size() < 9 || data.rfind("seed-data", 0) != 0) {
                    errors.fetch_add(1);
                    break;
                }
                if (((data.size() - 9) % 6) != 0) {
                    errors.fetch_add(1);
                    break;
                }
                ++reads;
            }
        });
    }

    std::vector<std::thread> writers;
    for (long w = 0; w < numWriters; ++w) {
        writers.emplace_back([&, w]() {
            char tag[16];
            snprintf(tag, sizeof(tag), "[W%02ld]\n", w);
            std::string marker(tag);
            barrier.Wait();
            for (long k = 0; k < iters; ++k) {
                if (!AppendMarkerAtomic(path, marker, OPEN_EXISTING)) {
                    errors.fetch_add(1);
                    break;
                }
            }
        });
    }

    for (auto& t : writers) t.join();
    writersDone.store(true, std::memory_order_release);
    for (auto& t : readers) t.join();

    return errors.load() == 0 ? kOk : kOtherError;
}

// 6. mthandlechurn <dir> <numThreads> <iters>
// Hammers CreateFileW/CloseHandle, FindFirstFileW/FindClose, and NtOpenFile/NtClose
// concurrently alongside heap churn to detect HeapLock <-> g_handleOverlayLock deadlocks.
int DoMtHandleChurn(const wchar_t* dir, const wchar_t* threadsStr, const wchar_t* itersStr) {
    long n = wcstol(threadsStr, nullptr, 10);
    long iters = wcstol(itersStr, nullptr, 10);
    if (n < 1 || n > 16 || iters < 1 || iters > 10000) return kBadUsage;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntOpen = ntdll ? reinterpret_cast<NtOpenFileFn>(GetProcAddress(ntdll, "NtOpenFile")) : nullptr;
    auto ntClose = ntdll ? reinterpret_cast<NtCloseFn>(GetProcAddress(ntdll, "NtClose")) : nullptr;
    if (ntOpen == nullptr || ntClose == nullptr) return kOtherError;

    ScopedSyncBarrier barrier(n);
    if (!barrier.initialized) return kOtherError;

    std::wstring wild = std::wstring(dir) + L"\\*";
    std::wstring ntDir = L"\\??\\" + std::wstring(dir);
    std::atomic<int> errors{0};

    std::vector<std::thread> threads;
    for (long t = 0; t < n; ++t) {
        threads.emplace_back([&, t]() {
            std::wstring scratch = std::wstring(dir) + L"\\hc_" + std::to_wstring(t) + L".tmp";
            {
                HANDLE hs = CreateFileW(scratch.c_str(), GENERIC_WRITE,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hs == INVALID_HANDLE_VALUE) {
                    errors.fetch_add(1);
                    barrier.Wait();
                    return;
                }
                CloseHandle(hs);
            }

            barrier.Wait();
            for (long k = 0; k < iters; ++k) {
                // Heap allocation interleaved with handle open/close.
                std::vector<wchar_t> heapChurn(static_cast<size_t>(64 + (k % 128)), L'x');
                (void)heapChurn;

                HANDLE hf = CreateFileW(scratch.c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hf == INVALID_HANDLE_VALUE) {
                    errors.fetch_add(1);
                    break;
                }
                CloseHandle(hf);

                WIN32_FIND_DATAW fd{};
                HANDLE hFind = FindFirstFileW(wild.c_str(), &fd);
                if (hFind == INVALID_HANDLE_VALUE) {
                    errors.fetch_add(1);
                    break;
                }
                FindClose(hFind);

                UNICODE_STRING us{};
                us.Buffer = const_cast<PWSTR>(ntDir.c_str());
                us.Length = static_cast<USHORT>(ntDir.size() * sizeof(wchar_t));
                us.MaximumLength = static_cast<USHORT>((ntDir.size() + 1) * sizeof(wchar_t));
                OBJECT_ATTRIBUTES oa{};
                InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
                IO_STATUS_BLOCK iosb{};
                HANDLE hDir = nullptr;
                NTSTATUS st = ntOpen(&hDir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                     FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
                if (st < 0 || hDir == nullptr) {
                    errors.fetch_add(1);
                    break;
                }
                ntClose(hDir);
            }
        });
    }
    for (auto& t : threads) t.join();
    return errors.load() == 0 ? kOk : kOtherError;
}

// 7. mtenumchurn <dir> <declaredVisible> <undeclaredHidden>
// Exercises:
//  (a) Distinct-handle FindFirstFileW + small-buffer NtQueryDirectoryFile scans
//      racing against writer threads creating/deleting overlay files (asserting
//      `declaredVisible` appears once per scan, zero duplicate names per scan,
//      and `undeclaredHidden` is never leaked).
//  (b) Concurrent NtQueryDirectoryFile calls on a SINGLE shared directory handle
//      across 4 threads (exercising HandleOverlayEnumLock).
int DoMtEnumChurn(const wchar_t* dir,
                  const wchar_t* declaredVisible,
                  const wchar_t* undeclaredHidden) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto ntOpen = ntdll ? reinterpret_cast<NtOpenFileFn>(GetProcAddress(ntdll, "NtOpenFile")) : nullptr;
    auto ntClose = ntdll ? reinterpret_cast<NtCloseFn>(GetProcAddress(ntdll, "NtClose")) : nullptr;
    auto ntQuery = ntdll ? reinterpret_cast<NtQueryDirectoryFileFn>(GetProcAddress(ntdll, "NtQueryDirectoryFile")) : nullptr;
    if (!ntOpen || !ntClose || !ntQuery) return kOtherError;

    ScopedSyncBarrier barrier(6);
    if (!barrier.initialized) return kOtherError;

    std::atomic<bool> stopWriters{false};
    std::atomic<int> errors{0};

    // 2 writer threads churning overlay-only scratch files in `dir`.
    std::vector<std::thread> writers;
    for (int w = 0; w < 2; ++w) {
        writers.emplace_back([&, w]() {
            barrier.Wait();
            int seq = 0;
            while (!stopWriters.load(std::memory_order_acquire)) {
                std::wstring p = std::wstring(dir) + L"\\ov_churn_" +
                                 std::to_wstring(w) + L"_" + std::to_wstring(seq % 12) + L".tmp";
                HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    CloseHandle(h);
                }
                if ((seq % 3) == 2) {
                    DeleteFileW(p.c_str());
                }
                ++seq;
            }
        });
    }

    // 2 distinct-handle enumerator threads (Win32 FindFirst/Next + small-buffer NT).
    std::wstring wild = std::wstring(dir) + L"\\*";
    std::wstring ntDir = L"\\??\\" + std::wstring(dir);
    std::vector<std::thread> enumThreads;
    for (int e = 0; e < 2; ++e) {
        enumThreads.emplace_back([&, e]() {
            barrier.Wait();
            for (int pass = 0; pass < 60 && errors.load() == 0; ++pass) {
                if ((e + pass) % 2 == 0) {
                    WIN32_FIND_DATAW fd{};
                    HANDLE hFind = FindFirstFileW(wild.c_str(), &fd);
                    if (hFind == INVALID_HANDLE_VALUE) {
                        errors.fetch_add(1);
                        break;
                    }
                    int visibleCount = 0;
                    std::vector<std::wstring> seen;
                    do {
                        if (_wcsicmp(fd.cFileName, undeclaredHidden) == 0) {
                            errors.fetch_add(1);
                        }
                        if (_wcsicmp(fd.cFileName, declaredVisible) == 0) {
                            ++visibleCount;
                        }
                        for (const auto& prev : seen) {
                            if (_wcsicmp(prev.c_str(), fd.cFileName) == 0) {
                                errors.fetch_add(1);
                            }
                        }
                        seen.emplace_back(fd.cFileName);
                    } while (FindNextFileW(hFind, &fd));
                    FindClose(hFind);
                    if (visibleCount != 1) {
                        errors.fetch_add(1);
                    }
                } else {
                    UNICODE_STRING us{};
                    us.Buffer = const_cast<PWSTR>(ntDir.c_str());
                    us.Length = static_cast<USHORT>(ntDir.size() * sizeof(wchar_t));
                    us.MaximumLength = static_cast<USHORT>((ntDir.size() + 1) * sizeof(wchar_t));
                    OBJECT_ATTRIBUTES oa{};
                    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
                    IO_STATUS_BLOCK openIosb{};
                    HANDLE hDir = nullptr;
                    if (ntOpen(&hDir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &openIosb,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT) < 0 || !hDir) {
                        errors.fetch_add(1);
                        break;
                    }
                    alignas(8) unsigned char buf[256];
                    int visibleCount = 0;
                    std::vector<std::wstring> seen;
                    BOOLEAN restart = TRUE;
                    for (;;) {
                        IO_STATUS_BLOCK iosb{};
                        NTSTATUS st = ntQuery(
                            hDir, nullptr, nullptr, nullptr, &iosb,
                            buf, sizeof(buf),
                            static_cast<FILE_INFORMATION_CLASS>(12) /*FileNamesInformation*/,
                            FALSE, nullptr, restart);
                        restart = FALSE;
                        if (st < 0) break;
                        size_t off = 0;
                        for (;;) {
                            auto* rec = reinterpret_cast<const ProbeFileNamesInfo*>(buf + off);
                            std::wstring nm(rec->FileName, rec->FileNameLength / sizeof(wchar_t));
                            if (_wcsicmp(nm.c_str(), undeclaredHidden) == 0) {
                                errors.fetch_add(1);
                            }
                            if (_wcsicmp(nm.c_str(), declaredVisible) == 0) {
                                ++visibleCount;
                            }
                            for (const auto& prev : seen) {
                                if (_wcsicmp(prev.c_str(), nm.c_str()) == 0) {
                                    errors.fetch_add(1);
                                }
                            }
                            seen.push_back(std::move(nm));
                            if (rec->NextEntryOffset == 0) break;
                            off += rec->NextEntryOffset;
                        }
                    }
                    ntClose(hDir);
                    if (visibleCount != 1) {
                        errors.fetch_add(1);
                    }
                }
            }
        });
    }

    // 2 shared-handle threads racing NtQueryDirectoryFile on ONE directory HANDLE.
    UNICODE_STRING sharedUs{};
    sharedUs.Buffer = const_cast<PWSTR>(ntDir.c_str());
    sharedUs.Length = static_cast<USHORT>(ntDir.size() * sizeof(wchar_t));
    sharedUs.MaximumLength = static_cast<USHORT>((ntDir.size() + 1) * sizeof(wchar_t));
    OBJECT_ATTRIBUTES sharedOa{};
    InitializeObjectAttributes(&sharedOa, &sharedUs, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK sharedOpenIosb{};
    HANDLE sharedDir = nullptr;
    if (ntOpen(&sharedDir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &sharedOa, &sharedOpenIosb,
               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
               FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT) < 0 || !sharedDir) {
        return kOtherError;
    }

    std::vector<std::thread> sharedThreads;
    for (int s = 0; s < 2; ++s) {
        sharedThreads.emplace_back([&, s]() {
            barrier.Wait();
            alignas(8) unsigned char buf[512];
            for (int k = 0; k < 80 && errors.load() == 0; ++k) {
                IO_STATUS_BLOCK iosb{};
                BOOLEAN restart = ((k + s) % 5 == 0) ? TRUE : FALSE;
                NTSTATUS st = ntQuery(
                    sharedDir, nullptr, nullptr, nullptr, &iosb,
                    buf, sizeof(buf),
                    static_cast<FILE_INFORMATION_CLASS>(12),
                    FALSE, nullptr, restart);
                if (st >= 0) {
                    size_t off = 0;
                    for (;;) {
                        auto* rec = reinterpret_cast<const ProbeFileNamesInfo*>(buf + off);
                        std::wstring nm(rec->FileName, rec->FileNameLength / sizeof(wchar_t));
                        if (_wcsicmp(nm.c_str(), undeclaredHidden) == 0) {
                            errors.fetch_add(1);
                        }
                        if (rec->NextEntryOffset == 0) break;
                        off += rec->NextEntryOffset;
                    }
                }
            }
        });
    }

    for (auto& t : enumThreads) t.join();
    for (auto& t : sharedThreads) t.join();
    stopWriters.store(true, std::memory_order_release);
    for (auto& t : writers) t.join();
    ntClose(sharedDir);

    return errors.load() == 0 ? kOk : kOtherError;
}

// 8. mtcwd <workspaceDir>
// Toggles SetCurrentDirectoryW between shallow and deep overlay-only scratch
// directories while reader threads query GetCurrentDirectoryW/A, verifying the
// physical bzlsbx-* backing path never leaks.
int DoMtCwd(const wchar_t* wsDir) {
    std::wstring shallow = std::wstring(wsDir) + L"\\cwd_s";
    std::wstring l1 = std::wstring(wsDir) + L"\\cwd_deep_alpha";
    std::wstring l2 = l1 + L"\\cwd_deep_beta";
    std::wstring deep = l2 + L"\\cwd_deep_gamma_delta_epsilon";
    CreateDirectoryW(shallow.c_str(), nullptr);
    CreateDirectoryW(l1.c_str(), nullptr);
    CreateDirectoryW(l2.c_str(), nullptr);
    if (!CreateDirectoryW(deep.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return MapLastError();
    }

    wchar_t origCwd[MAX_PATH * 2]{};
    GetCurrentDirectoryW(static_cast<DWORD>(sizeof(origCwd) / sizeof(origCwd[0])), origCwd);

    ScopedSyncBarrier barrier(5);
    if (!barrier.initialized) return kOtherError;

    std::atomic<bool> done{false};
    std::atomic<int> errors{0};

    std::thread switcher([&]() {
        barrier.Wait();
        for (int i = 0; i < 400; ++i) {
            const std::wstring& target = (i % 2 == 0) ? shallow : deep;
            if (!SetCurrentDirectoryW(target.c_str())) {
                errors.fetch_add(1);
                break;
            }
        }
        done.store(true, std::memory_order_release);
    });

    std::vector<std::thread> readers;
    for (int r = 0; r < 4; ++r) {
        readers.emplace_back([&]() {
            barrier.Wait();
            while (!done.load(std::memory_order_acquire)) {
                wchar_t wbuf[MAX_PATH * 2]{};
                DWORD wn = GetCurrentDirectoryW(
                    static_cast<DWORD>(sizeof(wbuf) / sizeof(wbuf[0])), wbuf);
                if (wn == 0 || wn >= (sizeof(wbuf) / sizeof(wbuf[0]))) {
                    errors.fetch_add(1);
                    break;
                }
                std::wstring curW(wbuf, wn);
                if (curW.find(L"bzlsbx-") != std::wstring::npos ||
                    curW.find(L"\\overlay\\") != std::wstring::npos) {
                    errors.fetch_add(1);
                    break;
                }

                char abuf[MAX_PATH * 2]{};
                DWORD an = GetCurrentDirectoryA(static_cast<DWORD>(sizeof(abuf)), abuf);
                if (an == 0 || an >= sizeof(abuf)) {
                    errors.fetch_add(1);
                    break;
                }
                std::string curA(abuf, an);
                if (curA.find("bzlsbx-") != std::string::npos ||
                    curA.find("\\overlay\\") != std::string::npos) {
                    errors.fetch_add(1);
                    break;
                }
            }
        });
    }

    switcher.join();
    for (auto& t : readers) t.join();
    if (origCwd[0] != L'\0') SetCurrentDirectoryW(origCwd);

    return errors.load() == 0 ? kOk : kOtherError;
}

// 9. mtdenials <deniedFile> <numThreads> <itersPerThread> <numChildren>
// Generates concurrent denied reads across threads and child processes to stress
// cross-thread/cross-process UTF-16 report-file append atomicity.
int DoMtDenials(const wchar_t* deniedFile,
                const wchar_t* threadsStr,
                const wchar_t* itersStr,
                const wchar_t* childrenStr) {
    long nThreads = wcstol(threadsStr, nullptr, 10);
    long iters = wcstol(itersStr, nullptr, 10);
    long nChildren = wcstol(childrenStr, nullptr, 10);
    if (nThreads < 1 || nThreads > 16 || iters < 1 || iters > 500 || nChildren < 0 || nChildren > 8) {
        return kBadUsage;
    }

    std::vector<HANDLE> children;
    const std::wstring self = SelfExePath();
    for (long c = 0; c < nChildren; ++c) {
        std::wstring cmd = QuoteArg(self) + L" mtdenials " + QuoteArg(deniedFile) +
                           L" " + QuoteArg(threadsStr) + L" " + QuoteArg(itersStr) + L" 0";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            for (HANDLE h : children) CloseHandle(h);
            return kOtherError;
        }
        CloseHandle(pi.hThread);
        children.push_back(pi.hProcess);
    }

    ScopedSyncBarrier barrier(nThreads);
    if (!barrier.initialized) {
        for (HANDLE h : children) CloseHandle(h);
        return kOtherError;
    }

    std::atomic<int> unexpectedAllows{0};
    std::vector<std::thread> threads;
    for (long t = 0; t < nThreads; ++t) {
        threads.emplace_back([&]() {
            barrier.Wait();
            for (long k = 0; k < iters; ++k) {
                HANDLE h = CreateFileW(deniedFile, GENERIC_READ,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    CloseHandle(h);
                    unexpectedAllows.fetch_add(1);
                    break;
                }
            }
        });
    }
    for (auto& t : threads) t.join();

    int rc = (unexpectedAllows.load() == 0) ? kOk : kOtherError;
    if (!children.empty()) {
        DWORD wr = WaitForMultipleObjects(static_cast<DWORD>(children.size()), children.data(), TRUE, 10000);
        if (wr != WAIT_OBJECT_0) rc = kOtherError;
        for (HANDLE h : children) {
            DWORD code = 1;
            GetExitCodeProcess(h, &code);
            if (code != 0) rc = kOtherError;
            CloseHandle(h);
        }
    }
    return rc;
}

// 10. mtnet <numThreads> <itersPerThread>
// Under -N (loopback only), verifies N concurrent threads can simultaneously
// query ConnectEx via WSAIoctl, connect to 127.0.0.1:<ephemeral>, and get
// deterministic WSAEACCES on 10.255.255.1:80.
int DoMtNet(const wchar_t* threadsStr, const wchar_t* itersStr) {
    long n = wcstol(threadsStr, nullptr, 10);
    long iters = wcstol(itersStr, nullptr, 10);
    if (n < 1 || n > 16 || iters < 1 || iters > 100) return kBadUsage;

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return kOtherError;

    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        WSACleanup();
        return MapLastError();
    }
    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    if (bind(listener, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0 ||
        listen(listener, SOMAXCONN) != 0) {
        closesocket(listener);
        WSACleanup();
        return kOtherError;
    }
    int addrLen = sizeof(bindAddr);
    if (getsockname(listener, reinterpret_cast<sockaddr*>(&bindAddr), &addrLen) != 0) {
        closesocket(listener);
        WSACleanup();
        return kOtherError;
    }
    const u_short port = bindAddr.sin_port;

    std::atomic<bool> stopAccept{false};
    std::thread acceptPump([&]() {
        while (!stopAccept.load(std::memory_order_acquire)) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(listener, &rfds);
            timeval tv{0, 20000};
            if (select(0, &rfds, nullptr, nullptr, &tv) > 0) {
                SOCKET c = accept(listener, nullptr, nullptr);
                if (c != INVALID_SOCKET) closesocket(c);
            }
        }
    });

    ScopedSyncBarrier barrier(n);
    std::atomic<int> errors{0};
    std::vector<std::thread> workers;
    for (long t = 0; t < n; ++t) {
        workers.emplace_back([&]() {
            barrier.Wait();
            for (long k = 0; k < iters; ++k) {
                // 1) Query ConnectEx extension pointer concurrently.
                SOCKET sExt = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (sExt == INVALID_SOCKET) {
                    errors.fetch_add(1);
                    break;
                }
                GUID guidConnectEx = WSAID_CONNECTEX;
                LPFN_CONNECTEX fnConnectEx = nullptr;
                DWORD bytes = 0;
                if (WSAIoctl(sExt, SIO_GET_EXTENSION_FUNCTION_POINTER,
                             &guidConnectEx, sizeof(guidConnectEx),
                             &fnConnectEx, sizeof(fnConnectEx),
                             &bytes, nullptr, nullptr) != 0 || fnConnectEx == nullptr) {
                    closesocket(sExt);
                    errors.fetch_add(1);
                    break;
                }
                closesocket(sExt);

                // 2) Loopback connect must succeed.
                SOCKET sOk = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (sOk == INVALID_SOCKET) {
                    errors.fetch_add(1);
                    break;
                }
                sockaddr_in loop{};
                loop.sin_family = AF_INET;
                loop.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                loop.sin_port = port;
                if (connect(sOk, reinterpret_cast<sockaddr*>(&loop), sizeof(loop)) != 0) {
                    closesocket(sOk);
                    errors.fetch_add(1);
                    break;
                }
                closesocket(sOk);

                // 3) Non-loopback connect must fail immediately with WSAEACCES.
                SOCKET sDeny = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (sDeny == INVALID_SOCKET) {
                    errors.fetch_add(1);
                    break;
                }
                sockaddr_in remote{};
                remote.sin_family = AF_INET;
                remote.sin_addr.s_addr = htonl(0x0AFFFF01u); // 10.255.255.1
                remote.sin_port = htons(80);
                int cr = connect(sDeny, reinterpret_cast<sockaddr*>(&remote), sizeof(remote));
                int wsaErr = WSAGetLastError();
                closesocket(sDeny);
                if (cr == 0 || wsaErr != WSAEACCES) {
                    errors.fetch_add(1);
                    break;
                }
            }
        });
    }

    for (auto& w : workers) w.join();
    stopAccept.store(true, std::memory_order_release);
    closesocket(listener);
    acceptPump.join();
    WSACleanup();

    return errors.load() == 0 ? kOk : kOtherError;
}

// 11. forktree <pidLogFile> <depth>
// Logs `<pid>\n` to `pidLogFile`, creates an overlay scratch file, and spawns
// sleeping descendants to exercise `-T` Job Object termination + drain.
int DoForkTree(const wchar_t* pidLogFile, const wchar_t* depthStr) {
    long depth = wcstol(depthStr, nullptr, 10);
    std::string pidLine = std::to_string(GetCurrentProcessId()) + "\n";
    AppendMarkerAtomic(pidLogFile, pidLine, OPEN_ALWAYS);

    const std::wstring self = SelfExePath();
    if (depth > 0) {
        for (int i = 0; i < 2; ++i) {
            std::wstring cmd = QuoteArg(self) + L" forktree " + QuoteArg(pidLogFile) +
                               L" " + std::to_wstring(depth - 1);
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }

    // Keep spawning short-lived leaf processes slowly while waiting to be killed by -T.
    while (true) {
        Sleep(150);
        if (depth == 1) {
            std::wstring cmd = QuoteArg(self) + L" forktree " + QuoteArg(pidLogFile) + L" 0";
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
}

}  // namespace

void RegisterConcurrencyProbes(ProbeRegistry& reg) {
    reg.Register2(L"openalwaysappend", DoOpenAlwaysAppend, L"<path> <text>");
    reg.Register2(L"openexistingappend", DoOpenExistingAppend, L"<path> <text>");
    reg.Register2(L"mtappend", DoMtAppend, L"<file> <numThreads>");
    reg.Register4(L"waitappend", DoWaitAppend, L"<file> <readyEv> <goEv> <marker>");
    reg.Register2(L"mtprocappend", DoMtProcAppend, L"<file> <numChildren>");
    reg.Register3(L"mtreadwhilewrite", DoMtReadWhileWrite, L"<file> <numWriters> <iters>");
    reg.Register3(L"mthandlechurn", DoMtHandleChurn, L"<dir> <numThreads> <iters>");
    reg.Register3(L"mtenumchurn", DoMtEnumChurn, L"<dir> <declaredVisible> <undeclaredHidden>");
    reg.Register1(L"mtcwd", DoMtCwd);
    reg.Register4(L"mtdenials", DoMtDenials, L"<deniedFile> <threads> <iters> <children>");
    reg.Register2(L"mtnet", DoMtNet, L"<threads> <iters>");
    reg.Register2(L"forktree", DoForkTree, L"<pidLogFile> <depth>");
}

}  // namespace probe
