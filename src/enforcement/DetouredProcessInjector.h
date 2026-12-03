// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#pragma once
#include "DebuggingHelpers.h"

using std::unique_ptr;
using std::string;

// This class injects the payload and the detours DLL into a process. It may
// do so for the process it just created (local injection). It can be created
// with the data to be used, or it can be initialized from the previously
// injected payload during child process startup so the sandbox propagates
// down the whole process tree.
//
// The NT DOS-device-map feature and the remote (WOW64 -> Native64) injection
// handshake were removed in this hard fork; all injection is now local.
class DetouredProcessInjector
{
private:
    uint32_t _tag;            // this value is a sanity check to make sure that we are looking at a valid object

    // A flag set for wow64 process
    static bool s_isWow64Process;

    // A flag set for 64 bit process
    static bool s_is64BitProcess;

    static const uint32_t c_buildxlInjectorTag = 0xD031B09E;      // DOMIno BONE

    unique_ptr<unsigned char[]> _payload = nullptr;
    uint32_t _payloadSize = 0;
    string _dllX86;
    string _dllX64;
    GUID _payloadGuid;
    bool _initialized = false;

    CRITICAL_SECTION _injectorLock;

    class LockGuard
    {
    private:
        CRITICAL_SECTION &_lock;
    public:
        LockGuard(CRITICAL_SECTION &lock) noexcept : _lock(lock) { EnterCriticalSection(&_lock); }
        ~LockGuard() { LeaveCriticalSection(&_lock); }
        LockGuard() = delete;
        LockGuard(const LockGuard&) = delete;
        LockGuard& operator=(LockGuard const &) = delete;
    };

    // Given all data, compute the size of the wrapped payload:
    // [uint32_t size][uint32_t handleCount=0][payload]
    uint32_t inline WrapperSize() const
    {
        return static_cast<uint32_t>(2 * sizeof(uint32_t) + _payloadSize);
    }

    // Clear the object (free memory, etc.)
    void Clear();

public:
    // Check if the process is wow64
    static bool isWow64Process(HANDLE processHandle);
    
    // The only constructor requires the payload GUID
    DetouredProcessInjector(const GUID &payloadGuid) : _tag(c_buildxlInjectorTag), _payloadGuid(payloadGuid)
    {
        InitializeCriticalSection(&_injectorLock);
    }

    ~DetouredProcessInjector()
    {
        DeleteCriticalSection(&_injectorLock);
    }

    // Populate the data from the serialized wrapper.
    bool Init(LPCBYTE payloadWrapper, std::wstring& errorMessage, _Out_ LPCBYTE* payload, _Out_ uint32_t& payloadSize);

    void SetPayload(LPCBYTE payload, uint32_t payloadSize);

    // Set the dll paths to be injected
    void inline SetDlls(LPCSTR dllX86, LPCSTR dllX64)
    {
        _dllX86 = dllX86;
        _dllX64 = dllX64;
    }

    inline bool IsValid() const
    {
#ifdef _DEBUG
        assert(_tag == c_buildxlInjectorTag);
#endif
        return _tag == c_buildxlInjectorTag && _initialized;
    }

    // Inject the hook DLL and manifest payload stored in the object into the specified process.
    DWORD LocalInjectProcess(HANDLE processHandle);

    DWORD InjectProcess(HANDLE processHandle, bool /*inheritedHandles*/ = false)
    {
        return LocalInjectProcess(processHandle);
    }

    // No default constructor, no copies
    DetouredProcessInjector() = delete;
    DetouredProcessInjector(const DetouredProcessInjector &) = delete;
    DetouredProcessInjector& operator=(DetouredProcessInjector const &) = delete;
};

