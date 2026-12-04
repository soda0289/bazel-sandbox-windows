// Copyright (c) Microsoft. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#include "stdafx.h"
#include "HandleOverlay.h"
#include <map>

bool g_initialized;
CRITICAL_SECTION g_handleOverlayLock;

class HandleOverlayMap;
HandleOverlayMap* g_handleOverlayMap;

class HandleOverlayMap {
public:
    using MapType = std::map<HANDLE, HandleOverlayRef>;
    using NodeType = MapType::node_type;

    NodeType ReplaceHandleOverlayNode(HANDLE handle, NodeType&& newNode) {
        NodeType oldNode = m_map.extract(handle);
        m_map.insert(std::move(newNode));
        return oldNode;
    }

    HandleOverlayRef InsertIfAbsentNode(HANDLE handle, NodeType& newNode) {
        auto iter = m_map.find(handle);
        if (iter != m_map.end()) {
            return HandleOverlayRef(iter->second);
        }
        auto ins = m_map.insert(std::move(newNode));
        return ins.position != m_map.end() ? HandleOverlayRef(ins.position->second) : HandleOverlayRef();
    }

    HandleOverlayRef TryLookupHandleOverlay(HANDLE handle) {
        auto iter = m_map.find(handle);
        if (iter == m_map.end()) {
            return HandleOverlayRef();
        }
        else {
            // Create a new ref (refcount increases) via copy-construction of the existing one.
            return HandleOverlayRef(iter->second);
        }
    }

    NodeType ExtractHandleOverlayNode(HANDLE handle) {
        return m_map.extract(handle);
    }

private:
    MapType m_map;
};

// Holds g_handleOverlayLock
struct HandleOverlayLockGuard {
    HandleOverlayLockGuard() {
        assert(g_initialized);
        EnterCriticalSection(&g_handleOverlayLock);
    }

    ~HandleOverlayLockGuard() {
        LeaveCriticalSection(&g_handleOverlayLock);
    }

    // This is a member function to make sure we always get the map inside a lock.
    inline HandleOverlayMap* GetGlobalOverlayMap() {
        assert(g_handleOverlayMap != nullptr);
        return g_handleOverlayMap;
    }
};

void InitializeHandleOverlay() {

    assert(!g_initialized);
    InitializeCriticalSection(&g_handleOverlayLock);
    // Always create the OverlayMap. This is called from DllAttach, so it is inside a lock already.
    // Doing it here, we save a check and creating the map inside GetOverlayMap.
    g_handleOverlayMap = new HandleOverlayMap();

    g_initialized = true;
}

void RegisterHandleOverlay(
    HANDLE handle,
    AccessCheckResult const& accessCheck,
    PolicyResult const& policy,
    HandleType type,
    bool openedFromOverlayBacking) {
    // Allocate both the HandleOverlay object AND its std::map tree node OUTSIDE
    // g_handleOverlayLock, and release any displaced node/ref OUTSIDE the lock.
    // RtlAllocateHeap can call NtClose while holding the OS heap lock, so zero
    // heap allocations or frees may occur while holding g_handleOverlayLock.
    HandleOverlayRef newRef =
        std::make_shared<HandleOverlay>(accessCheck, policy, type, openedFromOverlayBacking);
    HandleOverlayMap::MapType staging;
    staging.emplace(handle, std::move(newRef));
    HandleOverlayMap::NodeType newNode = staging.extract(staging.begin());
    HandleOverlayMap::NodeType oldNode;

    {
        HandleOverlayLockGuard lock;
        HandleOverlayMap* map = lock.GetGlobalOverlayMap();
        oldNode = map->ReplaceHandleOverlayNode(handle, std::move(newNode));
    }
}

HandleOverlayRef RegisterOrGetHandleOverlayIfAbsent(
    HANDLE handle,
    AccessCheckResult const& accessCheck,
    PolicyResult const& policy,
    HandleType type,
    bool openedFromOverlayBacking) {
    HandleOverlayRef newRef =
        std::make_shared<HandleOverlay>(accessCheck, policy, type, openedFromOverlayBacking);
    HandleOverlayMap::MapType staging;
    staging.emplace(handle, std::move(newRef));
    HandleOverlayMap::NodeType newNode = staging.extract(staging.begin());

    HandleOverlayRef active;
    {
        HandleOverlayLockGuard lock;
        HandleOverlayMap* map = lock.GetGlobalOverlayMap();
        active = map->InsertIfAbsentNode(handle, newNode);
    }
    return active;
}

HandleOverlayRef TryLookupHandleOverlay(HANDLE handle) {
    HandleOverlayLockGuard lock;
    HandleOverlayMap* map = lock.GetGlobalOverlayMap();
    return map->TryLookupHandleOverlay(handle);
}

void CloseHandleOverlay(HANDLE handle) {
    // Extract the std::map node in a single lock acquisition and let both the
    // tree node and its HandleOverlayRef destruct OUTSIDE g_handleOverlayLock,
    // avoiding both HeapLock <-> HandleMapLock inversion and two-step TOCTOU.
    HandleOverlayMap::NodeType removedNode;
    {
        HandleOverlayLockGuard lock;
        HandleOverlayMap* map = lock.GetGlobalOverlayMap();
        removedNode = map->ExtractHandleOverlayNode(handle);
    }
}