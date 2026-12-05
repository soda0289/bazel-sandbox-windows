# Hooked Windows API functions

This is the authoritative list of every Windows API the sandbox intercepts
(detours) at runtime, grouped by owning module. The single source of truth is the
`ATTACH(...)` table in
[`src/enforcement/DetoursServices.cpp`](../src/enforcement/DetoursServices.cpp)
(`AttachDetours()`); this document mirrors it. If you add or remove a hook, update
both.

Each entry is attached with Microsoft Detours: `Real_<Name> = ::<Name>` captures
the original trampoline, and `DetourAttach()` redirects the function body to
`Detoured_<Name>` (implemented across `src/enforcement/Hooks*.cpp` and
declared in [`src/enforcement/DetouredFunctions.h`](../src/enforcement/DetouredFunctions.h)).

## Totals

| Module | Hooked functions |
| --- | ---: |
| `kernel32.dll` / `kernelbase.dll` (Win32 file/process API) | 59 |
| `ntdll.dll` (native syscall layer) | 10 |
| `ws2_32.dll` (Winsock network policy under `-N` / `-n`) | 15 |
| **Total** | **69** (84 with `-N`/`-n`) |

Notes on the count:

* 65 file/process functions are hooked unconditionally via the `ATTACH()` macro;
  2 (`ZwCreateFile`, `ZwOpenFile`) are attached only when their `ntdll.dll` export
  address differs from `NtCreateFile` / `NtOpenFile` (avoiding a redundant
  double-trampoline hop on standard Windows where `Zw*` and `Nt*` alias the same
  stub); and 2 more (`GetFileInformationByName` in `kernelbase.dll`, and `CopyFile2`
  in `kernelbase.dll` with fallback to `kernel32.dll`) are resolved dynamically with
  `GetProcAddress` and hooked when present.
* Under `-N` (loopback-only) or `-n` (block all network), `src/network_detours.cpp`
  additionally hooks 15 Winsock entry points in `ws2_32.dll`.

The ANSI (`*A`) variants that take a path input generally widen their arguments and
delegate to the corresponding wide (`*W`) hook, inheriting all policy / overlay /
filter behavior; ANSI variants that *return* a path in an out-buffer delegate to
the wide hook and convert the result back with `WideCharToMultiByte`. See
[`architecture.md`](architecture.md) for the policy, `--filter-inputs`, and
`--write-overlay` mechanics referenced below.

---

## `ntdll.dll` — native syscall layer (10)

These sit *beneath* the Win32 wrappers and act as the native export backstop:
`ntdll.dll` callers, the CRT, and internal `kernelbase` paths funnel here (note:
deliberately hostile code executing inline `syscall` instructions directly in user
space bypasses `ntdll` exports; see Trust Model in `README.md`).

| Function | Role in the sandbox |
| --- | --- |
| `NtCreateFile` | Native create/open backstop: read/write policy enforcement, `--write-overlay` redirect, and `\Device\Afd` block under `-n` (shared `DetoursNtCreateFileCommon`). |
| `NtOpenFile` | Open-only native path (delegates to `Detoured_NtCreateFile`). |
| `ZwCreateFile` | `Zw` alias of `NtCreateFile`; attached only if its `ntdll` stub address differs from `NtCreateFile`. |
| `ZwOpenFile` | `Zw` alias of `NtOpenFile`; attached only if its `ntdll` stub address differs from `NtOpenFile`. |
| `NtQueryAttributesFile` | Handle-less native attribute probe: queries into a scratch buffer before checking policy (preventing metadata leaks into caller buffers on denied probes), rescues declared symlink/junction targets, and masks undeclared inputs as `NOT_FOUND` under `--filter-inputs`. |
| `NtQueryFullAttributesFile` | As above, full-attribute (`FILE_NETWORK_OPEN_INFORMATION`) variant. |
| `NtQueryDirectoryFile` | Directory enumeration backstop: applies the enumeration input filter (`ApplyEnumerationFilterNt`) and the write-overlay splice (`InsertOverlayEntries`) alongside the Win32 `FindFirstFileExW` / `FindNextFileW` hooks. |
| `NtQueryDirectoryFileEx` | Modern enumeration successor; same filter + overlay-splice logic. |
| `NtClose` | Handle-tracking teardown: keeps the handle→overlay map consistent when tracked handles close (see the `Detoured_NtClose` comment in the source). |
| `ZwSetInformationFile` | Rename / delete-on-close (`FILE_RENAME_INFORMATION`, `FILE_DISPOSITION`): enforces write policy and applies the overlay redirect to the rename target. |

---

## `kernel32.dll` — Win32 file & process API (59)

### Process creation (4)

| Function | Role |
| --- | --- |
| `CreateProcessW` | Injects `DetoursServices.dll` + FAM payload into the child (propagating the sandbox), enforces policy on the image path, stages multi-config DLLs (`exe_stage`) under `--map-config`, fails closed on 32-bit children, and applies the overlay working-directory redirect. |
| `CreateProcessA` | Widens + delegates to `CreateProcessW`. |
| `CreateProcessAsUserW` | Routes through the shared `Detoured_CreateProcessCommonW` pipeline (full image policy, VFS redirection, `exe_stage` DLL staging, working-directory virtualization, and Detours child injection). |
| `CreateProcessAsUserA` | Widens + delegates to `CreateProcessAsUserW`. |

### File open / create (2)

| Function | Role |
| --- | --- |
| `CreateFileW` | Core read/write policy enforcement + `--write-overlay` redirect for Win32 opens. |
| `CreateFileA` | Widens + delegates to `CreateFileW`. |

### Attribute & information probes (9)

| Function | Role |
| --- | --- |
| `GetFileAttributesW` | Read/probe policy; masks undeclared inputs under `--filter-inputs`. |
| `GetFileAttributesA` | Widens + delegates. |
| `GetFileAttributesExW` | As above, extended info. |
| `GetFileAttributesExA` | Widens + delegates. |
| `GetFileInformationByName` | *Dynamically resolved* (Win11 handle-less stat used by libuv's fast path); hooked so it is filtered like the other read paths. Absent → libuv falls back to the hooked `CreateFileW`. |
| `GetFileInformationByHandle` | Handle-based info query. |
| `GetFileInformationByHandleEx` | Handle-based extended info query. |
| `SetFileInformationByHandle` | Handle-based set (rename/disposition) — write-policy relevant. |
| `GetVolumePathNameW` | Volume mount-point resolution (read-only query passed through under the sandbox). |

### Current directory (2)

| Function | Role |
| --- | --- |
| `GetCurrentDirectoryW` | Reverse-maps an overlay backing-store cwd back to the virtual execroot so an overlay-only working directory is not leaked. |
| `GetCurrentDirectoryA` | Delegates to the wide hook, then narrows to ANSI (the PEB read has no `Nt*` backstop, so the A variant needs its own hook). |

### Copy / move / replace / delete (19)

| Function | Role |
| --- | --- |
| `CopyFileW` | Source read + destination write policy; overlay redirect of the destination. |
| `CopyFileA` | Widens + delegates. |
| `CopyFileExW` / `CopyFileExA` | Extended copy; same policy. |
| `CopyFileTransactedW` / `CopyFileTransactedA` | Transacted copy; same policy. |
| `CopyFile2` | *Dynamically resolved* (Win8+); self-contained kernel copy **not** backstopped by `NtCreateFile`, so hooked explicitly to apply the overlay redirect. |
| `MoveFileW` / `MoveFileA` | Rename/move; source + destination policy, destination overlay redirect. |
| `MoveFileExW` / `MoveFileExA` | Extended move (the ANSI form routes via `MoveFileWithProgressW`). |
| `MoveFileWithProgressW` / `MoveFileWithProgressA` | Move with progress callback; same policy. |
| `MoveFileTransactedW` / `MoveFileTransactedA` | Transacted move; same policy. |
| `ReplaceFileW` / `ReplaceFileA` | Replace-file (atomic swap + backup); multi-path policy. |
| `DeleteFileW` / `DeleteFileA` | Delete; write policy. |

### Hard links & symbolic links (4)

| Function | Role |
| --- | --- |
| `CreateHardLinkW` / `CreateHardLinkA` | Link creation; source + destination policy. |
| `CreateSymbolicLinkW` / `CreateSymbolicLinkA` | Symlink creation; destination write policy + reparse handling. |

### Directory enumeration (7)

| Function | Role |
| --- | --- |
| `FindFirstFileExW` | Opens the search directory, **registers the search-handle overlay** (the key that lets the `NtQueryDirectoryFile` hook filter/splice), performs the access check, and applies the write-overlay splice. |
| `FindFirstFileW` | Thin wrapper → `FindFirstFileExW`. |
| `FindFirstFileExA` | Widens + delegates to `FindFirstFileExW`, converts `WIN32_FIND_DATAW`→`A`. |
| `FindFirstFileA` | Routes through `FindFirstFileExA`. |
| `FindNextFileW` | Applies the enumeration input filter and appends the write-overlay tail entries. |
| `FindNextFileA` | Delegates to `FindNextFileW`, converts the record to ANSI. |
| `FindClose` | Releases per-search-handle overlay/enumeration state. |

### Directory create / remove (6)

| Function | Role |
| --- | --- |
| `CreateDirectoryW` / `CreateDirectoryA` | Create; write policy + overlay redirect + parent-splice. |
| `CreateDirectoryExW` / `CreateDirectoryExA` | Create-with-template; same. |
| `RemoveDirectoryW` / `RemoveDirectoryA` | Remove; write policy. |

### Pipes, module paths, final-path & device IOCTLs (6)

| Function | Role |
| --- | --- |
| `CreatePipe` | Anonymous pipe creation (tracked for std-handle plumbing). |
| `GetFinalPathNameByHandleW` | Reverse-maps a resolved handle path from the overlay backing store or mapped `bazel-out\<cfg>\...` directory back to the virtual `execroot` / `bazel-out\cfg\...` path. |
| `GetFinalPathNameByHandleA` | Delegates to the wide hook (gated on `--write-overlay`), converts to ANSI. |
| `GetModuleFileNameW` | Reverse-maps `exe_stage`, overlay backing, and concrete `bazel-out\<cfg>\...` module image paths back to virtual `bazel-out\cfg\...` so self-relative runfiles/data lookups stay configuration-agnostic. |
| `GetModuleFileNameA` | Delegates to `GetModuleFileNameW` and converts to ANSI with exact XP/Win7+ truncation semantics. |
| `DeviceIoControl` | Blocks `FSCTL_SET_REPARSE_POINT` on unwritable handles, rewrites `FSCTL_GET_REPARSE_POINT` `SubstituteName`/`PrintName` targets under `--map-config` to virtual `bazel-out\cfg\...`, and passes other IOCTLs through. |

---

## `ws2_32.dll` — Winsock network policy under `-N` / `-n` (15)

Attached by `src/network_detours.cpp` only when the manifest sets `NetworkLoopbackOnly` (`-N`) or `NetworkBlockAll` (`-n`):

| Function | Role |
| --- | --- |
| `connect` / `WSAConnect` | Enforces loopback-only (`127.0.0.0/8`, `::1`) under `-N` or blocks all connections under `-n`; emits `DENY NET` report on block. |
| `WSAConnectByNameW` / `WSAConnectByNameA` / `WSAConnectByList` | Hostname/address-list connect variants; loopback-only under `-N`, blocked under `-n`. |
| `sendto` / `WSASendTo` / `WSASendMsg` | Destination-addressed datagram sends; enforced identically to `connect`. |
| `WSAIoctl` | Wraps `SIO_GET_EXTENSION_FUNCTION_POINTER` for `WSAID_CONNECTEX` (`ConnectEx`) and `WSAID_WSASENDMSG` (`WSASendMsg`) so extension pointers cannot bypass Winsock hooks. |
| `bind` | Under `-N`, blocks binding explicit non-loopback unicast addresses while permitting loopback and wildcard `INADDR_ANY`/`in6addr_any` (note: `-N` filters outbound destinations/DNS rather than acting as a full inbound kernel network namespace); under `-n`, blocks all binds. |
| `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW` / `GetAddrInfoExA` / `gethostbyname` | Restricts name resolution to loopback literals / `localhost` under `-N` and blocks resolution under `-n`. |

---

## Verifying this list

To regenerate the raw hook list from source:

```powershell
Select-String -Path src\enforcement\DetoursServices.cpp `
  -Pattern '^\s*ATTACH\((\w+)\);' |
  ForEach-Object { $_.Matches[0].Groups[1].Value }
```

Add the two dynamically-resolved hooks (`GetFileInformationByName`, `CopyFile2`),
which are attached via explicit `GetProcAddress` + `DetourAttach` blocks rather than
the `ATTACH()` macro.
