#pragma once

#include <windows.h>
#include <winternl.h>

namespace probe {

inline constexpr int kOk = 0;
inline constexpr int kDenied = 10;
inline constexpr int kNotFound = 11;
inline constexpr int kOtherError = 20;
inline constexpr int kBadUsage = 30;
inline constexpr int kBadStdHandle = 40;

int MapLastError();
int MapNtStatus(NTSTATUS st);

int DoRead(const wchar_t* path);
int DoWrite(const wchar_t* path);
int DoDelete(const wchar_t* path);
int DoDeleteByHandle(const wchar_t* path);
int DoMkdir(const wchar_t* path);
int DoRmdir(const wchar_t* path);
int DoRename(const wchar_t* src, const wchar_t* dst);
int DoRenameByHandle(const wchar_t* src, const wchar_t* dst);
int DoReplace(const wchar_t* replaced, const wchar_t* replacement);
int DoHardlink(const wchar_t* link, const wchar_t* target);
int DoSymlink(const wchar_t* link, const wchar_t* target);
int DoStat(const wchar_t* path);
int DoStatEx(const wchar_t* path);
int DoStatByName(const wchar_t* path);
int DoFindFile(const wchar_t* path);

int DoEnumFind(const wchar_t* dir, const wchar_t* name);
int DoEnumFindA(const wchar_t* dir, const wchar_t* name);
int DoEnumFindNt(const wchar_t* dir, const wchar_t* name);
int DoEnumFindNtDirect(const wchar_t* dir, const wchar_t* name);

int RunChildOp(const wchar_t* exe, const wchar_t* op, const wchar_t* path);
int RunChildOp2(const wchar_t* exe, const wchar_t* op, const wchar_t* arg1, const wchar_t* arg2);

}  // namespace probe
