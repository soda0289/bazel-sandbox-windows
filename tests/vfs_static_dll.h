#pragma once

#ifdef VFS_STATIC_DLL_EXPORTS
#define VFS_STATIC_API __declspec(dllexport)
#else
#define VFS_STATIC_API __declspec(dllimport)
#endif

extern "C" VFS_STATIC_API int VfsStaticDllMagic();
