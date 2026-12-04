#define VFS_STATIC_DLL_EXPORTS
#include "tests/vfs_static_dll.h"

extern "C" VFS_STATIC_API int VfsStaticDllMagic() {
    return 42;
}
