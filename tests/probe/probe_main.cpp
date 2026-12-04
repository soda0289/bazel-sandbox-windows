// Sandboxed test helper invoked by the GoogleTest enforcement suites.
// Performs one filesystem, directory-enumeration, overlay, native-NT, process,
// CWD, or network operation and maps the outcome to a stable exit code:
//
//   0  = operation succeeded (access allowed)
//   10 = operation denied (ERROR_ACCESS_DENIED / STATUS_ACCESS_DENIED / WSAEACCES)
//   11 = operation reported NOT_FOUND (masked by --filter-inputs or absent)
//   20 = operation failed for another reason
//   30 = bad usage
//   40 = invalid standard handle (stdio verb)
//
// Verbs are grouped by domain in tests/probe/probe_*.cpp and explicitly
// registered here so MSVC static linking never drops an object file.

#include "tests/probe/probe_registry.h"

int wmain(int argc, wchar_t** argv) {
    probe::ProbeRegistry reg;
    probe::RegisterFilesystemProbes(reg);
    probe::RegisterEnumerationProbes(reg);
    probe::RegisterOverlayProbes(reg);
    probe::RegisterNativeProbes(reg);
    probe::RegisterProcessProbes(reg);
    probe::RegisterCwdProbes(reg);
    probe::RegisterNetworkProbes(reg);
    probe::RegisterConcurrencyProbes(reg);
    probe::RegisterVfsProbes(reg);
    return reg.Dispatch(argc, argv);
}
