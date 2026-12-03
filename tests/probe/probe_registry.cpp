#include "tests/probe/probe_registry.h"

#include <cstdio>
#include <cstdlib>
#include <utility>

#include "tests/probe/probe_support.h"

namespace probe {

void ProbeRegistry::RegisterRaw(std::wstring_view verb, int minArgc, Handler fn,
                                const wchar_t* usage) {
    std::wstring key(verb);
    auto [it, inserted] = entries_.emplace(
        std::move(key), Entry{minArgc, usage, std::move(fn)});
    if (!inserted) {
        fwprintf(stderr, L"probe: duplicate verb registration '%s'\n",
                 it->first.c_str());
        std::abort();
    }
}

void ProbeRegistry::Register0(std::wstring_view verb, int (*fn)()) {
    RegisterRaw(verb, 2, [fn](int, wchar_t**) { return fn(); });
}

void ProbeRegistry::Register1(std::wstring_view verb, int (*fn)(const wchar_t*)) {
    RegisterRaw(verb, 3, [fn](int, wchar_t** argv) { return fn(argv[2]); });
}

void ProbeRegistry::Register2(std::wstring_view verb,
                              int (*fn)(const wchar_t*, const wchar_t*),
                              const wchar_t* usage) {
    RegisterRaw(verb, 4, [fn](int, wchar_t** argv) { return fn(argv[2], argv[3]); }, usage);
}

void ProbeRegistry::Register3(
    std::wstring_view verb,
    int (*fn)(const wchar_t*, const wchar_t*, const wchar_t*),
    const wchar_t* usage) {
    RegisterRaw(verb, 5, [fn](int, wchar_t** argv) { return fn(argv[2], argv[3], argv[4]); },
                usage);
}

void ProbeRegistry::Register4(
    std::wstring_view verb,
    int (*fn)(const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*),
    const wchar_t* usage) {
    RegisterRaw(
        verb, 6,
        [fn](int, wchar_t** argv) { return fn(argv[2], argv[3], argv[4], argv[5]); },
        usage);
}

int ProbeRegistry::Dispatch(int argc, wchar_t** argv) const {
    if (argc < 2) {
        fwprintf(stderr,
                 L"usage: probe <op> <arg> [args...]  (see header for the op list)\n");
        return kBadUsage;
    }
    auto it = entries_.find(argv[1]);
    if (it == entries_.end()) {
        if (argc < 3) {
            fwprintf(stderr,
                     L"usage: probe <op> <arg> [args...]  (see header for the op list)\n");
            return kBadUsage;
        }
        fwprintf(stderr, L"probe: unknown op '%s'\n", argv[1]);
        return kBadUsage;
    }
    const Entry& e = it->second;
    if (argc < e.minArgc) {
        if (e.usage != nullptr) {
            fwprintf(stderr, L"%s\n", e.usage);
        } else if (argc < 3) {
            fwprintf(stderr,
                     L"usage: probe <op> <arg> [args...]  (see header for the op list)\n");
        }
        return kBadUsage;
    }
    return e.fn(argc, argv);
}

}  // namespace probe
