#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace probe {

class ProbeRegistry {
public:
    using Handler = std::function<int(int argc, wchar_t** argv)>;

    void RegisterRaw(std::wstring_view verb, int minArgc, Handler fn,
                     const wchar_t* usage = nullptr);

    void Register0(std::wstring_view verb, int (*fn)());
    void Register1(std::wstring_view verb, int (*fn)(const wchar_t*));
    void Register2(std::wstring_view verb, int (*fn)(const wchar_t*, const wchar_t*),
                   const wchar_t* usage = nullptr);
    void Register3(std::wstring_view verb,
                   int (*fn)(const wchar_t*, const wchar_t*, const wchar_t*),
                   const wchar_t* usage = nullptr);
    void Register4(std::wstring_view verb,
                   int (*fn)(const wchar_t*, const wchar_t*, const wchar_t*, const wchar_t*),
                   const wchar_t* usage = nullptr);

    int Dispatch(int argc, wchar_t** argv) const;

private:
    struct Entry {
        int minArgc;
        const wchar_t* usage;
        Handler fn;
    };
    std::unordered_map<std::wstring, Entry> entries_;
};

void RegisterFilesystemProbes(ProbeRegistry& reg);
void RegisterEnumerationProbes(ProbeRegistry& reg);
void RegisterOverlayProbes(ProbeRegistry& reg);
void RegisterNativeProbes(ProbeRegistry& reg);
void RegisterProcessProbes(ProbeRegistry& reg);
void RegisterCwdProbes(ProbeRegistry& reg);
void RegisterNetworkProbes(ProbeRegistry& reg);
void RegisterConcurrencyProbes(ProbeRegistry& reg);
void RegisterVfsProbes(ProbeRegistry& reg);

}  // namespace probe
