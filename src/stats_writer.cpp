// stats_writer.cpp - ExecutionStatistics protobuf encoder & Job Object stats writer.
//
// Licensed under the MIT License (see LICENSE).

#include "stats_writer.h"

namespace bazelsandbox {
namespace {

void PutVarint(std::string& out, uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<char>((v & 0x7F) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

void PutInt64Field(std::string& out, uint32_t fieldNum, uint64_t value) {
    if (value == 0) return;  // proto3 omits default zero values
    out.push_back(static_cast<char>((fieldNum << 3) | 0));
    PutVarint(out, value);
}

}  // namespace

std::string EncodeExecutionStatisticsProto(const JobAccountingStats& stats) {
    std::string ru;
    PutInt64Field(ru, 1, stats.utimeSec);   // utime_sec
    PutInt64Field(ru, 2, stats.utimeUsec);  // utime_usec
    PutInt64Field(ru, 3, stats.stimeSec);   // stime_sec
    PutInt64Field(ru, 4, stats.stimeUsec);  // stime_usec
    PutInt64Field(ru, 5, stats.maxrssKb);   // maxrss (KiB)
    PutInt64Field(ru, 12, stats.inBlock);   // inblock
    PutInt64Field(ru, 13, stats.ouBlock);   // oublock

    // ExecutionStatistics { ResourceUsage resource_usage = 1; }
    std::string msg;
    msg.push_back(static_cast<char>((1 << 3) | 2));  // field 1, length-delimited
    PutVarint(msg, ru.size());
    msg.append(ru);
    return msg;
}

void WriteStats(const std::wstring& statsPath, HANDLE hJob) {
    if (statsPath.empty() || hJob == nullptr) return;

    JobAccountingStats stats;

    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION acct{};
    if (QueryInformationJobObject(hJob, JobObjectBasicAndIoAccountingInformation,
                                  &acct, sizeof(acct), nullptr)) {
        uint64_t user100ns = static_cast<uint64_t>(acct.BasicInfo.TotalUserTime.QuadPart);
        uint64_t kern100ns = static_cast<uint64_t>(acct.BasicInfo.TotalKernelTime.QuadPart);
        stats.utimeSec = user100ns / 10000000ULL;
        stats.utimeUsec = (user100ns % 10000000ULL) / 10ULL;
        stats.stimeSec = kern100ns / 10000000ULL;
        stats.stimeUsec = (kern100ns % 10000000ULL) / 10ULL;
        stats.inBlock = acct.IoInfo.ReadOperationCount;
        stats.ouBlock = acct.IoInfo.WriteOperationCount;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext{};
    if (QueryInformationJobObject(hJob, JobObjectExtendedLimitInformation,
                                  &ext, sizeof(ext), nullptr)) {
        stats.maxrssKb = static_cast<uint64_t>(ext.PeakJobMemoryUsed) / 1024ULL;
    }

    const std::string msg = EncodeExecutionStatisticsProto(stats);

    HANDLE h = CreateFileW(statsPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, msg.data(), static_cast<DWORD>(msg.size()), &written, nullptr);
    CloseHandle(h);
}

}  // namespace bazelsandbox
