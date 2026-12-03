// stats_writer.h - ExecutionStatistics protobuf encoder & Job Object stats writer.
//
// Licensed under the MIT License (see LICENSE).

#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace bazelsandbox {

struct JobAccountingStats {
    uint64_t utimeSec = 0;
    uint64_t utimeUsec = 0;
    uint64_t stimeSec = 0;
    uint64_t stimeUsec = 0;
    uint64_t maxrssKb = 0;
    uint64_t inBlock = 0;
    uint64_t ouBlock = 0;
};

// Encodes a `tools.protos.ExecutionStatistics` protobuf message (wire-compatible
// with Bazel's linux-sandbox -S output).
std::string EncodeExecutionStatisticsProto(const JobAccountingStats& stats);

// Queries cumulative CPU/IO/peak-memory metrics from `hJob` and writes the
// encoded ExecutionStatistics protobuf to `statsPath`.
void WriteStats(const std::wstring& statsPath, HANDLE hJob);

}  // namespace bazelsandbox
