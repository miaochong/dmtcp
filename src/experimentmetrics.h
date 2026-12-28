#ifndef DMTCP_EXPERIMENT_METRICS_H
#define DMTCP_EXPERIMENT_METRICS_H

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "dmtcp.h"
#include "syscallwrappers.h"

namespace dmtcp::ExperimentMetrics {

inline bool active = false;

// Boundary clocks are independent of detailed per-write instrumentation.
inline bool roleClocks = false;
inline int64_t stopThreadCpu = -1;
inline int64_t firstForkCpu = -1;

inline int64_t clockNs(clockid_t clockId = CLOCK_MONOTONIC)
{
  struct timespec timestamp;
  if (_real_syscall(SYS_clock_gettime, clockId,
                    reinterpret_cast<long>(&timestamp), 0, 0, 0, 0, 0) != 0) {
    return -1;
  }
  return static_cast<int64_t>(timestamp.tv_sec) * 1000000000 + timestamp.tv_nsec;
}

inline int64_t sample()
{
  return active ? clockNs() : -1;
}

inline int64_t interval(int64_t start, int64_t end)
{
  return start >= 0 && end >= start ? end - start : -1;
}

struct FreezeDetail
{
  int64_t fork = -1;
  int64_t baseLookup = -1;
  int64_t softScan = -1;
  int64_t softClear = -1;
};

inline FreezeDetail freezeDetail;

inline void startCheckpoint()
{
  const char *enable = getenv("DMTCP_EXPERIMENT_METRICS");
  active = enable && enable[0] == '1' && enable[1] == '\0';
  if (active) {
    freezeDetail = {};
  }
}

inline void emit(const char *message, int length, size_t capacity)
{
  if (length > 0 && static_cast<size_t>(length) < capacity) {
    _real_syscall(SYS_write, STDERR_FILENO, reinterpret_cast<long>(message),
                  length, 0, 0, 0, 0);
  }
}

inline void emitFreeze(int64_t start, int64_t suspended, int64_t prepared,
                       int64_t written, int64_t post, int64_t resumed)
{
  if (!active) {
    return;
  }
  char message[1024];
  const int length = snprintf(
    message, sizeof(message),
    "DMTCP_EXP_METRICS gen=%u kind=freeze pid=%d"
    " freeze_ns=%" PRId64 " suspend_ns=%" PRId64 " prep_ns=%" PRId64
    " checkpoint_ns=%" PRId64 " post_ns=%" PRId64 " resume_ns=%" PRId64
    " fork_ns=%" PRId64 " base_lookup_ns=%" PRId64
    " soft_scan_ns=%" PRId64 " soft_clear_ns=%" PRId64 "\n",
    dmtcp_get_generation(), _real_getpid(), interval(start, resumed),
    interval(start, suspended), interval(suspended, prepared),
    interval(prepared, written), interval(written, post), interval(post, resumed),
    freezeDetail.fork, freezeDetail.baseLookup, freezeDetail.softScan,
    freezeDetail.softClear);
  emit(message, length, sizeof(message));
}

inline ssize_t readProc(const char *path, char *data, size_t capacity)
{
  const int fd = _real_open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return -1;
  }
  const auto count = _real_syscall(SYS_read, fd, reinterpret_cast<long>(data),
                                  capacity - 1, 0, 0, 0, 0);
  _real_close(fd);
  if (count >= 0) {
    data[count] = '\0';
  }
  return count;
}

inline int64_t schedWait()
{
  // With kernel.sched_schedstats disabled, a zero in schedstat is not a
  // measurement of this thread's run-queue wait time.
  static const bool enabled = [] {
    char data[32];
    return readProc("/proc/sys/kernel/sched_schedstats", data, sizeof(data)) > 0 &&
           data[0] == '1';
  }();
  if (!enabled) {
    return -1;
  }
  char data[160];
  unsigned long long scheduled = 0, waiting = 0;
  if (readProc("/proc/thread-self/schedstat", data, sizeof(data)) > 0 &&
      sscanf(data, "%llu %llu", &scheduled, &waiting) == 2) {
    return waiting;
  }
  return -1;
}

struct Resources
{
  int64_t cpu = -1;
  int64_t wait = -1;
  int64_t minor = -1;
  int64_t major = -1;
  int64_t voluntary = -1;
  int64_t involuntary = -1;
};

inline Resources resources()
{
  Resources state;
  state.wait = schedWait();
  struct rusage counters;
  if (_real_syscall(SYS_getrusage, RUSAGE_THREAD, reinterpret_cast<long>(&counters),
                    0, 0, 0, 0, 0) == 0) {
    state.minor = counters.ru_minflt;
    state.major = counters.ru_majflt;
    state.voluntary = counters.ru_nvcsw;
    state.involuntary = counters.ru_nivcsw;
  }
  return state;
}

struct WriterDetail
{
  int64_t start = -1;
  int64_t memdump = -1;
  int64_t output = 0;
  int64_t baseRange = 0;
  int64_t compare = 0;
  uint64_t metadata = 0;
  uint64_t payload = 0;
  Resources initial;
};

inline WriterDetail writerDetail;

// The split clocks use the libc monotonic clock (vDSO on this host).
inline int64_t detailClockNs()
{
  struct timespec ts;
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
  return static_cast<int64_t>(ts.tv_sec) * 1000000000 + ts.tv_nsec;
}

inline int64_t storageReadBytes()
{
  char buf[512];
  if (readProc("/proc/thread-self/io", buf, sizeof(buf)) <= 0) return -1;
  const char *field = strstr(buf, "read_bytes: ");
  return field ? strtoll(field + strlen("read_bytes: "), nullptr, 10) : -1;
}

struct DeltaCost {
  int64_t readTime = 0, compareTime = 0, metadataTime = 0, payloadTime = 0;
  int64_t occupiedScanTime = 0;
  uint64_t readChunks = 0, readBytes = 0, failedReads = 0;
  uint64_t refRuns = 0, literalRuns = 0, onePageRefs = 0;
  uint64_t refBytes = 0, mismatchRuns = 0;
  uint64_t metadataCalls = 0, payloadCalls = 0;
  uint64_t chainLookups = 0, chainLayerVisits = 0;
  int64_t storageStart = -1;
};

inline DeltaCost cost;

inline void addDuration(int64_t &duration, int64_t start)
{
  if (start >= 0) {
    const int64_t elapsed = interval(start, clockNs());
    if (elapsed >= 0) {
      duration += elapsed;
    }
  }
}

inline void recordOutput(int64_t start, size_t count, bool metadata)
{
  if (start >= 0) {
    const int64_t before = writerDetail.output;
    addDuration(writerDetail.output, start);
    const int64_t elapsed = writerDetail.output - before;
    if (metadata) {
      cost.metadataTime += elapsed;
      ++cost.metadataCalls;
      writerDetail.metadata += count;
    } else {
      cost.payloadTime += elapsed;
      ++cost.payloadCalls;
      writerDetail.payload += count;
    }
  }
}

inline void beginWriter()
{
  if (active) {
    writerDetail = {};
    cost = {};
    cost.storageStart = storageReadBytes();
    writerDetail.initial = resources();
    writerDetail.start = clockNs();
    writerDetail.initial.cpu = clockNs(CLOCK_THREAD_CPUTIME_ID);
  }
}

inline void endWriter(pid_t sourcePid, bool delta)
{
  if (!active) {
    return;
  }
  const int64_t finalCpu = clockNs(CLOCK_THREAD_CPUTIME_ID);
  const int64_t end = clockNs();
  const Resources final = resources();
  const Resources first = writerDetail.initial;
  char message[1024];
  const int64_t wall = interval(writerDetail.start, end);
  const int64_t cpu = interval(first.cpu, finalCpu);
  const int length = snprintf(
    message, sizeof(message),
    "DMTCP_EXP_METRICS gen=%u kind=writer pid=%d source_pid=%d image_kind=%s"
    " writer_ns=%" PRId64 " memdump_ns=%" PRId64 " output_ns=%" PRId64
    " base_range_ns=%" PRId64 " compare_ns=%" PRId64 " cpu_ns=%" PRId64
    " sched_wait_ns=%" PRId64 " off_cpu_ns=%" PRId64 " minor_faults=%" PRId64
    " major_faults=%" PRId64 " voluntary_switches=%" PRId64
    " involuntary_switches=%" PRId64 " metadata_bytes=%" PRIu64
    " payload_bytes=%" PRIu64 "\n",
    dmtcp_get_generation(), _real_getpid(), sourcePid, delta ? "delta" : "full",
    wall, writerDetail.memdump, writerDetail.output,
    delta ? writerDetail.baseRange : -1, delta ? writerDetail.compare : -1,
    cpu, interval(first.wait, final.wait), interval(cpu, wall),
    interval(first.minor, final.minor), interval(first.major, final.major),
    interval(first.voluntary, final.voluntary),
    interval(first.involuntary, final.involuntary),
    writerDetail.metadata, writerDetail.payload);
  char extra[1024];
  const int extraLength = snprintf(extra, sizeof(extra),
    "DMTCP_DELTA_COST gen=%u pid=%d read_ns=%" PRId64 " byte_compare_ns=%" PRId64
    " occupied_scan_ns=%" PRId64 " metadata_output_ns=%" PRId64 " payload_output_ns=%" PRId64
    " read_chunks=%" PRIu64 " read_bytes=%" PRIu64 " failed_reads=%" PRIu64
    " ref_runs=%" PRIu64 " literal_runs=%" PRIu64 " one_page_refs=%" PRIu64
    " ref_bytes=%" PRIu64 " mismatch_runs=%" PRIu64 " metadata_calls=%" PRIu64
    " payload_calls=%" PRIu64 " storage_read_bytes=%" PRId64
    " chain_lookups=%" PRIu64 " chain_layer_visits=%" PRIu64 "\n",
    dmtcp_get_generation(), _real_getpid(), cost.readTime, cost.compareTime,
    cost.occupiedScanTime, cost.metadataTime, cost.payloadTime, cost.readChunks, cost.readBytes,
    cost.failedReads, cost.refRuns, cost.literalRuns, cost.onePageRefs, cost.refBytes,
    cost.mismatchRuns, cost.metadataCalls, cost.payloadCalls,
    interval(cost.storageStart, storageReadBytes()), cost.chainLookups, cost.chainLayerVisits);
  emit(extra, extraLength, sizeof(extra));
  emit(message, length, sizeof(message));
}

}  // namespace dmtcp::ExperimentMetrics

#endif  // DMTCP_EXPERIMENT_METRICS_H
