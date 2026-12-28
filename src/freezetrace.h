#pragma once

#include <sys/stat.h>
#include <string.h>
#include "experimentmetrics.h"

// Detailed fork-on diagnostics. Only the checkpoint thread owns this buffer.
// A step ends a non-overlapping parent interval. Spans (plugin callbacks,
// socket drain and poll) are nested observations, never extra elapsed time.
namespace dmtcp::FreezeTrace {
using ExperimentMetrics::clockNs;
using ExperimentMetrics::interval;

struct Span {
  const char *group;
  const char *name;
  int64_t start;
  int64_t end;
};

inline bool enabled = false;
inline Span spans[160];
inline size_t used, dropped;
inline int64_t last;
inline pid_t owner;
// Each process owns its own copy after fork. Negative times mean unmeasured.
struct Detail {
  int64_t freezeStart = -1, suspended = -1, unlock = -1;
  int64_t fork2Begin = -1, fork2Return = -1;
  int64_t kvdb = -1, fork1Cpu = -1;
  int threads = 0, rescans = 0;
  int forkError = 0, failureErrno = 0;
  const char *role = "none", *fallback = "none";
  int haveBase = 0, scanAttempted = 0, scanOk = -1, resetOk = -1;
  int64_t layers = 0, maps = -1, memfdOpen = -1, pagemapOpen = -1;
  int64_t clearWrite = -1, readback = -1, epoch = -1, witness = -1;
  int64_t ioctlTime = -1, writes = -1;
  int64_t calls = 0, ranges = 0, bytes = 0, vmas = 0, pages = 0, clean = 0;
  int64_t selfChecks = 0, rewrites = 0;
  int writerErrno = 0;
};
inline Detail detail;
inline int64_t request = -1;

inline void failure(const char *cause, int code = 0)
{
  if (enabled && !strcmp(detail.fallback, "none")) {
    detail.fallback = cause;
    detail.failureErrno = code;
  }
}

inline int64_t pollNs;
inline size_t pollCalls, pollTimeouts, listeners, dataSockets;
inline int firstPollMs;

inline void arm()
{
  const char *flag = ExperimentMetrics::active ? getenv("DMTCP_FREEZE_DETAIL") : nullptr;
  enabled = flag && strcmp(flag, "1") == 0;
  if (enabled) {
    owner = _real_getpid();
    used = dropped = 0;
    detail = {};
    pollNs = firstPollMs = -1;
    pollCalls = pollTimeouts = listeners = dataSockets = 0;
  }
}

inline int64_t now() { return enabled ? clockNs() : -1; }

inline void span(const char *group, const char *name, int64_t begin, int64_t end)
{
  if (!enabled) return;
  if (used == sizeof(spans) / sizeof(spans[0])) {
    ++dropped;
    return;
  }
  spans[used++] = {group, name, begin, end};
}

inline void step(const char *name, int64_t end = now())
{
  if (!enabled) return;
  span("step", name, last, end);
  last = end;
}

// One bounded write per summary. The writer reports elapsed time to its
// first instruction after fork 2, including any scheduling delay.
inline void writer(int64_t renamed, const char *path)
{
  if (!enabled) return;
  struct stat st;
  const int64_t length = stat(path, &st) == 0 ? st.st_size : -1;
  char line[768];
  const int n = snprintf(line, sizeof(line),
    "DMTCP_WRITER_DETAIL gen=%u pid=%d source_pid=%d fork_role=writer"
    " fork2_begin_ns=%" PRId64 " fork2_return_ns=%" PRId64
    " writer_start_ns=%" PRId64 " rename_done_ns=%" PRId64
    " self_checks=%" PRId64 " vma_rewrites=%" PRId64
    " self_check_errno=%d file_bytes=%" PRId64 "\n",
    dmtcp_get_generation(), _real_getpid(), owner, detail.fork2Begin,
    detail.fork2Return, ExperimentMetrics::writerDetail.start, renamed,
    detail.selfChecks, detail.rewrites, detail.writerErrno, length);
  ExperimentMetrics::emit(line, n, sizeof(line));
}

inline void flush()
{
  if (!enabled) return;
  enabled = false;
  const unsigned gen = dmtcp_get_generation();
  char line[2048];
  for (size_t i = 0; i < used; ++i) {
    const auto &s = spans[i];
    int n = snprintf(line, sizeof(line),
      "DMTCP_FREEZE_SPAN gen=%u pid=%d group=%s begin_ns=%" PRId64
      " end_ns=%" PRId64 " name=%.120s\n",
      gen, owner, s.group, s.start, s.end, s.name);
    ExperimentMetrics::emit(line, n, sizeof(line));
  }
  int n = snprintf(line, sizeof(line),
    "DMTCP_FREEZE_AUX gen=%u pid=%d spans=%zu dropped=%zu"
    " fork1_cpu_ns=%" PRId64
    " poll_ns=%" PRId64 " poll_calls=%zu poll_timeouts=%zu first_poll_ms=%d"
    " listeners=%zu data_sockets=%zu\n", gen, owner, used, dropped,
    detail.fork1Cpu, pollNs, pollCalls, pollTimeouts,
    firstPollMs, listeners, dataSockets);
  ExperimentMetrics::emit(line, n, sizeof(line));
  const auto &m = detail;
  n = snprintf(line, sizeof(line),
    "DMTCP_PARENT_DETAIL gen=%u pid=%d request_ns=%" PRId64
    " freeze_start_ns=%" PRId64 " suspended_ns=%" PRId64 " unlock_ns=%" PRId64
    " threads=%d rescans=%d kvdb_ns=%" PRId64
    " fork_role=%s fork_errno=%d have_base=%d scan_attempted=%d scan_ok=%d"
    " reset_ok=%d fallback_reason=%s failure_errno=%d parent_layers=%" PRId64
    " maps_ns=%" PRId64 " memfd_open_ns=%" PRId64 " pagemap_open_ns=%" PRId64
    " clear_write_ns=%" PRId64 " ranges_readback_ns=%" PRId64
    " epoch_total_ns=%" PRId64 " witness_read_ns=%" PRId64
    " pm_ioctl_ns=%" PRId64 " pm_calls=%" PRId64 " ranges_write_ns=%" PRId64
    " ranges=%" PRId64 " ranges_bytes=%" PRId64 " candidate_vmas=%" PRId64
    " candidate_pages=%" PRId64 " returned_clean_pages=%" PRId64 "\n",
    gen, owner, request, m.freezeStart, m.suspended, m.unlock, m.threads,
    m.rescans, m.kvdb, m.role, m.forkError, m.haveBase, m.scanAttempted,
    m.scanOk, m.resetOk, m.fallback, m.failureErrno, m.layers, m.maps,
    m.memfdOpen, m.pagemapOpen, m.clearWrite, m.readback, m.epoch, m.witness,
    m.ioctlTime, m.calls, m.writes, m.ranges, m.bytes, m.vmas, m.pages, m.clean);
  ExperimentMetrics::emit(line, n, sizeof(line));
}
} // namespace dmtcp::FreezeTrace
