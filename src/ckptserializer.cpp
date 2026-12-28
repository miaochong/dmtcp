/****************************************************************************
 *   Copyright (C) 2006-2013 by Jason Ansel, Kapil Arya, and Gene Cooperman *
 *   jansel@csail.mit.edu, kapil@ccs.neu.edu, gene@ccs.neu.edu              *
 *                                                                          *
 *  This file is part of DMTCP.                                             *
 *                                                                          *
 *  DMTCP is free software: you can redistribute it and/or                  *
 *  modify it under the terms of the GNU Lesser General Public License as   *
 *  published by the Free Software Foundation, either version 3 of the      *
 *  License, or (at your option) any later version.                         *
 *                                                                          *
 *  DMTCP is distributed in the hope that it will be useful,                *
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of          *
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the           *
 *  GNU Lesser General Public License for more details.                     *
 *                                                                          *
 *  You should have received a copy of the GNU Lesser General Public        *
 *  License along with DMTCP.  If not, see <http://www.gnu.org/licenses/>.  *
 ****************************************************************************/

#include <errno.h>
#include <linux/fs.h>
#include <linux/memfd.h>
#include <sys/ioctl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "coordinatorapi.h"

#if defined(__aarch64__) || defined(__riscv)
/* On aarch64 and riscv, fork() is not implemented, in favor of clone().
 * Use SIGCHLD only, matching fork-like semantics without requiring child-tid
 * storage for CLONE_CHILD_SETTID/CLONE_CHILD_CLEARTID.
 */
# define _real_sys_fork()                                            \
  _real_syscall(SYS_clone,                                           \
                SIGCHLD,                                             \
                (long)NULL,                                          \
                (long)NULL,                                          \
                (long)NULL,                                          \
                0, 0, 0)
#else  // ifdef __aarch64__
# define _real_sys_fork() _real_syscall(SYS_fork, 0, 0, 0, 0, 0, 0, 0)
#endif  // ifdef __aarch64__
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include "ckptserializer.h"
#include "constants.h"
#include "dmtcp.h"
#include "experimentmetrics.h"
#include "freezetrace.h"
#include "incrementalckpt.h"
#include "procselfmaps.h"
#include "protectedfds.h"
#include "softdirty.h"
#include "syscallwrappers.h"
#include "util.h"
#include "dmtcp_assert.h"

// aarch64 and riscv don't define SYS_pipe kernel call by default.
#if defined(__aarch64__) || defined(__riscv)
# define _real_pipe(a) \
  _real_syscall(SYS_pipe2, (long)(a), 0, 0, 0, 0, 0, 0)
#else  // if defined(__aarch64__)
# define _real_pipe(a) \
  _real_syscall(SYS_pipe, (long)(a), 0, 0, 0, 0, 0, 0)
#endif  // if defined(__aarch64__)
#define _real_waitpid(a, b, c) \
  _real_syscall(SYS_wait4, (a), (long)(b), (c), (long)NULL, 0, 0, 0)

using namespace dmtcp;

typedef enum {
  FORKED_CKPT_FAILED,
  FORKED_CKPT_PARENT,
  FORKED_CKPT_GRANDCHILD
} forked_rc_t;

static forked_rc_t forked_ckpt_status = FORKED_CKPT_FAILED;
static int open_ckpt_to_write(int fd, int pipe_fds[2], char **extcomp_args);
void mtcp_writememoryareas(int fd, IncrementalBase *base,
                           const SoftDirtyRanges &cleanPages, bool trackSnapshot) __attribute__((weak));

static pid_t softDirtyTrackedPid = 0;
static string incrementalBasePath;
static bool previousChainedMode = false;
static DmtcpCkptHeader previousCheckpointHeader;
static SoftDirtyRanges cleanPages;

static bool
scanSoftDirtyPages(bool recordRanges)
{
  const uint64_t softDirtyBit = UINT64_C(1) << 55;
  const uint64_t presentOrSwapped = (UINT64_C(1) << 63) | (UINT64_C(1) << 62);
  const size_t pageSize = Util::pageSize();
  int fd = _real_open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }

  size_t dirty = 0;
  size_t clean = 0;
  uint64_t entries[512];
  ProcSelfMaps maps;
  Area area;
  while (maps.getNextArea(&area)) {
    if (!isSoftDirtyCandidate(area)) {
      continue;
    }
    for (uint64_t page = area.__addr / pageSize, end = area.__endAddr / pageSize;
         page < end;) {
      const size_t count = std::min<uint64_t>(end - page,
                                             sizeof(entries) / sizeof(entries[0]));
      const size_t bytes = count * sizeof(entries[0]);
      ssize_t n;
      do {
        n = pread(fd, entries, bytes, page * sizeof(entries[0]));
      } while (n < 0 && errno == EINTR);
      if (n != static_cast<ssize_t>(bytes)) {
        _real_close(fd);
        return false;
      }
      for (size_t i = 0; i < count; ++i) {
        if (entries[i] & presentOrSwapped) {
          if (entries[i] & softDirtyBit) {
            ++dirty;
          } else {
            ++clean;
            if (recordRanges) {
              const uintptr_t addr = (page + i) * pageSize;
              if (!cleanPages.empty() && cleanPages.back().end == addr) {
                cleanPages.back().end += pageSize;
              } else {
                cleanPages.push_back({addr, addr + pageSize});
              }
            }
          }
        }
      }
      page += count;
    }
  }
  _real_close(fd);
  if (!ExperimentMetrics::active) {
    NOTE("Soft-dirty private anonymous pages: dirty={} clean={}", dirty, clean);
  }
  return true;
}

static bool
resetSoftDirtyPages()
{
  const int fd = _real_open("/proc/self/clear_refs", O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    FreezeTrace::failure("clear_open", errno);
    return false;
  }
  const auto start = FreezeTrace::now();
  const bool cleared = Util::writeAll(fd, "4", 1) == 1;
  if (!cleared) FreezeTrace::failure("clear_write", errno);
  if (start >= 0) FreezeTrace::detail.clearWrite = FreezeTrace::now() - start;
  _real_close(fd);
  return cleared;
}

// Only this checkpoint thread writes the witness, once per successful reset.
// Another clear_refs=4 during the workload invalidates that generation.
alignas(4096) static volatile unsigned char epochWitness[4096];

#if defined(PAGEMAP_SCAN) && defined(PAGE_IS_SOFT_DIRTY)
static bool
collectParentRanges(ProcSelfMaps &maps, int pagemap, int output, size_t &count)
{
  const uintptr_t page = reinterpret_cast<uintptr_t>(epochWitness) / 4096;
  uint64_t entry = 0;
  const auto begin = FreezeTrace::now();
  const ssize_t nread = pread(pagemap, &entry, sizeof(entry), page * sizeof(entry));
  const int readError = nread < 0 ? errno : 0;
  if (begin >= 0) FreezeTrace::detail.witness = FreezeTrace::now() - begin;
  if (nread != sizeof(entry) || !(entry & (UINT64_C(1) << 55))) {
    FreezeTrace::failure(nread == sizeof(entry) ? "epoch_lost" : "witness_read", readError);
    return false;
  }
  // Keep hot counters on the checkpoint thread's stack during the scan.
  const bool trace = FreezeTrace::enabled;
  int64_t ioTime = 0, writeTime = 0, calls = 0, vmas = 0, pages = 0, clean = 0;
  auto finish = [&](bool ok) {
    if (trace) {
      auto &m = FreezeTrace::detail;
      m.ioctlTime = ioTime;
      m.writes = writeTime;
      m.calls = calls;
      m.vmas = vmas;
      m.pages = pages;
      m.clean = clean;
      m.ranges = count;
      m.bytes = count * sizeof(SoftDirtyRange);
    }
    return ok;
  };

  Area area;
  while (maps.getNextArea(&area)) {
    if (!isSoftDirtyCandidate(area)) continue;
    if (trace) {
      ++vmas;
      pages += area.size / 4096;
    }
    page_region runs[128];
    pm_scan_arg q = {};
    q.size = sizeof(q);
    q.end = area.__endAddr;
    q.vec = reinterpret_cast<uintptr_t>(runs);
    q.vec_len = sizeof(runs) / sizeof(runs[0]);
    // Same CRIU exclusions as its private-page pagemap scan, plus dirty pages.
    q.category_mask = PAGE_IS_PFNZERO | PAGE_IS_FILE | PAGE_IS_SOFT_DIRTY;
    q.category_inverted = q.category_mask;
    q.category_anyof_mask = PAGE_IS_PRESENT | PAGE_IS_SWAPPED;
    for (q.start = area.__addr; q.start < q.end; q.start = q.walk_end) {
      int n;
      do {
        const auto start = trace ? ExperimentMetrics::detailClockNs() : -1;
        n = _real_syscall(SYS_ioctl, pagemap, PAGEMAP_SCAN, (long)&q, 0, 0, 0, 0);
        if (trace) {
          const int saved = errno;
          ++calls;
          ioTime += ExperimentMetrics::detailClockNs() - start;
          errno = saved;
        }
      } while (n < 0 && errno == EINTR);
      if (n < 0 || q.walk_end <= q.start || q.walk_end > q.end) {
        FreezeTrace::failure("pagemap_scan", n < 0 ? errno : 0);
        return finish(false);
      }
      SoftDirtyRange ranges[128];
      for (int i = 0; i < n; ++i) {
        ranges[i] = {runs[i].start, runs[i].end};
        if (trace) clean += (runs[i].end - runs[i].start) / 4096;
      }
      const size_t bytes = n * sizeof(ranges[0]);
      if (bytes) {
        const auto start = trace ? ExperimentMetrics::detailClockNs() : -1;
        const auto done = _real_syscall(SYS_write, output, (long)ranges, bytes, 0, 0, 0, 0);
        const int error = done < 0 ? errno : 0;
        if (trace) writeTime += ExperimentMetrics::detailClockNs() - start;
        if (done != static_cast<ssize_t>(bytes)) {
          FreezeTrace::failure("range_write", error);
          return finish(false);
        }
      }
      count += n;
    }
  }
  return finish(true);
}
#endif

static bool
prepareChainedEpoch(bool haveBase, bool &cleared)
{
  bool scanned = false;
  size_t count = 0;
  int ranges = -1;
  const auto begin = ExperimentMetrics::sample();
  // Freeze-time scan writes only to the checkpoint stack and a transient
  // memfd. Materialize its results in the DMTCP allocator after the reset;
  // otherwise scanner bookkeeping could erase its own write history.
  ProcSelfMaps maps;
  auto &m = FreezeTrace::detail;
  if (FreezeTrace::enabled) m.maps = FreezeTrace::now() - begin;
#if defined(PAGEMAP_SCAN) && defined(PAGE_IS_SOFT_DIRTY) && defined(SYS_memfd_create)
  if (haveBase && !Util::readBooleanEnv(ENV_VAR_DISABLE_PAGEMAP_SCAN, false)) {
    const auto first = FreezeTrace::now();
    ranges = _real_syscall(SYS_memfd_create, (long)"dl3-clean-ranges", MFD_CLOEXEC, 0, 0, 0, 0, 0);
    if (ranges < 0) FreezeTrace::failure("memfd", errno);
    const auto second = FreezeTrace::now();
    const int pm = _real_open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
    if (pm < 0) FreezeTrace::failure("pagemap_open", errno);
    if (FreezeTrace::enabled) {
      m.pagemapOpen = FreezeTrace::now() - second;
      m.memfdOpen = second - first;
      m.scanAttempted = ranges >= 0 && pm >= 0;
    }
    if (ranges >= 0 && pm >= 0) scanned = collectParentRanges(maps, pm, ranges, count);
    if (pm >= 0) _real_close(pm);
  } else if (haveBase) {
    FreezeTrace::failure("scan_disabled");
  }
#else
  if (haveBase) FreezeTrace::failure("scan_unavailable");
#endif
  if (FreezeTrace::enabled && haveBase) m.scanOk = scanned;
  const auto reset = ExperimentMetrics::sample();
  cleared = resetSoftDirtyPages();
  if (cleared) epochWitness[0] = 1;
  if (begin >= 0) {
    ExperimentMetrics::freezeDetail.softScan = ExperimentMetrics::interval(begin, reset);
    ExperimentMetrics::freezeDetail.softClear = ExperimentMetrics::interval(reset, ExperimentMetrics::sample());
  }
  const bool materialize = cleared && scanned;
  const auto readBegin = materialize ? FreezeTrace::now() : -1;
  if (materialize) {
    cleanPages.resize(count);
    const size_t bytes = count * sizeof(SoftDirtyRange);
    scanned = lseek(ranges, 0, SEEK_SET) == 0 &&
              (!bytes || Util::readAll(ranges, cleanPages.data(), bytes) == static_cast<ssize_t>(bytes));
  }
  if (materialize && !scanned) FreezeTrace::failure("range_readback", errno);
  if (ranges >= 0) _real_close(ranges);
  if (readBegin >= 0) m.readback = FreezeTrace::now() - readBegin;
  return cleared && scanned;
}

static bool
supportsIncrementalCheckpoints(const DmtcpCkptHeader &header)
{
#if defined(FORKED_CHECKPOINTING) && defined(__x86_64__)
  const char *gzip = getenv(ENV_VAR_COMPRESSION);
  return header.elfType == Elf_64 && Util::pageSize() == 4096 &&
         getenv(ENV_VAR_FORKED_CKPT) && gzip && Util::strEquals(gzip, "0") &&
         Util::readBooleanEnv(ENV_VAR_UNIQUE_CKPT_PLUGIN, false) &&
         !Util::readBooleanEnv(ENV_VAR_DISABLE_ALL_PLUGINS, false);
#else
  (void)header;
  return false;
#endif
}

static void
writeCkptBytes(int fd, const void *buf, size_t count, const char *what)
{
  const int64_t start = ExperimentMetrics::sample();
  ASSERT_EQ(static_cast<ssize_t>(count),
                        Util::writeAll(fd, buf, count),
                        "failed to write checkpoint data: what={} fd={}",
                        what, fd);
  ExperimentMetrics::recordOutput(start, count, true);
}

static void
trivial_sigchld_handler(int sig)
{
  ASSERT(sig == SIGCHLD, "unexpected signal delivered: signal={}", sig);
}
static void
set_trivial_sigchld_action(struct sigaction *trivial_sigchld_action_ptr)
{
  memset(trivial_sigchld_action_ptr, 0, sizeof(*trivial_sigchld_action_ptr));
  trivial_sigchld_action_ptr->sa_handler = trivial_sigchld_handler;
}
static void
allow_delivery_of_one_sigchld()
{
  /* This is done to avoid calling the user SIGCHLD handler when gzip
   * or another compression utility exits.
   * NOTE: rename tmp ckpt file is done in dmtcpworker.cpp.  If user did rapid
   *       ckpt-kill in succession, then rename doesn't happen. So, no problem.
   */

  /* All signals, incl. SIGCHLD, were blocked in
   * threadlist.cpp:checkpointhread().  A SIGCHLD handler was declared before
   * the gzip child process was forked.  The child may have already
   * terminated and returned, creating a blocked SIGCHLD.
   *   So, we use sigsuspend so that we can clean up the child zombie
   * with waitpid/wait4 whether it already terminated or not yet.
   */
  sigset_t mask_all_but_sigchld;
  sigfillset(&mask_all_but_sigchld);
  sigdelset(&mask_all_but_sigchld, SIGCHLD);
  _real_sigsuspend(&mask_all_but_sigchld); // block everything except SIGCHLD
  // This assumes SIGCHLD handler is trivial_sigchld_action, not SIG_IGN.
  // sigsuspend was interrupted when child process called _exit: SIGCHLD
  // delivered, and mask_all_but_sigchld is replaced by the old mask, which
  //   then bloks SIGCHLD: So, any second SIGSHLD will be blocked.
}

// returns FORKED_PARENT, FORKED_GRANDCHILD, FORKED_CKPT_FAILED
static forked_rc_t
double_fork(bool trace = false)
{
  pid_t pid;
  // 0. This assumes SIGCHLD is already blocked.  This works during checkpoint.
  struct sigaction saved_sigchld_action;
  // 1. Set SIGCHLD handler to trivial handler; save original SIGCHLD handler
  // NOTE: allow_delivery_of_one_sigchld calls sigsuspend(). This is unblocked
  //       when SIGCHLD arrives, only for trivial_sigchld_action, not SIG_IGN.
  struct sigaction trivial_sigchld_action;
  set_trivial_sigchld_action(&trivial_sigchld_action);
  sigaction(SIGCHLD, &trivial_sigchld_action, &saved_sigchld_action);
  const auto cpu = trace ? FreezeTrace::clockNs(CLOCK_THREAD_CPUTIME_ID) : -1;
  if (trace) FreezeTrace::step("fork_setup");
  pid = _real_sys_fork();
  if (pid == -1) {
    if (trace) FreezeTrace::detail.forkError = errno;
    sigaction(SIGCHLD, &saved_sigchld_action, NULL);
    return FORKED_CKPT_FAILED;
  }

  if (pid > 0) {
    if (trace) {
      FreezeTrace::step("fork1");
      FreezeTrace::detail.fork1Cpu = FreezeTrace::interval(
        cpu, FreezeTrace::clockNs(CLOCK_THREAD_CPUTIME_ID));
      FreezeTrace::step("before_signal_wait");
    }
    // 2. Allow delivery of just one SIGCHLD (due to the child that did _exit())
    allow_delivery_of_one_sigchld();
    if (trace) FreezeTrace::step("sigchld_wait");

    // 3. Next, we reap that child process (which is now a zombie).
    int status = 0;
    // The first child never waits for the writer. Its wait4 usage therefore
    // excludes the second child, which reports its own CPU at publication.
    struct rusage usage;
    const auto waited = ExperimentMetrics::roleClocks
                          ? _real_syscall(SYS_wait4, pid, reinterpret_cast<long>(&status), 0,
                                          reinterpret_cast<long>(&usage), 0, 0, 0)
                          : _real_waitpid(pid, &status, 0);
    if (waited == -1) {
      if (trace) FreezeTrace::detail.forkError = errno;
      WARN_ERRNO(false, "failed to wait for checkpoint child: pid={}", pid);
      sigaction(SIGCHLD, &saved_sigchld_action, NULL);
      return FORKED_CKPT_FAILED;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
      WARN(false, "checkpoint child failed: pid={} status={}", pid, status);
      sigaction(SIGCHLD, &saved_sigchld_action, NULL);
      return FORKED_CKPT_FAILED;
    }

    if (ExperimentMetrics::roleClocks) {
      const auto ns = [](timeval t) -> int64_t {
        return static_cast<int64_t>(t.tv_sec) * 1000000000 + t.tv_usec * 1000;
      };
      ExperimentMetrics::firstForkCpu = ns(usage.ru_utime) + ns(usage.ru_stime);
    }
    if (trace) FreezeTrace::step("reap");
    // 4. ... and we then restore the original SIGCHLD handler
    sigaction(SIGCHLD, &saved_sigchld_action, NULL);
    return FORKED_CKPT_PARENT;
  } else {
    const auto begin = trace ? FreezeTrace::now() : -1;
    pid = _real_sys_fork();
    ASSERT_NE(-1, pid, "failed second checkpoint fork");
    if (pid > 0) {
      _exit(EXIT_SUCCESS); // Child process exits, delivers SIGCHLD
    }
    if (trace) {
      FreezeTrace::detail.fork2Return = FreezeTrace::now();
      FreezeTrace::detail.fork2Begin = begin;
    }
    return FORKED_CKPT_GRANDCHILD;
  }
}

/*
 * This function returns the fd to which the checkpoint file should be written.
 * The purpose of using this function over open() is that this
 * function will handle compression and gzipping.
 */
static int
test_use_compression(char *compressor, char *command, char *path, int def)
{
  char *default_val;
  char evar[256] = "DMTCP_";
  char *do_we_compress;

  if (def) {
    default_val = const_cast<char *>("1");
  } else {
    default_val = const_cast<char *>("0");
  }

  strncat(evar, compressor, sizeof(evar) - strlen(evar) - 1);
  ASSERT(strlen(evar) < sizeof(evar) - 1,
         "compressor environment variable name is too long: compressor={}",
         compressor);
  do_we_compress = getenv(evar);

  // env var is unset, let's default to enabled
  // to disable compression, run with MTCP_GZIP=0
  if (do_we_compress == NULL) {
    do_we_compress = default_val;
  }

  char *endptr;
  errno = 0;
  strtol(do_we_compress, &endptr, 0);
  ASSERT_ERRNO(errno != ERANGE,
               "compression environment value is out of range: {}={}", evar,
               do_we_compress);
  if (*do_we_compress == '\0' || *endptr != '\0') {
    WARN(false,
         "compression environment variable is not numeric; checkpoint "
         "image will not be compressed: {}={}",
         evar, do_we_compress);
    do_we_compress = const_cast<char *>("0");
  }

  if (0 == strcmp(do_we_compress, "0")) {
    return 0;
  }

  /* Check if the executable exists. */
  if (Util::findExecutable(command, getenv("PATH"), path) == NULL) {
    WARN(false,
            "compression command cannot be executed; compression will not be "
            "used: command={}",
            command);
    return 0;
  }

  /* If we arrive down here, it's safe to compress. */
  return 1;
}

static int
open_ckpt_to_write_gz(int fd, int pipe_fds[2], char *gzip_path)
{
  char *gzip_args[] = {
    const_cast<char *>("gzip"),
    const_cast<char *>("-1"),
    const_cast<char *>("-"),
    NULL
  };

  gzip_args[0] = gzip_path;
  TRACE("open_ckpt_to_write_gz\n");

  return open_ckpt_to_write(fd, pipe_fds, gzip_args);
}

static int
perform_open_ckpt_image_fd(const char *tempCkptFilename,
                           bool *use_compression,
                           int *fdCkptFileOnDisk)
{
  *use_compression = false;  /* default value */

  /* 1. Open fd to checkpoint image on disk */
  /* Create temp checkpoint file and write magic number to it */
  int flags = O_CREAT | O_TRUNC | O_WRONLY;
  int fd = _real_open(tempCkptFilename, flags, 0600);
  *fdCkptFileOnDisk = fd; /* if use_compression, fd will be reset to pipe */
  ASSERT_ERRNO(fd != -1, "error creating checkpoint file: path={}",
               tempCkptFilename);

#ifdef FAST_RST_VIA_MMAP
  return fd;
#endif  // ifdef FAST_RST_VIA_MMAP

  /* 2. Test if using GZIP compression */
  int use_gzip_compression = 0;
  int use_deltacompression = 0;
  char *gzip_cmd = const_cast<char *>("gzip");
  char gzip_path[PATH_MAX];
  use_gzip_compression = test_use_compression(const_cast<char *>("GZIP"),
                                              gzip_cmd, gzip_path, 1);

  /* 3. We now have the information to pipe to gzip, or directly to fd.
  *     We do it this way, so that gzip will be direct child of forked process
  *       when using forked checkpointing.
  */

  if (use_deltacompression || use_gzip_compression) { /* fork compr. process */
    /* 3a. Open pipe */
    int pipe_fds[2];
    if (_real_pipe(pipe_fds) == -1) {
      WARN_ERRNO(false,
                    "error creating compression pipe; compression will not be "
                    "used");
      use_gzip_compression = use_deltacompression = 0;
    }

    /* 3b. Fork compressor child */
    if (use_gzip_compression) {/* fork a gzip process */
      *use_compression = true;
      fd = open_ckpt_to_write_gz(fd, pipe_fds, gzip_path);
      if (pipe_fds[0] == -1) {
        /* If open_ckpt_to_write_gz() failed to fork the gzip process */
        *use_compression = false;
      }
    } else {
      ASSERT(false, "unreachable compression branch");
    }
  }

  return fd;
}

static forked_rc_t
test_and_prepare_for_forked_ckpt()
{
#ifdef TEST_FORKED_CHECKPOINTING
  return FORKED_CKPT_PARENT;
#endif  // ifdef TEST_FORKED_CHECKPOINTING

  if (getenv(ENV_VAR_FORKED_CKPT) == NULL) {
    return FORKED_CKPT_FAILED;
  }

  return double_fork(FreezeTrace::enabled);
}

int
open_ckpt_to_write(int fd, int pipe_fds[2], char **extcomp_args)
{
  forked_rc_t fork_rc = double_fork();
  if (fork_rc == FORKED_CKPT_FAILED) {
    WARN_ERRNO(false,
                  "error forking compression child; compression will not be "
                  "used: command={}",
                  extcomp_args[0]);
    _real_close(pipe_fds[0]);
    _real_close(pipe_fds[1]);
    pipe_fds[0] = pipe_fds[1] = -1;

  // fall through to return fd
  } else if (fork_rc == FORKED_CKPT_PARENT) { /* parent process */
    // Before running gzip in child process, we must not use LD_PRELOAD.
    // See revision log 342 for details concerning bash.
    WARN_NE(-1, _real_close(pipe_fds[0]),
                  "failed to close compression read pipe: fd={}",
                  pipe_fds[0]);
    fd = pipe_fds[1];  // change return value
  } else { /* child process */
    ASSERT(fork_rc == FORKED_CKPT_GRANDCHILD,
           "unexpected forked checkpoint result: result={}", fork_rc);
    // static int (*libc_unsetenv) (const char *name);
    // static int (*libc_execvp) (const char *path, char *const argv[]);

    _real_close(pipe_fds[1]);
    int infd = _real_dup(pipe_fds[0]);
    int outfd = _real_dup(fd);
    _real_dup2(infd, STDIN_FILENO);
    _real_dup2(outfd, STDOUT_FILENO);

    // No need to close the other FDS
    if (pipe_fds[0] > STDERR_FILENO) {
      _real_close(pipe_fds[0]);
    }
    if (infd > STDERR_FILENO) {
      _real_close(infd);
    }
    if (outfd > STDERR_FILENO) {
      _real_close(outfd);
    }
    if (fd > STDERR_FILENO) {
      _real_close(fd);
    }

    // Don't load libdmtcp.so, etc. in exec.
    unsetenv("LD_PRELOAD");  // If in bash, this is bash env. var. version
    char *ld_preload_str = (char *)getenv("LD_PRELOAD");
    if (ld_preload_str != NULL) {
      ld_preload_str[0] = '\0';
    }

    _real_execvp(extcomp_args[0], extcomp_args);

    /* should not arrive here */
    ASSERT_ERRNO(false,
                 "compression failed; no checkpointing will be performed: "
                 "command={}",
                 extcomp_args[0]);
  }

  return fd;
}

void
CkptSerializer::createCkptDir()
{
  string ckptDir = ProcessInfo::instance().getCkptDir();

  ASSERT(!ckptDir.empty(), "checkpoint directory is empty");
  ASSERT_ERRNO(mkdir(ckptDir.c_str(), S_IRWXU) == 0 || errno == EEXIST,
               "error creating checkpoint directory: path={}", ckptDir);

  ASSERT_NE(-1,
    access(ckptDir.c_str(), X_OK | W_OK),
    "missing execute or write access to checkpoint directory: path={}",
    ckptDir);
}

// Ckpt file may be gzipped, and re read it from a pipe.  We can't lseek on a
// pipe.  So, we write the DmtcpCkptHdr twice.  The first header is read by
// 'dmtcp_restart'.  And then 'dmtcp_restart' execs into 'mtcp_restart'.
// 'mtcp_restart inherits the fd, and then reads the second copy of
// DmtcpCkptHdr.
void
CkptSerializer::writeCkptImage(DmtcpCkptHeader ckptHdr,
                               const string& ckptFilename)
{
  TRACE("Thread performing checkpoint.");
  createCkptDir();
  FreezeTrace::step("dir");
  const char *incremental = getenv(ENV_VAR_INCREMENTAL_CKPT);
  const bool forkEnabled = getenv(ENV_VAR_FORKED_CKPT) != NULL;
  const bool chained = incremental && Util::strEquals(incremental, "3");
  const bool incrementalRequested = chained ||
                                    (incremental && Util::strEquals(incremental, "1"));
  const bool incrementalMode = incrementalRequested && supportsIncrementalCheckpoints(ckptHdr);
  WARN(!incrementalRequested || incrementalMode,
       "Incremental checkpoints require x86-64 fork-on, 4 KiB pages, --no-gzip, "
       "and unique checkpoint filenames; writing a full checkpoint");
  const char *softDirty = getenv(ENV_VAR_FORK_SOFT_DIRTY);
  const bool trackSoftDirty = incrementalMode ||
                             (forkEnabled && softDirty && Util::strEquals(softDirty, "1"));
  const pid_t pid = _real_getpid();
  const string &nativePath = ProcessInfo::instance().getCkptFilename();
  if (!incrementalMode || softDirtyTrackedPid != pid || chained != previousChainedMode) {
    incrementalBasePath.clear();
  }
  previousChainedMode = chained;
  cleanPages.clear();
  IncrementalBase base;
  char basePath[PATH_MAX];
  // Unique checkpoint paths are needed to keep the base immutable.
  const int64_t lookupBegin = incrementalMode && !incrementalBasePath.empty()
                              ? ExperimentMetrics::sample() : -1;
  const bool haveBase = incrementalMode && !incrementalBasePath.empty() &&
                        incrementalBasePath != nativePath &&
                        (!chained || incrementalBasePath != nativePath + ".delta") &&
                        realpath(incrementalBasePath.c_str(), basePath) &&
                        base.open(basePath, chained, chained ? &previousCheckpointHeader : nullptr);
  if (FreezeTrace::enabled && chained) {
    FreezeTrace::detail.layers = base.layerCount();
    FreezeTrace::detail.haveBase = haveBase;
    if (!incrementalMode) FreezeTrace::failure("unsupported");
    else if (!haveBase && !incrementalBasePath.empty()) FreezeTrace::failure("base_lookup", errno);
    else if (!haveBase && dmtcp_get_generation() > 1) FreezeTrace::failure("no_tracked_base");
  }
  if (chained && incrementalMode && !incrementalBasePath.empty() && !haveBase) {
    WARN(false, "Previous DL3 checkpoint chain is unavailable; starting a full image: {}",
         incrementalBasePath);
  }
  if (lookupBegin >= 0) {
    ExperimentMetrics::freezeDetail.baseLookup =
      ExperimentMetrics::interval(lookupBegin, ExperimentMetrics::sample());
  }
  bool writeDelta = false;
  const bool trackedChain = chained && incrementalMode;
  bool clearedBeforeFork = false;
  if (trackedChain) {
    const auto epochStart = FreezeTrace::now();
    writeDelta = prepareChainedEpoch(haveBase, clearedBeforeFork);
    if (epochStart >= 0) {
      FreezeTrace::detail.epoch = FreezeTrace::now() - epochStart;
      FreezeTrace::detail.resetOk = clearedBeforeFork;
    }
    WARN(!haveBase || writeDelta, "Cannot establish clean pages for this epoch; writing full checkpoint");
  } else if (trackSoftDirty && softDirtyTrackedPid == pid && (!incrementalMode || haveBase)) {
    const int64_t scanBegin = ExperimentMetrics::sample();
    const bool scanned = scanSoftDirtyPages(haveBase);
    if (scanBegin >= 0) {
      ExperimentMetrics::freezeDetail.softScan =
        ExperimentMetrics::interval(scanBegin, ExperimentMetrics::sample());
    }
    WARN(scanned, "Unable to read soft-dirty pages; writing a full checkpoint");
    writeDelta = haveBase && scanned;
  }

  const int64_t forkBegin = ExperimentMetrics::sample();
  FreezeTrace::step("before_fork", forkBegin);
  forked_ckpt_status = test_and_prepare_for_forked_ckpt();
  if (FreezeTrace::enabled) {
    if (forked_ckpt_status == FORKED_CKPT_FAILED) FreezeTrace::failure("fork", FreezeTrace::detail.forkError);
    FreezeTrace::detail.role = forked_ckpt_status == FORKED_CKPT_PARENT ? "parent" :
      forked_ckpt_status == FORKED_CKPT_GRANDCHILD ? "writer" : "sync";
  }
  if (forked_ckpt_status == FORKED_CKPT_PARENT) {
    if (forkBegin >= 0) {
      const auto forkEnd = ExperimentMetrics::sample();
      ExperimentMetrics::freezeDetail.fork = ExperimentMetrics::interval(forkBegin, forkEnd);
      FreezeTrace::step("restore_sigchld", forkEnd);
    }
    // DL3 already reset the live process before taking the CoW snapshot.
    if (trackedChain) {
      softDirtyTrackedPid = clearedBeforeFork ? pid : 0;
      if (clearedBeforeFork) {
        incrementalBasePath = writeDelta ? nativePath + ".delta" : nativePath;
        previousCheckpointHeader = ckptHdr;
      }
    } else if (trackSoftDirty && !writeDelta) {
      const int64_t clearBegin = ExperimentMetrics::sample();
      softDirtyTrackedPid = resetSoftDirtyPages() ? pid : 0;
      if (clearBegin >= 0) {
        ExperimentMetrics::freezeDetail.softClear =
          ExperimentMetrics::interval(clearBegin, ExperimentMetrics::sample());
      }
      WARN(softDirtyTrackedPid != 0, "Unable to reset soft-dirty tracking");
      if (incrementalMode && softDirtyTrackedPid != 0) {
        incrementalBasePath = writeDelta ? nativePath + ".delta" : nativePath;
      }
    }
    TRACE("*** Using forked checkpointing.\n");
    return;
  }

  ExperimentMetrics::beginWriter();
  /* fd will either point to the ckpt file to write, or else the write end
   * of a pipe leading to a compression child process.
   */
  bool use_compression = false;
  int fdCkptFileOnDisk = -1;
  int fd = -1;
  const bool forkedWriter = forked_ckpt_status == FORKED_CKPT_GRANDCHILD;
  if (chained) {
    // The snapshot (or a synchronous fallback) cannot resume the live
    // parent's pagemap epoch. Its next checkpoint must establish a full base.
    softDirtyTrackedPid = 0;
    incrementalBasePath.clear();
  }
  writeDelta = writeDelta && forkedWriter;
  const string deltaPath = writeDelta ? nativePath + ".delta" : string();
  const string tempPath = writeDelta ? deltaPath + ".temp" : ckptFilename;

  fd = perform_open_ckpt_image_fd(tempPath.c_str(), &use_compression,
                                  &fdCkptFileOnDisk);
  ASSERT_NE(-1, fdCkptFileOnDisk,
                      "checkpoint file fd on disk was not initialized");
  ASSERT(use_compression || fd == fdCkptFileOnDisk,
         "checkpoint fd mismatch without compression: fd={} disk_fd={}", fd,
         fdCkptFileOnDisk);

  if (incrementalMode) {
    ASSERT(!use_compression, "compression enabled for incremental checkpoints");
  }
  if (writeDelta) {
    const int64_t preambleBegin = ExperimentMetrics::sample();
    base.writePreamble(fd, basePath);
    ExperimentMetrics::recordOutput(preambleBegin,
      8 + sizeof(uint32_t) + strlen(basePath) + sizeof(DmtcpCkptHeader), true);
  }

  // Write ckpt header twice. It's read once by dmtcp_restart and again by
  // mtcp_restart.
  writeCkptBytes(fd, &ckptHdr, sizeof(ckptHdr), "restart checkpoint header");
  writeCkptBytes(fd, &ckptHdr, sizeof(ckptHdr), "mtcp checkpoint header");

  TRACE("MTCP is about to write checkpoint image: path={}",
        tempPath);
  const int64_t memdumpBegin = ExperimentMetrics::sample();
  mtcp_writememoryareas(fd, writeDelta ? &base : NULL, cleanPages,
                        trackedChain && clearedBeforeFork && forkedWriter);
  if (memdumpBegin >= 0) {
    ExperimentMetrics::writerDetail.memdump =
      ExperimentMetrics::interval(memdumpBegin, ExperimentMetrics::sample());
  }

  if (use_compression) {
    /* IF OUT OF DISK SPACE, REPORT IT HERE. */
    ASSERT_ERRNO(fsync(fdCkptFileOnDisk) != -1,
                 "compression fsync error on checkpoint file: fd={}",
                 fdCkptFileOnDisk);
    ASSERT_ERRNO(_real_close(fdCkptFileOnDisk) != -1,
                 "compression error closing checkpoint file: fd={}",
                 fdCkptFileOnDisk);
  }

  if (forkedWriter) {
    /* Now that temp checkpoint file is complete, rename it over old permanent
     * checkpoint file.  Uses rename() syscall, which doesn't change i-nodes.
     * So, gzip process can continue to write to file even after renaming.
     */
    const string &finalPath = writeDelta ? deltaPath : nativePath;
    ASSERT_NE(-1, rename(tempPath.c_str(), finalPath.c_str()),
      "failed to rename checkpoint image: from={} to={}", tempPath, finalPath);

    const auto renamed = FreezeTrace::now();
    if (FreezeTrace::enabled) FreezeTrace::writer(renamed, finalPath.c_str());
    ExperimentMetrics::endWriter(pid, writeDelta);

    // Use _exit() instead of exit() to avoid popping atexit() handlers
    // registered by the parent process.
    _exit(0); /* grandchild exits */
  }

  TRACE("checkpoint complete");
}
