#ifndef DMTCP_INCREMENTALCKPT_H
#define DMTCP_INCREMENTALCKPT_H

#include <algorithm>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dmtcp.h"
#include "dmtcp_assert.h"
#include "experimentmetrics.h"
#include "procmapsarea.h"
#include "syscallwrappers.h"
#include "util.h"

namespace dmtcp {

// Cursor over the native image's address-ordered area records. Only payload
// belonging to private anonymous child records is eligible for references.
class IncrementalBase
{
public:
  IncrementalBase() = default;
  IncrementalBase(const IncrementalBase &) = delete;
  IncrementalBase &operator=(const IncrementalBase &) = delete;

  ~IncrementalBase()
  {
    if (_fd >= 0) {
      _real_close(_fd);
    }
  }

  bool open(const char *path)
  {
    if (_fd >= 0) {
      _real_close(_fd);
      _fd = -1;
    }
    if (path[0] != '/' || strlen(path) > PATH_MAX) {
      return false;
    }

    _fd = _real_open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (_fd < 0) {
      return false;
    }

    constexpr off_t headerBytes = 2 * sizeof(DmtcpCkptHeader);
    constexpr off_t markerBytes = sizeof(Area);
    struct stat st;
    DmtcpCkptHeader secondHeader;
    Area marker;
    if (fstat(_fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < headerBytes + markerBytes ||
        !readAt(0, &_header, sizeof(_header)) ||
        memcmp(_header.ckptSignature, DMTCP_CKPT_SIGNATURE,
               sizeof(DMTCP_CKPT_SIGNATURE)) != 0 ||
        _header.elfType != Elf_64 ||
        !readAt(sizeof(_header), &secondHeader, sizeof(secondHeader)) ||
        memcmp(&_header, &secondHeader, sizeof(_header)) != 0 ||
        !readAt(st.st_size - markerBytes, &marker, sizeof(marker)) ||
        marker.addr != nullptr || marker.size != static_cast<size_t>(-1)) {
      _real_close(_fd);
      _fd = -1;
      return false;
    }

    _areasEnd = st.st_size - markerBytes;
    _next = headerBytes;
    _startAddr = 0;
    _endAddr = 0;
    _dataOffset = -1;
    return true;
  }

  void writePreamble(int output, const char *path) const
  {
    static constexpr char magic[] = "DMTCPDL2";
    const size_t length = strlen(path);
    ASSERT(_fd >= 0 && path[0] == '/' && length <= PATH_MAX,
           "invalid incremental checkpoint base: path={}", path);
    const auto pathLength = static_cast<uint32_t>(length);
    writeBytes(output, magic, sizeof(magic) - 1);
    writeBytes(output, &pathLength, sizeof(pathLength));
    writeBytes(output, path, pathLength);
    writeBytes(output, &_header, sizeof(_header));
  }

  // The returned prefix ends at the next record boundary. A negative offset
  // means the caller must save this prefix as literal bytes.
  size_t range(uintptr_t addr, size_t limit, off_t *offset)
  {
    *offset = -1;
    if (_fd < 0 || limit == 0) {
      return limit;
    }

    while (addr >= _endAddr) {
      if (!nextArea()) {
        return limit;
      }
    }

    if (addr < _startAddr) {
      return std::min(limit, static_cast<size_t>(_startAddr - addr));
    }
    if (_dataOffset >= 0) {
      *offset = _dataOffset + static_cast<off_t>(addr - _startAddr);
    }
    return std::min(limit, static_cast<size_t>(_endAddr - addr));
  }

  bool matches(off_t offset, const char *bytes, size_t length) const
  {
    if (_fd < 0 || offset < 0 || offset > _areasEnd ||
        length > static_cast<uint64_t>(_areasEnd - offset)) {
      return false;
    }

    char buffer[4 * MTCP_PAGE_SIZE];
    while (length > 0) {
      const size_t count = std::min(length, sizeof(buffer));
      const bool measure = ExperimentMetrics::active;
      const auto begin = measure ? ExperimentMetrics::detailClockNs() : -1;
      const bool readOk = readAt(offset, buffer, count);
      const auto fetched = measure ? ExperimentMetrics::detailClockNs() : -1;
      const bool equal = readOk && memcmp(buffer, bytes, count) == 0;
      if (measure) {
        const auto compared = ExperimentMetrics::detailClockNs();
        auto &cost = ExperimentMetrics::cost;
        cost.readTime += ExperimentMetrics::interval(begin, fetched);
        cost.compareTime += ExperimentMetrics::interval(fetched, compared);
        ++cost.readChunks;
        if (readOk) {
          cost.readBytes += count;
        } else {
          ++cost.failedReads;
        }
      }
      if (!equal) return false;
      offset += count;
      bytes += count;
      length -= count;
    }
    return true;
  }

private:
  bool readAt(off_t offset, void *data, size_t length) const
  {
    auto *cursor = static_cast<char *>(data);
    while (length > 0) {
      const ssize_t count = pread(_fd, cursor, length, offset);
      if (count < 0 && errno == EINTR) {
        continue;
      }
      if (count <= 0) {
        return false;
      }
      offset += count;
      cursor += count;
      length -= count;
    }
    return true;
  }

  bool nextArea()
  {
    const off_t headerBytes = sizeof(Area);
    while (_areasEnd - _next >= headerBytes) {
      Area area;
      if (!readAt(_next, &area, sizeof(area))) {
        break;
      }
      _next += headerBytes;

      const auto start = reinterpret_cast<uintptr_t>(area.addr);
      const auto end = reinterpret_cast<uintptr_t>(area.endAddr);
      if (start == 0 || end <= start || end - start != area.size) {
        break;
      }
      if (area.properties == DMTCP_ZERO_PAGE_PARENT_HEADER) {
        continue;
      }

      // Match read_one_memory_area() in mtcp_restart.c for file-backed data.
      const bool zero = (area.properties & DMTCP_ZERO_PAGE) != 0;
      const size_t payload = zero ? 0 :
        ((area.mmapFileSize > 0 && area.name[0] == '/') ?
          static_cast<size_t>(area.mmapFileSize) : area.size);
      if (payload > area.size || payload > static_cast<uint64_t>(_areasEnd - _next)) {
        break;
      }

      constexpr int mappingFlags = MAP_PRIVATE | MAP_SHARED | MAP_ANONYMOUS;
      const bool eligible = area.properties == DMTCP_ZERO_PAGE_CHILD_HEADER &&
        (area.flags & mappingFlags) == (MAP_PRIVATE | MAP_ANONYMOUS) &&
        payload == area.size;
      _dataOffset = eligible ? _next : -1;
      _next += payload;
      _startAddr = start;
      _endAddr = end;
      return true;
    }

    _next = _areasEnd;
    return false;
  }

  static void writeBytes(int output, const void *data, size_t length)
  {
    ASSERT_EQ(static_cast<ssize_t>(length), Util::writeAll(output, data, length),
              "failed to write incremental checkpoint preamble: fd={}", output);
  }

  int _fd = -1;
  off_t _areasEnd = 0;
  off_t _next = 0;
  uintptr_t _startAddr = 0;
  uintptr_t _endAddr = 0;
  off_t _dataOffset = -1;
  DmtcpCkptHeader _header;
};

}  // namespace dmtcp

#endif  // DMTCP_INCREMENTALCKPT_H
