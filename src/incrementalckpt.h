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
#include <utility>

#include "dmtcp.h"
#include "dmtcpalloc.h"
#include "dmtcp_assert.h"
#include "experimentmetrics.h"
#include "procmapsarea.h"
#include "syscallwrappers.h"
#include "util.h"

namespace dmtcp {

// One forward cursor per immutable image. A span has both an offset in
// the expanded native image and a source (literal file or parent offset).
class IncrementalLayer
{
public:
  IncrementalLayer() = default;
  IncrementalLayer(const IncrementalLayer &) = delete;
  IncrementalLayer &operator=(const IncrementalLayer &) = delete;
  ~IncrementalLayer()
  {
    if (_fd >= 0) {
      _real_close(_fd);
    }
  }

  bool open(const char *path, bool allowDelta, string &parentPath,
            DmtcpCkptHeader &expected, bool checkHeader)
  {
    if (path[0] != '/' || strlen(path) >= PATH_MAX) {
      return false;
    }
    _fd = _real_open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    struct stat st;
    if (_fd < 0 || fstat(_fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_size < static_cast<off_t>(2 * sizeof(header) + sizeof(Area))) {
      return false;
    }
    identity = {st.st_dev, st.st_ino};
    _areasEnd = st.st_size - static_cast<off_t>(sizeof(Area));
    char magic[8];
    if (!readAt(0, magic, sizeof(magic))) return false;
    _delta = memcmp(magic, "DMTCPDL3", sizeof(magic)) == 0;
    off_t pos = 0;
    DmtcpCkptHeader recorded;
    parentPath.clear();
    if (_delta) {
      uint32_t len;
      char parent[PATH_MAX];
      if (!allowDelta || !readAt(8, &len, sizeof(len)) ||
          !len || len >= sizeof(parent) || !readAt(12, parent, len) ||
          parent[0] != '/' || memchr(parent, 0, len)) return false;
      parentPath.assign(parent, len);
      pos = 12 + len;
      if (!readAt(pos, &recorded, sizeof(recorded))) return false;
      pos += sizeof(recorded);
    }
    DmtcpCkptHeader second;
    Area marker;
    if (!readAt(pos, &header, sizeof(header)) ||
        memcmp(header.ckptSignature, DMTCP_CKPT_SIGNATURE, sizeof(DMTCP_CKPT_SIGNATURE)) ||
        header.elfType != Elf_64 ||
        (checkHeader && memcmp(&expected, &header, sizeof(header))) ||
        !readAt(pos + sizeof(header), &second, sizeof(second)) ||
        memcmp(&second, &header, sizeof(header)) ||
        !readAt(_areasEnd, &marker, sizeof(marker)) ||
        marker.addr || marker.size != static_cast<size_t>(-1)) return false;
    if (_delta) expected = recorded;
    _logicalNext = 2 * sizeof(header);
    _next = pos + _logicalNext;
    return _next <= _areasEnd;
  }

  size_t locate(uintptr_t addr, size_t limit, off_t &logical, off_t &source)
  {
    logical = source = -1;
    while (addr >= _endAddr) {
      if (_exhausted || !nextArea()) {
        _exhausted = true;
        return limit;
      }
    }
    if (addr < _startAddr) return std::min(limit, size_t(_startAddr - addr));
    if (_dataOffset >= 0) {
      logical = _logicalOffset + (addr - _startAddr);
      source = _dataOffset + (addr - _startAddr);
    }
    return std::min(limit, size_t(_endAddr - addr));
  }

  bool inherited = false;
  std::pair<dev_t, ino_t> identity;
  DmtcpCkptHeader header;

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

  struct Span { uint64_t length, offset; };
  Span _spans[64];
  unsigned _span = 0;
  uint64_t _count = 0;
  uintptr_t _runEnd = 0;
  bool _delta = false;
  bool _exhausted = false;

  bool advanceFileOffset(size_t count)
  {
    if (_next > _areasEnd || count > static_cast<uint64_t>(_areasEnd - _next)) {
      return false;
    }
    _next += count;
    return true;
  }

  // The table precedes all its literals. Each consumed span advances the
  // expanded cursor, while only literals advance the on-disk payload cursor.
  bool nextSpan()
  {
    if (_span == _count) {
      if (!readAt(_next, &_count, sizeof(_count)) ||
          !advanceFileOffset(sizeof(_count)) || !_count || _count > 64 ||
          !readAt(_next, _spans, _count * sizeof(Span)) ||
          !advanceFileOffset(_count * sizeof(Span))) return false;
      _span = 0;
    }
    const Span &span = _spans[_span++];
    if (!span.length || span.length % MTCP_PAGE_SIZE ||
        span.length > _runEnd - _endAddr ||
        (span.length == _runEnd - _endAddr && _span != _count) ||
        span.length > uint64_t(INT64_MAX - _logicalNext)) return false;
    _startAddr = _endAddr;
    _endAddr += span.length;
    _logicalOffset = _logicalNext;
    _logicalNext += span.length;
    inherited = span.offset != UINT64_MAX;
    if (inherited && span.offset > uint64_t(INT64_MAX) - span.length) return false;
    _dataOffset = inherited ? static_cast<off_t>(span.offset) : _next;
    return inherited || advanceFileOffset(span.length);
  }

  bool nextArea()
  {
    if (_endAddr < _runEnd) return nextSpan();
    while (_areasEnd - _next >= static_cast<off_t>(sizeof(Area))) {
      Area area;
      if (!readAt(_next, &area, sizeof(area))) return false;
      _next += sizeof(area);
      if (_logicalNext > INT64_MAX - static_cast<off_t>(sizeof(area))) return false;
      _logicalNext += sizeof(area);
      if (!area.__addr || area.__endAddr <= area.__addr ||
          area.__endAddr - area.__addr != area.size) return false;
      if (area.properties == DMTCP_ZERO_PAGE_PARENT_HEADER) continue;

      constexpr int mask = MAP_PRIVATE | MAP_SHARED | MAP_ANONYMOUS;
      const bool anon = (area.flags & mask) == (MAP_PRIVATE | MAP_ANONYMOUS);
      if (_delta && anon && area.properties ==
          (DMTCP_ZERO_PAGE_CHILD_HEADER | DMTCP_INCREMENTAL_SPANS)) {
        _endAddr = area.__addr;
        _runEnd = area.__endAddr;
        return nextSpan();
      }

      const size_t payload = (area.properties & DMTCP_ZERO_PAGE) ? 0 :
        ((area.mmapFileSize > 0 && area.name[0] == '/') ?
         static_cast<size_t>(area.mmapFileSize) : area.size);
      if (payload > area.size || payload > uint64_t(INT64_MAX - _logicalNext)) return false;
      inherited = false;
      _dataOffset = anon && area.properties == DMTCP_ZERO_PAGE_CHILD_HEADER &&
                    payload == area.size ? _next : -1;
      _logicalOffset = _logicalNext;
      _logicalNext += payload;
      _startAddr = area.__addr;
      _endAddr = area.__endAddr;
      return advanceFileOffset(payload);
    }
    return false;
  }

  int _fd = -1;
  off_t _areasEnd = 0, _next = 0, _dataOffset = -1;
  off_t _logicalNext = 0, _logicalOffset = 0;
  uintptr_t _startAddr = 0, _endAddr = 0;
};

class IncrementalBase
{
public:
  bool open(const char *path, bool chained, const DmtcpCkptHeader *previous)
  {
    _chained = chained;
    string nextPath(path);
    DmtcpCkptHeader expected;
    if (previous) expected = *previous;
    bool check = previous != nullptr;
    set<std::pair<dev_t, ino_t>> visited;
    do {
      _layers.emplace_back();
      auto &layer = _layers.back();
      string currentPath;
      currentPath.swap(nextPath);
      if (!layer.open(currentPath.c_str(), chained, nextPath, expected, check) ||
          !visited.insert(layer.identity).second) return false;
      check = true;
    } while (!nextPath.empty());
    return true;
  }

  size_t range(uintptr_t addr, size_t limit, off_t *offset)
  {
    // Keep the offset in the immediate parent for the emitted reference.
    // Follow inherited spans to the physical bytes used for verification.
    *offset = -1;
    off_t first = -1, expected = -1;
    if (ExperimentMetrics::active) ++ExperimentMetrics::cost.chainLookups;
    for (auto &layer : _layers) {
      if (ExperimentMetrics::active) ++ExperimentMetrics::cost.chainLayerVisits;
      off_t logical, source;
      limit = layer.locate(addr, limit, logical, source);
      if (logical < 0 || (expected >= 0 && logical != expected)) return limit;
      if (first < 0) first = logical;
      if (!layer.inherited) {
        *offset = first;
        _source = &layer;
        _physical = source;
        return limit;
      }
      expected = source;
    }
    return limit;
  }

  bool matchesCurrentRange(const char *bytes, size_t length) const
  {
    return _source->matches(_physical, bytes, length);
  }

  void writePreamble(int output, const char *path) const
  {
    const auto len = static_cast<uint32_t>(strlen(path));
    writeBytes(output, _chained ? "DMTCPDL3" : "DMTCPDL2", 8);
    writeBytes(output, &len, sizeof(len));
    writeBytes(output, path, len);
    writeBytes(output, &_layers.front().header, sizeof(DmtcpCkptHeader));
  }

private:
  list<IncrementalLayer> _layers;
  IncrementalLayer *_source = nullptr;
  off_t _physical = -1;
  bool _chained = false;

  static void writeBytes(int output, const void *data, size_t length)
  {
    ASSERT_EQ(static_cast<ssize_t>(length), Util::writeAll(output, data, length),
              "failed to write incremental checkpoint preamble: fd={}", output);
  }
};

}  // namespace dmtcp

#endif  // DMTCP_INCREMENTALCKPT_H
