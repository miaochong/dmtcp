#ifndef DMTCP_SOFTDIRTY_H
#define DMTCP_SOFTDIRTY_H

#include <stdint.h>
#include <sys/mman.h>
#include "dmtcpalloc.h"
#include "procmapsarea.h"

namespace dmtcp
{
struct SoftDirtyRange
{
  uintptr_t start;
  uintptr_t end;
};

using SoftDirtyRanges = vector<SoftDirtyRange>;

// Only tagged ranges in the preceding image can be inherited by soft-dirty.
// Old images and ranges modified by the in-process writer can still be read.
constexpr uint64_t dl3SnapshotSource = UINT64_C(0x44534e4150303031);


inline bool
isSoftDirtyCandidate(const Area &area)
{
  return (area.flags & MAP_ANONYMOUS) && (area.flags & MAP_PRIVATE) &&
         !(area.flags & MAP_SHARED) && (area.prot & PROT_WRITE);
}
}

#endif
