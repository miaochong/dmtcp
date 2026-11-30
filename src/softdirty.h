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

inline bool
isSoftDirtyCandidate(const Area &area)
{
  return (area.flags & MAP_ANONYMOUS) && (area.flags & MAP_PRIVATE) &&
         !(area.flags & MAP_SHARED) && (area.prot & PROT_WRITE);
}
}

#endif
