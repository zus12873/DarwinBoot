// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef DARWINBOOT_MEMORY_WINDOW_H
#define DARWINBOOT_MEMORY_WINDOW_H

// A window with excluded ranges.
//
// XNU manages one span of physical addresses [PhysicalBase, PhysicalBase + MemorySize). When the device tree
// carries /chosen/darwinboot-memory-excluded, the span may cover more than one run of free memory: the loader
// writes into that property the ranges of the span that XNU must not use, as ascending (base, size) pairs of
// 64-bit values with unused slots zeroed. A range is excluded when the final UEFI memory map describes it as
// anything but free memory or loader memory, or does not describe it at all (a gap between two DRAM banks).
//
// Memory of the boot services types stays excluded. The UEFI specification returns it to the operating system at
// ExitBootServices, but a firmware driver whose device still performs DMA would then write into pages XNU has
// handed out, and the loader cannot observe whether every device was stopped.
//
// The first part of the span, the head, is one allocation: the loaded image followed by the room XNU needs for
// the tables it places directly behind the image before it reads the excluded ranges into its page allocator.

// Room behind the loaded image that holds no excluded range. XNU's physical-to-virtual tables, page attribute
// table and translation tables take about 1/320 of the span plus a few megabytes; XNU checks the same rule.
#define DARWIN_WINDOW_RESERVE(Size)  ((((Size) / 64) > 0x2000000ULL) ? ((Size) / 64) : 0x2000000ULL)

// Types the operating system owns after ExitBootServices without any firmware device having used them for DMA.
STATIC
BOOLEAN
DarwinMemoryUsable (UINT32 Type)
{
  return (Type == EfiConventionalMemory) || (Type == EfiLoaderCode) || (Type == EfiLoaderData);
}

typedef struct {
  UINT64  Base;
  UINT64  Size;
} DARWIN_PHYS_RANGE;

// Memory types that the UEFI specification returns to the OS after ExitBootServices: conventional, loader, and
// boot services code/data. Runtime services, reserved, ACPI and MMIO types are never included.
STATIC
BOOLEAN
DarwinMemoryOutsideReleasable (UINT32 Type)
{
  return DarwinMemoryUsable (Type) || (Type == EfiBootServicesCode) || (Type == EfiBootServicesData);
}

#ifndef EFI_MEMORY_RUNTIME
#define EFI_MEMORY_RUNTIME  0x8000000000000000ULL
#endif

STATIC
BOOLEAN
DarwinOutsideDescriptorRange (CONST EFI_MEMORY_DESCRIPTOR *Descriptor, BOOLEAN IncludeBootServices, UINT64 *Start, UINT64 *End)
{
  if ((IncludeBootServices ? !DarwinMemoryOutsideReleasable (Descriptor->Type) : (Descriptor->Type != EfiConventionalMemory)) ||
      ((Descriptor->Attribute & EFI_MEMORY_RUNTIME) != 0) ||
      (Descriptor->NumberOfPages == 0) ||
      (Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
    return FALSE;
  }
  *Start = Descriptor->PhysicalStart;
  *End = Descriptor->PhysicalStart + Descriptor->NumberOfPages * EFI_PAGE_SIZE;
  return TRUE;
}

STATIC
UINT64
DarwinOutsideRunEnd (CONST VOID *Map, UINTN Size, UINTN Stride, BOOLEAN IncludeBootServices, UINT64 Address, UINT64 Limit)
{
  UINTN    Offset;
  UINT64   Start;
  UINT64   End;
  BOOLEAN  Extended;

  do {
    Extended = FALSE;
    for (Offset = 0; (Offset + Stride <= Size) && (Address < Limit); Offset += Stride) {
      if (DarwinOutsideDescriptorRange ((CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset), IncludeBootServices, &Start, &End) &&
          (Start <= Address) && (Address < End)) {
        Address = End;
        Extended = TRUE;
      }
    }
  } while (Extended && (Address < Limit));
  return (Address < Limit) ? Address : Limit;
}

// The byte range of a descriptor that counts: usable memory, or free memory only. FALSE for every other
// descriptor and for one whose size leaves the address space.
STATIC
BOOLEAN
DarwinDescriptorRange (CONST EFI_MEMORY_DESCRIPTOR *Descriptor, BOOLEAN FreeOnly, UINT64 *Start, UINT64 *End)
{
  if ((FreeOnly ? (Descriptor->Type != EfiConventionalMemory) : !DarwinMemoryUsable (Descriptor->Type)) ||
      (Descriptor->NumberOfPages == 0) ||
      (Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
    return FALSE;
  }
  *Start = Descriptor->PhysicalStart;
  *End = Descriptor->PhysicalStart + Descriptor->NumberOfPages * EFI_PAGE_SIZE;
  return TRUE;
}

// The first address at or above Address, and not above Limit, that no counted descriptor covers. The UEFI map
// may list adjacent ranges separately and in any order, so the scan repeats until nothing extends the run.
STATIC
UINT64
DarwinRunEnd (CONST VOID *Map, UINTN Size, UINTN Stride, BOOLEAN FreeOnly, UINT64 Address, UINT64 Limit)
{
  UINTN    Offset;
  UINT64   Start;
  UINT64   End;
  BOOLEAN  Extended;

  do {
    Extended = FALSE;
    for (Offset = 0; (Offset + Stride <= Size) && (Address < Limit); Offset += Stride) {
      if (DarwinDescriptorRange ((CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset), FreeOnly, &Start, &End) &&
          (Start <= Address) && (Address < End)) {
        Address = End;
        Extended = TRUE;
      }
    }
  } while (Extended && (Address < Limit));
  return (Address < Limit) ? Address : Limit;
}

// The lowest address at or above Address that usable memory covers, or Limit when there is none below it.
STATIC
UINT64
DarwinUsableNext (CONST VOID *Map, UINTN Size, UINTN Stride, UINT64 Address, UINT64 Limit)
{
  UINTN   Offset;
  UINT64  Start;
  UINT64  End;

  for (Offset = 0; Offset + Stride <= Size; Offset += Stride) {
    if (DarwinDescriptorRange ((CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset), FALSE, &Start, &End) &&
        (End > Address) && (Start < Limit)) {
      Limit = (Start > Address) ? Start : Address;
    }
  }
  return Limit;
}

// Usable bytes inside [Base, Base + Size).
STATIC
UINT64
DarwinWindowUsable (CONST VOID *Map, UINTN MapSize, UINTN Stride, UINT64 Base, UINT64 Size)
{
  UINT64  Limit;
  UINT64  Cursor;
  UINT64  End;
  UINT64  Usable;

  Limit = Base + Size;
  Usable = 0;
  for (Cursor = Base; Cursor < Limit; Cursor = End) {
    Cursor = DarwinUsableNext (Map, MapSize, Stride, Cursor, Limit);
    End = DarwinRunEnd (Map, MapSize, Stride, FALSE, Cursor, Limit);
    Usable += End - Cursor;
  }
  return Usable;
}

// The start of the best window of Size bytes: a free run that holds the Head bytes at the address the kernel's
// link address requires (Offset inside a Block), ranked by the usable memory inside the window, then by the lower
// address. Only starts ranked after (SkipUsable, SkipAddress) count, so a caller whose allocation at one start
// failed can ask for the next; MAX_UINT64 as SkipUsable ranks before every start. Returns 0 when there is none.
STATIC
UINT64
DarwinWindowStartFloor (
  CONST VOID  *Map,
  UINTN       MapSize,
  UINTN       Stride,
  UINT64      Block,
  UINT64      Offset,
  UINT64      Head,
  UINT64      Size,
  UINT64      Floor,
  UINT64      SkipUsable,
  UINT64      SkipAddress,
  UINT64      *Usable
  )
{
  UINTN   Index;
  UINT64  Start;
  UINT64  End;
  UINT64  Candidate;
  UINT64  Bytes;
  UINT64  Best;

  Best = 0;
  *Usable = 0;
  if ((Head == 0) || (Head > Size)) { return 0; }
  for (Index = 0; Index + Stride <= MapSize; Index += Stride) {
    if (!DarwinDescriptorRange ((CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Index), TRUE, &Start, &End)) { continue; }
    if (Start < Floor) { Start = Floor; }
    if ((Start >= End) || (Start > MAX_UINT64 - 2 * Block)) { continue; }
    Candidate = ((Start + Block - 1) & ~(Block - 1)) + Offset;
    if ((Candidate >= End) || (Candidate > MAX_UINT64 - Size) ||
        (DarwinRunEnd (Map, MapSize, Stride, TRUE, Candidate, Candidate + Head) != Candidate + Head)) { continue; }
    Bytes = DarwinWindowUsable (Map, MapSize, Stride, Candidate, Size);
    if ((Bytes > SkipUsable) || ((Bytes == SkipUsable) && (Candidate <= SkipAddress))) { continue; }
    if ((Best == 0) || (Bytes > *Usable) || ((Bytes == *Usable) && (Candidate < Best))) {
      Best = Candidate;
      *Usable = Bytes;
    }
  }
  return Best;
}
static inline
UINT64
DarwinWindowStart (
  CONST VOID  *Map,
  UINTN       MapSize,
  UINTN       Stride,
  UINT64      Block,
  UINT64      Offset,
  UINT64      Head,
  UINT64      Size,
  UINT64      SkipUsable,
  UINT64      SkipAddress,
  UINT64      *Usable
  )
{
  return DarwinWindowStartFloor (Map, MapSize, Stride, Block, Offset, Head, Size, 0, SkipUsable, SkipAddress, Usable);
}

STATIC UINT64 DarwinRangeBase (CONST UINT8 *Table, UINTN Index) { return ReadUnaligned64 ((CONST UINT64 *)(Table + 16 * Index)); }
STATIC UINT64 DarwinRangeSize (CONST UINT8 *Table, UINTN Index) { return ReadUnaligned64 ((CONST UINT64 *)(Table + 16 * Index + 8)); }

STATIC
VOID
DarwinRangeSet (UINT8 *Table, UINTN Index, UINT64 Base, UINT64 Size)
{
  WriteUnaligned64 ((UINT64 *)(Table + 16 * Index), Base);
  WriteUnaligned64 ((UINT64 *)(Table + 16 * Index + 8), Size);
}

// Write the excluded ranges of [Base, Base + Size) into Table, which holds Capacity pairs and is not necessarily
// aligned (a device tree property). When the window has more excluded ranges than the table holds, the two
// neighbours with the least usable memory between them become one range: that memory is given up, and no
// excluded byte is ever left out. Unused pairs are zeroed. Returns the number of ranges and their bytes.
STATIC
UINTN
DarwinWindowExclusions (
  CONST VOID  *Map,
  UINTN       MapSize,
  UINTN       Stride,
  UINT64      Base,
  UINT64      Size,
  UINT8       *Table,
  UINTN       Capacity,
  UINT64      *Excluded
  )
{
  UINT64  Limit;
  UINT64  Cursor;
  UINT64  Next;
  UINT64  Gap;
  UINT64  Least;
  UINTN   Count;
  UINTN   Index;
  UINTN   Join;

  Limit = Base + Size;
  Count = 0;
  *Excluded = 0;
  for (Cursor = Base; (Cursor < Limit) && (Capacity != 0); Cursor = Next) {
    Cursor = DarwinRunEnd (Map, MapSize, Stride, FALSE, Cursor, Limit);
    if (Cursor >= Limit) { break; }
    Next = DarwinUsableNext (Map, MapSize, Stride, Cursor, Limit);
    if (Count < Capacity) {
      DarwinRangeSet (Table, Count++, Cursor, Next - Cursor);
      continue;
    }
    Join = Capacity - 1;
    Least = Cursor - (DarwinRangeBase (Table, Join) + DarwinRangeSize (Table, Join));
    for (Index = 0; Index + 1 < Capacity; Index++) {
      Gap = DarwinRangeBase (Table, Index + 1) - (DarwinRangeBase (Table, Index) + DarwinRangeSize (Table, Index));
      if (Gap < Least) { Least = Gap; Join = Index; }
    }
    if (Join == Capacity - 1) {
      DarwinRangeSet (Table, Join, DarwinRangeBase (Table, Join), Next - DarwinRangeBase (Table, Join));
      continue;
    }
    DarwinRangeSet (Table, Join, DarwinRangeBase (Table, Join),
                    DarwinRangeBase (Table, Join + 1) + DarwinRangeSize (Table, Join + 1) - DarwinRangeBase (Table, Join));
    for (Index = Join + 1; Index + 1 < Capacity; Index++) {
      DarwinRangeSet (Table, Index, DarwinRangeBase (Table, Index + 1), DarwinRangeSize (Table, Index + 1));
    }
    DarwinRangeSet (Table, Capacity - 1, Cursor, Next - Cursor);
  }
  for (Index = 0; Index < Capacity; Index++) {
    if (Index < Count) { *Excluded += DarwinRangeSize (Table, Index); }
    else { DarwinRangeSet (Table, Index, 0, 0); }
  }
  return Count;
}

// Free memory outside the window, for a kernel driver that manages memory of its own (a DRAM bank too far from the
// window for XNU's page array). Table holds Capacity (base, size) pairs like the excluded-range table; it gets the
// largest runs of EfiConventionalMemory that lie outside [Base, Base + Size), aligned inward to Align and at least
// Minimum bytes long, in ascending order, with unused pairs zeroed. Only free memory counts: after ExitBootServices
// nothing of the firmware uses it, while loader and boot services memory may still hold what the hand-off reads.
// Returns the number of ranges and their bytes.
STATIC
UINTN
DarwinOutsideRangesEx (
  CONST VOID               *Map,
  UINTN                    MapSize,
  UINTN                    Stride,
  UINT64                   Base,
  UINT64                   Size,
  UINT64                   Align,
  UINT64                   Minimum,
  BOOLEAN                  IncludeBootServices,
  CONST DARWIN_PHYS_RANGE  *Exclude,
  UINTN                    ExcludeCount,
  UINT8                    *Table,
  UINTN                    Capacity,
  UINT64                   *Bytes
  )
{
  UINTN   Offset;
  UINTN   Count;
  UINTN   Index;
  UINTN   Least;
  UINTN   Piece;
  UINT64  Cursor;
  UINT64  Start;
  UINT64  End;
  UINT64  Next;
  UINT64  From[2];
  UINT64  To[2];
  UINT64  Limit;
  BOOLEAN Found;

  Count = 0;
  *Bytes = 0;
  Limit = Base + Size;
  for (Cursor = 0; Capacity != 0; Cursor = End) {
    Found = FALSE;
    Next = MAX_UINT64;
    for (Offset = 0; Offset + Stride <= MapSize; Offset += Stride) {
      if (DarwinOutsideDescriptorRange ((CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset), IncludeBootServices, &Start, &End) &&
          (End > Cursor)) {
        if (Start < Cursor) { Start = Cursor; }
        if (Start < Next) { Next = Start; Found = TRUE; }
      }
    }
    if (!Found) { break; }
    Start = Next;
    End = DarwinOutsideRunEnd (Map, MapSize, Stride, IncludeBootServices, Start, MAX_UINT64);
    if (End <= Start) { break; }
    // The parts of the run below and above the window.
    From[0] = Start; To[0] = (End < Base) ? End : Base;
    From[1] = (Start > Limit) ? Start : Limit; To[1] = End;
    for (Piece = 0; Piece < 2; Piece++) {
      UINT64  SegStart[16];
      UINT64  SegEnd[16];
      UINTN   SegCount;
      UINTN   ExIdx;
      UINTN   SIdx;

      if (From[Piece] >= To[Piece]) { continue; }
      SegStart[0] = From[Piece];
      SegEnd[0] = To[Piece];
      SegCount = 1;
      for (ExIdx = 0; (Exclude != NULL) && (ExIdx < ExcludeCount); ExIdx++) {
        UINT64  ExBase = Exclude[ExIdx].Base;
        UINT64  ExSize = Exclude[ExIdx].Size;
        UINT64  ExEnd;
        UINT64  NextStart[16];
        UINT64  NextEnd[16];
        UINTN   NextCount = 0;

        if (ExSize == 0) { continue; }
        ExEnd = (ExSize <= MAX_UINT64 - ExBase) ? (ExBase + ExSize) : MAX_UINT64;
        ExBase &= ~(UINT64)(EFI_PAGE_SIZE - 1);
        ExEnd = (ExEnd <= MAX_UINT64 - (EFI_PAGE_SIZE - 1)) ? ((ExEnd + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1)) : MAX_UINT64;
        for (SIdx = 0; SIdx < SegCount; SIdx++) {
          UINT64  A = SegStart[SIdx];
          UINT64  B = SegEnd[SIdx];
          if ((ExEnd <= A) || (ExBase >= B)) {
            if (NextCount < 16) { NextStart[NextCount] = A; NextEnd[NextCount] = B; NextCount++; }
          } else {
            if ((A < ExBase) && (NextCount < 16)) { NextStart[NextCount] = A; NextEnd[NextCount] = ExBase; NextCount++; }
            if ((ExEnd < B) && (NextCount < 16)) { NextStart[NextCount] = ExEnd; NextEnd[NextCount] = B; NextCount++; }
          }
        }
        SegCount = NextCount;
        for (SIdx = 0; SIdx < SegCount; SIdx++) { SegStart[SIdx] = NextStart[SIdx]; SegEnd[SIdx] = NextEnd[SIdx]; }
      }
      for (SIdx = 0; SIdx < SegCount; SIdx++) {
        UINT64  A;
        UINT64  B;
        if (SegStart[SIdx] > MAX_UINT64 - (Align - 1)) { continue; }
        A = (SegStart[SIdx] + Align - 1) & ~(Align - 1);
        B = SegEnd[SIdx] & ~(Align - 1);
        if ((A >= B) || (B - A < Minimum)) { continue; }
        if (Count < Capacity) {
          DarwinRangeSet (Table, Count++, A, B - A);
          continue;
        }
        Least = 0;
        for (Index = 1; Index < Capacity; Index++) {
          if (DarwinRangeSize (Table, Index) < DarwinRangeSize (Table, Least)) { Least = Index; }
        }
        if (B - A > DarwinRangeSize (Table, Least)) {
          DarwinRangeSet (Table, Least, A, B - A);
        }
      }
    }
  }
  // Ascending by base.
  for (Index = 1; Index < Count; Index++) {
    for (Offset = Index; (Offset > 0) && (DarwinRangeBase (Table, Offset - 1) > DarwinRangeBase (Table, Offset)); Offset--) {
      Start = DarwinRangeBase (Table, Offset); End = DarwinRangeSize (Table, Offset);
      DarwinRangeSet (Table, Offset, DarwinRangeBase (Table, Offset - 1), DarwinRangeSize (Table, Offset - 1));
      DarwinRangeSet (Table, Offset - 1, Start, End);
    }
  }
  for (Index = 0; Index < Capacity; Index++) {
    if (Index < Count) { *Bytes += DarwinRangeSize (Table, Index); }
    else { DarwinRangeSet (Table, Index, 0, 0); }
  }
  return Count;
}

STATIC inline
UINTN
DarwinOutsideRanges (
  CONST VOID  *Map,
  UINTN       MapSize,
  UINTN       Stride,
  UINT64      Base,
  UINT64      Size,
  UINT64      Align,
  UINT64      Minimum,
  UINT8       *Table,
  UINTN       Capacity,
  UINT64      *Bytes
  )
{
  return DarwinOutsideRangesEx (Map, MapSize, Stride, Base, Size, Align, Minimum, FALSE, NULL, 0, Table, Capacity, Bytes);
}


// Dynamic window sizing for high DRAM banks (>= 4 GiB) when the kernel supports excluded ranges.
// Scans usable descriptors (conventional + loader memory) at or above 4 GiB, aligns the bounding
// span outward to Block (2 MiB), clamps to MaxWindow (16 GiB), and returns the resulting size
// when the high bank holds at least 1 GiB of usable memory; otherwise returns FallbackSize.
STATIC
UINT64
DarwinDynamicHighWindowSizeFloor (
  CONST VOID  *Map,
  UINTN       MapSize,
  UINTN       Stride,
  UINT64      Block,
  UINT64      MinWindow,
  UINT64      MaxWindow,
  UINT64      Floor,
  UINT64      FallbackSize,
  UINT64      *OutMinStart,
  UINT64      *OutMaxEnd,
  UINT64      *OutUsable
  )
{
  UINTN    Offset;
  UINT64   Start;
  UINT64   End;
  UINT64   MinBase;
  UINT64   MinStart;
  UINT64   MaxEnd;
  UINT64   Usable;
  UINT64   AlignedStart;
  UINT64   AlignedEnd;
  UINT64   Span;
  BOOLEAN  Found;

  MinBase = (Floor > 0x100000000ULL) ? Floor : 0x100000000ULL;
  MinStart = MAX_UINT64;
  MaxEnd = 0;
  Usable = 0;
  Found = FALSE;
  if ((Block == 0) || ((Block & (Block - 1)) != 0)) {
    if (OutMinStart != NULL) { *OutMinStart = 0; }
    if (OutMaxEnd != NULL) { *OutMaxEnd = 0; }
    if (OutUsable != NULL) { *OutUsable = 0; }
    return FallbackSize;
  }
  for (Offset = 0; Offset + Stride <= MapSize; Offset += Stride) {
    // Upstream DarwinBoot PR #9: include reclaimable EfiBootServicesData/Code when sizing the high bank.
    if (!DarwinOutsideDescriptorRange ((CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset), TRUE, &Start, &End)) {
      continue;
    }
    if (End <= MinBase) { continue; }
    if (Start < MinBase) { Start = MinBase; }
    if (Start < MinStart) { MinStart = Start; }
    if (End > MaxEnd) { MaxEnd = End; }
    Usable += End - Start;
    Found = TRUE;
  }
  if (OutMinStart != NULL) { *OutMinStart = Found ? MinStart : 0; }
  if (OutMaxEnd != NULL) { *OutMaxEnd = Found ? MaxEnd : 0; }
  if (OutUsable != NULL) { *OutUsable = Usable; }
  if (!Found || (Usable < 0x40000000ULL) || (MaxEnd <= MinStart)) {
    return FallbackSize;
  }
  AlignedStart = MinStart & ~(Block - 1);
  if (MaxEnd > MAX_UINT64 - (Block - 1)) { return FallbackSize; }
  AlignedEnd = (MaxEnd + Block - 1) & ~(Block - 1);
  Span = AlignedEnd - AlignedStart;
  if (Span > MaxWindow) { Span = MaxWindow & ~(Block - 1); }
  if ((Span < MinWindow) || ((Span & (Block - 1)) != 0)) {
    return FallbackSize;
  }
  return Span;
}
static inline
UINT64
DarwinDynamicHighWindowSize (
  CONST VOID  *Map,
  UINTN       MapSize,
  UINTN       Stride,
  UINT64      Block,
  UINT64      MinWindow,
  UINT64      MaxWindow,
  UINT64      FallbackSize,
  UINT64      *OutMinStart,
  UINT64      *OutMaxEnd,
  UINT64      *OutUsable
  )
{
  return DarwinDynamicHighWindowSizeFloor (Map, MapSize, Stride, Block, MinWindow, MaxWindow, 0, FallbackSize, OutMinStart, OutMaxEnd, OutUsable);
}
#endif
