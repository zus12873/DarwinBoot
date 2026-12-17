#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise native 16 KiB page-table layout, 32 MiB HeadPrefix windowing, and 16 KiB outside-range alignment."""
import ctypes
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

driver_dir = Path(__file__).resolve().parents[1] / 'DarwinBootPkg/Driver'
source = (driver_dir / 'DarwinBoot.c').read_text()

# Extract production definitions directly from DarwinBoot.c (never re-implement).
block_match = re.search(r'^#define\s+BLOCK_SIZE\s+(\S+)', source, re.M)
assert block_match and block_match.group(1) == 'SIZE_32MB', f'unexpected BLOCK_SIZE: {block_match}'
assert 'RamdiskBytes = ALIGN_VALUE (KeepPacked ? Request->RamdiskSize : RamdiskExpandedSize, SIZE_16KB);' in source
assert source.count('OutsideBootServices ? SIZE_16KB : SIZE_64KB,') == 2
assert source.count('OutsideBootServices ? SIZE_16KB : SIZE_1MB,') == 2

types_src = source[source.index('typedef struct {'):source.index('STATIC EFI_HANDLE')]
place_start = source.index('STATIC\nVOID\nPlaceImage')
place_end = source.index('\n// The table for free memory outside', place_start)
place_src = source[place_start:place_end]

SIZE_4KB = 0x1000
SIZE_16KB = 0x4000
SIZE_2MB = 0x200000
SIZE_32MB = 0x2000000
MIB = 1 << 20
GIB = 1 << 30
STRIDE = 48
RESERVED, LOADER_CODE, LOADER_DATA, BS_CODE, BS_DATA, RT_CODE, RT_DATA, FREE = range(8)


def align_up(value, align):
    return (value + align - 1) & ~(align - 1)


def pack_map(descriptors):
    out = []
    for item in descriptors:
        if len(item) == 4:
            kind, start, size, attr = item
        else:
            kind, start, size = item
            attr = 0
        out.append(struct.pack('<I4xQQQQ8x', kind, start, 0, size >> 12, attr))
    return b''.join(out)


def reference_outside_16k(descriptors, base, size, excludes, capacity):
    # Merge releasable (non-runtime) runs.
    releasable = {LOADER_CODE, LOADER_DATA, BS_CODE, BS_DATA, FREE}
    runs = []
    for item in descriptors:
        kind, s, n = item[:3]
        attr = item[3] if len(item) == 4 else 0
        if kind in releasable and (attr & (1 << 63)) == 0 and n:
            runs.append((s, s + n))
    runs.sort()
    merged = []
    for s, e in runs:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    pieces = []
    for start, end in merged:
        for lo, hi in ((start, min(end, base)), (max(start, base + size), end)):
            if lo >= hi:
                continue
            segs = [(lo, hi)]
            for ex_base, ex_size in excludes:
                if ex_size == 0:
                    continue
                ex_lo = ex_base & ~0xFFF
                ex_hi = align_up(ex_base + ex_size, 0x1000)
                nxt = []
                for a, b in segs:
                    if ex_hi <= a or ex_lo >= b:
                        nxt.append((a, b))
                    else:
                        if a < ex_lo:
                            nxt.append((a, ex_lo))
                        if ex_hi < b:
                            nxt.append((ex_hi, b))
                segs = nxt
            for a, b in segs:
                a = align_up(a, SIZE_16KB)
                b = b & ~(SIZE_16KB - 1)
                if a < b and (b - a) >= SIZE_16KB:
                    pieces.append((a, b - a))
    kept = []
    for piece in pieces:
        if len(kept) < capacity:
            kept.append(piece)
        else:
            least = min(range(capacity), key=lambda i: kept[i][1])
            if piece[1] > kept[least][1]:
                kept[least] = piece
    return sorted(kept)


class LayoutC(ctypes.Structure):
    _fields_ = [
        ('Args', ctypes.c_uint64),
        ('Tree', ctypes.c_uint64),
        ('Ramdisk', ctypes.c_uint64),
        ('TrustCache', ctypes.c_uint64),
        ('Addon', ctypes.c_uint64),
        ('Policy', ctypes.c_uint64),
        ('Used', ctypes.c_uint64),
    ]


harness = f'''
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t UINT8; typedef uint32_t UINT32; typedef uint64_t UINT64;
typedef size_t UINTN; typedef int BOOLEAN;
#define STATIC static
#define CONST const
#define VOID void
#define TRUE 1
#define FALSE 0
#define MAX_UINT64 UINT64_MAX
#define EFI_PAGE_SIZE 0x1000ULL
#define SIZE_16KB 0x4000ULL
#define SIZE_64KB 0x10000ULL
#define SIZE_1MB 0x100000ULL
#define SIZE_2MB 0x200000ULL
#define SIZE_32MB 0x2000000ULL
#define BLOCK_SIZE SIZE_32MB
#define MAX_SEGMENTS 64
#define ALIGN_VALUE(Value, Alignment) (((Value) + ((Alignment) - 1)) & ~((Alignment) - 1))
enum {{ EfiReservedMemoryType, EfiLoaderCode, EfiLoaderData, EfiBootServicesCode, EfiBootServicesData,
        EfiRuntimeServicesCode, EfiRuntimeServicesData, EfiConventionalMemory }};
typedef struct {{ UINT32 Type; UINT64 PhysicalStart; UINT64 VirtualStart; UINT64 NumberOfPages; UINT64 Attribute; }} EFI_MEMORY_DESCRIPTOR;
static UINT64 ReadUnaligned64(const UINT64 *p) {{ UINT64 v; memcpy(&v, p, 8); return v; }}
static void WriteUnaligned64(UINT64 *p, UINT64 v) {{ memcpy(p, &v, 8); }}
#include "WindowSize.h"
#include "MemoryWindow.h"
{types_src}
{place_src}

void run_place_image(UINT64 address, UINT64 kbase, UINT64 kend, UINTN tree, UINTN ramdisk,
                     UINTN trustcache, UINTN addon, UINTN policy, LAYOUT *out) {{
  KERNEL k;
  memset(&k, 0, sizeof(k));
  k.Base = kbase;
  k.End = kend;
  PlaceImage(address, &k, tree, ramdisk, trustcache, addon, policy, out);
}}

UINT64 get_block_size(void) {{ return BLOCK_SIZE; }}
UINT64 get_window_reserve(UINT64 size) {{ return DARWIN_WINDOW_RESERVE(size); }}
int window_size_valid(UINT64 size) {{ return DarwinWindowSizeValid(size); }}

UINT64 dyn_window_floor(const void *map, size_t size, size_t stride, UINT64 block,
                        UINT64 floor, UINT64 fallback, UINT64 *out_min, UINT64 *out_max, UINT64 *out_usable) {{
  return DarwinDynamicHighWindowSizeFloor(map, size, stride, block, 0x10000000ULL, 0x400000000ULL,
                                          floor, fallback, out_min, out_max, out_usable);
}}

UINT64 window_start_floor(const void *map, size_t size, size_t stride, UINT64 block, UINT64 offset,
                          UINT64 head, UINT64 window, UINT64 floor, UINT64 *usable) {{
  return DarwinWindowStartFloor(map, size, stride, block, offset, head, window, floor, MAX_UINT64, 0, usable);
}}

size_t window_exclusions(const void *map, size_t size, size_t stride, UINT64 base, UINT64 window,
                         UINT8 *table, size_t capacity, UINT64 *excluded) {{
  return DarwinWindowExclusions(map, size, stride, base, window, table, capacity, excluded);
}}

size_t outside_16k_bs(const void *map, size_t size, size_t stride, UINT64 base, UINT64 window,
                      const UINT64 *ex_pairs, size_t ex_count, UINT8 *table, size_t capacity, UINT64 *bytes) {{
  DARWIN_PHYS_RANGE ex[16];
  size_t n = ex_count < 16 ? ex_count : 16;
  for (size_t i = 0; i < n; i++) {{ ex[i].Base = ex_pairs[2 * i]; ex[i].Size = ex_pairs[2 * i + 1]; }}
  return DarwinOutsideRangesEx(map, size, stride, base, window, SIZE_16KB, SIZE_16KB, TRUE,
                               n ? ex : NULL, n, table, capacity, bytes);
}}
'''

with tempfile.TemporaryDirectory(prefix='darwinboot-16k-') as tmp:
    work = Path(tmp)
    c_file = work / 'test_16k.c'
    so_file = work / 'test_16k.dylib'
    c_file.write_text(harness)
    subprocess.run([
        'clang', '-Wall', '-Wextra', '-Werror',
        '-fsanitize=undefined', '-fno-sanitize-recover=all',
        '-shared', '-fPIC', '-I', str(driver_dir),
        str(c_file), '-o', str(so_file),
    ], check=True)
    lib = ctypes.CDLL(str(so_file))
    u64, sz = ctypes.c_uint64, ctypes.c_size_t
    lib.get_block_size.restype = u64
    lib.get_window_reserve.argtypes = [u64]
    lib.get_window_reserve.restype = u64
    lib.window_size_valid.argtypes = [u64]
    lib.window_size_valid.restype = ctypes.c_int
    lib.run_place_image.argtypes = [u64, u64, u64, sz, sz, sz, sz, sz, ctypes.POINTER(LayoutC)]
    lib.dyn_window_floor.argtypes = [
        ctypes.c_char_p, sz, sz, u64, u64, u64,
        ctypes.POINTER(u64), ctypes.POINTER(u64), ctypes.POINTER(u64),
    ]
    lib.dyn_window_floor.restype = u64
    lib.window_start_floor.argtypes = [
        ctypes.c_char_p, sz, sz, u64, u64, u64, u64, u64, ctypes.POINTER(u64),
    ]
    lib.window_start_floor.restype = u64
    lib.window_exclusions.argtypes = [
        ctypes.c_char_p, sz, sz, u64, u64, ctypes.c_char_p, sz, ctypes.POINTER(u64),
    ]
    lib.window_exclusions.restype = sz
    lib.outside_16k_bs.argtypes = [
        ctypes.c_char_p, sz, sz, u64, u64, ctypes.POINTER(u64), sz,
        ctypes.c_char_p, sz, ctypes.POINTER(u64),
    ]
    lib.outside_16k_bs.restype = sz

    assert lib.get_block_size() == SIZE_32MB
    assert SIZE_32MB % SIZE_2MB == 0  # 4 KiB backwards compatibility
    assert SIZE_16KB % SIZE_4KB == 0

    # ------------------------------------------------------------------
    # 1. PlaceImage 16 KiB boundary, non-overlap, and 32 MiB invariance
    # ------------------------------------------------------------------
    rng = random.Random(20261218)
    for case in range(500):
        kbase = 0xFFFFFE0007004000 if case == 0 else (0xFFFFFE0000000000 + rng.randrange(0, 0x20000000, SIZE_4KB))
        kspan = rng.randrange(0x2000, 160 * MIB, 0x1000) if case else 0x088FC000
        kend = kbase + kspan
        tree_sz = 0x1234 if case == 0 else rng.randrange(1, 512 * 1024)
        ramdisk_raw = 4097 if case == 0 else rng.randrange(0, 32 * MIB)
        ramdisk_bytes = align_up(ramdisk_raw, SIZE_16KB)
        tc_sz = 56 if case == 0 else rng.randrange(0, 2 * MIB)
        addon_sz = 0 if case % 3 == 0 else rng.randrange(24, 4 * MIB)
        policy_sz = 0 if case % 4 == 0 else rng.randrange(32, 4 * MIB)

        prefix = kbase & (SIZE_32MB - 1)
        dry = LayoutC()
        lib.run_place_image(SIZE_32MB + prefix, kbase, kend, tree_sz, ramdisk_bytes, tc_sz, addon_sz, policy_sz, ctypes.byref(dry))

        base_32m = 0x8C0000000 if case == 0 else (rng.randrange(1, 64) * SIZE_32MB + 0x800000000)
        real = LayoutC()
        lib.run_place_image(base_32m + prefix, kbase, kend, tree_sz, ramdisk_bytes, tc_sz, addon_sz, policy_sz, ctypes.byref(real))

        assert real.Used == dry.Used, f'shift invariance failed on case {case}'
        end_pa = base_32m + prefix + real.Used
        for name, val in (('Args', real.Args), ('Tree', real.Tree), ('Ramdisk', real.Ramdisk),
                          ('TrustCache', real.TrustCache), ('Addon', real.Addon), ('Policy', real.Policy),
                          ('TopOfKernelData', end_pa)):
            assert (val & (SIZE_16KB - 1)) == 0, f'{name}={hex(val)} not 16 KiB aligned'
        assert real.Args >= base_32m + prefix + kspan
        assert real.Tree == real.Args + SIZE_16KB
        assert real.Ramdisk >= real.Tree + tree_sz
        assert real.TrustCache >= real.Ramdisk + ramdisk_bytes
        assert real.Addon >= real.TrustCache + tc_sz
        assert real.Policy >= real.Addon + addon_sz
        assert end_pa >= real.Policy + policy_sz

    # ------------------------------------------------------------------
    # 2. sheng 12 GiB HeadPrefix + AllocateSpan (Offset=0) end-to-end
    # ------------------------------------------------------------------
    sheng_12g_map = pack_map([
        (FREE, 0xBAB00000, 0x0D1C0000),
        (FREE, 0xC7CC0000, 0x05040000),
        (RESERVED, 0xCCD00000, 0x00280000),
        (FREE, 0xCCF80000, 0x03080000),
        (RESERVED, 0xD0000000, 0x00014000),
        (BS_DATA, 0xD8000000, 0x0E71D000),
        (FREE, 0xE671D000, 0x190E3000),
        # High DRAM: 0x880000000..0xB00000000 (10 GiB); floor 0x8C0000000 -> exact 9 GiB
        (FREE, 0x880000000, 0x040000000),
        (FREE, 0x8C0000000, 0x240000000),
    ])
    kbase = 0xFFFFFE0007004000
    kend = 0xFFFFFE000F900000
    kentry = 0xFFFFFE0007008000
    floor = 0x8C0000000
    config_window = 0x240000000
    head_prefix = kbase & (SIZE_32MB - 1)
    assert head_prefix == 0x01004000

    hi_min, hi_max, hi_usable = u64(0), u64(0), u64(0)
    dyn_size = lib.dyn_window_floor(
        sheng_12g_map, len(sheng_12g_map), STRIDE, SIZE_32MB, floor, config_window,
        ctypes.byref(hi_min), ctypes.byref(hi_max), ctypes.byref(hi_usable),
    )
    assert dyn_size == 0x240000000, hex(dyn_size)
    assert lib.window_size_valid(dyn_size) == 1
    assert (dyn_size % SIZE_32MB) == 0

    dry = LayoutC()
    lib.run_place_image(SIZE_32MB + head_prefix, kbase, kend, 0x80000, align_up(16 * MIB + 1, SIZE_16KB), 0x40000, 0x100000, 0x20000, ctypes.byref(dry))
    head_size = align_up(head_prefix + dry.Used + lib.get_window_reserve(dyn_size), SIZE_16KB)

    usable = u64(0)
    address = lib.window_start_floor(
        sheng_12g_map, len(sheng_12g_map), STRIDE, SIZE_32MB, 0, head_size, dyn_size, floor, ctypes.byref(usable),
    )
    assert address == 0x8C0000000, hex(address)
    assert usable.value == 0x240000000, hex(usable.value)
    assert address + dyn_size == 0xB00000000  # zero overhang past top of 12 GiB DRAM

    # Contrast: old Offset = HeadPrefix loses 0x01004000 bytes past 0xB00000000.
    old_usable = u64(0)
    old_addr = lib.window_start_floor(
        sheng_12g_map, len(sheng_12g_map), STRIDE, SIZE_32MB, head_prefix, head_size, dyn_size, floor, ctypes.byref(old_usable),
    )
    assert old_addr == 0x8C1004000
    assert old_usable.value == 0x240000000 - head_prefix

    # Verify excluded table is empty inside [0x8C0000000, 0xB00000000).
    excl_tbl = ctypes.create_string_buffer(16 * 16)
    excl_bytes = u64(0)
    excl_cnt = lib.window_exclusions(sheng_12g_map, len(sheng_12g_map), STRIDE, address, dyn_size, excl_tbl, 16, ctypes.byref(excl_bytes))
    assert excl_cnt == 0 and excl_bytes.value == 0

    # Verify XNU start.s & arm_vm_init.c boot_args math.
    real = LayoutC()
    lib.run_place_image(address + head_prefix, kbase, kend, 0x80000, align_up(16 * MIB + 1, SIZE_16KB), 0x40000, 0x100000, 0x20000, ctypes.byref(real))
    used = head_prefix + real.Used
    assert used <= dyn_size - SIZE_32MB
    virt_base = kbase - head_prefix
    phys_base = address
    kernel_pa = address + head_prefix
    entry_pa = address + head_prefix + (kentry - kbase)
    dt_va = virt_base + (real.Tree - phys_base)
    top_pa = address + used

    assert virt_base == 0xFFFFFE0006000000
    assert (virt_base & (SIZE_32MB - 1)) == 0
    assert (phys_base & (SIZE_32MB - 1)) == 0
    assert (virt_base ^ phys_base) & (SIZE_2MB - 1) == 0  # 4 KiB start.s compat
    assert kernel_pa == 0x8C1004000
    assert (kbase - kernel_pa) == (virt_base - phys_base)
    assert entry_pa == 0x8C1008000
    assert dt_va == kbase + (real.Tree - kernel_pa)
    assert (top_pa & (SIZE_16KB - 1)) == 0
    # XNU 16K start.s maps floor((WindowSize - HeadPrefix) / 32M) L2 blocks from KernelPA.
    mapped_blocks = (dyn_size - head_prefix) // SIZE_32MB
    assert mapped_blocks == 287
    assert mapped_blocks * SIZE_32MB == dyn_size - SIZE_32MB
    assert kernel_pa + mapped_blocks * SIZE_32MB >= top_pa
    # arm_vm_prot_finalize releases [gVirtBase, segLOWEST) = exact whole 16 KiB pages.
    assert (kbase - virt_base) == head_prefix
    assert (head_prefix % SIZE_16KB) == 0 and (head_prefix // SIZE_16KB) == 1025

    # ------------------------------------------------------------------
    # 3. DarwinOutsideRangesEx with SIZE_16KB alignment (sheng + 400 random)
    # ------------------------------------------------------------------
    def run_outside_16k(descs, base, win, excludes, cap=16):
        blob = pack_map(descs)
        ex_arr = (u64 * (2 * len(excludes)))(*[v for pair in excludes for v in pair]) if excludes else None
        table = ctypes.create_string_buffer(b'\xff' * (16 * cap))
        total = u64(0)
        cnt = lib.outside_16k_bs(blob, len(blob), STRIDE, base, win, ex_arr, len(excludes), table, cap, ctypes.byref(total))
        pairs = [struct.unpack_from('<QQ', table.raw, 16 * i) for i in range(cnt)]
        assert total.value == sum(s for _, s in pairs)
        for b, s in pairs:
            assert (b & (SIZE_16KB - 1)) == 0, f'unaligned base {hex(b)}'
            assert (s & (SIZE_16KB - 1)) == 0, f'unaligned size {hex(s)}'
            assert s >= SIZE_16KB
        return pairs

    # Include 4K-only misaligned descriptors and <16K slivers.
    tricky = [
        (FREE, 0xA0001000, 0x00003000),  # 12 KiB sliver -> dropped
        (FREE, 0xA0011000, 0x00002000),  # 8 KiB sliver -> dropped
        (BS_DATA, 0xD8000000, 0x0E71D000),
        (FREE, 0xE671D000, 0x190E3000),  # coalesces with BS_DATA -> 0xD8000000..0xFF800000
        (FREE, 0xB604B000, 0x01FB5000),  # misaligned base 0xB604B000 -> rounds inward to 0xB604C000
        (FREE, 0x880000000, 0x040000000),
        (FREE, 0x8C0000000, 0x240000000),
    ]
    ex_list = [(0x880000000, 0x040000000), (0xD8000000, 0x0E71D000)]
    got = run_outside_16k(tricky, 0x8C0000000, 0x240000000, ex_list)
    assert got == [(0xB604C000, 0x01FB4000), (0xE6720000, 0x190E0000)], [(hex(a), hex(b)) for a, b in got]

    for trial in range(400):
        descs = []
        cursor = 0xA0000000
        for _ in range(rng.randint(3, 18)):
            kind = rng.choice([RESERVED, LOADER_CODE, LOADER_DATA, BS_CODE, BS_DATA, RT_CODE, RT_DATA, FREE])
            size = rng.choice([1, 2, 3, 4, 5, 7, 16, 64, 256]) * SIZE_4KB
            attr = (1 << 63) if (kind in (RT_CODE, RT_DATA) or rng.random() < 0.08) else 0
            descs.append((kind, cursor, size, attr))
            cursor += size + rng.choice([0, 0, SIZE_4KB, SIZE_16KB])
        win_base = 0x8C0000000
        win_sz = 0x240000000
        descs.append((FREE, win_base, win_sz, 0))
        excludes = [(0xA0000000 + rng.randrange(0, 0x200000, SIZE_4KB), rng.randrange(1, 32) * SIZE_4KB)
                    for _ in range(rng.randint(0, 4))]
        cap = rng.choice([1, 4, 8, 16])
        got = run_outside_16k(descs, win_base, win_sz, excludes, cap)
        exp = reference_outside_16k(descs, win_base, win_sz, excludes, cap)
        assert got == exp, f'trial {trial}: {got} != {exp}'

    # ------------------------------------------------------------------
    # 4. Single-run (HeadPrefix=0) 4K/QEMU fixture compatibility
    # ------------------------------------------------------------------
    q_base = 0xFFFFFFF007004000
    q_end = q_base + 0x5000
    q_addr = 0x41004000  # ALIGN_VALUE(0x40000000, 32M) + (q_base & (32M - 1))
    q_ramdisk = align_up(4097, SIZE_16KB)
    assert q_ramdisk == 0x4000
    q_lay = LayoutC()
    lib.run_place_image(q_addr, q_base, q_end, 360, q_ramdisk, 56, 0, 0, ctypes.byref(q_lay))
    assert ((q_base ^ q_addr) & (SIZE_2MB - 1)) == 0
    assert (q_lay.Ramdisk & 0x3FFF) == 0
    assert (q_lay.TrustCache & 0x3FFF) == 0
    assert q_lay.TrustCache >= q_lay.Ramdisk + 0x4000
    assert q_addr + q_lay.Used >= q_lay.TrustCache + 0x4000

    print('PASS: 16 KiB PlaceImage (500 random), 32 MiB HeadPrefix sheng 12 GiB window, 16 KiB outside ranges (400 random), 4 KiB compat')
