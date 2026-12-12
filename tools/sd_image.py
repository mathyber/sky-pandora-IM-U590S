"""Build a memory card image for the emulator (--sd-image) from a host folder.

The layout matches the emulator's freshly formatted card (rust/src/dev/sdcard.rs,
SdCard::formatted_block): 1 GiB, MBR with one FAT16 partition from LBA 63, 32 KiB
clusters, two FATs of 128 sectors, 512 root entries, label SKYEMU. Files and folders
under SOURCE are copied with long (VFAT) names. The image is written sparse: only up
to the last used cluster; the emulator reads missing blocks as zeros.

Usage: python tools/sd_image.py SOURCE_DIR OUT.img
"""
import os
import struct
import sys

BLOCK = 512
CAPACITY = 1 << 30
START = 63
TOTAL = CAPACITY // BLOCK
SECTORS = TOTAL - START
FAT_SECTORS = 128
SPC = 64  # sectors per cluster
ROOT_ENTRIES = 512
FAT1 = START + 1
ROOT = FAT1 + 2 * FAT_SECTORS
DATA = ROOT + ROOT_ENTRIES * 32 // BLOCK
CLUSTER = SPC * BLOCK
DATE = ((2026 - 1980) << 9) | (12 << 5) | 12  # 2026-12-12
TIME = (12 << 11)


class Image:
    def __init__(self):
        self.blocks = {}
        self.fat = [0xFFF8, 0xFFFF]
        self.short_names = {}

    def alloc(self, count):
        first = len(self.fat)
        for i in range(count):
            self.fat.append(first + i + 1 if i + 1 < count else 0xFFFF)
        return first

    def write_cluster_chain(self, first, data):
        for i in range(0, max(len(data), 1), CLUSTER):
            lba = DATA + (first + i // CLUSTER - 2) * SPC
            chunk = data[i:i + CLUSTER]
            for j in range(0, len(chunk), BLOCK):
                self.blocks[lba + j // BLOCK] = chunk[j:j + BLOCK].ljust(BLOCK, b"\0")

    def short_name(self, dir_key, name):
        used = self.short_names.setdefault(dir_key, set())
        base, ext = os.path.splitext(name)
        clean = lambda s: "".join(c for c in s.upper() if c.isascii() and (c.isalnum() or c in "_-")) or "X"
        b, e = clean(base), clean(ext[1:])[:3] if ext else ""
        exact = name.upper() == (b + ("." + e if e else "")) and len(b) <= 8 and name == name.upper()
        if exact and (b, e) not in used:
            used.add((b, e))
            return b.ljust(8) + e.ljust(3), False
        for n in range(1, 1000):
            tail = "~%d" % n
            cand = (b[:8 - len(tail)] + tail, e)
            if cand not in used:
                used.add(cand)
                return cand[0].ljust(8) + cand[1].ljust(3), True
        raise ValueError(name)


def lfn_entries(name, short):
    csum = 0
    for c in short.encode("ascii"):
        csum = (((csum & 1) << 7) + (csum >> 1) + c) & 0xFF
    units = list(name.encode("utf-16le"))
    chars = [units[i] | (units[i + 1] << 8) for i in range(0, len(units), 2)]
    chars.append(0)
    while len(chars) % 13:
        chars.append(0xFFFF)
    parts = [chars[i:i + 13] for i in range(0, len(chars), 13)]
    out = []
    for i, p in enumerate(parts):
        seq = i + 1 | (0x40 if i == len(parts) - 1 else 0)
        e = bytes([seq]) + struct.pack("<5H", *p[:5]) + bytes([0x0F, 0, csum]) + struct.pack("<6H", *p[5:11]) + b"\0\0" + struct.pack("<2H", *p[11:13])
        out.append(e)
    return list(reversed(out))


def dir_entry(short, attr, cluster, size):
    return short.encode("ascii") + struct.pack("<BBBHHHHHHHI", attr, 0, 0, TIME, DATE, DATE, 0, TIME, DATE, cluster, size)


def build_dir(img, path, key, parent_cluster, self_cluster):
    entries = []
    if self_cluster is not None:
        entries.append(dir_entry(".          ", 0x10, self_cluster, 0))
        entries.append(dir_entry("..         ", 0x10, parent_cluster, 0))
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        short, need_lfn = img.short_name(key, name)
        if need_lfn:
            entries.extend(lfn_entries(name, short))
        if os.path.isdir(full):
            children = sum(1 + (len(n.encode("utf-16le")) // 26 + 1) for n in os.listdir(full)) + 2
            count = max(1, (children * 32 + CLUSTER - 1) // CLUSTER)
            first = img.alloc(count)
            entries.append(dir_entry(short, 0x10, first, 0))
            data = build_dir(img, full, full, self_cluster or 0, first)
            img.write_cluster_chain(first, data.ljust(count * CLUSTER, b"\0"))
        else:
            data = open(full, "rb").read()
            first = img.alloc((len(data) + CLUSTER - 1) // CLUSTER) if data else 0
            if data:
                img.write_cluster_chain(first, data)
            entries.append(dir_entry(short, 0x20, first, len(data)))
    return b"".join(entries)


def main():
    src, out = sys.argv[1], sys.argv[2]
    img = Image()
    root = dir_entry("SKYEMU     ", 0x08, 0, 0) + build_dir(img, src, src, 0, None)
    if len(root) > ROOT_ENTRIES * 32:
        sys.exit("too many root entries")
    if len(img.fat) > FAT_SECTORS * BLOCK // 2:
        sys.exit("card full")
    for i in range(0, len(root), BLOCK):
        img.blocks[ROOT + i // BLOCK] = root[i:i + BLOCK].ljust(BLOCK, b"\0")
    mbr = bytearray(BLOCK)
    mbr[0x1BE + 1:0x1BE + 4] = b"\x01\x01\x00"
    mbr[0x1BE + 4] = 0x06
    mbr[0x1BE + 5:0x1BE + 8] = b"\xFE\xFF\xFF"
    struct.pack_into("<II", mbr, 0x1BE + 8, START, SECTORS)
    mbr[510:512] = b"\x55\xAA"
    boot = bytearray(BLOCK)
    boot[0:11] = b"\xEB\x3C\x90MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", boot, 11, BLOCK, SPC, 1, 2, ROOT_ENTRIES, 0, 0xF8, FAT_SECTORS, 63, 255, START, SECTORS)
    boot[36] = 0x80
    boot[38] = 0x29
    struct.pack_into("<I", boot, 39, 0x20261212)
    boot[43:62] = b"SKYEMU     FAT16   "
    boot[510:512] = b"\x55\xAA"
    img.blocks[0] = bytes(mbr)
    img.blocks[START] = bytes(boot)
    fat = b"".join(struct.pack("<H", v) for v in img.fat).ljust(FAT_SECTORS * BLOCK, b"\0")
    for base in (FAT1, FAT1 + FAT_SECTORS):
        for i in range(FAT_SECTORS):
            img.blocks[base + i] = fat[i * BLOCK:(i + 1) * BLOCK]
    last = max(img.blocks)
    with open(out, "wb") as f:
        for n in range(last + 1):
            f.write(img.blocks.get(n, b"\0" * BLOCK))
    print("%s: %d clusters used, %d KiB" % (out, len(img.fat) - 2, (last + 1) // 2))


if __name__ == "__main__":
    main()
