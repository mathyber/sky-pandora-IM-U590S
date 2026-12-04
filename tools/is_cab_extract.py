r"""Extract files from InstallShield v6+ cabinets (data1.hdr + dataN.cab).

Pure-Python reimplementation of the relevant part of unshield, enough for
InstallShield 2008 (v14) packages such as Pantech UniUSBDriver_v3.0.3.

Usage: python -I is_cab_extract.py <dir with data1.hdr> <out_dir> [--list]
"""
import hashlib
import os
import struct
import sys
import zlib

ISC_SIGNATURE = 0x28635349  # "ISc("

FILE_SPLIT = 1
FILE_OBFUSCATED = 2
FILE_COMPRESSED = 4
FILE_INVALID = 8

LINK_PREV = 1

FD_SIZE = 0x57


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def cstr(b, o):
    return b[o:b.index(b"\x00", o)].decode("cp949", "replace")


def major_version(version):
    top = version >> 24
    if top == 1:
        return (version >> 12) & 0xF
    if top in (2, 4):
        m = version & 0xFFFF
        return m // 100 if m else 0
    raise ValueError(f"unknown cab version {version:#x}")


class FileDesc:
    def __init__(self, index, b, p):
        self.index = index
        self.flags = u16(b, p)
        self.expanded_size = u64(b, p + 2)
        self.compressed_size = u64(b, p + 10)
        self.data_offset = u64(b, p + 18)
        self.md5 = b[p + 26:p + 42]
        self.name_offset = u32(b, p + 58)
        self.directory_index = u16(b, p + 62)
        self.link_previous = u32(b, p + 76)
        self.link_next = u32(b, p + 80)
        self.link_flags = b[p + 84]
        self.volume = u16(b, p + 85)


class Volume:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        if u32(d, 0) != ISC_SIGNATURE:
            raise ValueError(f"{path}: bad signature")
        p = 20
        self.first_file_index = u32(d, p + 8)
        self.last_file_index = u32(d, p + 12)
        self.first_file_offset = u64(d, p + 16)
        self.first_file_size_expanded = u64(d, p + 24)
        self.first_file_size_compressed = u64(d, p + 32)
        self.last_file_offset = u64(d, p + 40)
        self.last_file_size_expanded = u64(d, p + 48)
        self.last_file_size_compressed = u64(d, p + 56)


class Cabinet:
    def __init__(self, directory, prefix="data"):
        self.dir = directory
        self.prefix = prefix
        hdr = open(os.path.join(directory, f"{prefix}1.hdr"), "rb").read()
        if u32(hdr, 0) != ISC_SIGNATURE:
            raise ValueError("bad header signature")
        self.major = major_version(u32(hdr, 4))
        if self.major < 6:
            raise NotImplementedError(f"cab major version {self.major} < 6")
        cd = u32(hdr, 12)
        ft = cd + u32(hdr, cd + 0x0C)
        dir_count = u32(hdr, cd + 0x1C)
        file_count = u32(hdr, cd + 0x28)
        ft2 = u32(hdr, cd + 0x2C)
        self.directories = [cstr(hdr, ft + u32(hdr, ft + 4 * i)) for i in range(dir_count)]
        self.files = []
        for i in range(file_count):
            fd = FileDesc(i, hdr, ft + ft2 + i * FD_SIZE)
            fd.name = cstr(hdr, ft + fd.name_offset)
            fd.directory = self.directories[fd.directory_index] if fd.directory_index < dir_count else ""
            self.files.append(fd)
        # File groups: hash table of 71 offset-list heads at cab descriptor + 0x3e.
        self.groups = []
        for i in range(71):
            off = u32(hdr, cd + 0x3E + 4 * i)
            while off:
                name_off, desc_off, next_off = struct.unpack_from("<III", hdr, cd + off)
                p = cd + desc_off
                gname = cstr(hdr, cd + u32(hdr, p))
                first, last = struct.unpack_from("<II", hdr, p + 4 + 0x12)
                self.groups.append((gname, first, last))
                off = next_off
        for fd in self.files:
            fd.group = next((g for g, a, b in self.groups if a <= fd.index <= b), "_nogroup")
        self._volumes = {}

    def volume(self, n):
        if n not in self._volumes:
            self._volumes[n] = Volume(os.path.join(self.dir, f"{self.prefix}{n}.cab"))
        return self._volumes[n]

    def raw_stream(self, fd):
        """Return the stored (possibly compressed/obfuscated) bytes of a file."""
        need = fd.compressed_size if fd.flags & FILE_COMPRESSED else fd.expanded_size
        vol_no = fd.volume
        vol = self.volume(vol_no)
        if fd.index == vol.first_file_index and vol.first_file_index != vol.last_file_index \
                and fd.flags & FILE_SPLIT and vol.first_file_offset:
            offset = vol.first_file_offset
        else:
            offset = fd.data_offset
        out = bytearray()
        while len(out) < need:
            if fd.flags & FILE_SPLIT and fd.index == vol.last_file_index and vol.last_file_offset == offset:
                avail = vol.last_file_size_compressed if fd.flags & FILE_COMPRESSED else vol.last_file_size_expanded
            else:
                avail = need - len(out)
            take = min(avail, need - len(out))
            out += vol.data[offset:offset + take]
            if len(out) < need:
                vol_no += 1
                vol = self.volume(vol_no)
                offset = vol.first_file_offset
        return bytes(out)

    def extract(self, fd):
        loose = os.path.join(self.dir, fd.name)
        if fd.data_offset == 0 and not fd.flags & FILE_COMPRESSED and os.path.isfile(loose):
            # Offset 0 = not stored in a cabinet; the file ships loose next to it.
            return open(loose, "rb").read()
        raw = self.raw_stream(fd)
        if fd.flags & FILE_OBFUSCATED:
            raw = deobfuscate(raw)
        if not fd.flags & FILE_COMPRESSED:
            return raw
        out = bytearray()
        p = 0
        while p < len(raw):
            n = u16(raw, p)
            p += 2
            d = zlib.decompressobj(-zlib.MAX_WBITS)
            out += d.decompress(raw[p:p + n] + b"\x00")
            p += n
        return bytes(out)


def deobfuscate(buf):
    out = bytearray(len(buf))
    for i, x in enumerate(buf):
        x ^= 0xD5
        x = ((x >> 2) | (x << 6)) & 0xFF
        out[i] = (x - (i % 0x47)) & 0xFF
    return bytes(out)


def safe_join(root, *parts):
    rel = os.path.join(*[p.replace("\\", os.sep).lstrip(os.sep) for p in parts if p])
    dst = os.path.normpath(os.path.join(root, rel))
    if not (dst + os.sep).startswith(os.path.normpath(root) + os.sep):
        raise ValueError(f"unsafe path: {rel}")
    return dst


def main(src, out, list_only=False):
    cab = Cabinet(src)
    print(f"InstallShield cab v{cab.major}: {len(cab.files)} files, {len(cab.directories)} dirs, {len(cab.groups)} groups")
    ok = bad = skipped = 0
    for fd in cab.files:
        # <Disk1> groups list the loose installer files (setup.exe, data1.hdr, ...)
        # that live next to the cabinets, not inside them.
        if fd.flags & FILE_INVALID or not fd.name or fd.group.startswith("<Disk1>"):
            skipped += 1
            continue
        src_fd = cab.files[fd.link_previous] if fd.link_flags & LINK_PREV else fd
        if list_only:
            print(f"{fd.expanded_size:>10}  [{fd.group}] {fd.directory}\\{fd.name}")
            continue
        data = cab.extract(src_fd)
        good = len(data) == fd.expanded_size and (
            fd.md5 == b"\x00" * 16 or hashlib.md5(data).digest() == fd.md5)
        group_dir = fd.group.replace("<", "").replace(">", "_").replace(":", "_")
        dst = safe_join(out, group_dir, fd.directory, fd.name)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(data)
        ok += good
        bad += not good
        if not good:
            print(f"CHECK FAILED: {fd.directory}\\{fd.name}")
    if not list_only:
        print(f"extracted {ok} ok, {bad} failed checks, {skipped} skipped")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], "--list" in sys.argv[3:])
