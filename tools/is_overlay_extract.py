r"""Extract files from an InstallShield 2008+ setup.exe overlay (unencrypted variant).

Overlay layout (after the last PE section), repeated until EOF:
    name\0  Disk1\path\0  version\0  decimal_size\0  <size bytes of data>

Usage: python -I is_overlay_extract.py <setup.exe> <out_dir>
"""
import os
import struct
import sys


def overlay_offset(d: bytes) -> int:
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    opt = struct.unpack_from("<H", d, pe + 20)[0]
    sec = pe + 24 + opt
    end = 0
    for i in range(nsec):
        rsize, rptr = struct.unpack_from("<II", d, sec + 40 * i + 16)
        end = max(end, rptr + rsize)
    return end


def read_cstr(d: bytes, pos: int) -> tuple[str, int]:
    end = d.index(b"\x00", pos)
    return d[pos:end].decode("cp949"), end + 1


def main(src: str, out: str) -> None:
    d = open(src, "rb").read()
    pos = overlay_offset(d)
    print(f"overlay at {pos:#x}")
    while pos < len(d):
        name, pos = read_cstr(d, pos)
        path, pos = read_cstr(d, pos)
        ver, pos = read_cstr(d, pos)
        size_s, pos = read_cstr(d, pos)
        size = int(size_s)
        rel = path.replace("\\", os.sep)
        dst = os.path.normpath(os.path.join(out, rel))
        if not dst.startswith(os.path.normpath(out)):
            raise ValueError(f"unsafe path: {path}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(d[pos:pos + size])
        print(f"{size:>10}  {ver:<14} {path}")
        pos += size


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
