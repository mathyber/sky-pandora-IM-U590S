"""List or extract resources of the PDL RSC section by MDL index.

RSC layout (docs/NATIVE_APPS_RU.md): at RSC+0xA000 a u32 data size D, data from RSC+0xA004;
at RSC+0xA000+D the index: 0x20 bytes of header (count at +0x0C), then 16-byte records
(MDL index, type, offset from RSC+0xA000, size).

Usage: python tools/rsc_res.py FIRMWARE.pdl list
       python tools/rsc_res.py FIRMWARE.pdl get INDEX OUT     (INDEX hex, as MDL uses it)
       python tools/rsc_res.py FIRMWARE.pdl put INDEX FILE OUT.pdl
           writes a copy of the image with FILE in place of resource INDEX; FILE must not be
           larger than the resource it replaces; the size field of the record is updated.
"""
import struct
import sys

RSC_FILE_OFFSET = 0x31A0000


def index(pdl):
    base = RSC_FILE_OFFSET + 0xA000
    size = struct.unpack_from("<I", pdl, base)[0]
    table = base + size
    count = struct.unpack_from("<I", pdl, table + 0x0C)[0]
    return base, [struct.unpack_from("<4I", pdl, table + 0x20 + 16 * i) for i in range(count)]


def record_offset(pdl, position):
    """File offset of the index record at the given position."""
    base = RSC_FILE_OFFSET + 0xA000
    return base + struct.unpack_from("<I", pdl, base)[0] + 0x20 + 16 * position


if __name__ == "__main__":
    pdl = open(sys.argv[1], "rb").read()
    base, records = index(pdl)
    if sys.argv[2] == "list":
        for n, kind, off, size in records:
            print("%04x type %d size %8d  %s" % (n, kind, size, pdl[base + off:base + off + 16].hex()))
    elif sys.argv[2] == "get":
        want = int(sys.argv[3], 16)
        n, kind, off, size = next(r for r in records if r[0] == want)
        open(sys.argv[4], "wb").write(pdl[base + off:base + off + size])
        print(size, "bytes")
    elif sys.argv[2] == "put":
        want = int(sys.argv[3], 16)
        data = open(sys.argv[4], "rb").read()
        pos, (n, kind, off, size) = next((i, r) for i, r in enumerate(records) if r[0] == want)
        if len(data) > size:
            sys.exit("file is %d bytes, resource %x has %d" % (len(data), want, size))
        out = bytearray(pdl)
        out[base + off:base + off + len(data)] = data
        struct.pack_into("<I", out, record_offset(pdl, pos) + 12, len(data))
        open(sys.argv[5], "wb").write(out)
        print("resource %x: %d of %d bytes replaced" % (want, len(data), size))
