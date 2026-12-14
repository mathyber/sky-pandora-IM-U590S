"""Build a content box ("fine") folder index common.info for a list of files.

Layout (from body_finelib_GetSubFolderAndFileListDlx, see docs/THIRD_PARTY_RU.md):
  0x0000  "FINE" + u32 0x10
  0x0008  100 subfolder records of 260 bytes: u32 used, 256-byte name area
  0x6598  8 bytes (zero in the observed oem file)
  0x65a0  file records of 288 bytes: u32 used, u32 offset into sub.info,
          0x118 block FINE_SUB_COMMON (type bit 0):
            +0x00 u32 type mask (bit 0 = this block; other bits = sub.info fields)
            +0x04 fSecret, +0x05 fProtect, +0x06 fCheck, +0x07 fIsFreeContents
            +0x08 dwFileSize, +0x0c dwSaveTime, +0x10 dwSaveMSec, +0x14 fOnlyInfo
            +0x15 acTitle, +0x96 acFileName
With mask 1 no sub.info data is read for the record.

Usage: python tools/fine_index.py OUT FILE [FILE...]   (host files; the index stores their names and sizes)
"""
import os
import struct
import sys
import time

HEAD = 0x65A0
FILE_RECORD = 0x120
NAME_AT = 0x96


def build(files, mask=1):
    out = bytearray(HEAD)
    out[0:8] = b"FINE" + struct.pack("<I", 0x10)
    for path in files:
        block = bytearray(0x118)
        name = os.path.basename(path)
        title = os.path.splitext(name)[0].encode("ascii")[:0x80]
        struct.pack_into("<IBBBBIII", block, 0, mask, 0, 0, 0, 1,
                         os.path.getsize(path), int(time.time()), 0)
        block[0x15:0x15 + len(title)] = title
        raw = name.encode("ascii")[:0x81]
        block[NAME_AT:NAME_AT + len(raw)] = raw
        out += struct.pack("<II", 1, 0) + block
    return bytes(out)


if __name__ == "__main__":
    data = build(sys.argv[2:])
    open(sys.argv[1], "wb").write(data)
    print(len(data), "bytes")
