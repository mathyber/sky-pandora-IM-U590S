"""Render an RGB565 guest image (e.g. an MDP source frame) from a saved snapshot.

The snapshot holds physical memory; guest virtual addresses are translated through the
first-level table given (ARMv5 sections, coarse small/large pages). Nothing is executed.
"""
import argparse
import pickle
import struct
import zlib

from .mddi_video import write_png


class SnapshotMemory:
    def __init__(self, path, translation_table=0x124000):
        with open(path, 'rb') as handle:
            data = pickle.load(handle)
        self.regions = [(begin, size, zlib.decompress(raw)) for begin, size, raw in data['memory']]
        self.translation_table = translation_table

    def physical(self, address, size):
        for begin, length, raw in self.regions:
            if begin <= address and address + size <= begin + length:
                return raw[address-begin:address-begin+size]
        raise ValueError(f'Physical {address:#x}+{size:#x} is not in the snapshot')

    def translate(self, address):
        entry = struct.unpack('<I', self.physical(self.translation_table + (address >> 20)*4, 4))[0]
        if entry & 3 == 2:
            return (entry & 0xFFF00000) | (address & 0xFFFFF)
        if entry & 3 == 1:
            leaf = struct.unpack('<I', self.physical((entry & 0xFFFFFC00) + ((address >> 12) & 255)*4, 4))[0]
            if leaf & 3 == 1:
                return (leaf & 0xFFFF0000) | (address & 0xFFFF)
            if leaf & 3 == 2:
                return (leaf & 0xFFFFF000) | (address & 0xFFF)
        raise ValueError(f'No translation for {address:#x}')

    def read(self, address, size):
        out = bytearray()
        while size:
            step = min(size, 0x1000 - (address & 0xFFF))
            out += self.physical(self.translate(address), step)
            address, size = address + step, size - step
        return bytes(out)


def rgb565_rgba(raw):
    out = bytearray()
    for (value,) in struct.iter_unpack('<H', raw):
        out += bytes(((value >> 11)*255//31, ((value >> 5) & 63)*255//63, (value & 31)*255//31, 255))
    return bytes(out)


def scale(rgba, width, height, factor):
    rows = []
    for y in range(height):
        row = b''.join(rgba[(y*width+x)*4:(y*width+x)*4+4]*factor for x in range(width))
        rows.extend([row]*factor)
    return b''.join(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot')
    parser.add_argument('address', type=lambda v: int(v, 0), help='guest virtual address of the frame')
    parser.add_argument('width', type=int)
    parser.add_argument('height', type=int)
    parser.add_argument('--out', required=True)
    parser.add_argument('--table', type=lambda v: int(v, 0), default=0x124000)
    parser.add_argument('--scale', type=int, choices=(1, 2, 3, 4), default=1)
    args = parser.parse_args()
    memory = SnapshotMemory(args.snapshot, args.table)
    rgba = rgb565_rgba(memory.read(args.address, args.width*args.height*2))
    write_png(args.out, args.width*args.scale, args.height*args.scale,
              scale(rgba, args.width, args.height, args.scale))


if __name__ == '__main__':
    main()
