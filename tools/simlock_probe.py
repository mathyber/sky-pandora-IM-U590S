"""Make an emulator-only card-classification experiment from reference S0189128.

Does not access a phone. This is not a flashable/unlock release: container integrity,
bootloader acceptance and network registration have not been established.
"""
import argparse
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emulator.firmware import Firmware

REFERENCE_SHA256 = "9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2"
PATCHES = ((0x015103FA, b"\x05\x20"),)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.source.resolve() == args.output.resolve():
        parser.error("source and output must be different files")
    if args.output.exists():
        parser.error("output already exists; choose a new path")
    fw = Firmware(args.source)
    if fw.sha256 != REFERENCE_SHA256:
        parser.error("expected the exact reference S0189128 PDL")
    result = bytearray(fw.data)
    for address, expected in PATCHES:
        segment = next(s for s in fw.segments if s.virtual <= address < s.virtual + s.file_size)
        offset = segment.offset + address - segment.virtual
        if result[offset:offset + 2] != expected:
            parser.error(f"unexpected instruction at {address:#x}")
        result[offset:offset + 2] = b"\x02\x20"  # Thumb movs r0, #2
        print(f"VA {address:#010x}, PDL {offset:#010x}: {expected.hex()} -> 0220")
    with args.output.open("xb") as output:
        output.write(result)
    print(f"SHA256 {hashlib.sha256(result).hexdigest()}")
    print(f"Emulator experiment: {args.output}")


if __name__ == "__main__":
    main()
