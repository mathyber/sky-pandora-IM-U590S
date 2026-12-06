"""Read-only memory peek on the real phone over DIAG GET_PROPERTY (0x65).

The firmware keeps the stock PEEK/POKE handlers (0x02..0x07) but leaves them out of
the DIAG table, so the phone answers "bad command". diagdiag_get_property is
registered: it memcpy()s up to 800 bytes from any address into the reply when the
request carries the GUID that diagdiag_get_guid (0x67) hands out.


    python tools/diag_peek.py ADDR [WORDS]        # hex dump of WORDS 32-bit words
    python tools/diag_peek.py --compare SYMBOL...  # phone RAM vs S0189128 image at symbol addresses

Sends only GET_GUID and GET_PROPERTY requests. memcpy may use byte loads, so the
access width on MMIO registers is not guaranteed.
A peek of an address the phone has not mapped may data-abort and reboot it, so
stick to code/RAM and plain ID/status registers. Requires the DIAG interface free
(close the remote touch window of pantech-sky-usb first).
"""
import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from pantech_diag import Diag  # noqa: E402

ERRORS = {0x13: 'bad command', 0x14: 'bad parameters', 0x15: 'bad length',
          0x18: 'bad mode', 0x47: 'DIAG security locked'}


def guid(diag):
    reply = diag.request(b'g')
    if reply[0] != 0x67 or len(reply) < 17:
        raise RuntimeError(f'GET_GUID: {ERRORS.get(reply[0], hex(reply[0]))}')
    return reply[1:17]


def peek(diag, address, size, key=None):
    key = key or guid(diag)
    data = bytearray()
    while size > 0:
        n = min(size, 0x320)
        reply = diag.request(b'e' + key + struct.pack('<IH', address, n))
        if reply[0] != 0x65:
            raise RuntimeError(f'{address:#010x}: {ERRORS.get(reply[0], hex(reply[0]))}')
        got = reply[0x15] | reply[0x16] << 8
        if got != n:
            raise RuntimeError(f'{address:#010x}: phone refused (status {reply[0x17] if got == 0 else got})')
        data += reply[0x17:0x17 + n]
        address += n
        size -= n
    return bytes(data)


def peekd(diag, address, words, key=None):
    return list(struct.unpack(f'<{words}I', peek(diag, address, 4 * words, key)))


def image_words(firmware, address, words):
    for seg in firmware.segments:
        if seg.virtual <= address and address + 4 * words <= seg.virtual + seg.file_size:
            return list(struct.unpack_from(f'<{words}I', firmware.data, seg.offset + address - seg.virtual))
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('address', nargs='?', type=lambda s: int(s, 0))
    parser.add_argument('words', nargs='?', type=int, default=1)
    parser.add_argument('--compare', nargs='+', metavar='SYMBOL')
    args = parser.parse_args()
    with Diag() as diag:
        if args.compare:
            from emulator.firmware import Firmware
            from emulator.symbols import SymbolTable
            firmware = Firmware(next(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl')))
            symbols = SymbolTable(firmware.data)
            for name in args.compare:
                address = symbols.addresses[symbols.names.index(name)] & ~1
                phone, image = peekd(diag, address, 4), image_words(firmware, address, 4)
                verdict = 'same' if phone == image else 'DIFFERENT'
                print(f'{name} @ {address:#010x}: {verdict}\n  phone {" ".join(f"{w:08x}" for w in phone)}'
                      f'\n  image {" ".join(f"{w:08x}" for w in image) if image else "-"}')
        elif args.address is not None:
            for i, word in enumerate(peekd(diag, args.address, args.words)):
                print(f'{args.address + 4 * i:#010x}: {word:08x}')
        else:
            parser.error('give ADDR or --compare')


if __name__ == '__main__':
    main()
