"""Read-only NV item dump from the real phone over DIAG NV_READ (0x26).

The EFS2 DIAG subsystem is not registered on this phone, so NV cannot be copied as
files. NV_READ still answers item by item:

    request  {0x26, u16 item, 128 bytes data, u16 status}
    reply    the same layout; status 0 = data valid, 5 = item never written

Items the firmware treats as secret come back as an error (0x14 bad parameters, or
0x42 bad SPC mode for SPC-protected ones). They are recorded as refused and skipped;
this tool never sends the SPC and never writes anything.

    python tools/nv_dump.py                      # items 0..0x1FFF into nv_dump.json
    python tools/nv_dump.py --start 0x400 --end 0x800 --out part.json
    python tools/nv_dump.py --resume             # continue an interrupted dump

Sends one request at a time and stops on the first USB error or timeout, saving what
it has. The output holds device-specific data (serial numbers, calibration): keep it
out of git (nv_dump*.json is ignored). Close the remote touch window of
pantech-sky-usb first: it holds the DIAG interface.

Indexed items (per-NAM tables) answer for index 0 only, because the request data is
zero; their first data byte is the index.
"""
import argparse
import json
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pantech_diag import Diag  # noqa: E402

NV_READ = 0x26
STATUS = {0: 'ok', 1: 'busy', 2: 'bad command', 3: 'full', 4: 'fail', 5: 'not active',
          6: 'bad parameter', 7: 'read only', 8: 'bad table', 9: 'empty', 10: 'full'}
ERRORS = {0x13: 'bad command', 0x14: 'bad parameters', 0x15: 'bad length',
          0x18: 'bad mode', 0x42: 'SPC required', 0x47: 'DIAG security locked'}


def nv_read(diag, item):
    """Return (status_name, data or None) for one item."""
    reply = diag.request(struct.pack('<BH', NV_READ, item) + bytes(128) + b'\0\0')
    if reply[0] != NV_READ:
        return ERRORS.get(reply[0], f'error {reply[0]:#04x}'), None
    if len(reply) < 133:
        raise RuntimeError(f'item {item:#x}: short reply {reply.hex(" ")}')
    echoed, = struct.unpack_from('<H', reply, 1)
    if echoed != item:
        raise RuntimeError(f'item {item:#x}: reply is for item {echoed:#x}')
    status, = struct.unpack_from('<H', reply, 131)
    name = STATUS.get(status, f'status {status}')
    return name, bytes(reply[3:131]) if status == 0 else None


def save(path, dump):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(dump, indent=1), encoding='utf-8')
    tmp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    number = lambda s: int(s, 0)  # noqa: E731
    parser.add_argument('--start', type=number, default=0)
    parser.add_argument('--end', type=number, default=0x2000, help='exclusive (default 0x2000)')
    parser.add_argument('--out', type=Path, default=Path('nv_dump.json'))
    parser.add_argument('--delay', type=float, default=0.02, help='pause between requests, s')
    parser.add_argument('--resume', action='store_true', help='keep items already in --out')
    args = parser.parse_args()

    dump = {'items': {}, 'refused': {}, 'not_active': []}
    if args.resume and args.out.exists():
        dump = json.loads(args.out.read_text(encoding='utf-8'))
    done = set(dump['items']) | set(dump['refused']) | set(dump['not_active'])

    stopped = None
    with Diag() as diag:
        try:
            for item in range(args.start, args.end):
                key = f'{item:#06x}'
                if key in done:
                    continue
                status, data = nv_read(diag, item)
                if data is not None:
                    dump['items'][key] = data.hex()
                elif status == 'not active':
                    dump['not_active'].append(key)
                else:
                    dump['refused'][key] = status
                if item % 0x100 == 0xFF:
                    save(args.out, dump)
                    print(f'{key}: {len(dump["items"])} read, {len(dump["refused"])} refused', flush=True)
                time.sleep(args.delay)
        except KeyboardInterrupt:
            stopped = 'interrupted'
        except Exception as exc:  # USB error, timeout, unexpected reply: stop, do not retry
            stopped = f'{type(exc).__name__}: {exc}'
        finally:
            save(args.out, dump)

    print(f'saved {args.out}: {len(dump["items"])} items with data, '
          f'{len(dump["not_active"])} not active, {len(dump["refused"])} refused')
    if stopped:
        print(f'stopped at {key}: {stopped}\nrun again with --resume to continue')
        sys.exit(1)


if __name__ == '__main__':
    main()
