"""Decode captured MDDI video packets into an observed, partially known canvas."""
import argparse
import json
from pathlib import Path
import struct
import zlib


def decode_packet(packet, cursor=None):
    header, data = bytes.fromhex(packet['header']), bytes.fromhex(packet['payload'])
    if len(header) != 26:
        raise ValueError('Expected 26-byte video header')
    length, kind, client, fmt, attributes, left, top, right, bottom, x, y, count, crc = struct.unpack('<13H', header)
    if kind != 0x10 or length != len(header)+len(data):
        raise ValueError('Invalid MDDI video type/length')
    if not (left <= x <= right < 4096 and top <= y <= bottom < 4096):
        raise ValueError('Invalid MDDI video window/start')
    if count > (right-left+1)*(bottom-top+1):
        raise ValueError('Packet pixel count exceeds window area')
    bits = {0x4565: 16, 0x5666: 18}.get(fmt)
    if bits is None or len(data) != (count*bits+7)//8:
        raise ValueError(f'Unsupported pixel format or length: {fmt:#x}, {count}, {len(data)}')
    stream = int.from_bytes(data, 'little')
    pixels = []
    origin = (x, y)
    if cursor is not None:
        x, y = cursor
    step = -1 if attributes & 0x20 else 1
    for i in range(count):
        value = (stream >> (i*bits)) & ((1 << bits)-1)
        if bits == 16:
            rgb = ((value >> 11)*255//31, ((value >> 5)&63)*255//63, (value&31)*255//31)
        elif bits == 18:
            rgb = ((value >> 12)*255//63, ((value >> 6)&63)*255//63, (value&63)*255//63)
        pixels.append((x, y, rgb))
        x += step
        if x > right or x < left:
            x, y = (right if step < 0 else left), y+1
        if y > bottom:
            x, y = origin
    return dict(client=client, format=fmt, attributes=attributes, window=(left, top, right, bottom),
                pixels=pixels, next_cursor=(x, y), origin=origin, crc_checked=False)


def assemble(packets, flip_x=False, canvas_size=None):
    canvas, width, height, formats = {}, 0, 0, set()
    active_key, cursor = None, None
    for packet in packets:
        decoded = decode_packet(packet)
        key = (decoded['client'], decoded['format'], decoded['attributes'], decoded['window'], decoded['origin'])
        if key == active_key:
            decoded = decode_packet(packet, cursor)
        active_key, cursor = key, decoded['next_cursor']
        if decoded['client'] != 0:
            raise ValueError('Multiple/nonzero display clients need separate canvases')
        _, _, right, bottom = decoded['window']
        width, height = max(width, right+1), max(height, bottom+1)
        if width*height > 4*1024*1024:
            raise ValueError('Observed canvas too large')
        formats.add(decoded['format'])
        for x, y, rgb in decoded['pixels']:
            canvas[x, y] = rgb
    if not canvas:
        raise ValueError('No captured video pixels')
    observed_width, observed_height = width, height
    if canvas_size is not None:
        width, height = canvas_size
        if width < observed_width or height < observed_height or width*height > 4*1024*1024:
            raise ValueError('Requested canvas is smaller than observed windows or too large')
    rgba = bytearray(width*height*4)
    for (x, y), rgb in canvas.items():
        offset = (y*width+(width-1-x if flip_x else x))*4
        rgba[offset:offset+4] = bytes((*rgb, 255))
    return width, height, bytes(rgba), dict(observed_width=observed_width, observed_height=observed_height,
        canvas_width=width, canvas_height=height,
        known_pixels=len(canvas), total_pixels=width*height, coverage=len(canvas)/(width*height),
        unique_colors=len(set(canvas.values())), formats=sorted(formats),
        unknown_pixels_transparent=True,
        orientation=('horizontal-mirror preview' if flip_x else 'wire coordinates')+'; panel orientation unverified',
        cursor_continuation_assumed=True, attribute_0x20_reverse_x_assumed=True,
        mirrored_x_preview=flip_x,
        crc_checked=False)


def write_png(path, width, height, rgba):
    def chunk(kind, data):
        return struct.pack('>I', len(data))+kind+data+struct.pack('>I', zlib.crc32(kind+data))
    rows = b''.join(b'\0'+rgba[y*width*4:(y+1)*width*4] for y in range(height))
    Path(path).write_bytes(b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR', struct.pack('>2I5B', width, height, 8, 6, 0, 0, 0))
                           +chunk(b'IDAT', zlib.compress(rows))+chunk(b'IEND', b''))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--out', type=Path, default=Path('analysis/mddi-frame.png'))
    parser.add_argument('--flip-x', action='store_true', help='Mirror the wire canvas for a candidate panel orientation')
    parser.add_argument('--scale', type=int, choices=(1, 2, 3, 4), default=1, help='Integer nearest-neighbor preview scale')
    parser.add_argument('--canvas', help='Explicit full canvas WIDTHxHEIGHT; unknown pixels remain transparent')
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding='utf-8'))
    packets = report['interrupt_device']['mddi_host']['video_packets']
    try:
        canvas_size = tuple(map(int, args.canvas.lower().split('x'))) if args.canvas else None
        if canvas_size is not None and (len(canvas_size) != 2 or min(canvas_size) <= 0):
            raise ValueError
    except ValueError:
        parser.error('--canvas requires positive WIDTHxHEIGHT')
    width, height, rgba, metadata = assemble(packets, args.flip_x, canvas_size)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    scale = args.scale
    if scale != 1:
        rgba = b''.join(b''.join(rgba[i:i+4]*scale for i in range(y*width*4, (y+1)*width*4, 4))*scale
                        for y in range(height))
    write_png(args.out, width*scale, height*scale, rgba)
    metadata.update(captured_packets=len(packets), source_report=str(args.report))
    metadata.update(firmware_sha256=report.get('firmware_sha256'), instructions=report.get('instructions'))
    metadata.update(preview_scale=scale, output_width=width*scale, output_height=height*scale)
    metadata['packets_not_captured'] = report['interrupt_device']['mddi_host']['video_packet_count']-len(packets)
    args.out.with_suffix('.json').write_text(json.dumps(metadata, indent=2), encoding='utf-8')
    print(json.dumps(metadata))


if __name__ == '__main__':
    main()
