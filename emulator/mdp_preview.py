"""Read-only preview of S0189128 mdp_disp_update RGB565 source images.

This observes a guest API call, not MDP DMA or MDDI panel traffic.
"""
import struct

from .snapshot_frame import rgb565_rgba

MDP_DISP_UPDATE = 0x0152436C


def capture_frame(read, descriptor):
    # MDPIMG: destination, format, source pointer, chroma pointer, source width,
    # inclusive crop x1/x2/y1/y2, destination x/y, operation flags.
    destination, fmt, source, chroma, stride, x1, x2, y1, y2, dx, dy, flags = struct.unpack(
        '<12I', read(descriptor, 48))
    if destination != 0 or fmt != 0 or chroma or flags != 0x1000:
        raise ValueError('Unsupported MDP preview destination, format or operation')
    if not (0 <= x1 <= x2 < stride <= 240 and 0 <= y1 <= y2 < 400):
        raise ValueError('Invalid MDP preview source rectangle')
    width, height = x2-x1+1, y2-y1+1
    if dx + width > 240 or dy + height > 400:
        raise ValueError('MDP preview destination exceeds the panel')
    raw = b''.join(read(source + ((y1+y)*stride+x1)*2, width*2) for y in range(height))
    return dict(x=dx, y=dy, width=width, height=height, rgba=rgb565_rgba(raw),
                descriptor=descriptor, source=source)
