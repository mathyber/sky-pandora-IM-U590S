"""Screen tap -> raw TSC2007 values, by inverting the guest's touch calibration.

tsccal_calibrate (0x01BE2318) maps raw conversions (rx, ry) to panel pixels with
64-bit coefficients at 0x068EC734 (S0189128, read from guest RAM after boot):
    x = (A*rx + B*ry + C) / D,   y = (E*rx + F*ry + G) / D
with D, A, B, C, E, F, G as consecutive signed 64-bit words.
"""
import struct

CALIBRATION = 0x068EC734
CALIBRATION_SIZE = 7 * 8
RAW_MAX = 0xFFF
TAP_PRESSURE = dict(z1=512, z2=2048)  # value used by the documented menu tap
NEVER = 1 << 62


def read_calibration(read):
    """Coefficients (D, A, B, C, E, F, G) from guest memory; None when not set up yet."""
    try:
        raw = read(CALIBRATION, CALIBRATION_SIZE)
    except Exception:
        return None
    if raw is None or len(raw) != CALIBRATION_SIZE:
        return None
    coefficients = struct.unpack('<7q', raw)
    d, a, b, _, e, f, _ = coefficients
    if d <= 0 or a * f - b * e == 0:
        return None
    return coefficients


def screen_to_raw(coefficients, x, y):
    """Raw (rx, ry) whose calibrated position is closest to panel pixel (x, y), clamped to 12 bits."""
    d, a, b, c, e, f, g = coefficients
    # Solve A*rx + B*ry = x*D - C, E*rx + F*ry = y*D - G.
    u, v = x * d - c, y * d - g
    det = a * f - b * e
    rx = (u * f - b * v) / det
    ry = (a * v - u * e) / det
    clamp = lambda value: max(0, min(RAW_MAX, round(value)))
    return clamp(rx), clamp(ry)


def calibrate(coefficients, rx, ry):
    """Guest calibration of raw values (truncating division, as a check)."""
    d, a, b, c, e, f, g = coefficients
    return int((a * rx + b * ry + c) / d), int((e * rx + f * ry + g) / d)


def idle_press():
    """touch_press value for a run that waits for taps queued later with queue_tap."""
    return dict(at=NEVER, release=NEVER + 1, x=0, y=0, **TAP_PRESSURE)


TAP_MS = 80  # pen polling sees it; under the ~100 ms after which the UI reports a hold (0x4B)


def tap_instructions(ms, instructions_per_tick=128):
    """Instructions covering `ms` of guest time on the 32 768 Hz slow counter."""
    return ms * 32768 * instructions_per_tick // 1000


SWIPE_MS = 300


GESTURE_MS = 900  # a symbol drawn on the jewel-box pad: slow and continuous, as the manual asks


def queue_tap(touch_press, now, rx, ry, hold, end=None):
    """Mutate a live touch_press dict so the probe presses at `now` for `hold` instructions.

    With `end` = (rx2, ry2) the press is a drag that reaches that point at the release;
    with `end` a list of raw points it follows that polyline from (rx, ry)."""
    touch_press.update(x=rx, y=ry, release=now + 1 + hold)
    for key in ('x2', 'y2', 'path'):
        touch_press.pop(key, None)
    if isinstance(end, list):
        touch_press['path'] = [(rx, ry), *map(tuple, end)]
    elif end is not None:
        touch_press.update(x2=end[0], y2=end[1])
    touch_press['at'] = now + 1


KEY_MS = 150  # side-key press: several HS poll periods


def idle_key():
    """key_press value for a run that waits for key presses queued later with queue_key."""
    return dict(at=NEVER, release=NEVER + 1, key=0x1E)


def queue_key(key_press, now, key, hold):
    """Mutate a live key_press dict so the probe holds side key `key` from `now` for `hold` instructions."""
    key_press.update(key=key, release=now + 1 + hold)
    key_press['at'] = now + 1


def idle_power():
    """power_key_press value for a run that waits for presses queued later with queue_power."""
    return dict(at=NEVER, release=NEVER + 1)


def queue_power(power_key_press, now, hold):
    """Mutate a live power_key_press dict so the probe holds the power/End key from `now`."""
    power_key_press['release'] = now + 1 + hold
    power_key_press['at'] = now + 1
