import struct
import unittest

from emulator.touch_input import (tap_instructions, CALIBRATION, NEVER, calibrate, idle_press, queue_tap, read_calibration,
                                  screen_to_raw)

# Coefficients read from guest RAM at 0x068EC734 in a 392M ui-fastpath snapshot.
GUEST = (81492056873772, 2008744550, -8524002454516, 27168834182154476,
         13786779659168, 14537336852, -5271062290747504)


class TouchInputTest(unittest.TestCase):
    def test_menu_button_matches_documented_raw_values(self):
        self.assertEqual(screen_to_raw(GUEST, 120, 350), (2449, 2041))
        self.assertEqual(calibrate(GUEST, 2449, 2041), (119, 350))

    def test_round_trip_across_the_panel(self):
        for x, y in ((0, 0), (239, 0), (0, 399), (239, 399), (60, 200)):
            rx, ry = screen_to_raw(GUEST, x, y)
            cx, cy = calibrate(GUEST, rx, ry)
            self.assertLessEqual(abs(cx - x), 1)
            self.assertLessEqual(abs(cy - y), 1)

    def test_read_calibration_rejects_unset_memory(self):
        raw = struct.pack('<7q', *GUEST)
        self.assertEqual(read_calibration(lambda a, n: raw if a == CALIBRATION else None), GUEST)
        self.assertIsNone(read_calibration(lambda a, n: b'\xff' * n))
        self.assertIsNone(read_calibration(lambda a, n: b'\0' * n))

    def test_tap_length_follows_counter_scale(self):
        self.assertEqual(tap_instructions(150), 629145)
        self.assertEqual(tap_instructions(150, 4096), 20132659)

    def test_queue_tap_moves_press_after_now(self):
        press = idle_press()
        self.assertEqual(press['at'], NEVER)
        queue_tap(press, 1000, 2449, 2041, 600)
        self.assertEqual((press['at'], press['release'], press['x'], press['y']), (1001, 1601, 2449, 2041))

    def test_queue_swipe_then_tap_drops_the_end_point(self):
        press = idle_press()
        queue_tap(press, 1000, 2153, 2041, 900, end=(971, 2040))
        self.assertEqual((press['x2'], press['y2']), (971, 2040))
        queue_tap(press, 5000, 2449, 2041, 600)
        self.assertNotIn('x2', press)
        self.assertNotIn('y2', press)

    def test_queue_polyline_then_swipe_drops_the_path(self):
        press = idle_press()
        queue_tap(press, 1000, 10, 20, 900, end=[(30, 40), (50, 60)])
        self.assertEqual(press['path'], [(10, 20), (30, 40), (50, 60)])
        queue_tap(press, 5000, 1, 2, 600, end=(3, 4))
        self.assertNotIn('path', press)
        self.assertEqual((press['x2'], press['y2']), (3, 4))


if __name__ == '__main__':
    unittest.main()
