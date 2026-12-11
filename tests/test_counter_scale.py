import unittest

from emulator.devices import SlowCounter


class CounterScaleTests(unittest.TestCase):
    def test_default_scale_is_128_instructions_per_tick(self):
        now = [128 * 10 + 5]
        counter = SlowCounter(lambda: now[0])
        self.assertEqual(counter.read(0x408, 4), 10)

    def test_changed_scale_continues_from_current_count(self):
        now = [128 * 1000]
        counter = SlowCounter(lambda: now[0])
        counter.set_scale(4096)
        self.assertEqual(counter.read(0x408, 4), 1000)
        now[0] += 4096 * 3 + 100
        self.assertEqual(counter.read(0x408, 4), 1003)
        self.assertEqual(counter.timer_compare.counter_value(), 1003)

    def test_instructions_until_timer_match(self):
        now = [128 * 100 + 28]
        counter = SlowCounter(lambda: now[0])
        self.assertIsNone(counter.timer_compare.ticks_until_due())
        counter.timer_compare.write(4, 110)
        ticks = counter.timer_compare.ticks_until_due()
        self.assertEqual(ticks, 10)
        now[0] += counter.instructions_until_tick(ticks)
        self.assertTrue(counter.timer_compare.due())
        self.assertEqual(counter.timer_compare.ticks_until_due(), 0)
        now[0] -= 1
        self.assertFalse(counter.timer_compare.due())

    def test_instructions_until_tick_after_rescale(self):
        now = [1000]
        counter = SlowCounter(lambda: now[0])
        counter.set_scale(4096)
        self.assertEqual(counter.instructions_until_tick(2), 2 * 4096)
        now[0] += 96
        self.assertEqual(counter.instructions_until_tick(1), 4000)

    def test_scale_must_be_positive(self):
        counter = SlowCounter(lambda: 0)
        with self.assertRaises(ValueError):
            counter.set_scale(0)


if __name__ == '__main__':
    unittest.main()
