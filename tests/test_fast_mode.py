import unittest
from pathlib import Path

from emulator.firmware import Firmware
from emulator.profiles import PROFILES
from emulator.run import FAST_SERVICE, probe

REX_WAIT = 0x021D625C


class FastModeTest(unittest.TestCase):
    """Fast mode (no per-instruction hook) must reach the same guest milestones as strict mode."""

    @classmethod
    def setUpClass(cls):
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            raise unittest.SkipTest('Local S0189128 PDL is required')
        cls.firmware = Firmware(paths[0])
        cls.profile = PROFILES['full-boot']

    def run_boot(self, fast, limit=3_000_000):
        hits = []
        report = probe(self.firmware, limit, 600, self.profile['ram_regions'], **self.profile['options'],
                       fast=fast, watch_pcs={REX_WAIT: 'rex_wait'},
                       observer=lambda kind, info: hits.append(info['instructions']) if kind == 'watch' else None,
                       observer_every=10**12)
        return report, hits

    def test_boot_reaches_first_rex_wait_in_both_modes(self):
        strict, strict_hits = self.run_boot(False)
        fast, fast_hits = self.run_boot(True)
        self.assertEqual(strict['stop'], 'instruction_budget')
        self.assertEqual(fast['stop'], 'instruction_budget')
        self.assertEqual(len(fast_hits), len(strict_hits))
        self.assertGreater(len(strict_hits), 0)
        # IRQs land on block boundaries in fast mode: same order, slightly shifted counts.
        self.assertLess(abs(fast_hits[0] - strict_hits[0]), 50_000)
        self.assertEqual(len(fast['executed_entries']), len(strict['executed_entries']))

    def test_fast_mode_is_listed_in_assumptions_only_when_used(self):
        fast, _ = self.run_boot(True, limit=200_000)
        strict, _ = self.run_boot(False, limit=200_000)
        self.assertTrue(any(text.startswith('Fast mode:') for text in fast['assumptions']))
        self.assertFalse(any(text.startswith('Fast mode:') for text in strict['assumptions']))
        self.assertGreaterEqual(fast['instructions'], 200_000)
        self.assertEqual(strict['instructions'], 200_000)

    def test_guarded_return_fires_only_on_matching_code(self):
        code = []
        probe(self.firmware, 3_000_000, 600, self.profile['ram_regions'], **self.profile['options'],
              fast=True, watch_pcs={REX_WAIT: 'rex_wait'}, stop_at_pcs={REX_WAIT},
              observer=lambda kind, info: code.append(info['read'](REX_WAIT, 8)) if kind == 'watch' else None,
              observer_every=10**12)
        self.assertEqual(len(code), 1)
        good = probe(self.firmware, 2_300_000, 600, self.profile['ram_regions'], **self.profile['options'],
                     fast=True, function_returns_guarded={REX_WAIT: (0, code[0].hex())})
        bad = probe(self.firmware, 2_300_000, 600, self.profile['ram_regions'], **self.profile['options'],
                    fast=True, function_returns_guarded={REX_WAIT: (0, bytes(8).hex())})
        self.assertGreater(good['function_returns_guarded'][hex(REX_WAIT)]['hits'], 0)
        self.assertEqual(good['function_returns_guarded'][hex(REX_WAIT)]['mismatches'], 0)
        self.assertEqual(bad['function_returns_guarded'][hex(REX_WAIT)]['hits'], 0)
        self.assertGreater(bad['function_returns_guarded'][hex(REX_WAIT)]['mismatches'], 0)

    def test_service_interval_is_one_timer_tick(self):
        self.assertEqual(FAST_SERVICE, 128)


if __name__ == '__main__':
    unittest.main()
