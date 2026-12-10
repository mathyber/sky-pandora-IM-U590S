"""MDP script completion model: status, clear and interrupt request, without firmware."""
import unittest

from emulator.devices import MDPRegisters, UnsupportedRegister, pic_source_location


class MDPScriptDoneTests(unittest.TestCase):
    def test_start_sets_done_and_requests_vector_35_when_enabled(self):
        mdp = MDPRegisters({0x00: 0, 0x20: 0, 0x1C: 0})
        with self.assertRaises(UnsupportedRegister):
            mdp.read(0xE24, 4)  # status is not modeled without the option
        mdp.enable_script_done()
        self.assertEqual(mdp.read(0xE24, 4), 0)
        mdp.write(0xE08, 4, 0x03125A00)
        mdp.write(0xE04, 4, 1)
        self.assertEqual(mdp.read(0xE24, 4), 2)
        self.assertFalse(mdp.irq_pending)  # +0x20 bit 1 clear: no interrupt request
        mdp.write(0xE28, 2, 0xFFFF)
        self.assertEqual(mdp.read(0xE24, 4), 0)
        mdp.write(0xE20, 4, 2)
        mdp.write(0xE04, 4, 1)
        self.assertTrue(mdp.irq_pending)
        self.assertEqual(pic_source_location(mdp.PIC_VECTOR), (1, 10))
        state = mdp.state()['script_completion']
        self.assertEqual((state['scripts'], state['script_addresses']), (2, [0x03125A00, 0x03125A00]))

    def test_hypotheses_added_after_resume_keep_guest_writes(self):
        mdp = MDPRegisters({0x00: 0})
        mdp.write(0xE10, 4, 0xCA1)
        with self.assertRaises(UnsupportedRegister):
            mdp.read(0xE14, 4)
        mdp.add_hypotheses({0x10: 0, 0x14: 0x123})
        self.assertEqual(mdp.read(0xE10, 4), 0xCA1)
        self.assertEqual(mdp.read(0xE14, 4), 0x123)
        self.assertEqual(mdp.hypotheses, {0x00: 0, 0x10: 0, 0x14: 0x123})


if __name__ == '__main__':
    unittest.main()
