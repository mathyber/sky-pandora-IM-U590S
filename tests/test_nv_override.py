import unittest

from emulator.nv_override import DONE, NOT_ACTIVE, NVDumpOverride

DUMP = {'items': {'0x0005': '11' * 128, '0x0010': '00' + '22' * 127, '0x0011': '07' + '33' * 127},
        'not_active': ['0x0006'], 'refused': {'0x0000': 'bad parameters'}}


class NVDumpOverrideTests(unittest.TestCase):
    def test_plain_item_returns_table_sized_value(self):
        nv = NVDumpOverride(DUMP)
        self.assertEqual(nv.answer(5, 0, 4, indexed=False), (DONE, b'\x11' * 4))
        self.assertEqual(nv.state()['served'], {'0x0005': 'data'})

    def test_indexed_item_skips_index_byte_and_only_serves_index_0(self):
        nv = NVDumpOverride(DUMP)
        self.assertEqual(nv.answer(0x10, 0, 2, indexed=True), (DONE, b'\x22\x22'))
        self.assertIsNone(nv.answer(0x10, 1, 2, indexed=True))
        self.assertIsNone(nv.answer(0x11, 0, 2, indexed=True))  # dump index byte is not 0

    def test_not_active_and_unknown(self):
        nv = NVDumpOverride(DUMP)
        self.assertEqual(nv.answer(6, 0, 8, indexed=False), (NOT_ACTIVE, b''))
        self.assertIsNone(nv.answer(0, 0, 4, indexed=False))   # refused by the phone
        self.assertIsNone(nv.answer(5, 0, 129, indexed=False))  # longer than DIAG gives
        self.assertEqual(set(nv.state()['fallthrough']), {'0x0000', '0x0005'})

    def test_firmware_write_hands_item_back(self):
        nv = NVDumpOverride(DUMP)
        nv.note_write(5)
        self.assertIsNone(nv.answer(5, 0, 4, indexed=False))
        self.assertEqual(nv.state()['fallthrough'], {'0x0005': 'written by firmware'})

    def test_bad_dump_rejected(self):
        with self.assertRaises(ValueError):
            NVDumpOverride({'items': {'0x0001': '00'}, 'not_active': [], 'refused': {}})


if __name__ == '__main__':
    unittest.main()
