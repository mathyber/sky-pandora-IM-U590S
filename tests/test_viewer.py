"""Observer hook, incremental MDDI canvas and symbol lookup used by the live viewer."""
from pathlib import Path
import struct
import unittest

from emulator.firmware import Firmware
from emulator.mddi_video import assemble
from emulator.profiles import PROFILES
from emulator.run import probe
from emulator.symbols import SymbolTable, return_addresses
from emulator.viewer import IncrementalCanvas
from emulator.mdp_preview import capture_frame


def packet(x, y, right, bottom, pixels, attributes=0):
    data = b''.join(struct.pack('<H', p) for p in pixels)
    header = struct.pack('<13H', 26+len(data), 0x10, 0, 0x4565, attributes, 0, 0, right, bottom, x, y, len(pixels), 0)
    return dict(header=header.hex(), payload=data.hex())


class IncrementalCanvasTests(unittest.TestCase):
    def test_mdp_source_crop_uses_stride_and_destination_without_mirroring(self):
        descriptor = struct.pack('<12I', 0, 0, 0x2000, 0, 4, 1, 2, 1, 2, 5, 6, 0x1000)
        pixels = struct.pack('<12H', 0, 0, 0, 0, 0, 0xF800, 0x07E0, 0,
                             0, 0x001F, 0xFFFF, 0)
        def read(address, size):
            if address == 0x1000:
                return descriptor[:size]
            return pixels[address-0x2000:address-0x2000+size]
        canvas = IncrementalCanvas()
        canvas.apply_frame(capture_frame(read, 0x1000))
        self.assertEqual(canvas.pixels, {(5, 6): (255, 0, 0), (6, 6): (0, 255, 0),
                                         (5, 7): (0, 0, 255), (6, 7): (255, 255, 255)})

    def test_mdp_source_rejects_unsupported_format_before_reading_pixels(self):
        descriptor = struct.pack('<12I', 0, 1, 0x2000, 0, 240, 0, 239, 0, 399, 0, 0, 0x1000)
        def read(address, size):
            self.assertEqual(address, 0x1000)
            return descriptor[:size]
        with self.assertRaises(ValueError):
            capture_frame(read, 0x1000)

    def test_matches_batch_assembly_including_continuation(self):
        packets = [packet(0, 0, 3, 1, [0xF800, 0x07E0, 0x001F]),
                   packet(0, 0, 3, 1, [0xFFFF, 0x0000, 0xF800, 0x07E0, 0x001F])]
        width, height, rgba, _ = assemble(packets, flip_x=True)
        canvas = IncrementalCanvas((width, height))
        canvas.apply(packets[:1])
        canvas.apply(packets[1:])  # Continuation must survive split delivery.
        self.assertEqual(canvas.rgba(flip_x=True), rgba)
        self.assertEqual(canvas.applied, 2)
        self.assertTrue(canvas.ppm(flip_x=False).startswith(b'P6\n4 2\n255\n'))

    def test_bad_packet_counted_not_raised(self):
        canvas = IncrementalCanvas((4, 2))
        canvas.apply([dict(header='00', payload='')])
        self.assertEqual((canvas.errors, canvas.applied), (1, 1))

    def test_return_address_heuristic(self):
        self.assertEqual(return_addresses([0x0, 0x897B8F, 0x897B8F, 0xF9A03F, 0x8000_0001, 0x1234]),
                         [0x897B8E, 0xF9A03E])


class ObserverAndSymbolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            raise unittest.SkipTest('Local S0189128 PDL is required')
        cls.firmware = Firmware(paths[0])

    def test_observer_is_passive(self):
        events = []
        plain = probe(self.firmware, 5000, 30)
        observed = probe(self.firmware, 5000, 30, observer=lambda kind, info: events.append((kind, info)),
                         observer_every=1000, watch_pcs={0x100000: 'entry'})
        self.assertEqual(observed['instructions'], plain['instructions'])
        self.assertEqual(observed['registers'], plain['registers'])
        self.assertEqual([info['instructions'] for kind, info in events if kind == 'tick'],
                         [1000, 2000, 3000, 4000, 5000])
        self.assertEqual(events[-1][0], 'stop')
        self.assertIs(events[-1][1]['report'], observed)
        self.assertEqual(len(events[-1][1]['stack_words']) in (0, 64), True)
        watches = [info for kind, info in events if kind == 'watch']
        self.assertEqual(len(watches), 1)
        self.assertEqual(watches[0]['pc'], 0x100000)
        self.assertEqual(len(watches[0]['args']), 4)
        self.assertTrue(callable(watches[0]['read']))

    def test_symbols_name_known_functions(self):
        symbols = SymbolTable(self.firmware.data)
        self.assertGreater(len(symbols), 50000)
        self.assertEqual(symbols.lookup(0x24EE290)[1], 'sdcc_send_cmd')
        self.assertEqual(symbols.describe(0xF99CFE), 'ocd_get_state+0xac')

    def test_full_boot_profile_is_accepted(self):
        profile = PROFILES['full-boot']
        result = probe(self.firmware, 2000, 30, profile['ram_regions'], **profile['options'])
        self.assertEqual(result['stop'], 'instruction_budget')

    def test_ui_fastpath_profile_is_accepted_without_changing_full_boot(self):
        profile = PROFILES['ui-fastpath']
        self.assertEqual(profile['display_source'], 'mdp-source')
        self.assertNotIn('function_returns', PROFILES['full-boot']['options'])
        result = probe(self.firmware, 2000, 30, profile['ram_regions'], **profile['options'])
        self.assertEqual(result['stop'], 'instruction_budget')


if __name__ == '__main__':
    unittest.main()
