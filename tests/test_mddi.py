"""MDDI descriptor layout reconstructed from guest-generated lists."""
import struct
import unittest

from emulator.devices import MDDIHostRegisters


class MDDIListTests(unittest.TestCase):
    def test_packed_next_pointer_reaches_second_packet(self):
        host = MDDIHostRegisters()
        first = struct.pack('<HHHIIH', 0, 26, 36, 0x12345678, 0x2100, 0)
        first += struct.pack('<HH', 62, 0x10) + b'\0'*22
        second = struct.pack('<HHHIIH', 0x11, 14, 0, 0, 0, 0)
        second += struct.pack('<HHHHIH', 14, 0x92, 0, 0x8001, 0xBB, 0)
        memory = {0x2000: first, 0x2100: second}
        host.memory = (lambda address, size: memory[address][:size], None)
        host.write(0x808, 4, 0x2000)
        self.assertEqual(host.pending_reads, [(0, 0xBB)])
        self.assertEqual([x['address'] for x in host.forward_items], [0x2000, 0x2100])
        self.assertEqual(host.forward_items[0]['data_ptr'], 0x12345678)
        self.assertEqual(host.forward_items[0]['data_count'], 36)
