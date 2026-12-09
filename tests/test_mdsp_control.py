import unittest

from emulator.devices import MDSPControl, UnsupportedRegister


class MDSPControlTests(unittest.TestCase):
    def test_hold_then_start_acknowledges_ready_word(self):
        written = []
        mdsp = MDSPControl(ack_value=1)
        mdsp.memory_write = lambda address, data: written.append((address, data))
        mdsp.write(0, 4, 3)
        self.assertFalse(mdsp.start_pending)
        mdsp.write(0, 4, 2)
        self.assertTrue(mdsp.start_pending)
        mdsp.service_start()
        self.assertEqual(written, [(0x91200024, b'\x01\x00')])
        self.assertFalse(mdsp.start_pending)
        self.assertEqual(mdsp.state()['writes'], [3, 2])

    def test_start_without_hold_or_ack_is_only_logged(self):
        mdsp = MDSPControl(ack_value=1)
        mdsp.write(0, 4, 2)  # no preceding download hold
        self.assertFalse(mdsp.start_pending)
        plain = MDSPControl()
        plain.write(0, 4, 3)
        plain.write(0, 4, 2)
        self.assertFalse(plain.start_pending)
        plain.service_start()  # nothing to do, no memory binding needed

    def test_unknown_accesses_stop(self):
        mdsp = MDSPControl(ack_value=1)
        for offset, size, value in ((0, 4, 1), (8, 4, 0), (0, 2, 3)):
            with self.assertRaises(UnsupportedRegister):
                mdsp.write(offset, size, value)
        with self.assertRaises(UnsupportedRegister):
            mdsp.read(0, 4)
        with self.assertRaises(ValueError):
            MDSPControl(ack_value=0)

    def test_mailbox_strobe_clears_flag_only_when_enabled(self):
        memory = {0x912000B4: b'\x01\x00'}
        mdsp = MDSPControl(ack_value=1, mailbox_ack=True)
        mdsp.memory_read = lambda address, size: memory[address]
        mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
        mdsp.write(8, 4, 0x80020000)
        self.assertTrue(mdsp.mailbox_pending)
        mdsp.service_mailbox()
        self.assertEqual(memory[0x912000B4], b'\x00\x00')
        self.assertEqual(mdsp.state()['mailbox_events'], [dict(interrupt=0x80020000, flag_before=1)])
        mdsp.write(8, 4, 0x00020000)  # no strobe bit: logged only
        self.assertFalse(mdsp.mailbox_pending)
        with self.assertRaises(UnsupportedRegister):
            mdsp.write(8, 4, 0x80020001)  # low half not observed
        with self.assertRaises(UnsupportedRegister):
            MDSPControl(ack_value=1).write(8, 4, 0x80020000)  # mailbox model off

    def test_missing_memory_binding_is_an_error(self):
        mdsp = MDSPControl(ack_value=1)
        mdsp.write(0, 4, 3)
        mdsp.write(0, 4, 2)
        with self.assertRaises(UnsupportedRegister):
            mdsp.service_start()


    def test_module_ack_copies_mask_and_requests_irq(self):
        memory = {0x912000B4: (1).to_bytes(2, 'little'), 0x9140035C: (0x20).to_bytes(4, 'little')}
        mdsp = MDSPControl(ack_value=1, mailbox_ack=True, module_ack=True)
        mdsp.memory_read = lambda address, size: memory[address]
        mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
        mdsp.write(8, 4, 0x80020000)
        mdsp.service_mailbox()
        self.assertEqual(memory[0x91400384], (0x20).to_bytes(4, 'little'))
        self.assertTrue(mdsp.irq_pending)
        self.assertEqual(mdsp.PIC_VECTOR, 15)
        with self.assertRaises(ValueError):
            MDSPControl(module_ack=True)  # needs the mailbox model


    def test_gsm_ready_written_with_gsm_module_ack(self):
        memory = {0x912000B4: (1).to_bytes(2, 'little'), 0x9140035C: (0x20).to_bytes(4, 'little')}
        mdsp = MDSPControl(ack_value=1, mailbox_ack=True, module_ack=True, gsm_ready_value=1)
        mdsp.memory_read = lambda address, size: memory[address]
        mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
        mdsp.write(8, 4, 0x80020000)
        mdsp.service_mailbox()
        self.assertEqual(memory[0x912033F8], (1).to_bytes(2, 'little'))
        for bad in (dict(gsm_ready_value=1), dict(module_ack=True, gsm_ready_value=0x100)):
            with self.assertRaises(ValueError):
                MDSPControl(mailbox_ack=True, **bad)


    def test_mailbox_clears_clocks_off_request_without_module_ack(self):
        for flag in (4, 5):
            memory = {0x912000B4: flag.to_bytes(2, 'little'), 0x9140035C: (0x20).to_bytes(4, 'little')}
            mdsp = MDSPControl(ack_value=1, mailbox_ack=True, module_ack=True)
            mdsp.memory_read = lambda address, size: memory[address]
            mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
            mdsp.write(8, 4, 0x80020000)
            mdsp.service_mailbox()
            self.assertEqual(memory[0x912000B4], bytes(2))
            self.assertFalse(mdsp.irq_pending)
            self.assertNotIn(0x91400384, memory)


    def test_wcdma_ready_written_with_wcdma_module_ack(self):
        memory = {0x912000B4: (1).to_bytes(2, 'little'), 0x9140035C: (0x40).to_bytes(4, 'little')}
        mdsp = MDSPControl(ack_value=1, mailbox_ack=True, module_ack=True, gsm_ready_value=1, wcdma_ready_value=1)
        mdsp.memory_read = lambda address, size: memory[address]
        mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
        mdsp.write(8, 4, 0x80020000)
        mdsp.service_mailbox()
        self.assertEqual(memory[0x91000BBC], (1).to_bytes(2, 'little'))
        self.assertNotIn(0x912033F8, memory)
        with self.assertRaises(ValueError):
            MDSPControl(mailbox_ack=True, wcdma_ready_value=1)


    def test_sync_command_signal_needs_mailbox_model(self):
        with self.assertRaises(UnsupportedRegister):
            MDSPControl().write(4, 4, 1)
        mdsp = MDSPControl(mailbox_ack=True)
        mdsp.write(4, 4, 1)
        self.assertEqual(mdsp.state()['sync_command_signals'], 1)
        with self.assertRaises(UnsupportedRegister):
            mdsp.write(4, 4, 2)

    def test_sync_done_sets_event_zero_flag_and_requests_irq(self):
        memory = {0x059859BC: (0x06000000).to_bytes(4, 'little'),
                  0x0600010C: (0xFBF03D40).to_bytes(4, 'little')}
        mdsp = MDSPControl(mailbox_ack=True, module_ack=True, sync_done=True)
        mdsp.memory_read = lambda address, size: memory[address]
        mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
        mdsp.service_sync()
        self.assertNotIn(0x91203D40, memory)
        mdsp.write(4, 4, 1)
        mdsp.service_sync()
        self.assertEqual(memory[0x91203D40], (1).to_bytes(2, 'little'))
        self.assertTrue(mdsp.irq_pending)
        self.assertFalse(mdsp.sync_pending)
        self.assertEqual(mdsp.state()['sync_done_events'], [dict(command=1, flag=0x91203D40, code=None, parameter=None)])
        memory[0x0600010C] = (0x01000000).to_bytes(4, 'little')
        mdsp.write(4, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            mdsp.service_sync()
        with self.assertRaises(ValueError):
            MDSPControl(mailbox_ack=True, sync_done=True)

    def test_sync_status_ok_and_search_completion(self):
        memory = {0x059859BC: (0x06000000).to_bytes(4, 'little'),
                  0x0600010C: (0xFBF03D40).to_bytes(4, 'little'),   # event 0 flag
                  0x06000110: (0xFBF03D60).to_bytes(4, 'little'),   # event 2 (hpq) flag
                  0x06000114: (0xFBF03D50).to_bytes(4, 'little'),   # event 1 (lpq) flag
                  0x06000460: (0xFBF04000).to_bytes(4, 'little'),   # command/status halfword
                  0x91204000: (1).to_bytes(2, 'little'), 0x91204002: (2).to_bytes(2, 'little')}
        mdsp = MDSPControl(mailbox_ack=True, module_ack=True, sync_done=True, sync_status_ok=True, search_done=True)
        mdsp.memory_read = lambda address, size: memory[address]
        mdsp.memory_write = lambda address, data: memory.__setitem__(address, data)
        mdsp.write(4, 4, 1)
        mdsp.service_sync()
        self.assertEqual(memory[0x91204000], bytes(2))        # accepted
        self.assertEqual(mdsp.search_requests, [2])           # hpq search waits for its delay
        self.assertNotIn(0x91203D60, memory)
        mdsp.irq_pending = False
        mdsp.complete_search(2)
        self.assertEqual(memory[0x91203D60], (1).to_bytes(2, 'little'))
        self.assertTrue(mdsp.irq_pending)
        memory[0x91204000], memory[0x91204002] = (3).to_bytes(2, 'little'), (7).to_bytes(2, 'little')
        mdsp.write(4, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            mdsp.service_sync()                               # unknown queue
        with self.assertRaises(ValueError):
            MDSPControl(mailbox_ack=True, module_ack=True, search_done=True)

    def test_sync_signal_without_sync_done_is_only_counted(self):
        mdsp = MDSPControl(mailbox_ack=True, module_ack=True)
        mdsp.write(4, 4, 1)
        self.assertFalse(mdsp.sync_pending)
        self.assertFalse(mdsp.state()['sync_command_completion_modeled'])


if __name__ == '__main__':
    unittest.main()
