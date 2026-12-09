import unittest

from emulator.devices import (AuxiliaryClockInit, AuxSSBIChannels, ClockCGCRegisters, ClockGateInit,
                              RTR6285Registers, UnsupportedRegister)


def transfer(channels, n, command):
    channels.write(0x610, 4, 1 << (n + 2))
    channels.write(0x60C, 4, 1 << (n + 2))
    channels.write(0x580 + n * 0x28 + 0x10, 4, command)
    assert channels.read(0x614, 4) == 1 << (n + 2)


class RTR6285Tests(unittest.TestCase):
    def test_channel_1_reaches_rtr6285(self):
        rtr = RTR6285Registers({0x0E: 0x10, 0xE7: 0})
        channels = AuxSSBIChannels(0, rtr=rtr)
        channels.write(0x580 + 0x28 + 8, 4, 0)
        transfer(channels, 1, 0x00EA0080)  # write 0xEA = 0x80
        transfer(channels, 1, 0x010E0000)  # read revision
        self.assertEqual(channels.read(0x580 + 0x28 + 0x1C, 4), 0x10)
        self.assertEqual(rtr.values[0xEA], 0x80)
        with self.assertRaises(UnsupportedRegister):
            transfer(channels, 1, 0x01E60000)  # calibration result: no hypothesis

    def test_channel_1_without_rtr_still_unsupported(self):
        channels = AuxSSBIChannels(0)
        channels.write(0x580 + 0x28 + 8, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            channels.write(0x580 + 0x28 + 0x10, 4, 0)


class GSMClockResourceTests(unittest.TestCase):
    def test_tcxo_pdm_readback_after_guest_write(self):
        aux = AuxiliaryClockInit(pdm_writes=True)
        with self.assertRaises(UnsupportedRegister):
            aux.read(0x86C, 4)
        aux.write(0x86C, 4, 0)
        aux.write(0x86C, 4, (aux.read(0x86C, 4) & 6) + 1)
        self.assertEqual(aux.read(0x86C, 4), 1)

    def test_gsm_tx_cgc_low_byte(self):
        bank = ClockCGCRegisters(0x90006000, 0)
        bank.write(0x30, 4, 0)
        bank.write(0x30, 4, (bank.read(0x30, 4) & 0x7B) + 4)
        self.assertEqual(bank.read(0x30, 4), 4)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x30, 4, 0x100)

    def test_wcdma_stmr_rxf_and_demod(self):
        gate = ClockGateInit()
        gate.write(0x970, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            gate.write(0xD08, 4, 0)  # needs the discarded read first
        self.assertEqual(gate.read_rxf_discarded(0xD08, 4), 0)
        gate.write(0xD08, 4, 0)
        bank = ClockCGCRegisters(0x90001000, 0)
        for offset, value in ((0x3C, 0x1FF), (0x40, 0x3F), (0x910, 0x3FFFFF), (0x918, 0x3FFFFF)):
            bank.write(offset, 4, value)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x3C, 4, 0x1FE)


    def test_gstmr_count_word_is_explicit(self):
        bank = ClockCGCRegisters(0x90006000, 0)
        with self.assertRaises(UnsupportedRegister):
            bank.read(0, 4)
        bank.set_gstmr_count(0x40000)
        self.assertEqual(bank.read(0, 4), 0x40000)
        for bad in (1, 5000 << 4):
            with self.assertRaises(ValueError):
                bank.set_gstmr_count(bad)
        with self.assertRaises(ValueError):
            ClockCGCRegisters(0x90001000, 0).set_gstmr_count(0)


    def test_gstmr_running_clock(self):
        bank = ClockCGCRegisters(0x90006000, 0)
        state = {'q': 156, 'frame': 3}
        bank.set_gstmr_running(lambda: (state['q'], state['frame']))
        self.assertEqual(bank.read(0, 4), 156 << 4 | 1 << 18)
        state['q'] = 5000
        with self.assertRaises(UnsupportedRegister):
            bank.read(0, 4)
        bank.write(4, 4, 0x182710)
        self.assertEqual(bank.state()['gstmr_delay_requests'], [0x271])
        with self.assertRaises(UnsupportedRegister):
            bank.write(4, 4, 0x1D4C00 | 0x180000)  # 5000 quarter symbols
        fixed = ClockCGCRegisters(0x90006000, 0)
        fixed.set_gstmr_count(0)
        with self.assertRaises(ValueError):
            fixed.set_gstmr_running(lambda: (0, 0))


if __name__ == '__main__':
    unittest.main()


class GSMHardwareInitTests(unittest.TestCase):
    def test_gsm_core_reset_and_gstmr_constants(self):
        bank = ClockCGCRegisters(0x90006000, 0)
        bank.write(0x30, 4, 0x7F)
        bank.write(0x1C, 4, 0xF)
        bank.write(0x1C, 4, 0)
        bank.write(0x04, 4, 0x180000)
        for offset, value in ((0x1C, 1), (0x04, 0x80000), (0x30, 0x180000)):
            with self.assertRaises(UnsupportedRegister):
                bank.write(offset, 4, value)

    def test_tx_pc_dac_sleep_word(self):
        from emulator.devices import HwMiscControl
        misc = HwMiscControl(0)
        misc.write(0x814, 4, 1)
        misc.write(0x814, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            misc.write(0x814, 4, 2)

    def test_sleep_controller_sync_and_status(self):
        from emulator.devices import SleepControllers
        sleep = SleepControllers(1)
        for n in (0, 1):
            base = 0x200 + n * 0x44
            self.assertEqual(sleep.read(base + 0x24, 4), 1)
            with self.assertRaises(UnsupportedRegister):
                sleep.read(base + 0x18, 4)  # no ack before the guest write
            sleep.write(base + 0x14, 4, 0xFFFFFF00)
            self.assertEqual(sleep.read(base + 0x18, 4) & 1, 1)
            sleep.write(base + 0x0C, 4, 0xFFFFFFF0)
            self.assertEqual(sleep.read(base + 0x10, 4) & 1, 1)
            sleep.write(base + 0x08, 4, 0xFFF)
        with self.assertRaises(UnsupportedRegister):
            sleep.write(0x200 + 0x30, 4, 0)  # force-wakeup path not modeled
        self.assertFalse(sleep.owns(0x288))
        with self.assertRaises(UnsupportedRegister):
            AuxiliaryClockInit().read(0x224, 4)
