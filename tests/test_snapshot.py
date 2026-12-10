from collections import Counter, deque
import tempfile
import unittest
from pathlib import Path

from emulator import snapshot as snapshots


class Device:
    def __init__(self):
        self.count = 0
        self.memory_write = lambda address, data: None
        self.events = []


class SnapshotStateTests(unittest.TestCase):
    def test_merge_updates_live_objects_in_place_and_keeps_unsaved_bindings(self):
        live_device = Device()
        live_report = dict(instructions=0, events=[])
        shared = deque(maxlen=4)

        def hook():
            return live_device, live_report, shared

        saved_device = Device()
        saved_device.count = 7
        saved_device.events.append('x')
        saved_shared = deque([1, 2], maxlen=4)
        state = dict(live_device=saved_device, live_report=dict(instructions=5, events=['e'], stop='x'),
                     shared=saved_shared)

        cells = snapshots.closure_cells([hook])
        blob = snapshots.dump_cells({name: _Cell(value) for name, value in state.items()}, ())
        binding = live_device.memory_write
        snapshots.restore_cells(cells, blob, ())
        self.assertEqual(live_device.count, 7)
        self.assertEqual(live_device.events, ['x'])
        self.assertIs(live_device.memory_write, binding)  # functions are not saved
        self.assertEqual(live_report, dict(instructions=5, events=['e'], stop='x'))
        self.assertEqual(list(shared), [1, 2])

    def test_excluded_names_and_counters(self):
        live = Counter(a=1)
        excluded = {'started': 1.0}

        def hook():
            return live, excluded

        blob = snapshots.dump_cells({'live': _Cell(Counter(b=2)), 'excluded': _Cell({'started': 9.0})}, ())
        snapshots.restore_cells(snapshots.closure_cells([hook]), blob, {'excluded'})
        self.assertEqual(live, Counter(b=2))
        self.assertEqual(excluded, {'started': 1.0})

    def test_same_name_in_two_scopes_is_kept_apart(self):
        def attach(device):
            def io_read():
                return device
            return io_read

        first, second = Device(), Device()
        roots = [attach(first), attach(second)]
        cells = snapshots.closure_cells(roots)
        self.assertEqual(sorted(cells), ['device', 'device#1'])
        first.count, second.count = 1, 2
        blob = snapshots.dump_cells(cells, ())
        first.count = second.count = 0
        snapshots.restore_cells(snapshots.closure_cells(roots), blob, ())
        self.assertEqual((first.count, second.count), (1, 2))

    def test_skipped_items_inside_tuples_come_from_live(self):
        window = memoryview(b'abcd')
        regions = [(0, window)]

        def hook():
            return regions

        blob = snapshots.dump_cells(snapshots.closure_cells([hook]), ())
        regions[:] = [(0, memoryview(b'wxyz'))]
        live_window = regions[0][1]
        snapshots.restore_cells(snapshots.closure_cells([hook]), blob, ())
        self.assertIs(regions[0][1], live_window)

    def test_tuple_grown_by_new_option_keeps_new_members(self):
        first, added = Device(), Device()
        holder = Device()
        holder.windows = (first,)

        def hook():
            return holder

        blob = snapshots.dump_cells(snapshots.closure_cells([hook]), ())
        first.count = 0
        holder.windows = (first, added)
        snapshots.restore_cells(snapshots.closure_cells([hook]), blob, ())
        self.assertEqual(holder.windows, (first, added))
        # a new member inserted before an old one of another type keeps its place
        other = _Cell(None)
        holder.windows = (other,)
        blob = snapshots.dump_cells(snapshots.closure_cells([hook]), ())
        holder.windows = (added, other)
        snapshots.restore_cells(snapshots.closure_cells([hook]), blob, ())
        self.assertEqual(len(holder.windows), 2)
        self.assertIs(holder.windows[0], added)
        self.assertIs(holder.windows[1], other)

    def test_fingerprint_must_match(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'a.snap'
            snapshots.save(path, fingerprint='one', instructions=3, context=None,
                           memory=[(0x1000, 4, b'abcd')], cells_blob=b'')
            self.assertEqual(snapshots.load(path, 'one')['memory'], [(0x1000, 4, b'abcd')])
            with self.assertRaises(ValueError):
                snapshots.load(path, 'two')


class SnapshotOptionTests(unittest.TestCase):
    def test_allowed_option_changes_and_old_string_fingerprints(self):
        import json
        saved = {'a': snapshots.canonical(1), 'regs': snapshots.canonical({14: 16, 2: 0})}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'b.snap'
            snapshots.save(path, fingerprint=saved, instructions=1, context=None, memory=[], cells_blob=b'')
            current = dict(saved, new=snapshots.canonical(True))
            with self.assertRaises(ValueError):
                snapshots.load(path, current)
            snapshots.load(path, current, ('new',))
            with self.assertRaises(ValueError):
                snapshots.load(path, current, ('missing',))
            later = dict(saved, added=snapshots.canonical(None))   # option added after the snapshot
            snapshots.load(path, later, (), {'added': snapshots.canonical(None)})
            with self.assertRaises(ValueError):
                snapshots.load(path, dict(saved, added=snapshots.canonical(5)), (), {'added': snapshots.canonical(None)})
            old = Path(folder) / 'old.snap'
            snapshots.save(old, fingerprint=json.dumps({'a': 1, 'regs': {14: 16, 2: 0}}, sort_keys=True),
                           instructions=1, context=None, memory=[], cells_blob=b'')
            snapshots.load(old, saved)


class _Cell:
    def __init__(self, value):
        self.cell_contents = value


if __name__ == '__main__':
    unittest.main()
