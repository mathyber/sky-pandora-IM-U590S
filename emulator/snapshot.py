"""Save and restore a running probe: guest memory, CPU context and the probe's own model state.

Tooling only. A snapshot is valid only for the same firmware and the same probe options; the
resumed run rebuilds every device from those options and then has the saved state merged into the
live objects in place, so bindings that cannot be saved (guest memory callbacks, file handles,
Unicorn and Capstone objects) stay those of the new run.

Model code changed after the snapshot is taken is used from the snapshot point on only: whatever
it would have done earlier is not replayed.
"""
from collections import deque
import io
import pickle
import types
import zlib

FORMAT = 1


class _Skip:
    """Placeholder for a value that is not saved; the live value is kept on restore."""

    def __reduce__(self):
        return (_skip, ())

    def __repr__(self):
        return 'SKIP'


SKIP = _Skip()


def _skip():
    return SKIP


_UNSAVED_MODULES = ('unicorn', 'capstone', '_io', 'io')


class _Pickler(pickle.Pickler):
    def __init__(self, file, unsaved_types):
        super().__init__(file, protocol=pickle.HIGHEST_PROTOCOL)
        self.unsaved_types = unsaved_types

    def reducer_override(self, obj):
        if obj is _skip:
            return NotImplemented  # pickled by reference like any module-level function
        if isinstance(obj, (types.FunctionType, types.MethodType, types.BuiltinFunctionType,
                            types.ModuleType, types.GeneratorType, io.IOBase)) or callable(obj) and not isinstance(obj, type):
            return (_skip, ())
        if isinstance(obj, self.unsaved_types):
            return (_skip, ())
        module = type(obj).__module__ or ''
        if module.split('.')[0] in _UNSAVED_MODULES:
            return (_skip, ())
        return NotImplemented


def closure_cells(roots):
    """Cells reachable from the given functions' closures, by free-variable name."""
    cells, seen = {}, set()
    pending = list(roots)
    while pending:
        function = pending.pop(0)
        function = getattr(function, '__wrapped__', function)
        if id(function) in seen or not isinstance(function, types.FunctionType):
            continue
        seen.add(id(function))
        for name, cell in zip(function.__code__.co_freevars, function.__closure__ or ()):
            try:
                value = cell.cell_contents
            except ValueError:
                continue
            if name in cells and cells[name] is not cell:
                raise ValueError(f'Two closure cells share the name {name!r}')
            cells[name] = cell
            if callable(value):
                pending.append(value)
    return cells


def dump_cells(cells, excluded, unsaved_types=()):
    state = {}
    for name, cell in cells.items():
        if name in excluded:
            continue
        state[name] = cell.cell_contents
    buffer = io.BytesIO()
    _Pickler(buffer, tuple(unsaved_types)).dump(state)
    return buffer.getvalue()


def merge(live, saved, memo=None):
    """Copy saved state into live objects in place where the types agree; return the result."""
    memo = {} if memo is None else memo
    if saved is SKIP:
        return live
    if id(saved) in memo:
        return memo[id(saved)]
    if isinstance(saved, dict) and type(live) is type(saved):
        memo[id(saved)] = live
        items = {key: merge(live.get(key), value, memo) for key, value in saved.items()}
        live.clear()
        live.update(items)
        return live
    if isinstance(saved, list) and type(live) is list:
        memo[id(saved)] = live
        live[:] = [merge(live[i] if i < len(live) else None, value, memo) for i, value in enumerate(saved)]
        return live
    if isinstance(saved, deque) and isinstance(live, deque) and live.maxlen == saved.maxlen:
        memo[id(saved)] = live
        items = [merge(None, value, memo) for value in saved]
        live.clear()
        live.extend(items)
        return live
    if isinstance(saved, set) and type(live) is type(saved):
        memo[id(saved)] = live
        live.clear()
        live.update(saved)
        return live
    if (hasattr(saved, '__dict__') and not isinstance(saved, type) and type(live) is type(saved)
            and live is not None):
        memo[id(saved)] = live
        for key, value in vars(saved).items():
            vars(live)[key] = merge(vars(live).get(key), value, memo)
        return live
    memo[id(saved)] = saved
    return saved


def restore_cells(cells, blob, excluded):
    state = pickle.loads(blob)
    memo = {}
    for name, value in state.items():
        if name in excluded or name not in cells:
            continue
        cell = cells[name]
        try:
            live = cell.cell_contents
        except ValueError:
            live = None
        result = merge(live, value, memo)
        if result is not live:
            cell.cell_contents = result


def save(path, *, fingerprint, instructions, context, memory, cells_blob):
    data = dict(format=FORMAT, fingerprint=fingerprint, instructions=instructions, context=context,
                memory=[(begin, size, zlib.compress(raw, 1)) for begin, size, raw in memory],
                cells=cells_blob)
    with open(path, 'wb') as handle:
        pickle.dump(data, handle, protocol=pickle.HIGHEST_PROTOCOL)


def load(path, fingerprint):
    with open(path, 'rb') as handle:
        data = pickle.load(handle)
    if data.get('format') != FORMAT:
        raise ValueError(f'Unsupported snapshot format {data.get("format")!r}')
    if data['fingerprint'] != fingerprint:
        raise ValueError('Snapshot was taken with different firmware or probe options')
    data['memory'] = [(begin, size, zlib.decompress(raw)) for begin, size, raw in data['memory']]
    return data
