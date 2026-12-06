"""Function names from the symbol table embedded in the S0189128 PDL image.

The table is a chain of (address, name) records inside the PDL; it is located by
heuristics, so names are a navigation aid, not verified debug information.
"""
import bisect
import struct

SYMBOL_REGION = (0x0E3E0000, 0x340000)  # PDL file offset and size holding the name chain
_NAME = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$.:~')


def parse_symbols(pdl_bytes):
    start, size = SYMBOL_REGION
    s = pdl_bytes[start:start+size]
    out, i, n = [], 0, len(s)
    while i < n - 8:
        a = struct.unpack_from('<I', s, i)[0]
        if not (0x100000 <= a < 0x4000000 and s[i+4] in _NAME and chr(s[i+4]).isalpha() or s[i+4:i+5] == b'_'):
            i += 1
            continue
        chain, q, prev = [], i, a
        while q < n - 8:
            a = struct.unpack_from('<I', s, q)[0]
            if not (prev <= a < prev + 0x400000 and s[q+4] in _NAME):
                break
            r = q + 5
            while r < n - 4:
                if s[r] not in _NAME:
                    break
                b = struct.unpack_from('<I', s, r)[0]
                if a <= b < a + 0x400000 and r + 4 < n and s[r+4] in _NAME and r - q - 4 >= 2:
                    break
                r += 1
            chain.append((a, s[q+4:r].decode('latin1')))
            prev, q = a, r
        if len(chain) > 20:
            out += chain
            i = q
        else:
            i += 1
    return out


class SymbolTable:
    def __init__(self, pdl_bytes):
        table = {}
        for address, name in parse_symbols(pdl_bytes):
            table.setdefault(address & ~1, name)
        self.addresses = sorted(table)
        self.names = [table[a] for a in self.addresses]

    def __len__(self):
        return len(self.addresses)

    def lookup(self, address):
        """Return (function start, name) for the nearest preceding symbol, or (None, None)."""
        i = bisect.bisect_right(self.addresses, address & ~1) - 1
        return (self.addresses[i], self.names[i]) if i >= 0 else (None, None)

    def describe(self, address):
        start, name = self.lookup(address)
        return f'{address:#x}' if name is None else f'{name}+{address - start:#x}'


def return_addresses(stack_words, limit=16, code=(0x100000, 0x3000000)):
    """Thumb return-address candidates in a raw stack dump (passive heuristic)."""
    seen = []
    for word in stack_words:
        if word & 1 and code[0] <= word < code[1] and word not in seen:
            seen.append(word)
            if len(seen) >= limit:
                break
    return [word - 1 for word in seen]
