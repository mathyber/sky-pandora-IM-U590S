"""Read the phone's internal filesystem over DIAG (legacy Qualcomm DIAG_FS_OP_F, 0x59).

Read-only by design: only directory listing and file reads are implemented
(no write, delete, mkdir or format). Protocol: Pantech_IM-U590S_research.md, 2.6.

usage:
  python pantech_fs.py ls [dir]            list a directory (default: known roots)
  python pantech_fs.py tree [dir]          list recursively
  python pantech_fs.py get FILE [OUT]      download one file
  python pantech_fs.py pull [DIR|all] [OUT]
                                           download a tree (default: everything into
                                           phone-fs/ at the repository root, git-ignored)
"""
import os
import struct
import sys
import time

from pantech_diag import Diag

FS_OP = 0x59
OP_DISP_DIRS, OP_DISP_FILES, OP_READ, OP_SPACE = 0x02, 0x03, 0x04, 0x0C
OP_ITER_DIRS, OP_ITER_FILES, ITER_DONE = 0x0A, 0x0B, 0x1C
# The root cannot be listed by name; these are the top-level directories that
# exist on the phone (found by probing names harvested from the firmware).
ROOTS = ["skp", "brew", "mmgsdi", "etc", "pdb", "protocol", "pdp_profiles", "qtdmb", "sms"]
DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "phone-fs")
STATUS = {1: "fail", 2: "busy", 3: "file not open", 4: "file open", 6: "no such file",
          8: "no such directory", 0x0E: "access denied"}


class FsError(OSError):
    pass


# Names on the phone are Korean EUC-KR (cp949). surrogateescape keeps any byte
# that is not valid cp949, so a name read from the phone can be sent back as is.
ENC = ("cp949", "surrogateescape")


def fs_name(path: str) -> bytes:
    b = path.encode(*ENC) + b"\0"
    if len(b) > 255:
        raise ValueError(f"path too long: {path}")
    return bytes([len(b)]) + b


class PhoneFs:
    def __init__(self, diag: Diag):
        self.d = diag

    def _op(self, op: int, body: bytes) -> bytes:
        r = self.d.request(bytes([FS_OP, op]) + body, timeout=5)
        if r[0] == 0x47:
            raise FsError("filesystem access is locked (bad security mode)")
        if r[0] != FS_OP:
            raise FsError(f"DIAG error reply {r.hex(' ')}")
        if r[2]:
            raise FsError(r[2], STATUS.get(r[2], f"status {r[2]}"))
        return r

    def _iter(self, op, path):
        """Yield (full path, size) one entry per request.

        OP_DISP_DIRS/OP_DISP_FILES pack all names into one reply and silently
        drop whatever does not fit (~260 bytes), so listings use iteration.
        """
        seq = 0
        while True:
            r = self.d.request(bytes([FS_OP, op]) + struct.pack("<I", seq) + fs_name(path), timeout=5)
            if r[0] != FS_OP:
                raise FsError(f"DIAG error reply {r.hex(' ')}")
            if r[2] == ITER_DONE:
                return
            if r[2]:
                raise FsError(r[2], STATUS.get(r[2], f"status {r[2]}"))
            size, n = struct.unpack_from("<I", r, 15)[0], r[24]
            yield r[25:25 + n].rstrip(b"\0").decode(*ENC), size
            seq += 1

    def entries(self, path):
        """Return ([subdirectory paths], [(file path, size)])."""
        return [p for p, _ in self._iter(OP_ITER_DIRS, path)], list(self._iter(OP_ITER_FILES, path))

    def listdir(self, path):
        """Return (subdirectories, files) as full paths."""
        dirs, files = self.entries(path)
        return dirs, [p for p, _ in files]

    def free_space(self):
        return struct.unpack_from("<I", self._op(OP_SPACE, b""), 3)[0]

    def read(self, path, progress=None) -> bytes:
        r = self._op(OP_READ, b"\0" + fs_name(path))
        more = r[4]
        total, n = struct.unpack_from("<IH", r, 5)
        data = bytearray(r[11:11 + n])
        seq = 0
        while more:
            seq = seq + 1 if seq < 255 else 1  # the phone wraps 255 -> 1; 0 starts a new file
            r = self._op(OP_READ, bytes([seq]))
            if r[3] != seq:
                raise FsError(f"sequence mismatch reading {path}: {r[3]} != {seq}")
            more = r[4]
            n = struct.unpack_from("<H", r, 5)[0]
            data += r[7:7 + n]
            if progress:
                progress(len(data), total)
        if len(data) != total:
            raise FsError(f"{path}: got {len(data)} of {total} bytes")
        return bytes(data)

    def walk(self, top):
        """Yield (dir, subdirs, files) depth-first, like os.walk."""
        stack = [top]
        while stack:
            d = stack.pop()
            try:
                dirs, files = self.listdir(d)
            except FsError as e:
                print(f"  ! {d}: {e}", file=sys.stderr)
                continue
            yield d, dirs, files
            stack.extend(reversed(dirs))


def local_path(out, phone_path):
    parts = [p for p in phone_path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    # undecodable bytes -> U+FFFD; characters Windows forbids in names -> _
    bad = str.maketrans('<>:"|?*', "_______")
    parts = [p.encode(*ENC).decode("cp949", "replace").translate(bad) for p in parts]
    return os.path.join(out, *parts)


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not argv or argv[0] not in ("ls", "tree", "get", "pull"):
        print(__doc__)
        return 2
    cmd, args = argv[0], argv[1:]
    with Diag() as d:
        fs = PhoneFs(d)
        if cmd == "ls":
            if not args:
                print(f"free: {fs.free_space() / 2**20:.1f} MiB")
                for r in ROOTS:
                    print(f"{r}/")
                return 0
            dirs, files = fs.listdir(args[0])
            for x in dirs:
                print(x + "/")
            for x in files:
                print(x)
        elif cmd == "tree":
            for top in (args[:1] or ROOTS):
                for d_, _dirs, files in fs.walk(top):
                    print(f"{d_}/")
                    for f in files:
                        print(f"  {f}")
        elif cmd == "get":
            data = fs.read(args[0])
            out = args[1] if len(args) > 1 else os.path.basename(args[0])
            with open(out, "wb") as f:
                f.write(data)
            print(f"{args[0]} -> {out} ({len(data)} B)")
        elif cmd == "pull":
            tops = ROOTS if not args or args[0] == "all" else args[:1]
            out = args[1] if len(args) > 1 else DEFAULT_OUT
            t0, nfiles, nbytes, failed = time.time(), 0, 0, []
            for top in tops:
                for _d, _dirs, files in fs.walk(top):
                    for f in files:
                        try:
                            data = fs.read(f)
                        except FsError as e:
                            failed.append((f, e))
                            print(f"  ! {f}: {e}")
                            continue
                        dst = local_path(out, f)
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        with open(dst, "wb") as fh:
                            fh.write(data)
                        nfiles += 1
                        nbytes += len(data)
                        print(f"{f}  ({len(data)} B)")
            dt = time.time() - t0
            print(f"\n{nfiles} files, {nbytes / 2**20:.2f} MiB in {dt:.0f} s"
                  f" -> {os.path.abspath(out)}; failed: {len(failed)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
