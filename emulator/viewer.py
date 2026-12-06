"""Live window for a boot run: phone screen from MDDI packets, progress and the stop reason.

Optional companion to emulator.run: probe() behaves identically without an observer.
The picture shows only pixels the guest actually sent; panel orientation is unverified
(see docs/PANEL_GEOMETRY_AND_BOOT_RU.md), so mirroring is a toggle.
"""
import argparse
import json
import queue
import threading
import time
import tkinter as tk
from pathlib import Path

from .firmware import Firmware
from .mddi_video import decode_packet, write_png
from .profiles import PROFILES
from .run import probe
from .symbols import SymbolTable, return_addresses

PANEL = (240, 400)
BACKGROUND = (24, 24, 32)


class IncrementalCanvas:
    """Applies MDDI video packets as they arrive (same continuation rule as mddi_video.assemble)."""

    def __init__(self, size=PANEL):
        self.width, self.height = size
        self.pixels = {}
        self.applied = 0
        self.active_key = self.cursor = None
        self.errors = 0

    def apply(self, packets):
        for packet in packets:
            try:
                decoded = decode_packet(packet)
                key = (decoded['client'], decoded['format'], decoded['attributes'], decoded['window'], decoded['origin'])
                if key == self.active_key:
                    decoded = decode_packet(packet, self.cursor)
                self.active_key, self.cursor = key, decoded['next_cursor']
                for x, y, rgb in decoded['pixels']:
                    if x < self.width and y < self.height:
                        self.pixels[x, y] = rgb
            except ValueError:
                self.errors += 1
            self.applied += 1

    def ppm(self, flip_x):
        row = bytes(BACKGROUND) * self.width
        data = bytearray(row * self.height)
        for (x, y), rgb in self.pixels.items():
            offset = (y * self.width + (self.width - 1 - x if flip_x else x)) * 3
            data[offset:offset+3] = bytes(rgb)
        return b'P6\n%d %d\n255\n' % (self.width, self.height) + bytes(data)

    def rgba(self, flip_x):
        data = bytearray(self.width * self.height * 4)
        for (x, y), rgb in self.pixels.items():
            offset = (y * self.width + (self.width - 1 - x if flip_x else x)) * 4
            data[offset:offset+4] = bytes((*rgb, 255))
        return bytes(data)


def describe_stop(report, stack_words, symbols):
    lines = [f"Остановка: {report['stop']}  ·  инструкций: {report['instructions']:,}".replace(',', ' ')]
    registers = report.get('registers', {})
    unsupported = report.get('unsupported_register')
    if unsupported:
        lines.append(f"{unsupported.get('operation', '?')} {unsupported.get('address', 0):#010x}"
                     f"/{unsupported.get('size', '?')}"
                     + (f" = {unsupported['value']:#x}" if 'value' in unsupported else ''))
        lines.append(f"Ошибка: {unsupported.get('error', '')}")
    unmapped = report.get('unmapped')
    if unmapped:
        lines.append(f"Неотображённый доступ: {json.dumps(unmapped, ensure_ascii=False)[:200]}")
    if registers:
        lines.append(f"PC {symbols.describe(registers['pc'])}   LR {symbols.describe(registers['lr'])}")
    callers = return_addresses(stack_words)
    if callers:
        lines.append('')
        lines.append('Цепочка вызовов (эвристика по стеку, сверху — ближайший):')
        lines += [f'  {symbols.describe(address)}' for address in callers]
    if report.get('guest_diagnostics'):
        lines.append('')
        lines.append(f"Диагностика прошивки: {len(report['guest_diagnostics'])} сообщений")
    return '\n'.join(lines)


class Viewer:
    def __init__(self, root, args):
        self.root, self.args = root, args
        self.events = queue.Queue()
        self.canvas_model = IncrementalCanvas()
        self.flip_x = tk.BooleanVar(value=True)
        self.scale = args.scale
        self.started = time.time()
        self.symbols = None
        self.last_tick = None
        self.dirty = True

        root.title('IM-U590S — эмулятор')
        root.configure(bg='#202028')
        left = tk.Frame(root, bg='#202028')
        left.pack(side=tk.LEFT, padx=10, pady=10, anchor='n')
        self.screen = tk.Label(left, bg='#101014', bd=0)
        self.screen.pack()
        tk.Checkbutton(left, text='Зеркально по X (как в документах)', variable=self.flip_x,
                       command=self.mark_dirty, bg='#202028', fg='#ddd', selectcolor='#333',
                       activebackground='#202028').pack(anchor='w', pady=(6, 0))
        right = tk.Frame(root, bg='#202028')
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10), pady=10)
        self.status = tk.Label(right, text='Загрузка прошивки и символов…', justify=tk.LEFT, anchor='nw',
                               font=('Consolas', 10), bg='#202028', fg='#e8e8e8')
        self.status.pack(fill=tk.X)
        self.details = tk.Text(right, width=88, height=30, font=('Consolas', 10), bg='#15151b', fg='#e0e0e0',
                               insertbackground='#e0e0e0', wrap=tk.WORD, bd=0)
        self.details.pack(fill=tk.BOTH, expand=True, pady=(8, 0))
        self.details.insert('1.0', 'Прогон идёт. Здесь появится причина остановки и цепочка вызовов.')
        self.details.configure(state=tk.DISABLED)
        self.photo = None
        self.render()
        threading.Thread(target=self.worker, daemon=True).start()
        root.after(200, self.poll)

    def mark_dirty(self):
        self.dirty = True
        self.render()

    def worker(self):
        try:
            firmware = Firmware(self.args.firmware)
            self.symbols = SymbolTable(firmware.data)
            profile = PROFILES[self.args.profile]
            limit = self.args.instructions or profile['limit']
            sent = [0]

            def observer(kind, info):
                packets = info.get('video_packets', ())
                new = list(packets[sent[0]:])
                sent[0] += len(new)
                if kind == 'tick':
                    self.events.put(('tick', info['instructions'], info['pc'], info['lr'],
                                     info['video_packet_count'], new))
                else:
                    self.events.put(('stop', info['report'], info['stack_words'], new))

            self.events.put(('started', limit, len(self.symbols)))
            options = dict(profile['options'])
            if self.args.nv_dump:
                options['nv_dump'] = self.args.nv_dump
            probe(firmware, limit, profile['seconds'], profile['ram_regions'], **options,
                  observer=observer, observer_every=self.args.every)
        except Exception as error:  # surfaced in the window instead of a silent thread death
            self.events.put(('error', f'{type(error).__name__}: {error}'))

    def poll(self):
        stop = None
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == 'tick':
                    _, instructions, pc, lr, count, new = event
                    self.canvas_model.apply(new)
                    self.dirty = self.dirty or bool(new)
                    self.last_tick = (instructions, pc, lr, count)
                elif event[0] == 'started':
                    self.limit = event[1]
                    self.status.configure(text=f'Символов прошивки: {event[2]}. Прогон идёт…')
                elif event[0] == 'stop':
                    stop = event
                elif event[0] == 'error':
                    self.show_details(event[1])
                    self.status.configure(text='Ошибка запуска')
        except queue.Empty:
            pass
        if self.last_tick and not stop:
            instructions, pc, lr, count = self.last_tick
            elapsed = time.time() - self.started
            self.status.configure(text=(
                f"Инструкций: {instructions:,}".replace(',', ' ')
                + f"   ({instructions / max(elapsed, 1e-6) / 1e6:.2f} M/с, {elapsed:.0f} с)\n"
                + f"Сейчас: {self.symbols.describe(pc)}\n"
                + f"Вызвал: {self.symbols.describe(lr)}\n"
                + f"Видеопакетов: {count}"))
        if stop:
            self.finish(*stop[1:])
        else:
            self.root.after(200, self.poll)
        self.render()

    def finish(self, report, stack_words, new):
        self.canvas_model.apply(new)
        self.dirty = True
        packets = report.get('interrupt_device', {}).get('mddi_host', {}).get('video_packet_count', 0)
        elapsed = time.time() - self.started
        self.status.configure(text=(f"Прогон завершён за {elapsed:.0f} с, видеопакетов: {packets}\n"
                                    f"Отчёт: {self.args.out}"))
        text = describe_stop(report, stack_words, self.symbols)
        self.show_details(text)
        self.args.out.parent.mkdir(parents=True, exist_ok=True)
        self.args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
        if self.canvas_model.pixels:
            write_png(self.args.out.with_suffix('.screen.png'), *PANEL, self.canvas_model.rgba(self.flip_x.get()))

    def show_details(self, text):
        self.details.configure(state=tk.NORMAL)
        self.details.delete('1.0', tk.END)
        self.details.insert('1.0', text)
        self.details.configure(state=tk.DISABLED)

    def render(self):
        if not self.dirty:
            return
        self.dirty = False
        photo = tk.PhotoImage(data=self.canvas_model.ppm(self.flip_x.get()), format='PPM')
        if self.scale > 1:
            photo = photo.zoom(self.scale, self.scale)
        self.photo = photo
        self.screen.configure(image=photo)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', type=Path, default=None, help='PDL path (default: search sky-pandora-sources)')
    parser.add_argument('--profile', choices=sorted(PROFILES), default='full-boot')
    parser.add_argument('--instructions', type=int, default=None, help='Override the profile instruction budget')
    parser.add_argument('--every', type=int, default=500_000, help='Window update period in guest instructions')
    parser.add_argument('--nv-dump', type=Path, default=None,
                        help='Experimental: answer NV reads from a phone dump (tools/nv_dump.py)')
    parser.add_argument('--scale', type=int, choices=(1, 2, 3), default=2)
    parser.add_argument('--out', type=Path, default=Path('analysis/viewer-last.json'),
                        help='Report written at the end; the screen goes to <out>.screen.png')
    args = parser.parse_args()
    if args.firmware is None:
        args.firmware = next(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
    root = tk.Tk()
    Viewer(root, args)
    root.mainloop()


if __name__ == '__main__':
    main()
