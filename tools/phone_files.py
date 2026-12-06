"""File browser for the Pantech IM-U590S internal memory, over USB (DIAG 0x59).

Browse folders, preview pictures, download single files or whole folders.
Read-only: nothing on the phone is changed. Uses the same USB interface as
remote_touch.py, so only one of the two windows can be connected at a time.

Setup: pip install pyusb libusb-package pillow; WinUSB on MI_03 (research doc, 2.2).
"""
import io
import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from pantech_diag import Diag
from pantech_fs import ROOTS, FsError, PhoneFs, local_path

try:
    from PIL import Image, ImageTk
except ImportError:  # preview is optional
    Image = None

PREVIEW_EXT = {".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tmn"}
AUTO_PREVIEW_MAX = 600 * 1024  # bytes; larger pictures need a click on "Показать"
DOWNLOADS = os.path.join(os.path.expanduser("~"), "Downloads")


def human(n):
    for unit in ("Б", "КБ", "МБ"):
        if n < 1024 or unit == "МБ":
            return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024


class Worker(threading.Thread):
    """Runs phone jobs one at a time; results come back through the Tk event loop."""

    def __init__(self, root):
        super().__init__(daemon=True)
        self.root, self.jobs, self.results = root, queue.Queue(), queue.Queue()
        self.fs = None

    def submit(self, fn, done=None, fail=None):
        self.jobs.put((fn, done, fail))

    def run(self):
        while True:
            fn, done, fail = self.jobs.get()
            try:
                if self.fs is None:
                    self.fs = PhoneFs(Diag())
                result = fn(self.fs)
            except Exception as e:  # report; reconnect next time unless the phone just said no
                if self.fs is not None and not isinstance(e, FsError):
                    try:
                        self.fs.d.close()
                    except Exception:
                        pass
                    self.fs = None
                self.results.put((fail, e))
            else:
                self.results.put((done, result))


class App:
    def __init__(self, root):
        self.root = root
        root.title("IM-U590S — файлы телефона")
        root.geometry("1000x620")
        self.cache = {}           # phone path -> bytes
        self.selected = None      # (path, size) of the selected file
        self.preview_image = None
        self.busy = 0

        top = ttk.Frame(root, padding=(6, 6, 6, 0))
        top.pack(fill="x")
        self.path_var = tk.StringVar(value="")
        ttk.Label(top, textvariable=self.path_var, font=("Segoe UI", 10, "bold")).pack(side="left")
        ttk.Button(top, text="Скачать папку…", command=self.download_folder).pack(side="right")
        self.btn_download = ttk.Button(top, text="Скачать файл…", command=self.download_file,
                                       state="disabled")
        self.btn_download.pack(side="right", padx=4)
        self.btn_show = ttk.Button(top, text="Показать", command=self.show_preview, state="disabled")
        self.btn_show.pack(side="right")

        panes = ttk.PanedWindow(root, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=6, pady=6)

        self.tree = ttk.Treeview(panes, show="tree", selectmode="browse")
        panes.add(self.tree, weight=1)
        self.tree.bind("<<TreeviewOpen>>", self.on_open)
        self.tree.bind("<<TreeviewSelect>>", self.on_folder)

        mid = ttk.Frame(panes)
        panes.add(mid, weight=2)
        self.files = ttk.Treeview(mid, columns=("size",), selectmode="browse")
        self.files.heading("#0", text="Файл")
        self.files.heading("size", text="Размер")
        self.files.column("size", width=90, anchor="e", stretch=False)
        self.files.pack(fill="both", expand=True)
        self.files.bind("<<TreeviewSelect>>", self.on_file)
        self.files.bind("<Double-1>", lambda e: self.download_file())

        right = ttk.Frame(panes, width=280)
        panes.add(right, weight=1)
        self.preview = ttk.Label(right, anchor="center", text="Предпросмотр", justify="center")
        self.preview.pack(fill="both", expand=True)

        self.status = tk.StringVar(value="Подключение к телефону…")
        ttk.Label(root, textvariable=self.status, anchor="w", padding=(6, 0, 6, 4)).pack(fill="x")

        for r in ROOTS:
            node = self.tree.insert("", "end", iid=r, text=r, open=False)
            self.tree.insert(node, "end", iid=r + "\0dummy")
        self.listing = {}  # folder -> ([dirs], [(file, size)])

        self.worker = Worker(root)
        self.worker.start()
        self.poll()
        self.run(lambda fs: fs.free_space(),
                 lambda free: self.status.set(f"Подключено. Свободно на телефоне: {human(free)}"))

    # --- plumbing -------------------------------------------------------------
    def run(self, fn, done=None, what=None):
        self.busy += 1
        if what:
            self.status.set(what)
        self.root.config(cursor="watch")
        self.worker.submit(fn, done, self.on_error)

    def poll(self):
        try:
            while True:
                cb, value = self.worker.results.get_nowait()
                self.busy -= 1
                if not self.busy:
                    self.root.config(cursor="")
                if cb:
                    cb(value)
        except queue.Empty:
            pass
        self.root.after(40, self.poll)

    def on_error(self, e):
        text = str(e)
        if "not found" in text or "Access denied" in text or "Resource busy" in text or "Entity" in text:
            text = ("Телефон не доступен по USB. Проверь кабель; если открыто окно управления "
                    f"тачем (remote_touch) — закрой его: USB-интерфейс один на двоих.\n\n{e}")
        self.status.set(f"Ошибка: {e}")
        messagebox.showerror("Ошибка", text)

    # --- folders --------------------------------------------------------------
    def load(self, folder, then):
        if folder in self.listing:
            then(self.listing[folder])
            return

        def store(result):
            self.listing[folder] = result
            then(result)
        self.run(lambda fs: fs.entries(folder), store, f"Читаю {folder}…")

    def on_open(self, _event):
        node = self.tree.focus()
        dummy = node + "\0dummy"
        if not self.tree.exists(dummy):
            return

        def fill(result):
            dirs, _files = result
            if self.tree.exists(dummy):
                self.tree.delete(dummy)
            for d in dirs:
                if not self.tree.exists(d):
                    self.tree.insert(node, "end", iid=d, text=d.rsplit("/", 1)[-1])
                    self.tree.insert(d, "end", iid=d + "\0dummy")
        self.load(node, fill)

    def on_folder(self, _event):
        node = self.tree.focus()
        if not node:
            return
        self.path_var.set(node + "/")

        def show(result):
            if self.tree.focus() != node:
                return
            _dirs, files = result
            self.files.delete(*self.files.get_children())
            for f, size in sorted(files, key=lambda x: x[0].lower()):
                self.files.insert("", "end", iid=f, text=f.rsplit("/", 1)[-1], values=(human(size),))
            self.status.set(f"{node}/ — файлов: {len(files)}, папок: {len(_dirs)}")
            self.set_selected(None)
        self.load(node, show)

    # --- files ----------------------------------------------------------------
    def set_selected(self, item):
        self.selected = item
        self.btn_download.config(state="normal" if item else "disabled")
        can_show = bool(item and Image and os.path.splitext(item[0])[1].lower() in PREVIEW_EXT)
        self.btn_show.config(state="normal" if can_show else "disabled")
        if not item:
            self.preview.config(image="", text="Предпросмотр")
            self.preview_image = None

    def on_file(self, _event):
        sel = self.files.selection()
        if not sel:
            return
        folder = self.tree.focus()
        size = dict(self.listing.get(folder, ([], []))[1]).get(sel[0], 0)
        self.set_selected((sel[0], size))
        ext = os.path.splitext(sel[0])[1].lower()
        if ext in PREVIEW_EXT and Image and (size <= AUTO_PREVIEW_MAX or sel[0] in self.cache):
            self.show_preview()
        else:
            self.preview.config(image="", text=f"{sel[0].rsplit('/', 1)[-1]}\n{human(size)}")
            self.preview_image = None

    def fetch(self, path, then):
        if path in self.cache:
            then(self.cache[path])
            return

        def store(data):
            self.cache[path] = data
            then(data)
        self.run(lambda fs: fs.read(path), store, f"Читаю {path}…")

    def show_preview(self):
        if not self.selected:
            return
        path = self.selected[0]

        def show(data):
            if not self.selected or self.selected[0] != path:
                return
            try:
                img = Image.open(io.BytesIO(data))
                img.thumbnail((max(self.preview.winfo_width(), 200), max(self.preview.winfo_height(), 200)))
                self.preview_image = ImageTk.PhotoImage(img)
                self.preview.config(image=self.preview_image, text="")
                self.status.set(f"{path} — {img.width}×{img.height} (уменьшено), {human(len(data))}")
            except Exception as e:
                self.preview.config(image="", text=f"Не картинка или формат не поддерживается\n{e}")
        self.fetch(path, show)

    def download_file(self):
        if not self.selected:
            return
        path = self.selected[0]
        name = path.rsplit("/", 1)[-1]
        out = filedialog.asksaveasfilename(initialdir=DOWNLOADS, initialfile=local_path("", name))
        if not out:
            return

        def save(data):
            with open(out, "wb") as f:
                f.write(data)
            self.status.set(f"Сохранено: {out} ({human(len(data))})")
        self.fetch(path, save)

    def download_folder(self):
        folder = self.tree.focus()
        if not folder:
            messagebox.showinfo("Скачать папку", "Сначала выбери папку слева.")
            return
        out = filedialog.askdirectory(initialdir=DOWNLOADS, title=f"Куда сохранить {folder}/")
        if not out:
            return
        base = folder.rsplit("/", 1)[0] if "/" in folder else ""

        def pull(fs):
            count = total = 0
            for _d, _dirs, files in fs.walk(folder):
                for f in files:
                    data = self.cache.get(f) or fs.read(f)
                    rel = f[len(base) + 1:] if base else f
                    dst = local_path(out, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as fh:
                        fh.write(data)
                    count += 1
                    total += len(data)
            return count, total
        self.run(pull, lambda r: self.status.set(
            f"Папка {folder}/ сохранена в {out}: файлов {r[0]}, {human(r[1])}"), f"Скачиваю {folder}/…")


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
