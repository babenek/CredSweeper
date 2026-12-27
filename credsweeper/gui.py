"""Tk GUI for CredSweeper: runs the scanner as a subprocess and shows its output, colors and progress."""

import codecs
import ctypes
import os
import queue
import re
import shlex
import signal
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont
from typing import IO, Any, cast

from credsweeper import Severity
from credsweeper.logger.logger import Logger

GUI_LOG_CONFIG = Path(__file__).parent / "secret" / "gui.yaml"

# Windows only: do not flash a console window when the subprocess starts
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Any CSI escape sequence except SGR ("...m", colors): cursor movement, line erasing and so on
NON_SGR_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-ln-z]")
# SGR sequence (colors and text attributes); the group holds its parameters
SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")
# Line terminators; a lone "\r" is how tqdm redraws its progress bar
TERM_RE = re.compile(r"\r\n|\r|\n")
# A typical tqdm line: "desc:  45%|████▌     | 45/100 [00:03<00:04, 12.0it/s]"
TQDM_RE = re.compile(r"^\s*(?P<desc>.*?)\s*(?P<pct>\d{1,3})%\|.*\|\s*(?P<n>\d+)/(?P<total>\d+)(?P<rest>.*)$")

# Dark theme palette
BG = "#1e1e1e"
FG = "#d4d4d4"
FIELD = "#2d2d2d"
BTN = "#3a3a3a"
BTN_ACTIVE = "#4a4a4a"
BORDER = "#555555"
DISABLED = "#7a7a7a"
ACCENT = "#0e639c"
SELECT = "#264f78"
TEXT_BG = "#141414"

# ANSI palette tuned for the dark background. The keys are foreground codes; background codes (40-47, 100-107) are
# mapped onto the same colors.
ANSI_COLORS = {
    30: "#6e7681",
    31: "#f85149",
    32: "#3fb950",
    33: "#d29922",
    34: "#58a6ff",
    35: "#bc8cff",
    36: "#39c5cf",
    37: "#d4d4d4",
    90: "#8b949e",
    91: "#ff7b72",
    92: "#56d364",
    93: "#e3b341",
    94: "#79c0ff",
    95: "#d2a8ff",
    96: "#56d4dd",
    97: "#ffffff",
}


def apply_dark_theme(root: tk.Tk) -> None:
    """Apply the dark palette to the root window and to all ttk widget classes."""
    root.configure(bg=BG)
    style = ttk.Style(root)
    style.theme_use("clam")  # looks the same on Windows, Linux and macOS
    style.configure(".",
                    background=BG,
                    foreground=FG,
                    fieldbackground=FIELD,
                    troughcolor=FIELD,
                    bordercolor=BORDER,
                    lightcolor=BORDER,
                    darkcolor=BORDER,
                    selectbackground=SELECT,
                    selectforeground=FG,
                    insertcolor=FG)
    style.map(".", foreground=[("disabled", DISABLED)])

    style.configure("TLabelframe", bordercolor=BORDER)
    style.configure("TLabelframe.Label", foreground=FG)

    style.configure("TButton", background=BTN, padding=(10, 3))
    style.map("TButton", background=[("pressed", ACCENT), ("active", BTN_ACTIVE), ("disabled", BG)])

    style.configure("TCheckbutton",
                    indicatorbackground=FIELD,
                    indicatorforeground=FG,
                    upperbordercolor=BORDER,
                    lowerbordercolor=BORDER)
    style.map("TCheckbutton",
              background=[("active", BG)],
              indicatorbackground=[("pressed", BTN_ACTIVE), ("disabled", BG)])

    style.configure("TEntry", fieldbackground=FIELD, foreground=FG, insertcolor=FG)
    style.map("TEntry", fieldbackground=[("disabled", BG)])

    for name in ("TCombobox", "TSpinbox"):
        style.configure(name,
                        fieldbackground=FIELD,
                        background=BTN,
                        foreground=FG,
                        arrowcolor=FG,
                        selectbackground=FIELD,
                        selectforeground=FG)
        style.map(name,
                  fieldbackground=[("readonly", FIELD), ("disabled", BG)],
                  selectbackground=[("readonly", FIELD)],
                  foreground=[("readonly", FG), ("disabled", DISABLED)],
                  background=[("active", BTN_ACTIVE)],
                  arrowcolor=[("disabled", DISABLED)])

    style.configure("Horizontal.TProgressbar",
                    troughcolor=FIELD,
                    background=ACCENT,
                    lightcolor=ACCENT,
                    darkcolor=ACCENT,
                    bordercolor=BORDER)
    style.configure("TScrollbar",
                    background=BTN,
                    troughcolor=BG,
                    arrowcolor=FG,
                    bordercolor=BG,
                    lightcolor=BTN,
                    darkcolor=BTN)
    style.map("TScrollbar", background=[("active", BTN_ACTIVE)])

    # The Combobox drop-down is a plain tk.Listbox, so it is styled through the option database
    root.option_add("*TCombobox*Listbox.background", FIELD)
    root.option_add("*TCombobox*Listbox.foreground", FG)
    root.option_add("*TCombobox*Listbox.selectBackground", SELECT)
    root.option_add("*TCombobox*Listbox.selectForeground", FG)


def dark_titlebar(root: tk.Tk) -> None:
    """Switch the window title bar to dark mode on Windows 10/11 (best effort; a no-op on other platforms)."""
    if sys.platform != "win32":
        return
    try:
        root.update()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        value = ctypes.c_int(1)
        # 20 is DWMWA_USE_IMMERSIVE_DARK_MODE on new builds, 19 on older ones
        for attr in (20, 19):
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)) == 0:
                break
    except (AttributeError, OSError):
        pass


def short_path(path: str, limit: int = 70) -> str:
    """Shorten a long path by cutting its beginning, so it fits into a checkbox label."""
    return path if len(path) <= limit else "…" + path[-(limit - 1):]


def export_label(name: str, path: str) -> str:
    """Build the text of an export checkbox: the plain title, or the title followed by the chosen path."""
    return f"Export to {name}: {short_path(path)}" if path else f"Export to {name}"


def ask_export_path(name: str, ext: str, filetypes: list[tuple[str, str]]) -> str:
    """Show the "save as" dialog for a report; return the chosen path, or an empty string if it was cancelled."""
    path = filedialog.asksaveasfilename(title=f"Export to {name}",
                                        defaultextension=ext,
                                        filetypes=filetypes,
                                        initialfile=f"output{ext}")
    return path if isinstance(path, str) else ""  # some Tk versions return an empty tuple on cancel


class GUI(ttk.Frame):
    """Main window: source selection, scan options, export targets, progress bar and a colored log."""

    def __init__(self, master: tk.Tk) -> None:
        """Create the widgets and start polling the queue that the worker thread fills."""
        super().__init__(master, padding=10)
        self.pack(fill="both", expand=True)
        self.q: queue.Queue[tuple[Any, ...] | None] = queue.Queue()
        self.proc: subprocess.Popen[bytes] | None = None
        self.stopped = False
        self.tmpdir: str | None = None
        # current ANSI state: foreground and background codes and the bold flag
        self.fg: int | None = None
        self.bg: int | None = None
        self.bold = False

        self.src = tk.StringVar()
        self.jobs = tk.IntVar(value=1)
        self.pedantic = tk.BooleanVar()
        self.color = tk.BooleanVar()
        self.depth = tk.IntVar(value=0)
        self.severity = tk.StringVar(value="info")
        self.log_level = tk.StringVar(value="INFO")
        self.json_on = tk.BooleanVar()
        self.json_text = tk.StringVar(value=export_label("JSON", ""))
        self.json_path = ""
        self.xlsx_on = tk.BooleanVar()
        self.xlsx_text = tk.StringVar(value=export_label("XLSX", ""))
        self.xlsx_path = ""

        self._build_source()
        self._build_options()
        self._build_export()
        self._build_controls()
        self._build_log()
        self.after(100, self.poll)

    def _build_source(self) -> None:
        """Create the source row: a path entry and the buttons to pick files or a directory."""
        top = ttk.LabelFrame(self, text="Source (files or directory)", padding=6)
        top.pack(fill="x")
        ttk.Button(top, text="Directory…", command=self.pick_dir).pack(side="right", padx=(6, 0))
        ttk.Button(top, text="Files…", command=self.pick_files).pack(side="right", padx=(6, 0))
        ttk.Entry(top, textvariable=self.src).pack(side="left", fill="x", expand=True)

    def _build_options(self) -> None:
        """Create the row with the scan options: Jobs, Pedantic, Depth and Severity."""
        opt = ttk.LabelFrame(self, text="Options", padding=6)
        opt.pack(fill="x", pady=6)
        ttk.Label(opt, text="Jobs:").pack(side="left")
        jobs_box = ttk.Spinbox(opt, from_=1, to=99, width=3, textvariable=self.jobs, state="readonly")
        jobs_box.pack(side="left", padx=(4, 0))
        ttk.Checkbutton(opt, text="Pedantic", variable=self.pedantic).pack(side="left", padx=(16, 0))
        ttk.Label(opt, text="Depth:").pack(side="left", padx=(16, 4))
        depth_box = ttk.Spinbox(opt, from_=0, to=9, width=3, textvariable=self.depth, state="readonly")
        depth_box.pack(side="left")
        ttk.Label(opt, text="Severity:").pack(side="left", padx=(16, 4))
        severity_box = ttk.Combobox(opt,
                                    values=[x.value for x in Severity],
                                    textvariable=self.severity,
                                    width=10,
                                    state="readonly")
        severity_box.pack(side="left")

    def _build_export(self) -> None:
        """Create the Export frame: the colored log report and the JSON and XLSX report checkboxes."""
        exp = ttk.LabelFrame(self, text="Export", padding=6)
        exp.pack(fill="x")
        ttk.Checkbutton(exp, text="Export to log [colored report]", variable=self.color).pack(anchor="w")
        json_check = ttk.Checkbutton(exp, textvariable=self.json_text, variable=self.json_on, command=self.toggle_json)
        json_check.pack(anchor="w")
        xlsx_check = ttk.Checkbutton(exp, textvariable=self.xlsx_text, variable=self.xlsx_on, command=self.toggle_xlsx)
        xlsx_check.pack(anchor="w")

    def _build_controls(self) -> None:
        """Create the row with Run, Stop, Log level and Clear, and the progress bar under it."""
        buttons = ttk.Frame(self)
        buttons.pack(fill="x", pady=(8, 2))
        self.run_btn = ttk.Button(buttons, text="Run", command=self.run)
        self.run_btn.pack(side="left")
        self.stop_btn = ttk.Button(buttons, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=(6, 0))
        ttk.Label(buttons, text="Log level:").pack(side="left", padx=(16, 4))
        level_box = ttk.Combobox(buttons,
                                 values=[name for name, _ in sorted(Logger.LEVELS.items(), key=lambda x: x[1])],
                                 textvariable=self.log_level,
                                 width=10,
                                 state="readonly")
        level_box.pack(side="left")
        ttk.Button(buttons, text="Clear", command=self.clear_log).pack(side="right")

        prog = ttk.Frame(self)
        prog.pack(fill="x", pady=(0, 4))
        self.pbar = ttk.Progressbar(prog, maximum=100)
        self.pbar.pack(side="left", fill="x", expand=True)
        self.plabel = ttk.Label(prog, text="", width=34, anchor="e")
        self.plabel.pack(side="left", padx=(8, 0))

    def _build_log(self) -> None:
        """Create the read-only log text with both scrollbars and the tags for ANSI colors and bold."""
        box = ttk.Frame(self)
        box.pack(fill="both", expand=True)
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        self.text = tk.Text(box,
                            height=18,
                            wrap="none",
                            state="disabled",
                            font="TkFixedFont",
                            bg=TEXT_BG,
                            fg=FG,
                            insertbackground=FG,
                            selectbackground=SELECT,
                            selectforeground=FG,
                            relief="flat",
                            borderwidth=0,
                            highlightthickness=1,
                            highlightbackground=BORDER,
                            highlightcolor=BORDER)
        vsb = ttk.Scrollbar(box, orient="vertical", command=self.text.yview)
        hsb = ttk.Scrollbar(box, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        self.bold_font = tkfont.nametofont("TkFixedFont").copy()
        self.bold_font.configure(weight="bold")
        self.text.tag_configure("bold", font=self.bold_font)
        for code, color in ANSI_COLORS.items():
            self.text.tag_configure(f"fg{code}", foreground=color)
            self.text.tag_configure(f"bg{code}", background=color)
        self.text.tag_raise("sel")

    def pick_files(self) -> None:
        """Let the user choose one or several files to scan."""
        paths = filedialog.askopenfilenames(title="Select file(s)")
        if paths:
            self.src.set(os.pathsep.join(paths))

    def pick_dir(self) -> None:
        """Let the user choose a directory to scan."""
        path = filedialog.askdirectory(title="Select directory", mustexist=True)
        if path:
            self.src.set(path)

    def toggle_json(self) -> None:
        """Ask for the JSON report path when the checkbox is set; forget the path when it is cleared."""
        self.json_path = ask_export_path("JSON", ".json", [("JSON", "*.json")]) if self.json_on.get() else ""
        self.json_on.set(bool(self.json_path))  # an empty path means the dialog was cancelled: uncheck the box
        self.json_text.set(export_label("JSON", self.json_path))

    def toggle_xlsx(self) -> None:
        """Ask for the XLSX report path when the checkbox is set; forget the path when it is cleared."""
        self.xlsx_path = ask_export_path("XLSX", ".xlsx", [("Excel", "*.xlsx")]) if self.xlsx_on.get() else ""
        self.xlsx_on.set(bool(self.xlsx_path))  # an empty path means the dialog was cancelled: uncheck the box
        self.xlsx_text.set(export_label("XLSX", self.xlsx_path))

    def _put(self, chunk: str) -> None:
        """Insert a text chunk into the log, tagged with the current ANSI color state."""
        if chunk:
            tags: list[str] = []
            if self.fg:
                tags.append(f"fg{self.fg}")
            if self.bg:
                tags.append(f"bg{self.bg}")
            if self.bold:
                tags.append("bold")
            self.text.insert("end", chunk, tuple(tags))

    def _sgr(self, params: str) -> None:
        """Apply SGR parameters (for example "1;31") to the current ANSI state; 256-color and RGB codes are skipped."""
        codes = [int(x or 0) for x in params.split(";")]
        i = 0
        while i < len(codes):
            code = codes[i]
            if code in (38, 48):  # extended colors are not supported: skip their parameters
                i += 3 if i + 1 < len(codes) and codes[i + 1] == 5 else 5
                continue
            if code == 0:
                self._reset_ansi()
            elif code == 1:
                self.bold = True
            elif code == 22:
                self.bold = False
            elif code == 39:
                self.fg = None
            elif code == 49:
                self.bg = None
            elif code in ANSI_COLORS:
                self.fg = code
            elif 40 <= code <= 47 or 100 <= code <= 107:
                self.bg = code - 10
            i += 1

    def _reset_ansi(self) -> None:
        """Reset the current ANSI state: default colors and no bold."""
        self.fg = self.bg = None
        self.bold = False

    def log(self, text: str) -> None:
        """Append text to the log, turning ANSI color sequences into text tags, and scroll to the end."""
        self.text.configure(state="normal")
        pos = 0
        for m in SGR_RE.finditer(text):
            self._put(text[pos:m.start()])
            pos = m.end()
            self._sgr(m.group(1))
        self._put(text[pos:])
        self.text.see("end")
        self.text.configure(state="disabled")

    def clear_log(self) -> None:
        """Erase the log and reset the ANSI state."""
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")
        self._reset_ansi()

    def set_progress(self, pct: int, label: str) -> None:
        """Show the progress bar value (0-100) and the caption next to it."""
        self.pbar["value"] = pct
        self.plabel.configure(text=label)

    def run(self) -> None:
        """Validate the input, build the command line and start the scan in a background thread."""
        paths = [s.strip() for s in self.src.get().split(os.pathsep) if s.strip()]
        if not paths:
            messagebox.showwarning("CredSweeper", "Select a source first")
            return
        bad = [s for s in paths if not os.path.exists(s)]
        if bad:
            messagebox.showerror("CredSweeper", "Path not found:\n" + "\n".join(bad))
            return

        cmd = [
            sys.executable, "-m", "credsweeper", "--banner", "--sort", "--path", *paths, "--jobs",
            str(self.jobs.get()), "--severity",
            self.severity.get(), "--log",
            self.log_level.get(), "--log_config",
            str(GUI_LOG_CONFIG.absolute()), "--progress"
        ]
        if self.depth.get() > 0:  # --depth accepts positive numbers only
            cmd += ["--depth", str(self.depth.get())]
        if self.pedantic.get():
            cmd.append("--pedantic")
        if self.color.get():
            cmd.append("--color")
        if self.json_path:
            cmd += ["--save-json", self.json_path]
        if self.xlsx_path:
            cmd += ["--save-xlsx", self.xlsx_path]
        if self.color.get() or self.json_path or self.xlsx_path:
            cmd.append("--no-stdout")

        self.stopped = False
        self._reset_ansi()
        self.set_progress(0, "")
        self.log("$ " + shlex.join(cmd) + "\n")
        self.run_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        threading.Thread(target=self.worker, args=(cmd, ), daemon=True).start()

    def kill_tree(self) -> None:
        """Kill the scanner subprocess together with its children (the process pool when Jobs > 1)."""
        proc = self.proc
        if not proc or proc.poll() is not None:
            return
        try:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                               capture_output=True,
                               check=False,
                               creationflags=CREATE_NO_WINDOW)
            else:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            proc.terminate()

    def stop(self) -> None:
        """Stop the running scan."""
        proc = self.proc
        if proc and proc.poll() is None:
            self.stopped = True
            self.stop_btn.configure(state="disabled")
            self.kill_tree()

    def emit(self, text: str, term: str | None) -> None:
        r"""Classify one piece of subprocess output and queue it as a progress update or as a log line.

        ``term`` is the terminator that ended the text ("\n", "\r\n" or "\r"), or None for a line that is not finished
        yet: such a line may only update the progress bar.
        """
        text = NON_SGR_RE.sub("", text).rstrip()  # only color sequences are kept for the log
        plain = SGR_RE.sub("", text)
        m = TQDM_RE.match(plain)
        if m:
            desc = m["desc"].strip(" :")
            label = f"{desc} {m['n']}/{m['total']}{m['rest']}".strip()
            self.q.put(("progress", min(int(m["pct"]), 100), label))
        elif term is not None and (plain or term != "\r"):
            self.q.put(("log", text + "\n"))

    def feed(self, buf: str, final: bool = False) -> str:
        """Split the accumulated output into lines and emit them; return the unfinished tail to keep in the buffer.

        With ``final`` set the tail is emitted too, because no more data is coming.
        """
        pos = 0
        while True:
            m = TERM_RE.search(buf, pos)
            # a lone "\r" at the end of the buffer may be the first half of "\r\n": wait for more data
            if not m or (not final and m.group() == "\r" and m.end() == len(buf)):
                break
            self.emit(buf[pos:m.start()], m.group())
            pos = m.end()
        rest = buf[pos:]
        if final:
            if rest.strip():
                self.emit(rest, "\n")
            return ""
        self.emit(rest, None)  # live progress update before the "\r" or "\n" arrives
        return rest

    def worker(self, cmd: list[str]) -> None:
        """Run the scanner subprocess in a background thread and forward its output to the queue."""
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        buf = ""
        try:
            with subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,  # stdout and stderr in one stream
                    bufsize=0,
                    env=env,
                    creationflags=CREATE_NO_WINDOW,
                    start_new_session=sys.platform != "win32") as proc:
                self.proc = proc
                stream = cast(IO[bytes], proc.stdout)  # always set: stdout is a PIPE
                while chunk := stream.read(4096):
                    buf = self.feed(buf + decoder.decode(chunk))
                self.feed(buf + decoder.decode(b"", final=True), final=True)
                proc.wait()
            tail = "[stopped]" if self.stopped else f"[exit code {proc.returncode}]"
            self.q.put(("log", f"\x1b[0m\n{tail}\n"))
        except (OSError, ValueError) as exc:
            self.q.put(("log", f"\x1b[0m\n[error] {exc!r}\n"))
        finally:
            self.proc = None
            self.q.put(None)

    def poll(self) -> None:
        """Move queued messages from the worker thread into the widgets; reschedules itself every 100 ms."""
        try:
            while True:
                item = self.q.get_nowait()
                if item is None:  # the worker has finished
                    self.run_btn.configure(state="normal")
                    self.stop_btn.configure(state="disabled")
                    if self.stopped:
                        self.set_progress(0, "")
                elif item[0] == "log":
                    self.log(item[1])
                else:
                    self.set_progress(item[1], item[2])
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def on_close(self) -> None:
        """Stop the scan, remove the temporary files and close the window."""
        self.kill_tree()
        self.master.destroy()


def main() -> None:
    """Create the main window and run the Tk event loop."""
    root = tk.Tk()
    root.title("CredSweeper GUI")
    root.geometry("640x480")
    root.minsize(640, 480)
    apply_dark_theme(root)
    gui = GUI(root)
    root.protocol("WM_DELETE_WINDOW", gui.on_close)
    dark_titlebar(root)
    root.mainloop()


if __name__ == "__main__":
    main()
