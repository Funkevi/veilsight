"""veilsight desktop app: run the real-data demo, train on your own Zeek logs, analyse them, open the report."""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
import traceback
import warnings
import webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from .resources import ALLOWLIST, base, output_dir

APP = "veilsight"
BLUE, INK, INK2, BG, CARD, LINE = "#257de0", "#191919", "#5f5f5f", "#f6f7f9", "#ffffff", "#e3e5e8"
LOG_NAMES = ("conn.log", "conn.log.gz", "conn.json", "conn.json.gz")


def log_dirs(folder: Path) -> list[Path]:
    """A Zeek log folder, or a folder of them (one per capture / day)."""
    has = lambda d: any((d / n).exists() for n in LOG_NAMES)  # noqa: E731
    if has(folder):
        return [folder]
    subs = sorted(d for d in folder.iterdir() if d.is_dir() and has(d))
    if not subs:
        raise ValueError(f"No Zeek conn.log found in {folder} or its sub-folders.")
    return subs


class _Pipe:
    """File-like object that forwards text to the UI queue."""

    def __init__(self, q: queue.Queue):
        self.q = q

    def write(self, s: str) -> int:
        if s:
            self.q.put(("log", s))
        return len(s)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("veilsight - encrypted traffic threat detection")
        self.geometry("1120x720")
        self.minsize(940, 600)
        self.configure(bg=BG)
        icon = base() / "packaging" / "veilsight.png"
        if icon.exists():
            self._icon = tk.PhotoImage(file=str(icon))
            self.iconphoto(True, self._icon)
        self.q: queue.Queue = queue.Queue()
        self.busy = False
        self.out = output_dir()
        self.models: Path | None = None
        self.last_report: Path | None = None
        for cand in (self.out / "my-models", self.out / "demo" / "models"):
            if (cand / "channel.pkl").exists():
                self.models = cand
                break
        self._style()
        self._build()
        self.after(100, self._drain)
        self._log("Welcome. veilsight finds malware command-and-control in encrypted traffic from Zeek logs,\n"
                  "without decrypting anything. Start with 'Run demo': it uses real captures of TrickBot,\n"
                  "Emotet and Dridex infections and normal browsing (Stratosphere Lab, CTU Prague).\n\n"
                  f"Results are written to: {self.out}\n")

    # ---------- layout ----------
    def _style(self) -> None:
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("TFrame", background=BG)
        st.configure("Card.TFrame", background=CARD, relief="solid", borderwidth=1)
        st.configure("H1.TLabel", background=BG, foreground=INK, font=("Segoe UI Semibold", 20))
        st.configure("Sub.TLabel", background=BG, foreground=INK2, font=("Segoe UI", 10))
        st.configure("CardT.TLabel", background=CARD, foreground=INK, font=("Segoe UI Semibold", 11))
        st.configure("CardB.TLabel", background=CARD, foreground=INK2, font=("Segoe UI", 9), wraplength=300)
        st.configure("Status.TLabel", background=BG, foreground=INK2, font=("Segoe UI", 9))
        st.configure("Accent.TButton", font=("Segoe UI Semibold", 10), foreground="white", background=BLUE,
                     borderwidth=0, padding=(12, 6))
        st.map("Accent.TButton", background=[("disabled", "#9dbfe9"), ("active", "#1f6cc4")])
        st.configure("TButton", font=("Segoe UI", 10), padding=(10, 5))

    def _card(self, parent, title: str, body: str, buttons: list[tuple[str, callable, bool]]) -> ttk.Frame:
        f = ttk.Frame(parent, style="Card.TFrame", padding=12)
        f.pack(fill="x", pady=(0, 10))
        ttk.Label(f, text=title, style="CardT.TLabel").pack(anchor="w")
        ttk.Label(f, text=body, style="CardB.TLabel", justify="left").pack(anchor="w", pady=(2, 8))
        row = ttk.Frame(f, style="Card.TFrame")
        row.configure(borderwidth=0)
        row.pack(anchor="w")
        for text, cmd, accent in buttons:
            b = ttk.Button(row, text=text, command=cmd, style="Accent.TButton" if accent else "TButton")
            b.pack(side="left", padx=(0, 8))
            self.buttons.append(b)
        return f

    def _build(self) -> None:
        self.buttons: list[ttk.Button] = []
        head = ttk.Frame(self, padding=(18, 14, 18, 6))
        head.pack(fill="x")
        ttk.Label(head, text="veilsight", style="H1.TLabel").pack(anchor="w")
        ttk.Label(head, text="Finds C2 beaconing in encrypted traffic from Zeek metadata: timing, packet shape, "
                             "JA4 TLS fingerprints and DNS. Explains every alert.", style="Sub.TLabel").pack(anchor="w")

        body = ttk.Frame(self, padding=(18, 6, 18, 6))
        body.pack(fill="both", expand=True)
        left = ttk.Frame(body, width=340)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(14, 0))

        self._card(left, "1  Run the demo",
                   "Trains on 3 normal machines and real TrickBot, Emotet and Dridex infections, then scores "
                   "machines and infections it has never seen. Explains alerts, checks drift, writes a report.",
                   [("Run demo", self.run_demo, True)])
        self._card(left, "2  Train on your network (optional)",
                   "Pick a Zeek log folder from a normal period, or a folder of such folders. A labels.csv "
                   "in a folder adds supervised training; without it only the anomaly model is trained.",
                   [("Train on folder...", self.train_mine, False)])
        self._card(left, "3  Analyse Zeek logs",
                   "Pick a folder with conn.log / ssl.log / dns.log (JSON or TSV, .gz is fine). Scores every "
                   "channel and domain and builds an HTML report with the reasons for each alert.",
                   [("Analyse folder...", self.analyse, True)])
        self._card(left, "Results",
                   "Open the latest report, or the folder with alerts (ECS JSON lines), models and reports.",
                   [("Open report", self.open_report, False), ("Open folder", self.open_folder, False)])

        ttk.Label(right, text="Activity", style="CardT.TLabel", background=BG).pack(anchor="w")
        self.text = ScrolledText(right, font=("Consolas", 9), bg="#0f1115", fg="#d8dde3", insertbackground="white",
                                 relief="flat", padx=10, pady=8, wrap="word")
        self.text.pack(fill="both", expand=True, pady=(4, 0))
        self.text.tag_configure("step", foreground="#7fb6f5", font=("Consolas", 9, "bold"))
        self.text.tag_configure("err", foreground="#ff8a80")
        self.text.configure(state="disabled")

        foot = ttk.Frame(self, padding=(18, 4, 18, 10))
        foot.pack(fill="x")
        self.status = ttk.Label(foot, text="", style="Status.TLabel")
        self.status.pack(side="left")
        self.bar = ttk.Progressbar(foot, mode="indeterminate", length=180)
        self.bar.pack(side="right")
        self._set_status()

    # ---------- plumbing ----------
    def _set_status(self, text: str | None = None) -> None:
        m = f"models: {self.models}" if self.models else "models: none yet (run the demo or train first)"
        self.status.configure(text=text or m)

    def _log(self, s: str, tag: str | None = None) -> None:
        self.text.configure(state="normal")
        for line in s.splitlines(keepends=True):
            t = tag or ("step" if line.lstrip().startswith("[") and "/6]" in line else None)
            self.text.insert("end", line, t)
        self.text.see("end")
        self.text.configure(state="disabled")

    def _drain(self) -> None:
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._log(payload)
                elif kind == "err":
                    self._log(payload, "err")
                elif kind == "done":
                    self._finish(payload)
        except queue.Empty:
            pass
        self.after(100, self._drain)

    def _run(self, label: str, fn) -> None:
        if self.busy:
            return
        self.busy = True
        for b in self.buttons:
            b.state(["disabled"])
        self.bar.start(12)
        self.status.configure(text=f"{label}...")
        self._log(f"\n==== {label} ({time.strftime('%H:%M:%S')}) ====\n", "step")

        def work():
            old = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = _Pipe(self.q)
            result = None
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    result = fn()
            except Exception as e:  # shown in the log, never a crash
                self.q.put(("err", f"\nError: {e}\n{traceback.format_exc(limit=3)}"))
            finally:
                sys.stdout, sys.stderr = old
                self.q.put(("done", result))

        threading.Thread(target=work, daemon=True).start()

    def _finish(self, result) -> None:
        self.busy = False
        for b in self.buttons:
            b.state(["!disabled"])
        self.bar.stop()
        self._set_status()
        if isinstance(result, Path) and result.suffix == ".html":
            self.last_report = result
            self._log(f"\nReport ready: {result}\n", "step")
            webbrowser.open(result.as_uri())

    # ---------- actions ----------
    def run_demo(self) -> None:
        def job():
            from . import demo
            path = demo.run(self.out / "demo")
            if not (self.out / "my-models" / "channel.pkl").exists():
                self.models = self.out / "demo" / "models"
            return path
        self._run("Demo on real captures", job)

    def train_mine(self) -> None:
        folder = filedialog.askdirectory(title="Zeek logs from a normal period (or a folder of them)")
        if not folder:
            return
        try:
            dirs = log_dirs(Path(folder))
        except ValueError as e:
            messagebox.showerror(APP, str(e))
            return

        def job():
            from . import pipeline
            print(f"Reading {len(dirs)} log folder(s): " + ", ".join(d.name for d in dirs))
            tables = pipeline.extract_many(dirs)
            for k, t in tables.items():
                n_bad = int((t["label"] != "benign").sum()) if "label" in t else 0
                print(f"  {k}: {len(t)} rows" + (f", {n_bad} labelled malicious" if n_bad else ""))
            dets = pipeline.train(tables, self.out / "my-models")
            for k, d in dets.items():
                print(f"  {k}: " + ("anomaly + supervised" if d.clf is not None else "anomaly only"))
            self.models = self.out / "my-models"
            print(f"Models saved to {self.models}. 'Analyse folder' now uses them.")
        self._run("Training on your logs", job)

    def analyse(self) -> None:
        if not self.models:
            messagebox.showinfo(APP, "There are no models yet. Run the demo first (it trains models on real "
                                     "captures), or train on your own logs.")
            return
        folder = filedialog.askdirectory(title="Folder with Zeek logs to analyse")
        if not folder:
            return
        try:
            dirs = log_dirs(Path(folder))
        except ValueError as e:
            messagebox.showerror(APP, str(e))
            return
        models = self.models

        def job():
            from . import pipeline, report, zeek
            run = self.out / "analysis" / time.strftime("%Y%m%d-%H%M%S")
            run.mkdir(parents=True, exist_ok=True)
            print(f"Models: {models}\nReading {len(dirs)} log folder(s): " + ", ".join(d.name for d in dirs))
            dets = pipeline.load_models(models)
            tables = pipeline.extract_many(dirs)
            alerts = run / "alerts.jsonl"
            scored = pipeline.detect(tables, dets, alerts, allowlist=pipeline.load_allowlist(ALLOWLIST))
            for k, s in scored.items():
                print(f"  {k}: {int(s['alert'].sum())} alerts on {len(s)} entities")
            labelled = any((s["label"] != "benign").any() for s in scored.values() if "label" in s)
            ev = pipeline.evaluate(scored) if labelled else None
            if ev:
                for k, e in ev.items():
                    print(f"  {k} vs labels.csv: precision {e['precision']:.3f}, recall {e['recall']:.3f}, "
                          f"false-positive rate {e['fp_rate']:.2%}")
            dr = pipeline.drift_reports(tables, dets, scored)
            for k, r in dr.items():
                if r["retrain_recommended"]:
                    print(f"  {k}: this traffic differs a lot from the training baseline; consider training on it")
            out = report.build(scored, alerts, run / "report.html", logs=zeek.load_dir(dirs[0]) if len(dirs) == 1 else None,
                               evaluation=ev, drift=dr, title=f"veilsight: {Path(folder).name}",
                               source=str(folder), threshold=next(iter(dets.values())).threshold)
            print(f"Alerts: {alerts}")
            return out
        self._run(f"Analysing {Path(folder).name}", job)

    def open_report(self) -> None:
        found = sorted(self.out.rglob("report.html"), key=lambda p: p.stat().st_mtime, reverse=True) \
            if self.out.exists() else []
        cands = [c for c in [self.last_report, *found] if c and c.exists()]
        if not cands:
            messagebox.showinfo(APP, "No report yet. Run the demo or analyse a folder first.")
            return
        webbrowser.open(cands[0].as_uri())

    def open_folder(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        os.startfile(self.out)  # noqa: S606 (Windows desktop app)


def main() -> None:
    App().mainloop()


if __name__ == "__main__":
    main()
