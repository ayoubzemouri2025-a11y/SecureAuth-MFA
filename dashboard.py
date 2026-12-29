"""Authenticated desktop session and local security event viewer."""
import logging
import math
import time
from collections import deque

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator
import security

SESSION_TIMEOUT = 300
CARD = "#151F32"
COLORS = ["#34D399", "#F87171", "#FBBF24", "#C084FC", "#60A5FA"]


def analyse_logs():
    events = deque(maxlen=50)
    counts = [0] * 4
    markers = ["Authentication successful", "Failed attempt",
               "Account temporarily locked", "Previously accepted TOTP rejected"]
    with (security.BASE / "security.log").open(encoding="utf-8", errors="replace") as log:
        for line in log:
            events.appendleft(line)
            for i, marker in enumerate(markers):
                if marker in line:
                    counts[i] += 1
                    break
    return counts, list(events)


def open_dashboard(parent, on_logout):
    win = ctk.CTkToplevel(parent)
    win.title("SecureAuth | Security Operations Dashboard")
    win.geometry("1050x720")
    win.minsize(800, 550)
    win.configure(fg_color="#0B1120")
    win.columnconfigure(0, weight=1)
    win.rowconfigure(2, weight=3)
    win.rowconfigure(4, weight=2)
    deadline = time.monotonic() + SESSION_TIMEOUT
    closed = False
    jobs = {}

    def logout(expired=False):
        nonlocal closed
        if closed:
            return
        closed = True
        for job in jobs.values():
            win.after_cancel(job)
        if expired:
            logging.warning("Session expired due to inactivity")
        else:
            logging.info("User logged out")
        win.destroy()
        parent.deiconify()
        on_logout()

    def activity(event):
        nonlocal deadline
        now = time.monotonic()
        if now >= deadline:
            logout(True)
        else:
            deadline = now + SESSION_TIMEOUT

    def tick():
        seconds = math.ceil(deadline - time.monotonic())
        if seconds <= 0:
            logout(True)
            return
        timer.configure(text=f"Session: {seconds // 60:02}:{seconds % 60:02}",
                        text_color=COLORS[int(seconds <= 10)])
        jobs["timer"] = win.after(500, tick)

    def row(index):
        frame = ctk.CTkFrame(win, fg_color="transparent")
        frame.grid(row=index, column=0, sticky="ew", padx=24, pady=8)
        return frame

    header = row(0)
    ctk.CTkLabel(header, text="SecureAuth", font=("Segoe UI", 28, "bold"),
                 text_color=COLORS[4]).pack(side="left")
    ctk.CTkButton(header, text="Logout", command=logout, width=100,
                  fg_color="#B91C1C").pack(side="right")
    timer = ctk.CTkLabel(header, text="", font=("Consolas", 16))
    timer.pack(side="right", padx=24)
    stats = row(1)
    cards = []
    for i, name in enumerate(["Successful Logins", "Failed Logins", "Account Lockouts",
                              "TOTP Replays", "Success Rate"]):
        stats.columnconfigure(i, weight=1, uniform="stats")
        frame = ctk.CTkFrame(stats, fg_color=CARD)
        frame.grid(row=0, column=i, sticky="ew", padx=4)
        ctk.CTkLabel(frame, text=name).pack(pady=(8, 0))
        value = ctk.CTkLabel(frame, text="0", font=("Segoe UI", 26, "bold"),
                             text_color=COLORS[i])
        value.pack(pady=(0, 8))
        cards.append(value)

    fig = Figure(figsize=(6, 2), facecolor=CARD, layout="constrained")
    ax = fig.add_subplot()
    canvas = FigureCanvasTkAgg(fig, master=win)
    canvas.get_tk_widget().grid(row=2, column=0, sticky="nsew", padx=26)
    controls = row(3)
    label = ctk.CTkLabel(controls, text="Recent Security Events")
    label.pack(side="left")
    box = ctk.CTkTextbox(win, height=100, fg_color=CARD, font=("Consolas", 12))
    box.grid(row=4, column=0, sticky="nsew", padx=26, pady=(0, 20))
    for tag, color in zip(["success", "error", "warning", "replay"], COLORS):
        box.tag_config(tag, foreground=color)
    previous = None

    def refresh():
        nonlocal previous
        try:
            counts, events = analyse_logs()
        except OSError:
            label.configure(text="Security log unavailable")
            return
        label.configure(text="Recent Security Events   •   Auto-refresh every 5s")
        if previous == (counts, events):
            return
        previous = counts, events
        rate = 100 * counts[0] / max(1, sum(counts[:2]))
        for card, value in zip(cards, counts + [f"{rate:.1f}%"]):
            card.configure(text=str(value))
        ax.clear()
        ax.set_facecolor(CARD)
        bars = ax.bar(["Successful", "Failed", "Lockouts", "Replays"],
                      counts, color=COLORS[:4], width=.45)
        ax.bar_label(bars, color="white", padding=3)
        ax.set_ylim(0, max(1, *counts) * 1.4)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_title("Authentication Activity", color="white")
        ax.tick_params(colors="white")
        ax.spines[:].set_visible(False)
        ax.grid(axis="y", alpha=.15)
        canvas.draw_idle()
        box.configure(state="normal")
        box.delete("1.0", "end")
        for line in events:
            tag = ("replay" if "Previously accepted" in line else
                   "success" if "Authentication successful" in line else
                   "error" if "temporarily locked" in line else
                   "warning" if "WARNING" in line else "info")
            box.insert("end", line, tag)
        box.configure(state="disabled")
        box.yview_moveto(0)

    def periodic():
        refresh()
        jobs["refresh"] = win.after(5000, periodic)

    ctk.CTkButton(controls, text="Refresh", command=refresh).pack(side="right")
    win.protocol("WM_DELETE_WINDOW", logout)
    for event in ("<Motion>", "<KeyPress>", "<ButtonPress>", "<MouseWheel>"):
        win.bind(event, activity, add="+")
    logging.info("Dashboard session started")
    tick()
    periodic()
    parent.withdraw()
    if win.tk.call("tk", "windowingsystem") == "win32":
        jobs["maximize"] = win.after(200, lambda: win.state("zoomed"))
