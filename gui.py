"""Messaging-style GUI for the Secure Communication Suite.

Run with ``python gui.py`` or ``python main.py gui`` from the project root.
It uses the project's SecureClient / SecureServer / KeyStorage APIs. Its
security check scans raw frames and decoded Base64 fields for plaintext leaks.

Screens
  * Sign in      - split-screen welcome page, auto-connects to the server.
  * Chats        - chat list (unread badges), conversation view, composer.
  * Security     - live checks of the real session: server identity, a network
                   inspector showing what actually crosses the wire, a
                   self-test of the message protections, and the key vault.
"""
from __future__ import annotations

import base64
import datetime
import json
import os
import queue
import tempfile
import threading
import time
import tkinter as tk
import traceback
from dataclasses import dataclass, field
from tkinter import font as tkfont
from tkinter import messagebox, ttk

from config import settings
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication import secure_channel
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer
from src.storage.chat_history import ChatHistory, ChatHistoryError, StoredMessage

APP_NAME = "Secure Communication Suite"
POLL_MS = 1200
_SCALE = 1.0


def _wire_contains_secret(data: bytes, secret: bytes) -> bool:
    """Search raw wire bytes and decoded JSON/Base64 fields for a marker."""
    if not secret:
        return False
    if secret in data:
        return True

    def visit(value):
        if isinstance(value, dict):
            return any(visit(item) for item in value.values())
        if isinstance(value, list):
            return any(visit(item) for item in value)
        if isinstance(value, str):
            if secret in value.encode("utf-8"):
                return True
            try:
                return secret in base64.b64decode(value, validate=True)
            except (ValueError, base64.binascii.Error):
                return False
        return False

    try:
        return visit(json.loads(data))
    except (ValueError, TypeError, UnicodeDecodeError):
        return False


def px(n: float) -> int:
    """Scale a pixel size for high-DPI screens."""
    return int(round(n * _SCALE))


class C:  # colour palette
    bg = "#eef1f6"
    white = "#ffffff"
    ink = "#101828"
    muted = "#667085"
    line = "#e4e7ec"
    field = "#f5f7fa"
    hover = "#f4f6f9"
    accent = "#2f6fed"
    accent_dark = "#2457c5"
    accent_soft = "#e8f0fe"
    chat_bg = "#e9edf3"
    ok, ok_bg = "#12805c", "#e6f6ef"
    bad, bad_bg = "#c93c3c", "#fdecec"
    warn, warn_bg = "#a15c07", "#fff4e0"
    out_meta = "#cfdcff"


AVATAR_COLORS = ["#e5645b", "#e9894a", "#d9a21b", "#43a36f", "#2fa5b5",
                 "#4a82e0", "#7a62d6", "#c25bb5", "#6b7a90"]


def avatar_color(name: str) -> str:
    return AVATAR_COLORS[sum(map(ord, name)) % len(AVATAR_COLORS)]


def _pick_font(root, choices, default):
    available = set(tkfont.families(root))
    for name in choices:
        if name in available:
            return name
    return default


class Fonts:
    def __init__(self, root):
        self.family = _pick_font(root, ("Segoe UI", "SF Pro Text", "Helvetica Neue", "Inter",
                                        "Ubuntu", "DejaVu Sans", "Arial"), "TkDefaultFont")
        mono = _pick_font(root, ("Cascadia Mono", "Consolas", "Menlo", "DejaVu Sans Mono",
                                 "Courier New"), "TkFixedFont")

        def mk(size, weight="normal"):
            return tkfont.Font(root=root, family=self.family, size=size, weight=weight)
        self.base, self.bold = mk(10), mk(10, "bold")
        self.small, self.small_b = mk(9), mk(9, "bold")
        self.h1, self.h2 = mk(22, "bold"), mk(13, "bold")
        self.msg = mk(11)
        self.mono = tkfont.Font(root=root, family=mono, size=9)

    def pixel(self, size, weight="normal"):
        """Pixel-sized font tuple for canvas text (negative size = pixels)."""
        return (self.family, -px(size), weight)


# ====================================================================== state
@dataclass
class Msg:
    id: int
    mine: bool
    text: str
    ts: float
    status: str = "sent"        # sending | sent | failed
    error: str = ""


@dataclass
class Chat:
    peer: str
    msgs: list = field(default_factory=list)
    unread: int = 0
    last_ts: float = field(default_factory=time.time)


@dataclass
class WireFrame:
    n: int
    ts: float
    direction: str              # "out" | "in"
    data: bytes
    hits_secret: bool = False
    poll: bool = False          # routine background inbox check


# =================================================================== helpers
def fmt_time(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M")


def fmt_day(ts: float) -> str:
    d = datetime.datetime.fromtimestamp(ts).date()
    today = datetime.date.today()
    if d == today:
        return "Today"
    if d == today - datetime.timedelta(days=1):
        return "Yesterday"
    return d.strftime("%b %d, %Y")


def group_hex(text: str, n: int = 4) -> str:
    return " ".join(text[i:i + n] for i in range(0, len(text), n))


def is_valid_username(name: str) -> bool:
    rx = getattr(settings, "USERNAME_RE", None)
    if rx is not None:
        return bool(rx.match(name))
    return 3 <= len(name) <= 32 and name.replace("_", "").replace(".", "").replace("-", "").isalnum()


def widget_inside(root_widget, widget) -> bool:
    while widget is not None:
        if widget is root_widget:
            return True
        widget = getattr(widget, "master", None)
    return False


def round_rect(canvas, x1, y1, x2, y2, r, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return canvas.create_polygon(pts, smooth=True, **kw)


def bind_wheel(canvas, scroll_ok=lambda: True):
    """Mouse-wheel scrolling that only applies while the pointer is over `canvas`."""
    def on_wheel(event):
        if not scroll_ok():
            return
        if event.num == 4:
            canvas.yview_scroll(-3, "units")
        elif event.num == 5:
            canvas.yview_scroll(3, "units")
        elif abs(event.delta) >= 120:
            canvas.yview_scroll(int(-event.delta / 120) * 3, "units")
        else:
            canvas.yview_scroll(-event.delta, "units")

    def enter(_e):
        canvas.bind_all("<MouseWheel>", on_wheel)
        canvas.bind_all("<Button-4>", on_wheel)
        canvas.bind_all("<Button-5>", on_wheel)

    def leave(_e):
        canvas.unbind_all("<MouseWheel>")
        canvas.unbind_all("<Button-4>")
        canvas.unbind_all("<Button-5>")
    canvas.bind("<Enter>", enter)
    canvas.bind("<Leave>", leave)


# ================================================================= widgets
class FlatButton(tk.Label):
    STYLES = {
        "primary": (C.accent, "#ffffff", C.accent_dark),
        "secondary": ("#eef1f6", C.ink, "#e1e6ee"),
        "danger": (C.bad_bg, C.bad, "#f8d7d7"),
        "ghost": (C.white, C.accent, C.accent_soft),
    }

    def __init__(self, master, text, command, kind="primary", font=None, padx=18, pady=10, bg=None):
        base, fg, hov = self.STYLES[kind]
        if bg is not None and kind == "ghost":
            base = bg
        super().__init__(master, text=text, bg=base, fg=fg, font=font, cursor="hand2",
                         padx=px(padx), pady=px(pady))
        self._base, self._hov, self._cmd, self._enabled, self._kind = base, hov, command, True, kind
        self.bind("<Enter>", lambda _e: self._enabled and self.configure(bg=self._hov))
        self.bind("<Leave>", lambda _e: self._enabled and self.configure(bg=self._base))
        self.bind("<ButtonRelease-1>", self._click)

    def _click(self, event):
        if self._enabled and 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height():
            self._cmd()

    def set_enabled(self, enabled: bool):
        self._enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow",
                       bg=self._base if enabled else "#c9d1e6" if self._kind == "primary" else self._base)


class Avatar(tk.Canvas):
    def __init__(self, master, name, size, bg):
        self.size = px(size)
        super().__init__(master, width=self.size, height=self.size, bg=bg, highlightthickness=0, bd=0)
        self.name = name
        self._draw()

    def _draw(self):
        s = self.size
        self.delete("all")
        self.create_oval(1, 1, s - 1, s - 1, fill=avatar_color(self.name), outline="")
        self.create_text(s / 2, s / 2, text=(self.name[:1] or "?").upper(), fill="white",
                         font=(_FAMILY[0], -int(s * 0.42), "bold"))

    def set_bg(self, bg):
        self.configure(bg=bg)


_FAMILY = ["TkDefaultFont"]


class IconButton(tk.Canvas):
    def __init__(self, master, kind, command, size=38, bg=C.white, fg=C.muted, hover=C.hover):
        s = px(size)
        super().__init__(master, width=s, height=s, bg=bg, highlightthickness=0, bd=0, cursor="hand2")
        self.kind, self.s, self.fg, self.hover_bg, self.cmd, self.base_bg = kind, s, fg, hover, command, bg
        self.bind("<Enter>", lambda _e: self._paint(True))
        self.bind("<Leave>", lambda _e: self._paint(False))
        self.bind("<ButtonRelease-1>", lambda e: command() if 0 <= e.x <= s and 0 <= e.y <= s else None)
        self._paint(False)

    def _paint(self, hover):
        self.delete("all")
        s, k = self.s, self.s / 24.0
        w = max(2, int(1.8 * k))

        def line(*pts, **kw):
            self.create_line([v * k for v in pts], fill=self.fg, width=w, capstyle="round",
                             joinstyle="round", **kw)
        if self.kind == "send":
            self.create_oval(1, 1, s - 1, s - 1, fill=C.accent_dark if hover else C.accent, outline="")
            self.create_polygon([v * k for v in (7, 6.5, 18.5, 12, 7, 17.5, 9.5, 12)], fill="white", outline="")
            return
        if hover:
            self.create_oval(2, 2, s - 2, s - 2, fill=self.hover_bg, outline="")
        if self.kind == "plus":
            line(12, 6, 12, 18)
            line(6, 12, 18, 12)
        elif self.kind == "shield":
            self.create_polygon([v * k for v in (12, 3, 19, 6, 19, 12, 12, 21, 5, 12, 5, 6)],
                                outline=self.fg, fill="", width=w, joinstyle="round")
            line(9, 12, 11.5, 14.5, 15.5, 9.5)
        elif self.kind == "logout":
            line(10, 5, 5, 5, 5, 19, 10, 19)
            line(9, 12, 19, 12)
            line(15.5, 8, 19.5, 12, 15.5, 16)
        elif self.kind == "close":
            line(7, 7, 17, 17)
            line(17, 7, 7, 17)


class Field(tk.Frame):
    def __init__(self, master, label, fonts, secret=False, bg=C.white):
        super().__init__(master, bg=bg)
        tk.Label(self, text=label, font=fonts.small_b, fg=C.muted, bg=bg).pack(anchor="w", pady=(0, px(4)))
        self.var = tk.StringVar()
        self.box = tk.Frame(self, bg=C.line, padx=1, pady=1)
        self.box.pack(fill="x")
        inner = tk.Frame(self.box, bg=C.field)
        inner.pack(fill="x")
        self.entry = tk.Entry(inner, textvariable=self.var, relief="flat", font=fonts.base, bg=C.field,
                              fg=C.ink, insertbackground=C.ink, highlightthickness=0, bd=0,
                              show="•" if secret else "")
        if secret:
            self.toggle = tk.Label(inner, text="Show", font=fonts.small_b, fg=C.accent, bg=C.field,
                                   cursor="hand2", padx=px(10))
            self.toggle.pack(side="right")
            self.toggle.bind("<Button-1>", self._toggle)
        self.entry.pack(side="left", fill="x", expand=True, ipady=px(9), padx=(px(12), 0))
        self.entry.bind("<FocusIn>", lambda _e: self.box.configure(bg=C.accent))
        self.entry.bind("<FocusOut>", lambda _e: self.box.configure(bg=C.line))

    def _toggle(self, _e):
        hidden = self.entry.cget("show") != ""
        self.entry.configure(show="" if hidden else "•")
        self.toggle.configure(text="Hide" if hidden else "Show")

    def get(self):
        return self.var.get()

    def clear(self):
        self.var.set("")


class Placeholder:
    """Greyed hint text that disappears once the widget has content."""
    def __init__(self, parent, target, text, fonts, bg, is_text=False):
        self.target, self.is_text = target, is_text
        self.label = tk.Label(parent, text=text, fg="#98a2b3", bg=bg, font=fonts.base, cursor="xterm")
        self.label.bind("<Button-1>", lambda _e: target.focus_set())
        target.bind("<KeyRelease>", lambda _e: self.update(), add="+")
        target.bind("<FocusOut>", lambda _e: self.update(), add="+")
        self.update()

    def _content(self):
        return self.target.get("1.0", "end-1c") if self.is_text else self.target.get()

    def update(self):
        if self._content():
            self.label.place_forget()
        else:
            self.label.place(in_=self.target, x=px(2), rely=0.5, anchor="w")


# ===================================================================== network
class NetWorker:
    """One background thread: every request on the client socket runs here in order."""
    def __init__(self):
        self.tasks: queue.Queue = queue.Queue()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            job = self.tasks.get()
            if job is None:
                return
            try:
                job()
            except Exception:  # a job must never kill the worker
                traceback.print_exc()


class WireTap:
    """Records the real frames the client sends/receives so the Security Center can show them."""
    MAX = 300

    def __init__(self):
        self.frames: list[WireFrame] = []
        self.client = None
        self.secrets: list[bytes] = []
        self.count = 0
        self.poll_mode = False
        self.lock = threading.Lock()
        self.available = False
        self.problem = ""

    def install(self):
        try:
            orig_send, orig_recv = secure_channel.send_frame, secure_channel.recv_frame
            tap = self

            def send_frame(sock, payload, *a, **k):
                tap._record("out", sock, payload)
                return orig_send(sock, payload, *a, **k)

            def recv_frame(sock, *a, **k):
                data = orig_recv(sock, *a, **k)
                tap._record("in", sock, data)
                return data
            secure_channel.send_frame, secure_channel.recv_frame = send_frame, recv_frame
            self.available = True
        except Exception as exc:  # channel module laid out differently
            self.problem = str(exc)

    def watch(self, client):
        self.client = client

    def _record(self, direction, sock, data):
        client = self.client
        if client is None or sock is not getattr(client, "_sock", None):
            return
        data = bytes(data)
        hits = any(_wire_contains_secret(data, s) for s in list(self.secrets))
        with self.lock:
            self.count += 1
            self.frames.append(WireFrame(self.count, time.time(), direction, data, hits, self.poll_mode))
            if len(self.frames) > self.MAX:
                del self.frames[:len(self.frames) - self.MAX]

    def snapshot(self):
        with self.lock:
            return list(self.frames)

    def clear(self):
        with self.lock:
            self.frames.clear()

    def reveal_since(self, n):
        """Frames recorded after #n are interesting (a poll that delivered a message)."""
        with self.lock:
            for fr in self.frames:
                if fr.n > n:
                    fr.poll = False


# ================================================================ login screen
class LoginScreen(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=C.white)
        self.app, self.f = app, app.fonts
        self.mode = "login"
        self.columnconfigure(0, weight=5, uniform="cols")
        self.columnconfigure(1, weight=6, uniform="cols")
        self.rowconfigure(0, weight=1)

        self.brand = tk.Canvas(self, highlightthickness=0, bd=0, bg="#2a5fe0")
        self.brand.grid(row=0, column=0, sticky="nsew")
        self.brand.bind("<Configure>", self._paint_brand)

        right = tk.Frame(self, bg=C.white)
        right.grid(row=0, column=1, sticky="nsew")
        form = tk.Frame(right, bg=C.white, width=px(380))
        form.place(relx=0.5, rely=0.5, anchor="center")
        self._build_form(form)

    # ---- brand panel ----
    def _paint_brand(self, _e=None):
        c, f = self.brand, self.f
        w, h = c.winfo_width(), c.winfo_height()
        if w < 50:
            return
        c.delete("all")
        top, bot = (0x2a, 0x62, 0xe8), (0x4a, 0x2f, 0xb8)
        step = 4
        for y in range(0, h, step):
            t = y / max(h, 1)
            col = "#%02x%02x%02x" % tuple(int(top[i] + (bot[i] - top[i]) * t) for i in range(3))
            c.create_rectangle(0, y, w, y + step, fill=col, outline="")
        x = max(px(48), int(w * 0.14))
        y = h / 2 - px(185)
        kk = px(1) * 2.4
        shield = (12, 3, 19, 6, 19, 12, 12, 21, 5, 12, 5, 6)
        pts = []
        for i in range(0, len(shield), 2):
            pts += [x + shield[i] * kk, y + shield[i + 1] * kk]
        c.create_polygon(pts, outline="white", fill="", width=px(3), joinstyle="round")
        c.create_line(x + 9 * kk, y + 12 * kk, x + 11.5 * kk, y + 14.5 * kk, x + 15.5 * kk, y + 9.5 * kk,
                      fill="white", width=px(3), capstyle="round", joinstyle="round")
        y += px(86)
        c.create_text(x, y, text=APP_NAME, fill="white", anchor="nw", width=w - 2 * x,
                      font=f.pixel(32, "bold"))
        y += px(104)
        c.create_text(x, y, text="Private conversations, protected by modern cryptography.",
                      fill="#dbe4ff", anchor="nw", width=w - 2 * x, font=f.pixel(16))
        y += px(88)
        for line in ("AES-256 encrypted channel for every message",
                     "RSA key exchange with signed server replies",
                     "Passwords never travel in the clear"):
            c.create_oval(x, y + px(3), x + px(20), y + px(23), fill="#6f92f0", outline="")
            c.create_line(x + px(5), y + px(13), x + px(9), y + px(17), x + px(15), y + px(9),
                          fill="white", width=px(2), capstyle="round", joinstyle="round")
            c.create_text(x + px(32), y + px(2), text=line, fill="white", anchor="nw",
                          width=w - 2 * x - px(32), font=f.pixel(14))
            y += px(38)

    # ---- form ----
    def _build_form(self, form):
        f = self.f
        self.title = tk.Label(form, text="Welcome back", font=f.h1, bg=C.white, fg=C.ink)
        self.title.pack(anchor="w")
        self.subtitle = tk.Label(form, text="Log in to continue to your chats.", font=f.base,
                                 bg=C.white, fg=C.muted)
        self.subtitle.pack(anchor="w", pady=(px(4), px(16)))

        self.chip = tk.Frame(form, bg=C.warn_bg)
        self.chip.pack(fill="x", pady=(0, px(18)))
        self.chip_dot = tk.Canvas(self.chip, width=px(10), height=px(10), bg=C.warn_bg, highlightthickness=0)
        self.chip_dot.pack(side="left", padx=(px(12), px(8)), pady=px(10))
        self.chip_text = tk.Label(self.chip, text="Connecting…", font=f.small_b, bg=C.warn_bg, fg=C.warn,
                                  anchor="w", justify="left", wraplength=px(250))
        self.chip_text.pack(side="left", fill="x", expand=True)
        self.chip_btn = tk.Label(self.chip, text="Settings", font=f.small_b, bg=C.warn_bg, fg=C.accent,
                                 cursor="hand2", padx=px(12))
        self.chip_btn.pack(side="right")
        self.chip_btn.bind("<Button-1>", lambda _e: self.app.open_server_settings())

        seg = tk.Frame(form, bg="#eef1f6", padx=px(3), pady=px(3))
        seg.pack(fill="x", pady=(0, px(18)))
        self.seg = {}
        for key, text in (("login", "Log in"), ("register", "Create account")):
            lab = tk.Label(seg, text=text, font=f.bold, bg="#eef1f6", fg=C.muted, pady=px(7), cursor="hand2")
            lab.pack(side="left", fill="x", expand=True)
            lab.bind("<Button-1>", lambda _e, k=key: self.set_mode(k))
            self.seg[key] = lab

        self.user = Field(form, "Username", f)
        self.user.pack(fill="x", pady=(0, px(12)))
        self.pw = Field(form, "Password", f, secret=True)
        self.pw.pack(fill="x", pady=(0, px(12)))
        self.confirm = Field(form, "Confirm password", f, secret=True)
        for fld in (self.user, self.pw, self.confirm):
            fld.entry.bind("<Return>", lambda _e: self._submit())

        self.hint = tk.Label(form, text="", font=f.small, bg=C.white, fg=C.muted, justify="left",
                             wraplength=px(380), anchor="w")
        self.btn = FlatButton(form, "Log in", self._submit, font=f.bold, pady=12)
        self.btn.pack(fill="x", pady=(px(14), px(10)))
        self.message = tk.Label(form, text="", font=f.small, bg=C.white, fg=C.bad, wraplength=px(380),
                                justify="left", anchor="w")
        self.message.pack(fill="x")
        self.set_mode("login")
        self.set_status("wait", "Connecting…")

    def set_mode(self, mode):
        self.mode = mode
        for key, lab in self.seg.items():
            on = key == mode
            lab.configure(bg=C.white if on else "#eef1f6", fg=C.ink if on else C.muted)
        if mode == "login":
            self.title.configure(text="Welcome back")
            self.subtitle.configure(text="Log in to continue to your chats.")
            self.confirm.pack_forget()
            self.hint.pack_forget()
            self.btn.configure(text="Log in")
        else:
            self.title.configure(text="Create your account")
            self.subtitle.configure(text="Pick a username others can message.")
            self.confirm.pack(fill="x", pady=(0, px(12)), before=self.btn)
            self.hint.configure(text=f"Username: 3–32 letters, digits, _ . -   ·   Password: at least "
                                     f"{settings.MIN_PASSWORD_LEN} characters with a letter and a digit.")
            self.hint.pack(fill="x", before=self.btn)
            self.btn.configure(text="Create account")
        self.set_message("", "")

    def set_status(self, kind, text):
        bg, fg = {"ok": (C.ok_bg, C.ok), "wait": (C.warn_bg, C.warn), "bad": (C.bad_bg, C.bad)}[kind]
        for w in (self.chip, self.chip_text, self.chip_dot, self.chip_btn):
            w.configure(bg=bg)
        self.chip_text.configure(text=text, fg=fg)
        self.chip_dot.delete("all")
        self.chip_dot.create_oval(0, 0, px(10), px(10), fill=fg, outline="")
        self.chip_btn.configure(text="Retry" if kind == "bad" else "Server settings")
        self.chip_btn.unbind("<Button-1>")
        if kind == "bad":
            self.chip_btn.bind("<Button-1>", lambda _e: self.app.connect())
        else:
            self.chip_btn.bind("<Button-1>", lambda _e: self.app.open_server_settings())

    def set_message(self, kind, text):
        self.message.configure(text=text, fg={"bad": C.bad, "ok": C.ok}.get(kind, C.muted))

    def set_busy(self, busy):
        self.btn.set_enabled(not busy)
        self.btn.configure(text="Please wait…" if busy else
                           ("Log in" if self.mode == "login" else "Create account"))

    def _submit(self):
        self.app.submit_auth(self.mode, self.user.get().strip(), self.pw.get(), self.confirm.get())

    def reset_fields(self, keep_user=True):
        self.pw.clear()
        self.confirm.clear()
        if not keep_user:
            self.user.clear()


# ================================================================ message view
class MessageView(tk.Canvas):
    def __init__(self, master, fonts, on_retry):
        super().__init__(master, bg=C.chat_bg, highlightthickness=0, bd=0)
        self.f, self.on_retry = fonts, on_retry
        self.msgs: list[Msg] = []
        self._h = 1
        self.bind("<Configure>", lambda _e: self._redraw(keep=True))
        bind_wheel(self, lambda: self._h > self.winfo_height())

    def set_messages(self, msgs):
        self.msgs = msgs
        self._redraw(bottom=True)

    def refresh(self, force_bottom=False):
        at_end = self.yview()[1] >= 0.995
        self._redraw(bottom=force_bottom or at_end)

    def _redraw(self, bottom=False, keep=False):
        w, vh = self.winfo_width(), self.winfo_height()
        if w < 60:
            return
        prev_top = self.yview()[0] * max(self._h, 1)
        self.delete("all")
        f = self.f
        maxw = int(min(w * 0.64, px(560)))
        side, y, last_day, last_mine = px(20), px(14), None, None
        for m in self.msgs:
            day = fmt_day(m.ts)
            if day != last_day:
                t = self.create_text(w / 2, y + px(11), text=day, font=f.small_b, fill=C.muted)
                bx = self.bbox(t)
                pill = round_rect(self, bx[0] - px(12), bx[1] - px(4), bx[2] + px(12), bx[3] + px(4),
                                  px(10), fill="#f6f8fb", outline="")
                self.tag_lower(pill, t)
                y += px(34)
                last_day, last_mine = day, None
            if last_mine is not None and last_mine != m.mine:
                y += px(6)
            failed = m.status == "failed"
            fill = C.bad_bg if failed else (C.accent if m.mine else C.white)
            ink = C.ink if (failed or not m.mine) else "#ffffff"
            meta_col = C.bad if failed else (C.out_meta if m.mine else C.muted)
            tag = f"m{m.id}"
            txt = self.create_text(0, 0, text=m.text, anchor="nw", width=maxw, font=f.msg, fill=ink, tags=(tag,))
            tb = self.bbox(txt)
            tw, th = tb[2] - tb[0], tb[3] - tb[1]
            if failed:
                meta = (f"Not delivered: {m.error}" if m.error else "Not delivered") + " · click to retry"
            else:
                meta = fmt_time(m.ts) + ("   ✓" if (m.mine and m.status == "sent") else
                                        "   …" if m.status == "sending" else "")
            mt = self.create_text(0, 0, text=meta, anchor="se", font=f.small, fill=meta_col, tags=(tag,))
            mb = self.bbox(mt)
            mw, mh = mb[2] - mb[0], mb[3] - mb[1]
            padx, pady = px(14), px(9)
            bw = max(tw, mw) + 2 * padx
            bh = th + mh + 2 * pady + px(2)
            x1 = w - side - bw if m.mine else side
            poly = round_rect(self, x1, y, x1 + bw, y + bh, px(16), fill=fill,
                              outline=C.bad if failed else "", tags=(tag,))
            self.tag_lower(poly, txt)
            self.coords(txt, x1 + padx, y + pady)
            self.coords(mt, x1 + bw - padx, y + bh - pady + px(3))
            if failed:
                self.tag_bind(tag, "<Button-1>", lambda _e, msg=m: self.on_retry(msg))
                self.tag_bind(tag, "<Enter>", lambda _e: self.configure(cursor="hand2"))
                self.tag_bind(tag, "<Leave>", lambda _e: self.configure(cursor=""))
            y += bh + px(4)
            last_mine = m.mine
        content = y + px(12)
        if content < vh:                      # short chats sit at the bottom like a messenger
            self.move("all", 0, vh - content)
        self._h = max(content, vh)
        self.configure(scrollregion=(0, 0, w, self._h))
        if bottom or content <= vh:
            self.yview_moveto(1.0)
        elif keep:
            self.yview_moveto(prev_top / self._h)
        else:
            self.yview_moveto(prev_top / self._h)


# ================================================================= chat screen
class ChatScreen(tk.Frame):
    def __init__(self, master, app):
        super().__init__(master, bg=C.white)
        self.app, self.f = app, app.fonts
        self.columnconfigure(0, minsize=px(360))
        self.columnconfigure(1, minsize=1)
        self.columnconfigure(2, weight=1)
        self.rowconfigure(0, weight=1)
        self.rows: list = []
        self.active_peer = None

        self.sidebar = tk.Frame(self, bg=C.white, width=px(360))
        self.sidebar.pack_propagate(False)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        tk.Frame(self, bg=C.line, width=1).grid(row=0, column=1, sticky="ns")
        self.pane = tk.Frame(self, bg=C.chat_bg)
        self.pane.grid(row=0, column=2, sticky="nsew")
        self._build_sidebar()
        self._build_pane()

    # ---- sidebar ----
    def _build_sidebar(self):
        f = self.f
        head = tk.Frame(self.sidebar, bg=C.white)
        head.pack(fill="x", padx=px(14), pady=(px(14), px(8)))
        self.me_avatar = Avatar(head, "?", 42, C.white)
        self.me_avatar.pack(side="left")
        who = tk.Frame(head, bg=C.white)
        who.pack(side="left", padx=px(10))
        self.me_name = tk.Label(who, text="", font=f.bold, bg=C.white, fg=C.ink, anchor="w")
        self.me_name.pack(anchor="w")
        self.me_status = tk.Label(who, text="● Secure channel active", font=f.small, bg=C.white, fg=C.ok)
        self.me_status.pack(anchor="w")
        IconButton(head, "logout", self.app.logout).pack(side="right")
        IconButton(head, "shield", self.app.open_security).pack(side="right")
        IconButton(head, "plus", self.focus_search).pack(side="right")

        sbox = tk.Frame(self.sidebar, bg=C.white)
        sbox.pack(fill="x", padx=px(14), pady=(0, px(8)))
        holder = tk.Frame(sbox, bg=C.field)
        holder.pack(fill="x")
        self.search_var = tk.StringVar()
        self.search = tk.Entry(holder, textvariable=self.search_var, relief="flat", bd=0, bg=C.field,
                               fg=C.ink, font=f.base, insertbackground=C.ink, highlightthickness=0)
        self.search.pack(fill="x", ipady=px(9), padx=px(12))
        Placeholder(holder, self.search, "Search or start a new chat", f, C.field)
        self.search_var.trace_add("write", lambda *_: self.app.refresh_list())
        self.search.bind("<Return>", lambda _e: self.app.search_enter(self.search_var.get().strip()))
        self.search.bind("<Escape>", lambda _e: self.search_var.set(""))

        wrap = tk.Frame(self.sidebar, bg=C.white)
        wrap.pack(fill="both", expand=True)
        self.list_canvas = tk.Canvas(wrap, bg=C.white, highlightthickness=0, bd=0)
        self.list_canvas.pack(fill="both", expand=True)
        self.list_inner = tk.Frame(self.list_canvas, bg=C.white)
        self._win = self.list_canvas.create_window((0, 0), window=self.list_inner, anchor="nw")
        self.list_inner.bind("<Configure>", lambda _e: self.list_canvas.configure(
            scrollregion=self.list_canvas.bbox("all")))
        self.list_canvas.bind("<Configure>", lambda e: self.list_canvas.itemconfigure(self._win, width=e.width))
        bind_wheel(self.list_canvas, lambda: self.list_inner.winfo_height() > self.list_canvas.winfo_height())

    def focus_search(self):
        self.search.focus_set()

    def set_me(self, name):
        self.me_name.configure(text=name)
        self.me_avatar.name = name
        self.me_avatar._draw()

    def refresh_list(self, chats, active, me):
        for w in self.list_inner.winfo_children():
            w.destroy()
        query = self.search_var.get().strip().lower()
        shown = [c for c in chats if query in c.peer]
        if query and query != me and is_valid_username(query) and all(c.peer != query for c in chats):
            self._row(self.list_inner, query, "Start a new chat", None, 0, False,
                      lambda q=query: self.app.open_chat(q, clear_search=True), new=True)
        for c in shown:
            if c.msgs:
                last = c.msgs[-1]
                preview = ("You: " if last.mine else "") + last.text.replace("\n", " ")
                when = fmt_time(last.ts) if fmt_day(last.ts) == "Today" else fmt_day(last.ts)
            else:
                preview, when = "No messages yet", ""
            self._row(self.list_inner, c.peer, preview, when, c.unread, c.peer == active,
                      lambda p=c.peer: self.app.open_chat(p))
        if not shown and not (query and is_valid_username(query)):
            tk.Label(self.list_inner, font=self.f.base, bg=C.white, fg=C.muted, justify="center",
                     wraplength=px(260),
                     text=("No chats match your search." if query else
                           "No chats yet. Type a username in the search box above to start one.")
                     ).pack(pady=px(40), padx=px(20))
        self.list_canvas.yview_moveto(0)

    def _row(self, parent, name, preview, when, unread, selected, command, new=False):
        f = self.f
        bg = C.accent_soft if selected else C.white
        row = tk.Frame(parent, bg=bg, height=px(76), cursor="hand2")
        row.pack(fill="x")
        row.pack_propagate(False)
        av = Avatar(row, name, 46, bg)
        av.pack(side="left", padx=(px(14), px(12)), pady=px(15))
        body = tk.Frame(row, bg=bg)
        body.pack(side="left", fill="both", expand=True, padx=(0, px(14)), pady=px(13))
        top = tk.Frame(body, bg=bg)
        top.pack(fill="x")
        tk.Label(top, text=name, font=f.bold, bg=bg, fg=C.accent if new else C.ink, anchor="w").pack(side="left")
        if when:
            tk.Label(top, text=when, font=f.small, bg=bg, fg=C.accent if unread else C.muted).pack(side="right")
        bottom = tk.Frame(body, bg=bg)
        bottom.pack(fill="x", pady=(px(3), 0))
        shorten = preview if len(preview) <= 34 else preview[:33] + "…"
        tk.Label(bottom, text=shorten, font=f.small_b if unread else f.small, bg=bg,
                 fg=C.ink if unread else C.muted, anchor="w").pack(side="left")
        if unread:
            size = px(18)
            bw = size + px(8) if unread < 10 else size + px(14)
            badge = tk.Canvas(bottom, width=bw, height=size, bg=bg, highlightthickness=0)
            badge.pack(side="right")
            round_rect(badge, 0, 0, bw - 1, size - 1, size // 2, fill=C.accent, outline="")
            badge.create_text(bw / 2, size / 2, text="99+" if unread > 99 else str(unread),
                              fill="white", font=f.pixel(11, "bold"))
        tk.Frame(parent, bg=C.line, height=1).pack(fill="x", padx=(px(72), 0))

        def paint(color):
            for w in [row, av, body, top, bottom] + list(top.winfo_children()) + list(bottom.winfo_children()):
                try:
                    w.configure(bg=color)
                except tk.TclError:
                    pass
        if not selected:
            row.bind("<Enter>", lambda _e: paint(C.hover), add="+")
            row.bind("<Leave>", lambda e: paint(C.white) if not widget_inside(
                row, row.winfo_containing(*row.winfo_pointerxy())) else None, add="+")

        def bind_all_children(w):
            w.bind("<Button-1>", lambda _e: command(), add="+")
            for child in w.winfo_children():
                bind_all_children(child)
        bind_all_children(row)

    # ---- conversation pane ----
    def _build_pane(self):
        f = self.f
        self.empty = tk.Frame(self.pane, bg=C.chat_bg)
        mid = tk.Frame(self.empty, bg=C.chat_bg)
        mid.place(relx=0.5, rely=0.46, anchor="center")
        art = tk.Canvas(mid, width=px(96), height=px(96), bg=C.chat_bg, highlightthickness=0)
        art.pack()
        k = px(96) / 24.0
        art.create_oval(2, 2, px(96) - 2, px(96) - 2, fill="#dbe4f5", outline="")
        art.create_polygon([v * k * 0.5 + px(24) for v in (12, 3, 19, 6, 19, 12, 12, 21, 5, 12, 5, 6)],
                           outline=C.accent, fill="", width=px(3), joinstyle="round")
        art.create_line([v * k * 0.5 + px(24) for v in (9, 12, 11.5, 14.5, 15.5, 9.5)], fill=C.accent,
                        width=px(3), capstyle="round", joinstyle="round")
        tk.Label(mid, text="Your secure inbox", font=f.h2, bg=C.chat_bg, fg=C.ink).pack(pady=(px(14), px(4)))
        tk.Label(mid, text="Pick a chat on the left, or type a username in the search box\n"
                           "to start a new conversation. Messages are encrypted in transit.",
                 font=f.base, bg=C.chat_bg, fg=C.muted, justify="center").pack()

        self.convo = tk.Frame(self.pane, bg=C.chat_bg)
        head = tk.Frame(self.convo, bg=C.white)
        head.pack(fill="x")
        inner = tk.Frame(head, bg=C.white)
        inner.pack(fill="x", padx=px(18), pady=px(12))
        self.peer_avatar = Avatar(inner, "?", 42, C.white)
        self.peer_avatar.pack(side="left")
        who = tk.Frame(inner, bg=C.white)
        who.pack(side="left", padx=px(12))
        self.peer_name = tk.Label(who, text="", font=f.h2, bg=C.white, fg=C.ink)
        self.peer_name.pack(anchor="w")
        self.peer_sub = tk.Label(who, text="🔒 Encrypted in transit", font=f.small, bg=C.white, fg=C.ok)
        self.peer_sub.pack(anchor="w")
        IconButton(inner, "shield", self.app.open_security).pack(side="right")
        tk.Frame(self.convo, bg=C.line, height=1).pack(fill="x")

        self.view = MessageView(self.convo, f, self.app.retry)
        comp = tk.Frame(self.convo, bg=C.white)
        comp.pack(side="bottom", fill="x")
        self.view.pack(fill="both", expand=True)
        tk.Frame(comp, bg=C.line, height=1).pack(fill="x")
        row = tk.Frame(comp, bg=C.white)
        row.pack(fill="x", padx=px(16), pady=px(12))
        IconButton(row, "send", self._send, size=44, bg=C.white).pack(side="right", padx=(px(10), 0))
        box = tk.Frame(row, bg=C.field)
        box.pack(side="left", fill="x", expand=True)
        self.composer = tk.Text(box, height=1, wrap="word", relief="flat", bd=0, bg=C.field, fg=C.ink,
                                font=f.msg, insertbackground=C.ink, highlightthickness=0,
                                padx=px(14), pady=px(10), undo=True)
        self.composer.pack(fill="x")
        self.ph = Placeholder(box, self.composer, "Type a message", f, C.field, is_text=True)
        self.composer.bind("<Return>", self._on_enter)
        self.composer.bind("<KeyRelease>", lambda _e: self._autosize(), add="+")
        self.counter = tk.Label(comp, text="", font=f.small, bg=C.white, fg=C.warn)

    def _on_enter(self, event):
        if event.state & 0x1:       # Shift+Enter -> newline
            return None
        self._send()
        return "break"

    def _autosize(self):
        try:
            n = int(self.composer.count("1.0", "end-1c", "displaylines")[0])
        except Exception:
            n = self.composer.get("1.0", "end-1c").count("\n") + 1
        self.composer.configure(height=max(1, min(5, n)))
        limit = getattr(settings, "MAX_MESSAGE_CHARS", 4096)
        size = len(self.composer.get("1.0", "end-1c"))
        if size > limit * 0.8:
            self.counter.configure(text=f"{size}/{limit}", fg=C.bad if size > limit else C.warn)
            self.counter.pack(anchor="e", padx=px(18), pady=(0, px(6)))
        else:
            self.counter.pack_forget()

    def _send(self):
        text = self.composer.get("1.0", "end-1c").strip()
        if not text:
            return
        if self.app.send_text(text):
            self.composer.delete("1.0", "end")
            self._autosize()
            self.ph.update()

    def show_empty(self):
        self.active_peer = None
        self.convo.pack_forget()
        self.empty.pack(fill="both", expand=True)

    def show_chat(self, chat):
        self.active_peer = chat.peer
        self.empty.pack_forget()
        self.convo.pack(fill="both", expand=True)
        self.peer_name.configure(text=chat.peer)
        self.peer_sub.configure(text="End-to-end encrypted · peer key trusted on first use", fg=C.ok)
        self.peer_avatar.name = chat.peer
        self.peer_avatar._draw()
        self.view.set_messages(chat.msgs)
        self.composer.focus_set()


# ================================================================ self-test
def run_self_test():
    """Exercise the real message protections. Returns [(title, why, ok, detail)]."""
    results = []
    try:
        from src.communication import message_handler as mh
        from src.cryptography import asymmetric
        from src.key_management import key_generator
    except Exception as exc:  # pragma: no cover
        return [("Load security modules", "The test needs the project's crypto modules.", False, str(exc))]

    def check(title, why, fn):
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, f"Could not run: {exc}"
        results.append((title, why, ok, detail))

    def rejected(fn):
        try:
            fn()
        except mh.MessageError as exc:
            return True, f"Rejected: {exc}"
        return False, "The tampered message was ACCEPTED."

    def mutate(wire, fld, fn):
        env = json.loads(wire)
        if fld in ("ciphertext", "tag", "nonce"):
            raw = bytearray(base64.b64decode(env[fld]))
            fn(raw)
            env[fld] = base64.b64encode(bytes(raw)).decode()
        else:
            env[fld] = fn(env[fld])
        return json.dumps(env).encode()

    key = key_generator.generate_aes_key()
    marker = b"SELFTEST-MARKER-93f1"
    wire = mh.build_message(marker, sender="client", counter=0, session_key=key)

    check("Message decrypts correctly", "Encrypt then decrypt returns exactly what was sent.",
          lambda: (mh.open_message(wire, session_key=key, expected_sender="client",
                                   expected_counter=0).plaintext == marker, "Round trip matched."))
    def plaintext_absent_check():
        hidden = not _wire_contains_secret(wire, marker)
        base64_control = json.dumps({"ciphertext": base64.b64encode(marker).decode()}).encode()
        detector_catches_control = _wire_contains_secret(base64_control, marker)
        return (hidden and detector_catches_control,
                f"Encrypted frame hides marker; Base64-only control detected: {detector_catches_control}.")

    check("Plaintext is not visible on the wire", "Checks raw bytes and decoded Base64 fields.",
          plaintext_absent_check)
    check("Tampering with the ciphertext is detected", "Flipping one bit must break the AES-EAX tag.",
          lambda: rejected(lambda: mh.open_message(
              mutate(wire, "ciphertext", lambda r: r.__setitem__(0, r[0] ^ 1)), session_key=key)))
    check("Editing the header is detected", "Sender, counter and timestamp are authenticated too.",
          lambda: rejected(lambda: mh.open_message(
              mutate(wire, "counter", lambda v: v + 1), session_key=key)))
    check("Replayed messages are rejected", "Re-sending an old frame fails the counter check.",
          lambda: rejected(lambda: mh.open_message(wire, session_key=key, expected_counter=1)))
    check("Expired messages are rejected", "A message ten minutes old is outside the freshness window.",
          lambda: rejected(lambda: mh.open_message(wire, session_key=key, now=time.time() + 600)))
    check("Wrong key cannot decrypt", "Only the holder of the session key can read the message.",
          lambda: rejected(lambda: mh.open_message(wire, session_key=key_generator.generate_aes_key())))

    try:
        a_priv, a_pub = asymmetric.generate_rsa_keypair()
        b_priv, b_pub = asymmetric.generate_rsa_keypair()
        e_priv, _e_pub = asymmetric.generate_rsa_keypair()
    except Exception as exc:
        results.append(("RSA checks", "Needs RSA key generation.", False, f"Could not run: {exc}"))
        return results
    hybrid = mh.build_message(marker, sender="alice", recipient_public_pem=b_pub, sender_private_pem=a_priv)
    check("Signed hybrid message verifies", "RSA-wrapped AES key plus an RSA-PSS signature.",
          lambda: (mh.open_message(hybrid, recipient_private_pem=b_priv, sender_public_pem=a_pub,
                                   expected_sender="alice").plaintext == marker, "Decrypted and signature valid."))
    forged = mh.build_message(marker, sender="alice", recipient_public_pem=b_pub, sender_private_pem=e_priv)
    check("Forged signatures are rejected", "A message signed by someone else must not pass as Alice's.",
          lambda: rejected(lambda: mh.open_message(forged, recipient_private_pem=b_priv,
                                                   sender_public_pem=a_pub)))
    again = mh.build_message(marker, sender="alice", recipient_public_pem=b_pub)
    check("Every message uses a fresh key", "Reusing keys would weaken AES; each message gets a new one.",
          lambda: (json.loads(hybrid)["wrapped_key"] != json.loads(again)["wrapped_key"],
                   "Two messages produced different wrapped keys."))
    return results


# ============================================================ security centre
class SecurityCenter(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root)
        self.app, self.f = app, app.fonts
        self.title("Security Center")
        self.geometry(f"{px(900)}x{px(660)}")
        self.minsize(px(760), px(520))
        self.configure(bg=C.white)
        self._seen = 0
        self._alive = True
        self.protocol("WM_DELETE_WINDOW", self._close)

        head = tk.Frame(self, bg=C.white)
        head.pack(fill="x", padx=px(24), pady=(px(18), px(6)))
        tk.Label(head, text="Security Center", font=self.f.h1, bg=C.white, fg=C.ink).pack(anchor="w")
        tk.Label(head, text="Check what is protecting your conversations, with evidence from your real session.",
                 font=self.f.base, bg=C.white, fg=C.muted).pack(anchor="w")
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=px(16), pady=px(12))
        self.overview = tk.Frame(self.tabs, bg=C.white)
        self.inspector = tk.Frame(self.tabs, bg=C.white)
        self.selftest = tk.Frame(self.tabs, bg=C.white)
        self.vault = tk.Frame(self.tabs, bg=C.white)
        for frame, name in ((self.overview, "Overview"), (self.inspector, "Network inspector"),
                            (self.selftest, "Self-test"), (self.vault, "Key vault")):
            self.tabs.add(frame, text=name)
        self._build_overview()
        self._build_inspector()
        self._build_selftest()
        self._build_vault()
        self.after(600, self._tick)

    def _close(self):
        self._alive = False
        self.app.security_win = None
        self.destroy()

    def _scroll_page(self, parent):
        canvas = tk.Canvas(parent, bg=C.white, highlightthickness=0)
        canvas.pack(fill="both", expand=True)
        inner = tk.Frame(canvas, bg=C.white)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))
        bind_wheel(canvas, lambda: inner.winfo_height() > canvas.winfo_height())
        return inner

    def _card(self, parent, title):
        outer = tk.Frame(parent, bg=C.line, padx=1, pady=1)
        outer.pack(fill="x", padx=px(14), pady=px(8))
        card = tk.Frame(outer, bg=C.white, padx=px(18), pady=px(14))
        card.pack(fill="x")
        tk.Label(card, text=title, font=self.f.h2, bg=C.white, fg=C.ink).pack(anchor="w", pady=(0, px(8)))
        return card

    # ---- overview ----
    def _build_overview(self):
        f, app = self.f, self.app
        page = self._scroll_page(self.overview)
        card = self._card(page, "Server identity")
        fp = app.fingerprint
        if fp:
            tk.Label(card, text="Fingerprint of the server key your client trusts:", font=f.base,
                     bg=C.white, fg=C.muted).pack(anchor="w")
            box = tk.Frame(card, bg=C.field)
            box.pack(fill="x", pady=px(8))
            grouped = group_hex(fp)
            half = len(grouped) // 2
            cut = grouped.rfind(" ", 0, half + 5)
            tk.Label(box, text=grouped[:cut] + "\n" + grouped[cut + 1:], font=f.mono, bg=C.field, fg=C.ink,
                     justify="left", padx=px(12), pady=px(10)).pack(anchor="w")
            row = tk.Frame(card, bg=C.white)
            row.pack(anchor="w")
            FlatButton(row, "Copy fingerprint", lambda: self._copy(fp), kind="secondary", font=f.small_b,
                       padx=12, pady=6).pack(side="left")
            pinned = bool(app.pin_path) and os.path.exists(app.pin_path)
            tk.Label(row, text="✓ Key saved on this computer (trust on first use)" if pinned
                     else "Key not pinned (no pin file configured)", font=f.small, bg=C.white,
                     fg=C.ok if pinned else C.warn).pack(side="left", padx=px(12))
            tk.Label(card, text="Compare this with the fingerprint printed when the server started. If they "
                                "differ, someone may be impersonating the server.",
                     font=f.small, bg=C.white, fg=C.muted, wraplength=px(740), justify="left").pack(anchor="w", pady=(px(8), 0))
        else:
            tk.Label(card, text="Not connected to a server.", font=f.base, bg=C.white, fg=C.muted).pack(anchor="w")

        card = self._card(page, "How each message is protected")
        steps = (
            ("Client/server channel", "Requests and replies use AES-256-EAX. The session key is wrapped with the server's RSA public key."),
            ("Direct-message encryption", "Each direct message gets a fresh AES key, wrapped for the recipient with RSA-OAEP. The server relays the ciphertext."),
            ("Integrity and sender", "AES-EAX detects changes; the sender's RSA-PSS signature lets the recipient verify who signed the message."),
            ("Replay protection", "The channel binds frames to a fresh server nonce. Direct-message counters are stored locally and duplicates are rejected."),
            ("Identity check", "The client automatically trusts and pins a peer's first identity key. Later key changes are rejected."),
            ("Passwords at rest", "The server stores salted password hashes, never the account passwords themselves."),
        )
        for i, (head, body) in enumerate(steps, 1):
            r = tk.Frame(card, bg=C.white)
            r.pack(fill="x", pady=px(4))
            bubble = tk.Canvas(r, width=px(26), height=px(26), bg=C.white, highlightthickness=0)
            bubble.pack(side="left", anchor="n", padx=(0, px(12)))
            bubble.create_oval(1, 1, px(26) - 1, px(26) - 1, fill=C.accent_soft, outline="")
            bubble.create_text(px(13), px(13), text=str(i), fill=C.accent, font=f.pixel(12, "bold"))
            txt = tk.Frame(r, bg=C.white)
            txt.pack(side="left", fill="x", expand=True)
            tk.Label(txt, text=head, font=f.bold, bg=C.white, fg=C.ink).pack(anchor="w")
            tk.Label(txt, text=body, font=f.small, bg=C.white, fg=C.muted, wraplength=px(700),
                     justify="left").pack(anchor="w")

        card = self._card(page, "What this does not do")
        tk.Label(card, font=f.base, bg=C.white, fg=C.ink, wraplength=px(760), justify="left",
                 text="The server can see sender and recipient, timing, and ciphertext size, and it "
                      "can delay or delete queued messages. The current RSA key-wrapping design "
                      "cannot detect a key substitution on first contact. The current RSA key-wrapping "
                      "design also does not provide forward secrecy: later theft "
                      "of a recipient's private key could expose recorded messages.").pack(anchor="w")

    def _copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)

    # ---- network inspector ----
    def _build_inspector(self):
        f = self.f
        top = tk.Frame(self.inspector, bg=C.white)
        top.pack(fill="x", padx=px(14), pady=(px(12), px(6)))
        self.insp_summary = tk.Label(top, text="", font=f.bold, bg=C.white, fg=C.ok, anchor="w")
        self.insp_summary.pack(side="left")
        FlatButton(top, "Clear", self._clear_frames, kind="secondary", font=f.small_b, padx=12, pady=5).pack(side="right")
        self.show_polls = tk.BooleanVar(value=False)
        tk.Checkbutton(top, text="Show background inbox checks", variable=self.show_polls, bg=C.white,
                       activebackground=C.white, font=f.small, fg=C.muted, command=self._rebuild_tree,
                       highlightthickness=0, bd=0).pack(side="right", padx=px(14))
        tk.Label(self.inspector, bg=C.white, fg=C.muted, font=f.small, wraplength=px(820), justify="left",
                 text="These are the actual frames your client sent and received (the same bytes Wireshark would "
                      "capture). Send a message, then select a frame to see what an eavesdropper sees. Your chat "
                      "also asks the server for new messages about once a second; those routine frames are hidden "
                      "unless you tick the box.",
                 ).pack(anchor="w", padx=px(14))
        if not self.app.tap.available:
            tk.Label(self.inspector, bg=C.white, fg=C.warn, font=f.base, wraplength=px(800), justify="left",
                     text="Live capture is unavailable with this version of the channel module "
                          f"({self.app.tap.problem}). Use Wireshark on the loopback interface instead.",
                     ).pack(anchor="w", padx=px(14), pady=px(10))
        cols = ("n", "time", "dir", "kind", "size")
        self.tree = ttk.Treeview(self.inspector, columns=cols, show="headings", height=8, selectmode="browse")
        for col, title, width in (("n", "#", 50), ("time", "Time", 90), ("dir", "Direction", 150),
                                  ("kind", "What it is", 330), ("size", "Size", 90)):
            self.tree.heading(col, text=title, anchor="w")
            self.tree.column(col, width=px(width), anchor="w")
        self.tree.pack(fill="x", padx=px(14), pady=px(8))
        self.tree.bind("<<TreeviewSelect>>", self._show_frame)
        self.detail = tk.Text(self.inspector, height=12, wrap="word", font=f.mono, bg=C.field, fg=C.ink,
                              relief="flat", padx=px(12), pady=px(10), state="disabled")
        self.detail.pack(fill="both", expand=True, padx=px(14), pady=(0, px(12)))
        self._set_detail("Select a frame above.")

    def _clear_frames(self):
        self.app.tap.clear()
        self._rebuild_tree()

    def _rebuild_tree(self):
        self.tree.delete(*self.tree.get_children())
        self._seen = 0
        self._set_detail("Select a frame above.")

    def _set_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _classify(self, fr):
        try:
            obj = json.loads(fr.data.decode("utf-8"))
            if not isinstance(obj, dict):
                obj = None
        except (ValueError, UnicodeDecodeError):
            obj = None
        if obj is None:
            return "Unrecognised data", None
        kind = obj.get("type")
        if kind == "hello":
            return "Handshake · client hello (nothing secret)", obj
        if kind == "server_hello":
            return "Handshake · server public key (public by design)", obj
        if kind == "key_exchange":
            return "Handshake · AES session key, RSA-wrapped", obj
        if "ciphertext" in obj:
            return f"Encrypted message · {obj.get('sender', '?')} #{obj.get('counter', '?')}", obj
        return "Unrecognised data", obj

    def _leak(self, fr):
        # The handshake deliberately contains the public type labels "hello"
        # and "server_hello". A chat message such as "hello" must not turn
        # those protocol words into a plaintext-leak alert. Password matches
        # recorded at capture time still count on every frame.
        if fr.hits_secret:
            return True
        try:
            frame_type = json.loads(fr.data).get("type")
        except (ValueError, TypeError, UnicodeDecodeError, AttributeError):
            frame_type = None
        if frame_type in {"hello", "server_hello", "key_exchange"}:
            return False
        return any(_wire_contains_secret(fr.data, marker)
                   for marker in list(self.app.known_plain))

    def _tick(self):
        if not self._alive:
            return
        frames = self.app.tap.snapshot()
        for fr in frames:
            if fr.n > self._seen:
                self._seen = fr.n
                if fr.poll and not self.show_polls.get():
                    continue
                title, _obj = self._classify(fr)
                self.tree.insert("", "end", iid=str(fr.n), values=(
                    fr.n, datetime.datetime.fromtimestamp(fr.ts).strftime("%H:%M:%S"),
                    "→ sent to server" if fr.direction == "out" else "← from server",
                    title + (" (background check)" if fr.poll else ""),
                    f"{len(fr.data)} B"))
                self.tree.yview_moveto(1.0)
        leaks = sum(1 for fr in frames if self._leak(fr))
        if not frames:
            self.insp_summary.configure(text="No frames captured yet", fg=C.muted)
        elif leaks:
            self.insp_summary.configure(
                text=f"⚠ {leaks} of {len(frames)} frames contain your password or message text", fg=C.bad)
        else:
            self.insp_summary.configure(
                text=f"✓ {len(frames)} frames captured, none contain your password or message text", fg=C.ok)
        self.after(700, self._tick)

    def _show_frame(self, _e):
        sel = self.tree.selection()
        if not sel:
            return
        fr = next((x for x in self.app.tap.snapshot() if str(x.n) == sel[0]), None)
        if fr is None:
            return
        title, obj = self._classify(fr)

        def short(v):
            s = str(v)
            return s if len(s) <= 96 else f"{s[:96]}… ({len(s)} characters)"
        lines = [f"Frame #{fr.n}  ·  {'sent by you to the server' if fr.direction == 'out' else 'received from the server'}",
                 f"Size: {len(fr.data)} bytes", f"Type: {title}", ""]
        if obj:
            for key, val in obj.items():
                if key == "public_key":
                    lines.append(f"{key:12}: RSA public key (PEM), {len(val)} characters")
                elif key == "signature":
                    lines.append(f"{key:12}: {'none (not signed)' if not val else 'present (RSA-PSS), ' + str(len(val)) + ' characters'}")
                else:
                    lines.append(f"{key:12}: {short(val)}")
            if "ciphertext" in obj:
                lines += ["", "The text of your message exists only inside 'ciphertext', encrypted with a key",
                          "that never crosses the network in the clear."]
        else:
            lines.append(short(fr.data[:96]))
        lines += ["", "Your password or message text found in this frame: " + ("YES ⚠" if self._leak(fr) else "no ✓")]
        self._set_detail("\n".join(lines))

    # ---- self test ----
    def _build_selftest(self):
        f = self.f
        top = tk.Frame(self.selftest, bg=C.white)
        top.pack(fill="x", padx=px(14), pady=(px(14), px(4)))
        tk.Label(top, text="Prove the protections work", font=f.h2, bg=C.white, fg=C.ink).pack(anchor="w")
        tk.Label(top, text="Runs real attacks (tampering, replay, forgery, wrong keys) against the same message "
                           "code your chat uses. Every attack should be rejected.",
                 font=f.base, bg=C.white, fg=C.muted, wraplength=px(800), justify="left").pack(anchor="w", pady=(px(2), px(10)))
        row = tk.Frame(top, bg=C.white)
        row.pack(anchor="w")
        self.run_btn = FlatButton(row, "Run security self-test", self._run_test, font=f.bold, padx=18, pady=9)
        self.run_btn.pack(side="left")
        self.test_status = tk.Label(row, text="", font=f.bold, bg=C.white, fg=C.muted)
        self.test_status.pack(side="left", padx=px(14))
        self.results = self._scroll_page(self.selftest)

    def _run_test(self):
        self.run_btn.set_enabled(False)
        self.test_status.configure(text="Running… generating RSA keys", fg=C.muted)

        def work():
            try:
                res = run_self_test()
            except Exception as exc:
                res = [("Self-test", "Unexpected error.", False, str(exc))]
            self.app.ui_queue.put(lambda: self._show_results(res))
        threading.Thread(target=work, daemon=True).start()

    def _show_results(self, results):
        if not self._alive:
            return
        for w in self.results.winfo_children():
            w.destroy()
        f = self.f
        for title, why, ok, detail in results:
            r = tk.Frame(self.results, bg=C.ok_bg if ok else C.bad_bg)
            r.pack(fill="x", padx=px(14), pady=px(3))
            tk.Label(r, text="✓" if ok else "✕", font=f.h2, bg=r["bg"], fg=C.ok if ok else C.bad,
                     width=3).pack(side="left", anchor="n", pady=px(6))
            body = tk.Frame(r, bg=r["bg"])
            body.pack(side="left", fill="x", expand=True, pady=px(7))
            tk.Label(body, text=title, font=f.bold, bg=r["bg"], fg=C.ink).pack(anchor="w")
            tk.Label(body, text=f"{why}  {detail}", font=f.small, bg=r["bg"], fg=C.muted,
                     wraplength=px(720), justify="left").pack(anchor="w")
        passed = sum(1 for r in results if r[2])
        good = passed == len(results)
        self.test_status.configure(text=f"{passed} of {len(results)} checks passed",
                                   fg=C.ok if good else C.bad)
        self.run_btn.set_enabled(True)

    # ---- key vault ----
    def _build_vault(self):
        f = self.f
        top = tk.Frame(self.vault, bg=C.white)
        top.pack(fill="x", padx=px(14), pady=(px(14), px(4)))
        tk.Label(top, text="Encrypted key vault", font=f.h2, bg=C.white, fg=C.ink).pack(anchor="w")
        tk.Label(top, text="Generate an AES key, store it encrypted under a passphrase, and revoke it. "
                           "The list never shows secret key bytes.", font=f.base, bg=C.white, fg=C.muted,
                 wraplength=px(800), justify="left").pack(anchor="w", pady=(px(2), px(10)))
        row = tk.Frame(top, bg=C.white)
        row.pack(fill="x")
        self.v_pass, self.v_name = tk.StringVar(), tk.StringVar(value="demo-aes-key")
        tk.Label(row, text="Passphrase", font=f.small_b, bg=C.white, fg=C.muted).pack(side="left")
        tk.Entry(row, textvariable=self.v_pass, show="•", width=18, font=f.base, relief="solid", bd=1).pack(
            side="left", padx=(px(6), px(14)), ipady=px(4))
        tk.Label(row, text="Key name", font=f.small_b, bg=C.white, fg=C.muted).pack(side="left")
        tk.Entry(row, textvariable=self.v_name, width=18, font=f.base, relief="solid", bd=1).pack(
            side="left", padx=(px(6), px(14)), ipady=px(4))
        FlatButton(row, "Generate & store", self._vault_store, font=f.small_b, padx=14, pady=7).pack(side="left")
        FlatButton(row, "Refresh", self._vault_refresh, kind="secondary", font=f.small_b, padx=14, pady=7).pack(
            side="left", padx=px(8))
        cols = ("version", "type", "status", "created", "fingerprint")
        self.vtree = ttk.Treeview(self.vault, columns=cols, show="headings", selectmode="browse")
        for col, title, width in (("version", "Version", 70), ("type", "Type", 100), ("status", "Status", 90),
                                  ("created", "Created", 160), ("fingerprint", "Fingerprint", 380)):
            self.vtree.heading(col, text=title, anchor="w")
            self.vtree.column(col, width=px(width), anchor="w")
        self.vtree.pack(fill="both", expand=True, padx=px(14), pady=px(10))
        bottom = tk.Frame(self.vault, bg=C.white)
        bottom.pack(fill="x", padx=px(14), pady=(0, px(12)))
        FlatButton(bottom, "Revoke selected key", self._vault_revoke, kind="danger", font=f.small_b,
                   padx=14, pady=7).pack(side="left")
        self.v_ids: dict[str, str] = {}
        self.store = None

    def _vault_store_obj(self):
        from src.key_management import key_storage
        pw = self.v_pass.get()
        self.store = key_storage.KeyStorage(passphrase=pw) if pw else key_storage.KeyStorage()
        return self.store, key_storage

    def _vault_refresh(self):
        try:
            store, _ks = self._vault_store_obj()
            records = store.list_keys(active_only=False)
        except Exception as exc:
            messagebox.showerror("Key vault", str(exc), parent=self)
            return
        self.vtree.delete(*self.vtree.get_children())
        self.v_ids.clear()
        for rec in records:
            iid = self.vtree.insert("", "end", values=(
                rec.version, rec.key_type, rec.status,
                datetime.datetime.fromtimestamp(rec.created_at).strftime("%Y-%m-%d %H:%M:%S"),
                rec.fingerprint[:32] + "…"))
            self.v_ids[iid] = rec.key_id

    def _vault_store(self):
        if not self.v_pass.get():
            messagebox.showwarning("Key vault", "Enter a passphrase to encrypt the key.", parent=self)
            return
        name = self.v_name.get().strip()
        if not name:
            messagebox.showwarning("Key vault", "Enter a key name.", parent=self)
            return
        try:
            from src.key_management import key_generator
            store, ks = self._vault_store_obj()
            rec = store.save_key(name, key_generator.generate_aes_key(), ks.KEY_TYPE_AES, owner="gui-demo")
        except Exception as exc:
            messagebox.showerror("Key vault", str(exc), parent=self)
            return
        self._vault_refresh()
        messagebox.showinfo("Key vault", f"Key stored encrypted.\nName: {rec.key_id}\nVersion: {rec.version}", parent=self)

    def _vault_revoke(self):
        sel = self.vtree.selection()
        if not sel:
            messagebox.showinfo("Key vault", "Select a key first.", parent=self)
            return
        key_id = self.v_ids[sel[0]]
        if not messagebox.askyesno("Revoke key", f"Revoke {key_id}? Its secret material will be purged.", parent=self):
            return
        try:
            self._vault_store_obj()[0].revoke_key(key_id, "Revoked from GUI")
            self._vault_refresh()
        except Exception as exc:
            messagebox.showerror("Key vault", str(exc), parent=self)


# ============================================================ server settings
class ServerDialog(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root)
        self.app, f = app, app.fonts
        self.title("Server settings")
        self.configure(bg=C.white, padx=px(24), pady=px(20))
        self.resizable(False, False)
        self.transient(app.root)
        tk.Label(self, text="Server settings", font=f.h2, bg=C.white, fg=C.ink).pack(anchor="w")
        tk.Label(self, text="Both users must connect to the same server address.", font=f.small, bg=C.white,
                 fg=C.muted).pack(anchor="w", pady=(0, px(12)))
        row = tk.Frame(self, bg=C.white)
        row.pack(fill="x")
        self.host = Field(row, "Host", f)
        self.host.pack(side="left", fill="x", expand=True, padx=(0, px(10)))
        self.host.var.set(app.host)
        self.port = Field(row, "Port", f)
        self.port.pack(side="left", ipadx=px(20))
        self.port.var.set(str(app.port))
        FlatButton(self, "Save & reconnect", self._save, font=f.bold, pady=9).pack(fill="x", pady=(px(14), px(8)))
        tk.Frame(self, bg=C.line, height=1).pack(fill="x", pady=px(8))
        tk.Label(self, text="Local test server", font=f.bold, bg=C.white, fg=C.ink).pack(anchor="w")
        tk.Label(self, text="Runs a throwaway server inside this window (data is lost on exit).", font=f.small,
                 bg=C.white, fg=C.muted).pack(anchor="w", pady=(0, px(6)))
        r2 = tk.Frame(self, bg=C.white)
        r2.pack(fill="x")
        FlatButton(r2, "Start", self._start, kind="secondary", font=f.small_b, padx=16, pady=6).pack(side="left")
        FlatButton(r2, "Stop", self._stop, kind="secondary", font=f.small_b, padx=16, pady=6).pack(side="left", padx=px(8))
        tk.Frame(self, bg=C.line, height=1).pack(fill="x", pady=px(12))
        tk.Label(self, text="Saved server key", font=f.bold, bg=C.white, fg=C.ink).pack(anchor="w")
        tk.Label(self, text="If you really changed servers, forget the saved key and reconnect.", font=f.small,
                 bg=C.white, fg=C.muted).pack(anchor="w", pady=(0, px(6)))
        FlatButton(self, "Forget saved server key", self._forget, kind="danger", font=f.small_b, padx=16, pady=6).pack(anchor="w")

    def _save(self):
        try:
            port = int(self.port.get())
        except ValueError:
            messagebox.showerror("Server settings", "Port must be a number.", parent=self)
            return
        self.app.host, self.app.port = self.host.get().strip(), port
        self.destroy()
        self.app.reconnect()

    def _start(self):
        self.app.start_local_server()
        self.destroy()

    def _stop(self):
        self.app.stop_local_server()

    def _forget(self):
        p = self.app.pin_path
        if p and os.path.exists(p) and messagebox.askyesno(
                "Forget server key",
                "Only do this if you know the server was reinstalled or its key was reset.\n\nForget the saved key?",
                parent=self):
            os.remove(p)
            messagebox.showinfo("Server settings", "Saved key removed. It will be saved again on next connect.", parent=self)


# ======================================================================== app
class SuiteGUI:
    def __init__(self, root: tk.Tk):
        global _SCALE
        self.root = root
        _SCALE = max(1.0, root.winfo_fpixels("1i") / 96.0)
        self.fonts = Fonts(root)
        _FAMILY[0] = self.fonts.family
        root.title(APP_NAME)
        root.geometry(f"{px(1140)}x{px(740)}")
        root.minsize(px(940), px(600))
        root.configure(bg=C.white)
        self._style()

        self.host, self.port = settings.DEFAULT_HOST, settings.DEFAULT_PORT
        self.pin_path = settings.SERVER_PIN_FILE
        self.client: SecureClient | None = None
        self.fingerprint = ""
        self.me = ""
        self.chats: dict[str, Chat] = {}
        self.history: ChatHistory | None = None
        self.active: str | None = None
        self.known_plain: set[bytes] = set()
        self.server = self.server_sessions = self.server_auth = None
        self._pin_dir = None
        self.security_win = None
        self.gen = 0
        self._msg_id = 0
        self._connecting = self._polling = self._poll_inflight = False
        self._closing = False

        self.ui_queue: queue.Queue = queue.Queue()
        self.net = NetWorker()
        self.tap = WireTap()
        self.tap.install()

        self.login = LoginScreen(root, self)
        self.chat = ChatScreen(root, self)
        self.login.pack(fill="both", expand=True)
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._drain()
        root.after(250, self.connect)

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("Treeview", background=C.white, fieldbackground=C.white, foreground=C.ink,
                    rowheight=px(28), borderwidth=0, font=self.fonts.small)
        s.configure("Treeview.Heading", background=C.field, foreground=C.muted, relief="flat",
                    font=self.fonts.small_b, padding=(px(6), px(6)))
        s.map("Treeview", background=[("selected", C.accent_soft)], foreground=[("selected", C.ink)])
        s.configure("TNotebook", background=C.white, borderwidth=0)
        s.configure("TNotebook.Tab", padding=(px(18), px(9)), font=self.fonts.bold, background=C.white,
                    foreground=C.muted, borderwidth=0)
        s.map("TNotebook.Tab", foreground=[("selected", C.accent)], background=[("selected", C.white)])

    # ---------------------------------------------------------- plumbing
    def _drain(self):
        try:
            while True:
                fn = self.ui_queue.get_nowait()
                try:
                    fn()
                except Exception:
                    traceback.print_exc()
        except queue.Empty:
            pass
        if not self._closing:
            self.root.after(40, self._drain)

    def submit(self, fn, ok=None, err=None, raw=False):
        """Run `fn` on the network thread; callbacks run on the UI thread."""
        g = self.gen

        def post(cb, arg):
            if cb is not None and (raw or g == self.gen):
                self.ui_queue.put(lambda: cb(arg))

        def job():
            try:
                result = fn()
            except Exception as exc:
                post(err or self._default_error, exc)
                return
            post(ok, result)
        self.net.tasks.put(job)

    def _default_error(self, exc):
        if isinstance(exc, (ChannelError, OSError)):
            self.connection_lost(self._friendly(exc))
        else:
            messagebox.showerror(APP_NAME, str(exc), parent=self.root)

    def _friendly(self, exc):
        text = str(exc)
        if isinstance(exc, ConnectionRefusedError):
            return f"Can't reach the server at {self.host}:{self.port}. Is it running?"
        if isinstance(exc, TimeoutError):
            return "The server took too long to respond."
        if isinstance(exc, ConnectionError):
            return "The connection to the server was interrupted."
        if "KEY CHANGED" in text.upper():
            return ("The server's identity changed since you last connected. If you didn't expect that, "
                    "don't continue. (Server settings → Forget saved server key)")
        return text or exc.__class__.__name__

    # ----------------------------------------------------------- connect
    def connect(self):
        if self._connecting or self.client:
            return
        self._connecting = True
        self.tap.clear()                    # a new connection starts a fresh capture
        host, port, pin = self.host, self.port, self.pin_path
        self.login.set_status("wait", f"Connecting to {host}:{port}…")

        def work():
            client = SecureClient(host, port, pin_path=pin or None)
            self.tap.watch(client)
            try:
                return client, client.connect()
            except Exception:
                client.close()
                raise

        def ok(res):
            self._connecting = False
            self.client, self.fingerprint = res
            self.login.set_status("ok", f"Secure channel ready · {host}:{port}")

        def err(exc):
            self._connecting = False
            self.client = None
            self.login.set_status("bad", self._friendly(exc))
        self.submit(work, ok, err)

    def reconnect(self):
        old, self.client = self.client, None
        if old:
            self.submit(old.close, raw=True)
        self._connecting = False
        self.connect()

    def open_server_settings(self):
        ServerDialog(self)

    def start_local_server(self):
        if self.server:
            return

        def start():
            sessions = SessionManager()
            auth = UserAuth(sessions)
            return SecureServer(auth, sessions, host="127.0.0.1", port=0,
                                mailbox_path=settings.MAILBOX_FILE).start(), sessions, auth

        def ok(res):
            self.server, self.server_sessions, self.server_auth = res
            self.host, self.port = self.server.address[0], self.server.address[1]
            self._pin_dir = tempfile.TemporaryDirectory(prefix="scs-gui-")
            self.pin_path = os.path.join(self._pin_dir.name, "local-server.pem")
            self.reconnect()
        self.submit(start, ok, raw=True)

    def stop_local_server(self):
        if self.server:
            srv, self.server = self.server, None
            self.submit(srv.stop, raw=True)
            self.login.set_message("ok", "Local test server stopped.")

    # -------------------------------------------------------------- auth
    def submit_auth(self, mode, username, password, confirm):
        lg = self.login
        lg.set_message("", "")
        if not username or not password:
            lg.set_message("bad", "Enter both a username and a password.")
            return
        if mode == "register" and password != confirm:
            lg.set_message("bad", "The two passwords don't match.")
            return
        if not self.client:
            lg.set_message("bad", "Not connected to the server yet.")
            self.connect()
            return
        client = self.client
        lg.set_busy(True)
        self.tap.secrets = [password.encode()]

        def work():
            if mode == "register":
                r = client.register(username, password)
                if not r.get("ok"):
                    return "register", r
            return "login", client.login(username, password)

        def done(res):
            self.tap.secrets = []
            lg.set_busy(False)
            kind, resp = res
            if resp.get("ok") and kind == "login":
                lg.reset_fields()
                self.enter_chats(username, password)
            else:
                lg.set_message("bad", resp.get("error", "The server rejected that request."))

        def err(exc):
            self.tap.secrets = []
            lg.set_busy(False)
            self.connection_lost(self._friendly(exc))
        self.submit(work, done, err)

    def enter_chats(self, username, password):
        self.me = username.lower()
        self.chats.clear()
        self.active = None
        self.known_plain.clear()
        self.history = ChatHistory(username, password)
        history_errors = []
        
        # Load peers from local history into chat list
        for peer in self.history.list_peers():
            try:
                local_msgs = self.history.load(peer)
            except ChatHistoryError:
                history_errors.append(peer)
                continue
            if local_msgs:
                chat = Chat(peer)
                for m in local_msgs:
                    chat.msgs.append(Msg(m.id, m.mine, m.text, m.ts, m.status, m.error))
                chat.last_ts = chat.msgs[-1].ts if chat.msgs else time.time()
                self.chats[peer] = chat
                # Track known plaintext for security inspector
                for m in local_msgs:
                    if len(m.text.encode()) >= 5:
                        self.known_plain.add(m.text.encode())
        
        self.chat.set_me(self.me)
        self.chat.search_var.set("")
        self.chat.show_empty()
        self.login.pack_forget()
        self.chat.pack(fill="both", expand=True)
        if history_errors:
            messagebox.showwarning(
                "Chat history",
                "Some local histories could not be decrypted or read and were left untouched: "
                + ", ".join(history_errors),
                parent=self.root,
            )
        self.refresh_list()
        self._update_title()
        self._polling, self._poll_inflight = True, False
        self.root.after(POLL_MS, self._poll_tick)

    def logout(self):
        client, self.client = self.client, None
        self.gen += 1
        self._polling = False

        def work():
            try:
                if client:
                    client.logout()
            except Exception:
                pass
            finally:
                if client:
                    client.close()
        self.submit(work, raw=True)
        self._back_to_login("You have been logged out.", "ok")

    def connection_lost(self, reason):
        if not self.chat.winfo_ismapped() and self.client is None and not self._connecting:
            self.login.set_status("bad", reason)
            return
        client, self.client = self.client, None
        self.gen += 1
        self._polling = False
        if client:
            self.submit(client.close, raw=True)
        self._back_to_login(f"Connection lost: {reason}", "bad")

    def _back_to_login(self, message, kind):
        self.me = ""
        self.fingerprint = ""
        self.chat.pack_forget()
        self.login.pack(fill="both", expand=True)
        self.login.set_message(kind, message)
        self.root.title(APP_NAME)
        self._connecting = False
        self.connect()

    # ----------------------------------------------------------- polling
    def _poll_tick(self):
        if not self._polling or not self.client:
            return
        if not self._poll_inflight:
            self._poll_inflight = True
            client = self.client
            tap = self.tap

            def poll():
                start = tap.count
                tap.poll_mode = True
                try:
                    resp = client.receive_messages()
                finally:
                    tap.poll_mode = False
                if resp.get("messages"):
                    tap.reveal_since(start)
                return resp
            self.submit(poll, self._on_inbox, self._on_poll_error)
        self.root.after(POLL_MS, self._poll_tick)

    def _on_poll_error(self, exc):
        self._poll_inflight = False
        self.connection_lost(self._friendly(exc))

    def _on_inbox(self, resp):
        self._poll_inflight = False
        if resp.get("ok") is False:
            self.connection_lost(resp.get("error", "Your session ended."))
            return
        incoming = resp.get("messages") or []
        touched, new_unread = set(), False
        # Group incoming by sender for merging with local history
        by_sender: dict[str, list[dict]] = {}
        for m in incoming:
            sender = str(m.get("sender", "unknown")).lower()
            by_sender.setdefault(sender, []).append(m)

        for sender, msgs in by_sender.items():
            chat = self._chat(sender)
            # Merge with local history (deduplicates by server_id)
            if self.history:
                merged = self.history.merge_server_messages(sender, msgs)
                # Rebuild chat.msgs from merged history
                chat.msgs = [Msg(m.id, m.mine, m.text, m.ts, m.status, m.error) for m in merged]
            else:
                # Fallback: append new messages
                for m in msgs:
                    text = str(m.get("text", ""))
                    ts = time.time()
                    self._msg_id += 1
                    chat.msgs.append(Msg(self._msg_id, False, text, ts))
                    if len(text.encode()) >= 5:
                        self.known_plain.add(text.encode())
            chat.last_ts = chat.msgs[-1].ts if chat.msgs else time.time()
            touched.add(sender)
            if sender != self.active:
                chat.unread += 1
                new_unread = True
        if not touched:
            return
        if new_unread:
            self.root.bell()
        self.refresh_list()
        self._update_title()
        if self.active in touched:
            self.chat.view.set_messages(self.chats[self.active].msgs)

    # ------------------------------------------------------------- chats
    def _chat(self, peer) -> Chat:
        if peer not in self.chats:
            self.chats[peer] = Chat(peer)
        return self.chats[peer]

    def sorted_chats(self):
        return sorted(self.chats.values(), key=lambda c: c.last_ts, reverse=True)

    def refresh_list(self):
        self.chat.refresh_list(self.sorted_chats(), self.active, self.me)

    def open_chat(self, peer, clear_search=False):
        peer = peer.lower()
        if peer == self.me:
            messagebox.showinfo(APP_NAME, "That's your own username.", parent=self.root)
            return
        chat = self._chat(peer)
        # Load local history into chat
        if self.history:
            local_msgs = self.history.load(peer)
            chat.msgs = [
                Msg(m.id, m.mine, m.text, m.ts, m.status, m.error)
                for m in local_msgs
            ]
        chat.unread = 0
        self.active = peer
        if clear_search:
            self.chat.search_var.set("")
        self.chat.show_chat(chat)
        self.refresh_list()
        self._update_title()

    def search_enter(self, query):
        query = query.strip().lower()
        if not query:
            return
        if query in self.chats or is_valid_username(query):
            self.open_chat(query, clear_search=True)

    def send_text(self, text) -> bool:
        peer = self.active
        limit = getattr(settings, "MAX_MESSAGE_CHARS", 4096)
        if not peer or not self.client:
            return False
        if len(text) > limit:
            messagebox.showwarning(APP_NAME, f"Messages are limited to {limit} characters.", parent=self.root)
            return False
        chat = self._chat(peer)
        self._msg_id += 1
        msg = Msg(self._msg_id, True, text, time.time(), "sending")
        chat.msgs.append(msg)
        chat.last_ts = msg.ts
        if len(text.encode()) >= 5:
            self.known_plain.add(text.encode())
        # Save to local history
        if self.history:
            stored = StoredMessage(msg.id, True, text, msg.ts, "sending")
            self.history.append(peer, stored)
        self.refresh_list()
        self.chat.view.refresh(force_bottom=True)
        self._deliver(peer, msg)
        return True

    def _deliver(self, peer, msg):
        client = self.client

        def ok(resp):
            if resp.get("ok"):
                msg.status, msg.error = "sent", ""
            else:
                msg.status, msg.error = "failed", resp.get("error", "Not delivered")
            # Update local history
            if self.history:
                self.history.update_message_status(peer, msg.id, msg.status, msg.error)
            self._msg_changed(peer)

        def err(exc):
            msg.status, msg.error = "failed", self._friendly(exc)
            if self.history:
                self.history.update_message_status(peer, msg.id, msg.status, msg.error)
            self._msg_changed(peer)
            if isinstance(exc, (ChannelError, OSError)) and "not verified" not in str(exc).lower():
                self.connection_lost(self._friendly(exc))
        self.submit(lambda: client.send_message(peer, msg.text), ok, err)

    def _msg_changed(self, peer):
        self.refresh_list()
        if self.active == peer:
            self.chat.view.refresh()

    def retry(self, msg):
        if msg.status != "failed" or not self.active or not self.client:
            return
        msg.status, msg.error = "sending", ""
        if self.history:
            self.history.update_message_status(self.active, msg.id, "sending")
        self.chat.view.refresh()
        self._deliver(self.active, msg)

    def _update_title(self):
        n = sum(c.unread for c in self.chats.values())
        self.root.title(f"({n}) {APP_NAME}" if n else APP_NAME)

    # ---------------------------------------------------------- security
    def open_security(self):
        if self.security_win is not None:
            self.security_win.lift()
            return
        self.security_win = SecurityCenter(self)

    # ------------------------------------------------------------- close
    def _on_close(self):
        self._closing = True
        self._polling = False
        self.gen += 1
        client, self.client = self.client, None
        srv, self.server = self.server, None

        def cleanup():
            for fn in ((client.close if client else None), (srv.stop if srv else None)):
                try:
                    if fn:
                        fn()
                except Exception:
                    pass
        threading.Thread(target=cleanup, daemon=True).start()
        if self._pin_dir:
            try:
                self._pin_dir.cleanup()
            except OSError:
                pass
        self.root.destroy()


def _enable_hidpi():
    if os.name == "nt":
        try:
            import ctypes
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main():
    _enable_hidpi()
    root = tk.Tk()
    SuiteGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
