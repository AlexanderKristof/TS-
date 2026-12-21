#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TS Admin – TeamSpeak szerverkezelő ServerQuery-n keresztül.

Úgy látod és kezeled a szervert, hogy nem lépsz fel rá TeamSpeak klienssel:
a sima felhasználók nem látják, hogy figyeled a szervert.

Indítás: dupla kattintás a fájlra (Windows), vagy:  python ts_admin.pyw
Csak a Python alapcsomagja kell hozzá. SSH-s kapcsolathoz (10022-es port)
kell még a paramiko is:  pip install paramiko
"""

import json
import queue
import socket
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk

APP_NAME = "TS Admin"
CONFIG_DIR = Path.home() / ".ts_admin"
CONFIG_FILE = CONFIG_DIR / "profiles.json"

# ---------------------------------------------------------------------------
# ServerQuery protokoll
# ---------------------------------------------------------------------------

_ESCAPES = [
    ("\\", "\\\\"), ("/", "\\/"), (" ", "\\s"), ("|", "\\p"),
    ("\a", "\\a"), ("\b", "\\b"), ("\f", "\\f"), ("\n", "\\n"),
    ("\r", "\\r"), ("\t", "\\t"), ("\v", "\\v"),
]
_UNESCAPE = {e[1][1]: e[0] for e in _ESCAPES}


def escape(value) -> str:
    s = str(value)
    for raw, esc in _ESCAPES:
        s = s.replace(raw, esc)
    return s


def unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            out.append(_UNESCAPE.get(s[i + 1], s[i + 1]))
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def parse_line(line: str) -> list:
    """Egy válaszsort ('a=1 b=2|a=3 b=4') szótárak listájává alakít."""
    items = []
    for part in line.split("|"):
        entry = {}
        for token in part.split(" "):
            if not token:
                continue
            if "=" in token:
                k, v = token.split("=", 1)
                entry[k] = unescape(v)
            else:
                entry[token] = ""
        if entry:
            items.append(entry)
    return items


ERROR_TEXTS = {
    520: "Hibás felhasználónév vagy jelszó.",
    1024: "Ilyen virtuális szerver nem található (rossz szerver port?).",
    1281: "Nincs találat.",
    512: "A felhasználó már nincs a szerveren.",
    2568: "Nincs jogosultságod ehhez a művelethez.",
    3329: "Flood-védelem: a szerver ideiglenesen kitiltotta az IP-det, "
          "mert túl sok parancsot kapott. Várj pár percet, és állíts "
          "nagyobb frissítési időt.",
    3331: "A szerver ideiglenesen kitiltott (flood ban). Várj pár percet.",
}


class QueryError(Exception):
    def __init__(self, err_id: int, msg: str, extra: dict):
        self.id = err_id
        self.msg = msg
        self.extra = extra
        text = ERROR_TEXTS.get(err_id, msg)
        if extra.get("failed_permid"):
            text += f" (hiányzó jogosultság ID: {extra['failed_permid']})"
        if extra.get("extra_msg"):
            text += f" – {extra['extra_msg']}"
        super().__init__(f"{text}  [hiba {err_id}: {msg}]")


class RawTransport:
    """Sima (telnet) ServerQuery, általában a 10011-es port."""

    def __init__(self, host, port, timeout=15):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)

    def send(self, data: bytes):
        self.sock.sendall(data)

    def recv(self, timeout=None) -> bytes:
        old = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return b""
        finally:
            self.sock.settimeout(old)
        if not data:
            raise ConnectionError("A szerver bontotta a kapcsolatot.")
        return data

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class SshTransport:
    """Titkosított SSH ServerQuery, általában a 10022-es port."""

    def __init__(self, host, port, username, password, timeout=15):
        try:
            import paramiko
        except ImportError:
            raise RuntimeError(
                "Az SSH kapcsolathoz telepíteni kell a paramiko csomagot:\n"
                "  pip install paramiko\n"
                "(vagy válaszd a 'raw' protokollt a 10011-es porttal)")
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(host, port=port, username=username,
                            password=password, timeout=timeout,
                            look_for_keys=False, allow_agent=False)
        # PTY nélküli shell: így a szerver nem küldi vissza a parancsokat
        # és nem ír promptot, a válasz ugyanolyan, mint a raw kapcsolatnál.
        self.chan = self.client.get_transport().open_session()
        self.chan.invoke_shell()
        self.timeout = timeout
        self.chan.settimeout(timeout)

    def send(self, data: bytes):
        self.chan.sendall(data)

    def recv(self, timeout=None) -> bytes:
        self.chan.settimeout(timeout if timeout is not None else self.timeout)
        try:
            data = self.chan.recv(65536)
        except socket.timeout:
            return b""
        finally:
            self.chan.settimeout(self.timeout)
        if not data:
            raise ConnectionError("A szerver bontotta a kapcsolatot.")
        return data

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass


class TSQuery:
    def __init__(self, transport):
        self.t = transport
        self.buf = b""
        self.lock = threading.Lock()
        self._read_greeting()

    def _read_greeting(self):
        deadline = time.time() + 8
        while time.time() < deadline:
            self.buf += self.t.recv(timeout=0.5)
            if b"Welcome" in self.buf or b"welcome" in self.buf:
                break
        else:
            raise ConnectionError(
                "Nem TeamSpeak ServerQuery válaszolt ezen a porton.")
        # a köszöntés maradékát eldobjuk
        end = time.time() + 0.4
        while time.time() < end:
            self.buf += self.t.recv(timeout=0.2)
        self.buf = b""

    def _readline(self) -> str:
        while b"\n" not in self.buf:
            chunk = self.t.recv()
            if not chunk:
                raise TimeoutError("A szerver nem válaszolt időben.")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8", "replace").strip("\r")

    def cmd(self, name: str, *flags, **params) -> list:
        parts = [name]
        parts += [f"{k}={escape(v)}" for k, v in params.items()]
        parts += [f"-{f}" for f in flags]
        line = " ".join(parts) + "\n"
        with self.lock:
            self.t.send(line.encode("utf-8"))
            data = []
            while True:
                resp = self._readline()
                if not resp or resp.startswith("notify"):
                    continue
                if resp.startswith("error "):
                    err = parse_line(resp[6:])[0]
                    eid = int(err.get("id", "0"))
                    if eid == 0:
                        return data
                    if eid == 1281:  # üres eredmény
                        return []
                    raise QueryError(eid, err.get("msg", ""), err)
                data.extend(parse_line(resp))

    def close(self):
        try:
            with self.lock:
                self.t.send(b"quit\n")
        except Exception:
            pass
        self.t.close()


def connect(profile: dict, password: str) -> TSQuery:
    host = profile["host"].strip()
    qport = int(profile.get("query_port") or 10011)
    if profile.get("protocol") == "ssh":
        q = TSQuery(SshTransport(host, qport, profile["username"], password))
    else:
        q = TSQuery(RawTransport(host, qport))
        q.cmd("login", client_login_name=profile["username"],
              client_login_password=password)
    sid = str(profile.get("server_id") or "").strip()
    if sid:
        q.cmd("use", sid=sid)
    else:
        q.cmd("use", port=int(profile.get("server_port") or 9987))
    nick = (profile.get("nickname") or "").strip()
    if nick:
        try:
            q.cmd("clientupdate", client_nickname=nick)
        except QueryError:
            pass  # foglalt név vagy nincs jog – nem baj
    return q


# ---------------------------------------------------------------------------
# Segédfüggvények
# ---------------------------------------------------------------------------

def fmt_duration(ms) -> str:
    try:
        s = int(int(ms) / 1000)
    except (TypeError, ValueError):
        return ""
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}n {h}ó {m}p"
    if h:
        return f"{h}ó {m}p"
    if m:
        return f"{m}p {s}mp"
    return f"{s}mp"


def fmt_ts(ts) -> str:
    try:
        if int(ts) <= 0:
            return ""
        return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OSError):
        return ""


def pretty_channel_name(name: str) -> str:
    # [spacer], [cspacer], [*spacer] stb. előtagok eltávolítása
    if name.startswith("[") and "spacer" in name[:12] and "]" in name:
        rest = name.split("]", 1)[1]
        return rest if rest.strip() else "────────"
    return name


def order_channels(channels: list) -> list:
    """Csatornák fa-sorrendben: [(mélység, csatorna), ...]."""
    by_parent = {}
    for ch in channels:
        by_parent.setdefault(ch.get("pid", "0"), []).append(ch)
    result = []

    def walk(pid, depth):
        kids = by_parent.get(pid, [])
        # channel_order = a felette lévő testvér cid-je (0 = első)
        by_order = {k.get("channel_order", "0"): k for k in kids}
        ordered, prev, seen = [], "0", set()
        while prev in by_order and by_order[prev]["cid"] not in seen:
            ch = by_order[prev]
            seen.add(ch["cid"])
            ordered.append(ch)
            prev = ch["cid"]
        ordered += [k for k in kids if k["cid"] not in seen]
        for ch in ordered:
            result.append((depth, ch))
            walk(ch["cid"], depth + 1)

    walk("0", 0)
    return result


# ---------------------------------------------------------------------------
# Profilok
# ---------------------------------------------------------------------------

DEFAULT_PROFILE = {
    "name": "Új szerver", "host": "", "protocol": "raw", "query_port": 10011,
    "server_port": 9987, "server_id": "", "username": "", "password": "",
    "save_password": False, "nickname": "",
}


def load_profiles() -> list:
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        return [dict(DEFAULT_PROFILE, **p) for p in data.get("profiles", [])]
    except (OSError, ValueError):
        return []


def save_profiles(profiles: list):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    clean = []
    for p in profiles:
        p = dict(p)
        if not p.get("save_password"):
            p["password"] = ""
        clean.append(p)
    CONFIG_FILE.write_text(json.dumps({"profiles": clean}, indent=2,
                                      ensure_ascii=False), encoding="utf-8")


class ProfileDialog(tk.Toplevel):
    FIELDS = [
        ("name", "Profil neve"),
        ("host", "Szerver címe (IP vagy domain)"),
        ("protocol", "Protokoll"),
        ("query_port", "Query port"),
        ("server_port", "Szerver (hang) port"),
        ("server_id", "Virtuális szerver ID (nem kötelező)"),
        ("username", "Query felhasználónév"),
        ("password", "Query jelszó"),
        ("nickname", "Megjelenő név (pl. poke-nál)"),
    ]

    def __init__(self, master, profiles, on_save):
        super().__init__(master)
        self.title("Szerverprofilok")
        self.transient(master)
        self.profiles = [dict(p) for p in profiles]
        self.on_save = on_save
        self.current = None

        left = ttk.Frame(self, padding=8)
        left.pack(side="left", fill="y")
        self.listbox = tk.Listbox(left, width=24, height=14,
                                  exportselection=False)
        self.listbox.pack(fill="y", expand=True)
        self.listbox.bind("<<ListboxSelect>>", self._on_select)
        bf = ttk.Frame(left)
        bf.pack(fill="x", pady=(6, 0))
        ttk.Button(bf, text="Új", command=self._new).pack(side="left")
        ttk.Button(bf, text="Törlés", command=self._delete).pack(side="left",
                                                                 padx=4)

        right = ttk.Frame(self, padding=8)
        right.pack(side="left", fill="both", expand=True)
        self.vars = {}
        for row, (key, label) in enumerate(self.FIELDS):
            ttk.Label(right, text=label).grid(row=row, column=0, sticky="w",
                                              pady=2)
            var = tk.StringVar()
            self.vars[key] = var
            if key == "protocol":
                w = ttk.Combobox(right, textvariable=var, state="readonly",
                                 values=["raw", "ssh"], width=28)
                w.bind("<<ComboboxSelected>>", self._on_protocol)
            else:
                w = ttk.Entry(right, textvariable=var, width=31,
                              show="*" if key == "password" else "")
            w.grid(row=row, column=1, sticky="we", pady=2, padx=(8, 0))
        self.save_pw = tk.BooleanVar()
        ttk.Checkbutton(right, text="Jelszó mentése ezen a gépen "
                        "(titkosítatlanul)", variable=self.save_pw).grid(
            row=len(self.FIELDS), column=0, columnspan=2, sticky="w", pady=4)
        ttk.Label(right, foreground="#666", wraplength=380, justify="left",
                  text="raw = 10011-es port, ssh = 10022-es port. A szerver "
                       "portja az, amit a könyvjelzőben látsz a cím után "
                       "(alapból 9987). Ha a jelszót nem mented, minden "
                       "csatlakozáskor megkérdezi a program.").grid(
            row=len(self.FIELDS) + 1, column=0, columnspan=2, sticky="w")
        ttk.Button(right, text="Mentés és bezárás", command=self._save).grid(
            row=len(self.FIELDS) + 2, column=1, sticky="e", pady=(10, 0))

        self._refresh_list()
        if self.profiles:
            self.listbox.selection_set(0)
            self._load(0)
        else:
            self._new()
        self.grab_set()

    def _refresh_list(self):
        self.listbox.delete(0, "end")
        for p in self.profiles:
            self.listbox.insert("end", p["name"])

    def _store(self):
        if self.current is None or self.current >= len(self.profiles):
            return
        p = self.profiles[self.current]
        for key, var in self.vars.items():
            val = var.get().strip() if key != "password" else var.get()
            if key in ("query_port", "server_port"):
                try:
                    val = int(val)
                except ValueError:
                    val = DEFAULT_PROFILE[key]
            p[key] = val
        p["save_password"] = self.save_pw.get()
        self.listbox.delete(self.current)
        self.listbox.insert(self.current, p["name"])

    def _load(self, idx):
        self.current = idx
        p = self.profiles[idx]
        for key, var in self.vars.items():
            var.set(str(p.get(key, "")))
        self.save_pw.set(bool(p.get("save_password")))

    def _on_select(self, _e):
        sel = self.listbox.curselection()
        if not sel or sel[0] == self.current:
            return
        self._store()
        self._load(sel[0])

    def _on_protocol(self, _e):
        port = self.vars["query_port"].get()
        if self.vars["protocol"].get() == "ssh" and port in ("", "10011"):
            self.vars["query_port"].set("10022")
        elif self.vars["protocol"].get() == "raw" and port in ("", "10022"):
            self.vars["query_port"].set("10011")

    def _new(self):
        self._store()
        self.profiles.append(dict(DEFAULT_PROFILE))
        self._refresh_list()
        idx = len(self.profiles) - 1
        self.listbox.selection_clear(0, "end")
        self.listbox.selection_set(idx)
        self._load(idx)

    def _delete(self):
        if self.current is None or not self.profiles:
            return
        if not messagebox.askyesno("Törlés", "Biztosan törlöd ezt a "
                                   "profilt?", parent=self):
            return
        del self.profiles[self.current]
        self.current = None
        self._refresh_list()
        if self.profiles:
            self.listbox.selection_set(0)
            self._load(0)
        else:
            for var in self.vars.values():
                var.set("")

    def _save(self):
        self._store()
        for p in self.profiles:
            if not p["host"] or not p["username"]:
                messagebox.showerror(
                    "Hiányzó adat", f"A(z) '{p['name']}' profilnál add meg a "
                    "szerver címét és a felhasználónevet.", parent=self)
                return
        save_profiles(self.profiles)
        self.on_save(self.profiles)
        self.destroy()


# ---------------------------------------------------------------------------
# Fő ablak
# ---------------------------------------------------------------------------

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1100x700")
        self.minsize(800, 480)
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=22)

        self.profiles = load_profiles()
        self.query = None
        self.profile = None
        self.jobs = queue.Queue()
        self.results = queue.Queue()
        self.clients = {}
        self.channels = []
        self.groups = {}
        self.server = {}
        self.refresh_after = None
        self.refresh_count = 0
        self.refresh_busy = False

        threading.Thread(target=self._worker, daemon=True).start()
        self._build_ui()
        self._reload_profile_combo()
        self.after(100, self._poll_results)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        if not self.profiles:
            self.after(300, self._open_profiles)

    # ---- háttérszál ---------------------------------------------------
    def _worker(self):
        while True:
            fn, ok, fail = self.jobs.get()
            try:
                res = fn()
                self.results.put((ok, res))
            except Exception as e:  # noqa: BLE001
                self.results.put((fail, e))

    def bg(self, fn, ok=None, fail=None):
        self.jobs.put((fn, ok, fail or self._show_error))

    def _poll_results(self):
        try:
            while True:
                cb, val = self.results.get_nowait()
                if cb:
                    cb(val)
        except queue.Empty:
            pass
        self.after(80, self._poll_results)

    def _show_error(self, e):
        if isinstance(e, (ConnectionError, OSError, TimeoutError)) and \
                not isinstance(e, QueryError):
            self._set_disconnected(f"Kapcsolat megszakadt: {e}")
        messagebox.showerror(APP_NAME, str(e), parent=self)

    # ---- felület ------------------------------------------------------
    def _build_ui(self):
        top = ttk.Frame(self, padding=(8, 8, 8, 4))
        top.pack(fill="x")
        ttk.Label(top, text="Szerver:").pack(side="left")
        self.profile_var = tk.StringVar()
        self.profile_combo = ttk.Combobox(top, textvariable=self.profile_var,
                                          state="readonly", width=28)
        self.profile_combo.pack(side="left", padx=4)
        self.btn_connect = ttk.Button(top, text="Csatlakozás",
                                      command=self._connect)
        self.btn_connect.pack(side="left", padx=2)
        self.btn_disconnect = ttk.Button(top, text="Lecsatlakozás",
                                         command=self._disconnect,
                                         state="disabled")
        self.btn_disconnect.pack(side="left", padx=2)
        ttk.Button(top, text="Profilok…",
                   command=self._open_profiles).pack(side="left", padx=8)
        ttk.Label(top, text="Frissítés (mp):").pack(side="left", padx=(12, 2))
        self.interval = tk.IntVar(value=5)
        ttk.Spinbox(top, from_=3, to=120, width=4,
                    textvariable=self.interval).pack(side="left")
        bottom = ttk.Frame(self, padding=(8, 0, 8, 6))
        bottom.pack(side="bottom", fill="x")
        self.status = ttk.Label(bottom, text="Nincs kapcsolat",
                                foreground="#a00")
        self.status.pack(side="left")

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8, pady=4)

        # Élő nézet
        live = ttk.Frame(self.nb, padding=4)
        self.nb.add(live, text="Élő nézet")
        hdr = ttk.Frame(live)
        hdr.pack(fill="x")
        self.server_label = ttk.Label(hdr, text="", font=("TkDefaultFont", 11,
                                                          "bold"))
        self.server_label.pack(side="left")
        self.hide_empty = tk.BooleanVar(value=False)
        self.show_query = tk.BooleanVar(value=False)
        ttk.Checkbutton(hdr, text="Üres csatornák elrejtése",
                        variable=self.hide_empty,
                        command=self._render_tree).pack(side="right")
        ttk.Checkbutton(hdr, text="Query kliensek (botok) mutatása",
                        variable=self.show_query,
                        command=self._render_tree).pack(side="right", padx=8)

        cols = ("groups", "status", "idle", "country", "ip", "version")
        tf = ttk.Frame(live)
        tf.pack(fill="both", expand=True, pady=4)
        self.tree = ttk.Treeview(tf, columns=cols, selectmode="browse")
        heads = {"#0": ("Csatorna / felhasználó", 320),
                 "groups": ("Szervercsoportok", 200),
                 "status": ("Állapot", 150), "idle": ("Tétlen", 80),
                 "country": ("Ország", 55), "ip": ("IP", 120),
                 "version": ("Kliens", 120)}
        for c, (t, w) in heads.items():
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, stretch=(c in ("#0", "groups")))
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.tag_configure("channel", font=("TkDefaultFont", 9, "bold"))
        self.tree.tag_configure("spacer", foreground="#888")
        self.tree.tag_configure("away", foreground="#999")
        self.tree.tag_configure("query", foreground="#2a6fb0")
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<Double-1>", lambda e: self._act_info())

        actions = ttk.Frame(live)
        actions.pack(fill="x")
        for text, fn in [("Infó", self._act_info),
                         ("Privát üzenet", self._act_message),
                         ("Poke", self._act_poke),
                         ("Áthelyezés…", self._act_move),
                         ("Kick csatornából", self._act_kick_channel),
                         ("Kick szerverről", self._act_kick_server),
                         ("Ban…", self._act_ban)]:
            ttk.Button(actions, text=text, command=fn).pack(side="left",
                                                            padx=2)
        self.count_label = ttk.Label(actions, text="")
        self.count_label.pack(side="right")

        self.menu = tk.Menu(self, tearoff=0)
        for text, fn in [("Infó", self._act_info),
                         ("Privát üzenet…", self._act_message),
                         ("Poke…", self._act_poke),
                         ("Áthelyezés…", self._act_move), (None, None),
                         ("Kick csatornából…", self._act_kick_channel),
                         ("Kick szerverről…", self._act_kick_server),
                         ("Ban…", self._act_ban)]:
            if text is None:
                self.menu.add_separator()
            else:
                self.menu.add_command(label=text, command=fn)

        # Banlista
        bans = ttk.Frame(self.nb, padding=4)
        self.nb.add(bans, text="Banlista")
        bcols = ("banid", "name", "ip", "uid", "created", "duration",
                 "invoker", "reason")
        self.ban_tree = ttk.Treeview(bans, columns=bcols, show="headings")
        for c, (t, w) in {"banid": ("ID", 50), "name": ("Név", 140),
                          "ip": ("IP", 110), "uid": ("UID", 200),
                          "created": ("Létrehozva", 120),
                          "duration": ("Időtartam", 90),
                          "invoker": ("Kitiltotta", 110),
                          "reason": ("Indok", 200)}.items():
            self.ban_tree.heading(c, text=t)
            self.ban_tree.column(c, width=w)
        self.ban_tree.pack(fill="both", expand=True)
        bb = ttk.Frame(bans)
        bb.pack(fill="x", pady=4)
        ttk.Button(bb, text="Frissítés", command=self._load_bans).pack(
            side="left")
        ttk.Button(bb, text="Kijelölt ban feloldása",
                   command=self._unban).pack(side="left", padx=4)

        # Napló
        logf = ttk.Frame(self.nb, padding=4)
        self.nb.add(logf, text="Napló")
        self.log_text = tk.Text(logf, wrap="none", font=("Consolas", 9))
        lsb = ttk.Scrollbar(logf, orient="vertical",
                            command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=lsb.set)
        lb = ttk.Frame(logf)
        lb.pack(fill="x", side="bottom", pady=4)
        ttk.Button(lb, text="Napló betöltése (utolsó 100 sor)",
                   command=self._load_log).pack(side="left")
        self.log_text.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

        # Szerver
        srv = ttk.Frame(self.nb, padding=8)
        self.nb.add(srv, text="Szerver")
        self.info_text = tk.Text(srv, height=14, wrap="word")
        self.info_text.pack(fill="x")
        mf = ttk.LabelFrame(srv, text="Üzenet mindenkinek (szerver chat)",
                            padding=8)
        mf.pack(fill="x", pady=10)
        self.broadcast = ttk.Entry(mf)
        self.broadcast.pack(side="left", fill="x", expand=True)
        ttk.Button(mf, text="Küldés", command=self._send_broadcast).pack(
            side="left", padx=4)

        self.nb.bind("<<NotebookTabChanged>>", self._on_tab)

    def _reload_profile_combo(self):
        names = [p["name"] for p in self.profiles]
        self.profile_combo["values"] = names
        if names and self.profile_var.get() not in names:
            self.profile_var.set(names[0])

    def _open_profiles(self):
        def saved(profiles):
            self.profiles = profiles
            self._reload_profile_combo()
        ProfileDialog(self, self.profiles, saved)

    # ---- kapcsolat ----------------------------------------------------
    def _connect(self):
        name = self.profile_var.get()
        prof = next((p for p in self.profiles if p["name"] == name), None)
        if not prof:
            messagebox.showinfo(APP_NAME, "Előbb hozz létre egy profilt a "
                                "'Profilok…' gombbal.", parent=self)
            return
        pw = prof.get("password") if prof.get("save_password") else ""
        if not pw:
            pw = simpledialog.askstring(
                APP_NAME, f"Query jelszó ({prof['username']}):", show="*",
                parent=self)
            if pw is None:
                return
        self.status.config(text="Csatlakozás…", foreground="#a60")
        self.btn_connect.config(state="disabled")

        def job():
            q = connect(prof, pw)
            groups = {g["sgid"]: g["name"]
                      for g in q.cmd("servergrouplist")}
            return q, groups

        def ok(res):
            self.query, self.groups = res
            self.profile = prof
            self.refresh_count = 0
            self.status.config(text=f"Kapcsolódva: {prof['name']} "
                               "(láthatatlanul)", foreground="#070")
            self.btn_disconnect.config(state="normal")
            self._refresh()

        def fail(e):
            self.btn_connect.config(state="normal")
            self.status.config(text="Nincs kapcsolat", foreground="#a00")
            messagebox.showerror(APP_NAME, f"Nem sikerült csatlakozni:\n\n{e}",
                                 parent=self)

        self.bg(job, ok, fail)

    def _disconnect(self):
        q = self.query
        self._set_disconnected("Nincs kapcsolat")
        if q:
            self.bg(q.close, None, lambda e: None)

    def _set_disconnected(self, text):
        self.query = None
        if self.refresh_after:
            self.after_cancel(self.refresh_after)
            self.refresh_after = None
        self.refresh_busy = False
        self.status.config(text=text, foreground="#a00")
        self.btn_connect.config(state="normal")
        self.btn_disconnect.config(state="disabled")

    def _on_close(self):
        if self.query:
            try:
                self.query.close()
            except Exception:
                pass
        self.destroy()

    # ---- frissítés ----------------------------------------------------
    def _refresh(self):
        self.refresh_after = None
        q = self.query
        if not q or self.refresh_busy:
            return
        self.refresh_busy = True
        need_server = self.refresh_count % 6 == 0
        need_groups = self.refresh_count % 60 == 59
        self.refresh_count += 1

        def job():
            res = {
                "clients": q.cmd("clientlist", "uid", "away", "voice",
                                 "times", "groups", "info", "country", "ip"),
                "channels": q.cmd("channellist", "flags"),
            }
            if need_server:
                res["server"] = q.cmd("serverinfo")[0]
            if need_groups:
                res["groups"] = {g["sgid"]: g["name"]
                                 for g in q.cmd("servergrouplist")}
            return q, res

        def ok(val):
            src, res = val
            self.refresh_busy = False
            if src is not self.query:
                return
            self.clients = {c["clid"]: c for c in res["clients"]}
            self.channels = res["channels"]
            if "server" in res:
                self.server = res["server"]
                self._render_server()
            if "groups" in res:
                self.groups = res["groups"]
            self._render_tree()
            self._schedule_refresh()

        def fail(e):
            self.refresh_busy = False
            if isinstance(e, QueryError) and e.id not in (3329, 3331):
                self._schedule_refresh()
                self.status.config(text=f"Frissítési hiba: {e.msg}",
                                   foreground="#a60")
                return
            self._show_error(e)
            self._set_disconnected("Kapcsolat megszakadt")

        self.bg(job, ok, fail)

    def _schedule_refresh(self):
        if not self.query:
            return
        try:
            sec = max(3, int(self.interval.get()))
        except (tk.TclError, ValueError):
            sec = 5
        self.refresh_after = self.after(sec * 1000, self._refresh)

    def _client_status(self, c) -> str:
        st = []
        if c.get("client_away") == "1":
            msg = c.get("client_away_message", "")
            st.append(f"AFK{': ' + msg if msg else ''}")
        if c.get("client_flag_talking") == "1":
            st.append("beszél")
        if c.get("client_output_muted") == "1":
            st.append("hang némítva")
        elif c.get("client_input_muted") == "1":
            st.append("mikrofon némítva")
        if c.get("client_is_recording") == "1":
            st.append("FELVESZ")
        return ", ".join(st)

    def _render_tree(self):
        tree = self.tree
        sel = tree.selection()
        yview = tree.yview()[0]
        tree.delete(*tree.get_children())
        show_query = self.show_query.get()
        visible = [c for c in self.clients.values()
                   if show_query or c.get("client_type") != "1"]
        by_channel = {}
        for c in visible:
            by_channel.setdefault(c.get("cid"), []).append(c)

        # csatornák, amelyekben (vagy alattuk) van valaki
        parent_of = {ch["cid"]: ch.get("pid", "0") for ch in self.channels}
        occupied = set()
        for cid in by_channel:
            while cid and cid != "0" and cid not in occupied:
                occupied.add(cid)
                cid = parent_of.get(cid)

        for depth, ch in order_channels(self.channels):
            cid = ch["cid"]
            if self.hide_empty.get() and cid not in occupied:
                continue
            pid = ch.get("pid", "0")
            parent = f"c{pid}" if pid != "0" and tree.exists(f"c{pid}") \
                else ""
            raw_name = ch.get("channel_name", "")
            is_spacer = raw_name.startswith("[") and "spacer" in raw_name[:12]
            n = len(by_channel.get(cid, []))
            label = pretty_channel_name(raw_name) + (f"  ({n})" if n else "")
            tags = ("spacer",) if is_spacer else ("channel",)
            if ch.get("channel_flag_password") == "1":
                label += "  [jelszavas]"
            tree.insert(parent, "end", iid=f"c{cid}", text=label, open=True,
                        tags=tags)
            for c in sorted(by_channel.get(cid, []),
                            key=lambda x: x.get("client_nickname", "").lower()):
                groups = ", ".join(
                    self.groups.get(g, g) for g in
                    c.get("client_servergroups", "").split(",") if g)
                tags = ("query",) if c.get("client_type") == "1" else (
                    ("away",) if c.get("client_away") == "1" else ())
                tree.insert(
                    f"c{cid}", "end", iid=f"u{c['clid']}",
                    text=c.get("client_nickname", ""), tags=tags,
                    values=(groups, self._client_status(c),
                            fmt_duration(c.get("client_idle_time")),
                            c.get("client_country", ""),
                            c.get("connection_client_ip", ""),
                            c.get("client_platform", "")))
        for s in sel:
            if tree.exists(s):
                tree.selection_set(s)
        tree.yview_moveto(yview)
        humans = sum(1 for c in self.clients.values()
                     if c.get("client_type") != "1")
        self.count_label.config(
            text=f"Online: {humans} fő  ·  frissítve "
                 f"{datetime.now().strftime('%H:%M:%S')}")

    def _render_server(self):
        s = self.server
        name = s.get("virtualserver_name", "")
        online = int(s.get("virtualserver_clientsonline", 0)) - \
            int(s.get("virtualserver_queryclientsonline", 0))
        self.server_label.config(
            text=f"{name}   ({online}/{s.get('virtualserver_maxclients', '?')}"
                 f" fő)")
        up = fmt_duration(int(s.get("virtualserver_uptime", 0)) * 1000)
        lines = [
            ("Név", name),
            ("Verzió", f"{s.get('virtualserver_version', '')} "
                       f"({s.get('virtualserver_platform', '')})"),
            ("Online", f"{online} / {s.get('virtualserver_maxclients', '')}"),
            ("Query kliensek", s.get("virtualserver_queryclientsonline", "")),
            ("Csatornák", s.get("virtualserver_channelsonline", "")),
            ("Üzemidő", up),
            ("Port", s.get("virtualserver_port", "")),
            ("Üdvözlő üzenet", s.get("virtualserver_welcomemessage", "")),
            ("Csomagveszteség", s.get(
                "virtualserver_total_packetloss_total", "")),
            ("Átlagos ping", s.get("virtualserver_total_ping", "")),
        ]
        self.info_text.delete("1.0", "end")
        for k, v in lines:
            self.info_text.insert("end", f"{k}: {v}\n")

    def _on_tab(self, _e):
        tab = self.nb.index(self.nb.select())
        if tab == 1 and self.query:
            self._load_bans()

    # ---- műveletek ----------------------------------------------------
    def _selected_client(self):
        sel = self.tree.selection()
        if not sel or not sel[0].startswith("u"):
            messagebox.showinfo(APP_NAME, "Előbb jelölj ki egy felhasználót a "
                                "listában.", parent=self)
            return None
        c = self.clients.get(sel[0][1:])
        if not c or not self.query:
            return None
        return c

    def _on_right_click(self, e):
        iid = self.tree.identify_row(e.y)
        if iid and iid.startswith("u"):
            self.tree.selection_set(iid)
            self.menu.tk_popup(e.x_root, e.y_root)

    def _run(self, fn, done_text=None):
        q = self.query
        if not q:
            return

        def ok(_):
            if done_text:
                self.status.config(text=done_text, foreground="#070")
            self.after(300, self._quick_refresh)

        self.bg(lambda: fn(q), ok)

    def _quick_refresh(self):
        if self.refresh_after:
            self.after_cancel(self.refresh_after)
            self.refresh_after = None
        self._refresh()

    def _act_info(self):
        c = self._selected_client()
        if not c:
            return
        clid = c["clid"]

        def ok(info):
            info = info[0] if info else {}
            groups = ", ".join(self.groups.get(g, g) for g in
                               info.get("client_servergroups", "").split(",")
                               if g)
            rows = [
                ("Név", info.get("client_nickname")),
                ("Egyedi azonosító (UID)",
                 info.get("client_unique_identifier")),
                ("Adatbázis ID", info.get("client_database_id")),
                ("Szervercsoportok", groups),
                ("Ország", info.get("client_country")),
                ("IP-cím", info.get("connection_client_ip")),
                ("Online ennyi ideje",
                 fmt_duration(info.get("connection_connected_time"))),
                ("Tétlen", fmt_duration(info.get("client_idle_time"))),
                ("Első csatlakozás", fmt_ts(info.get("client_created"))),
                ("Összes csatlakozás", info.get("client_totalconnections")),
                ("Kliens", f"{info.get('client_version', '')} "
                           f"({info.get('client_platform', '')})"),
                ("Leírás", info.get("client_description")),
                ("AFK üzenet", info.get("client_away_message")),
            ]
            win = tk.Toplevel(self)
            win.title(f"Infó – {info.get('client_nickname', '')}")
            win.transient(self)
            txt = tk.Text(win, width=80, height=len(rows) + 1, wrap="word")
            txt.pack(fill="both", expand=True, padx=8, pady=8)
            for k, v in rows:
                txt.insert("end", f"{k}: {v or '-'}\n")
            txt.config(state="disabled")

        q = self.query
        self.bg(lambda: q.cmd("clientinfo", clid=clid), ok)

    def _act_message(self):
        c = self._selected_client()
        if not c:
            return
        msg = simpledialog.askstring(
            APP_NAME, f"Privát üzenet neki: {c['client_nickname']}\n"
            "(a te query neved alatt jelenik meg)", parent=self)
        if msg:
            self._run(lambda q: q.cmd("sendtextmessage", targetmode=1,
                                      target=c["clid"], msg=msg),
                      "Üzenet elküldve")

    def _act_poke(self):
        c = self._selected_client()
        if not c:
            return
        msg = simpledialog.askstring(
            APP_NAME, f"Poke üzenet neki: {c['client_nickname']}\n"
            "(max. 100 karakter)", parent=self)
        if msg is not None:
            self._run(lambda q: q.cmd("clientpoke", clid=c["clid"],
                                      msg=msg[:100]), "Poke elküldve")

    def _act_move(self):
        c = self._selected_client()
        if not c:
            return
        win = tk.Toplevel(self)
        win.title(f"Áthelyezés – {c['client_nickname']}")
        win.transient(self)
        lb = tk.Listbox(win, width=50, height=20)
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        cids = []
        for depth, ch in order_channels(self.channels):
            name = ch.get("channel_name", "")
            if name.startswith("[") and "spacer" in name[:12]:
                continue
            cids.append(ch["cid"])
            lb.insert("end", "    " * depth + pretty_channel_name(name))
            if ch["cid"] == c.get("cid"):
                lb.itemconfig("end", foreground="#888")

        def do():
            sel = lb.curselection()
            if not sel:
                return
            cid = cids[sel[0]]
            win.destroy()
            self._run(lambda q: q.cmd("clientmove", clid=c["clid"], cid=cid),
                      f"{c['client_nickname']} áthelyezve")

        lb.bind("<Double-1>", lambda e: do())
        ttk.Button(win, text="Áthelyezés ide", command=do).pack(pady=(0, 8))

    def _kick(self, reasonid, where):
        c = self._selected_client()
        if not c:
            return
        reason = simpledialog.askstring(
            APP_NAME, f"Kick {where}: {c['client_nickname']}\nIndok "
            "(nem kötelező):", parent=self)
        if reason is None:
            return
        self._run(lambda q: q.cmd("clientkick", clid=c["clid"],
                                  reasonid=reasonid, reasonmsg=reason[:40]),
                  f"{c['client_nickname']} kickelve")

    def _act_kick_channel(self):
        self._kick(4, "csatornából")

    def _act_kick_server(self):
        self._kick(5, "szerverről")

    def _act_ban(self):
        c = self._selected_client()
        if not c:
            return
        win = tk.Toplevel(self)
        win.title(f"Ban – {c['client_nickname']}")
        win.transient(self)
        frm = ttk.Frame(win, padding=10)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text=f"Kitiltás: {c['client_nickname']}",
                  font=("TkDefaultFont", 10, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w")
        durations = {"10 perc": 600, "1 óra": 3600, "1 nap": 86400,
                     "1 hét": 604800, "30 nap": 2592000, "Végleges": 0}
        dur = tk.StringVar(value="1 óra")
        ttk.Label(frm, text="Időtartam:").grid(row=1, column=0, sticky="w",
                                               pady=6)
        ttk.Combobox(frm, textvariable=dur, values=list(durations),
                     state="readonly", width=15).grid(row=1, column=1,
                                                      sticky="w")
        ttk.Label(frm, text="Indok:").grid(row=2, column=0, sticky="w")
        reason = ttk.Entry(frm, width=40)
        reason.grid(row=2, column=1, sticky="we")

        def do():
            secs = durations[dur.get()]
            r = reason.get()
            win.destroy()
            params = {"clid": c["clid"], "time": secs}
            if r:
                params["banreason"] = r
            self._run(lambda q: q.cmd("banclient", **params),
                      f"{c['client_nickname']} kitiltva ({dur.get()})")

        ttk.Button(frm, text="Kitiltás", command=do).grid(
            row=3, column=1, sticky="e", pady=(10, 0))

    def _send_broadcast(self):
        msg = self.broadcast.get().strip()
        if not msg or not self.query:
            return
        sid = self.server.get("virtualserver_id", "")

        def fn(q):
            params = {"targetmode": 3, "msg": msg}
            if sid:
                params["target"] = sid
            return q.cmd("sendtextmessage", **params)

        self._run(fn, "Szerverüzenet elküldve")
        self.broadcast.delete(0, "end")

    def _load_bans(self):
        q = self.query
        if not q:
            return

        def ok(bans):
            self.ban_tree.delete(*self.ban_tree.get_children())
            for b in bans:
                d = int(b.get("duration", 0) or 0)
                self.ban_tree.insert("", "end", iid=b["banid"], values=(
                    b.get("banid"), b.get("name") or b.get("lastnickname", ""),
                    b.get("ip", ""), b.get("uid", ""),
                    fmt_ts(b.get("created")),
                    "végleges" if d == 0 else fmt_duration(d * 1000),
                    b.get("invokername", ""), b.get("reason", "")))

        self.bg(lambda: q.cmd("banlist"), ok)

    def _unban(self):
        sel = self.ban_tree.selection()
        if not sel or not self.query:
            return
        if not messagebox.askyesno(APP_NAME, "Feloldod a kijelölt bant?",
                                   parent=self):
            return
        q, banid = self.query, sel[0]

        def ok(_):
            self.status.config(text="Ban feloldva", foreground="#070")
            self._load_bans()

        self.bg(lambda: q.cmd("bandel", banid=banid), ok)

    def _load_log(self):
        q = self.query
        if not q:
            return

        def ok(entries):
            self.log_text.delete("1.0", "end")
            for e in entries:
                if "l" in e:
                    self.log_text.insert("end", e["l"] + "\n")
            self.log_text.see("end")

        self.bg(lambda: q.cmd("logview", lines=100, reverse=0, instance=0),
                ok)


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
