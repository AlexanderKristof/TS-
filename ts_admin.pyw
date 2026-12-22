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

import ipaddress
import json
import os
import platform
import queue
import secrets
import shutil
import socket
import string
import subprocess
import tarfile
import threading
import time
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape
import zipfile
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
    524: "Túl sok parancs túl gyorsan (flood-védelem). Állíts nagyobb "
         "frissítési időt, vagy várj pár másodpercet.",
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
        got = False
        while time.time() < deadline:
            try:
                self.buf += self.t.recv(timeout=0.5)
            except ConnectionError:
                raise ConnectionError(
                    "A szerver fogadta, majd rögtön bontotta a lekérdező "
                    "kapcsolatot. Leggyakoribb okok:\n\n"
                    "• Flood-tiltás: ha az előbb többször próbálkoztál "
                    "(vagy a lopakodó mód sűrűn kapcsolódott), a szerver pár "
                    "percre kitiltotta az IP-det. Várj 5–10 percet, és ne "
                    "nyomkodd a Csatlakozást.\n"
                    "• A szerver csak engedélyezett IP-kről enged lekérdezést "
                    "(query engedélylista). Bérelt szervernél ezt a "
                    "szolgáltató állítja be.\n"
                    "• Bérelt/hostolt szervereknél a külső ServerQuery gyakran "
                    "le van tiltva – ekkor kívülről egyáltalán nem lehet így "
                    "csatlakozni.")
            if b"Welcome" in self.buf or b"welcome" in self.buf:
                got = True
                break
        if not got:
            raise ConnectionError(
                "Nem TeamSpeak ServerQuery válaszolt ezen a porton. "
                "Ellenőrizd a lekérdező portot (általában 10011 a raw, 10022 "
                "az ssh) – a hangport (pl. 9987 vagy a bérelt 6969) NEM "
                "ide való.")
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


def _find_server_id(q: TSQuery, port: int) -> str:
    """Megkeresi a virtuális szervert, ha a port alapján nem található."""
    # 1) a TeamSpeak kliensben létrehozott query login ahhoz a szerverhez
    #    tartozik, amelyiken létrehoztad
    try:
        origin = q.cmd("whoami")[0].get("client_origin_server_id", "0")
        if origin and origin != "0":
            return origin
    except QueryError:
        pass
    # 2) a szerverlista alapján
    try:
        servers = q.cmd("serverlist")
    except QueryError:
        servers = []
    for srv in servers:
        if srv.get("virtualserver_port") == str(port):
            return srv["virtualserver_id"]
    if len(servers) == 1:
        return servers[0]["virtualserver_id"]
    if servers:
        lst = "\n".join(f"  ID {s_['virtualserver_id']}: "
                        f"{s_.get('virtualserver_name', '')} (port "
                        f"{s_.get('virtualserver_port', '?')})"
                        for s_ in servers)
        raise RuntimeError(
            f"A {port}-es porton nincs szerver. Ezek érhetők el – írd be a "
            f"megfelelő számot a profilban a 'Virtuális szerver ID' "
            f"mezőbe:\n{lst}")
    raise RuntimeError(
        f"A {port}-es porton nem található szerver, és a szerverlistát sem "
        "tudtam lekérni. Próbáld meg a profilban a 'Virtuális szerver ID' "
        "mezőbe beírni: 1")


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
    port = int(profile.get("server_port") or 9987)
    if sid:
        q.cmd("use", sid=sid)
    else:
        try:
            q.cmd("use", port=port)
        except QueryError as e:
            if e.id != 1024:
                raise
            # A kívülről látható port (pl. bérelt szervernél) nem mindig
            # egyezik a belsővel – megkeressük a szervert másképp.
            q.cmd("use", sid=_find_server_id(q, port))
    nick = (profile.get("nickname") or "").strip()
    if nick:
        try:
            q.cmd("clientupdate", client_nickname=nick)
        except QueryError:
            pass  # foglalt név vagy nincs jog – nem baj
    return q


class StealthQuery:
    """Lopakodó mód: nem marad bent a szerveren. Minden feladathoz (frissítés,
    üzenet, áthelyezés…) csak egy pillanatra lép be, utána azonnal kilép,
    így a szerver kliensszámlálójában szinte soha nem látszik."""

    def __init__(self, profile: dict, password: str):
        self.profile = profile
        self.password = password
        self.q = None

    def cmd(self, *args, **kwargs):
        if self.q is None:
            self.q = connect(self.profile, self.password)
        try:
            return self.q.cmd(*args, **kwargs)
        except (OSError, ConnectionError, TimeoutError):
            self.release()
            raise

    def release(self):
        if self.q is not None:
            q, self.q = self.q, None
            q.close()

    def close(self):
        self.release()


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
    "save_password": False, "nickname": "", "autoconnect": False,
    "own": False, "stealth": False,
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


def choose(parent, title, text, options):
    """Saját kérdőablak megnevezett gombokkal. A választott gomb
    sorszámát adja vissza, vagy None-t, ha bezárták az ablakot."""
    win = tk.Toplevel(parent)
    win.title(title)
    win.transient(parent)
    win.resizable(False, False)
    result = {"v": None}
    frm = ttk.Frame(win, padding=16)
    frm.pack(fill="both", expand=True)
    ttk.Label(frm, text=text, justify="left", wraplength=420).pack(
        anchor="w", pady=(0, 14))
    row = ttk.Frame(frm)
    row.pack(anchor="e")

    def pick(i):
        result["v"] = i
        win.destroy()

    for i, label in enumerate(options):
        ttk.Button(row, text=label, command=lambda i=i: pick(i)).pack(
            side="left", padx=4)
    win.bind("<Escape>", lambda e: win.destroy())
    apply_to = getattr(parent, "apply_theme_to", None)
    if apply_to:
        apply_to(win)
    win.update_idletasks()
    x = parent.winfo_rootx() + (parent.winfo_width() - win.winfo_width()) // 2
    y = parent.winfo_rooty() + (parent.winfo_height() -
                                win.winfo_height()) // 3
    win.geometry(f"+{max(0, x)}+{max(0, y)}")
    win.grab_set()
    parent.wait_window(win)
    return result["v"]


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
        self.autoconnect = tk.BooleanVar()
        ttk.Checkbutton(right, text="Automatikus csatlakozás, amikor a "
                        "program elindul (mentett jelszó kell)",
                        variable=self.autoconnect).grid(
            row=len(self.FIELDS) + 3, column=0, columnspan=2, sticky="w")
        self.stealth = tk.BooleanVar()
        ttk.Checkbutton(right, text="Lopakodó mód: nem marad bent, csak "
                        "frissítéskor lép be egy pillanatra (nem növeli a "
                        "kliensszámot)", variable=self.stealth).grid(
            row=len(self.FIELDS) + 4, column=0, columnspan=2, sticky="w")
        ttk.Label(right, style="Muted.TLabel", wraplength=380, justify="left",
                  text="Lopakodó módban minden frissítés egy rövid belépés a "
                       "szerver naplójában – állíts 10–15 mp-es frissítést."
                  ).grid(row=len(self.FIELDS) + 5, column=0, columnspan=2,
                         sticky="w")
        ttk.Label(right, style="Muted.TLabel", wraplength=380, justify="left",
                  text="raw = 10011-es port, ssh = 10022-es port. A szerver "
                       "portja az, amit a könyvjelzőben látsz a cím után "
                       "(alapból 9987). Ha a jelszót nem mented, minden "
                       "csatlakozáskor megkérdezi a program.").grid(
            row=len(self.FIELDS) + 1, column=0, columnspan=2, sticky="w")
        ttk.Button(right, text="Mentés és bezárás", command=self._save).grid(
            row=len(self.FIELDS) + 6, column=1, sticky="e", pady=(10, 0))

        self._refresh_list()
        if self.profiles:
            self.listbox.selection_set(0)
            self._load(0)
        else:
            self._new()
        apply_to = getattr(master, "apply_theme_to", None)
        if apply_to:
            apply_to(self)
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
        p["autoconnect"] = self.autoconnect.get()
        p["stealth"] = self.stealth.get()
        if p["autoconnect"]:
            for other in self.profiles:
                if other is not p:
                    other["autoconnect"] = False
        self.listbox.delete(self.current)
        self.listbox.insert(self.current, p["name"])

    def _load(self, idx):
        self.current = idx
        p = self.profiles[idx]
        for key, var in self.vars.items():
            var.set(str(p.get(key, "")))
        self.save_pw.set(bool(p.get("save_password")))
        self.autoconnect.set(bool(p.get("autoconnect")))
        self.stealth.set(bool(p.get("stealth")))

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
        if choose(self, "Törlés", "Biztosan törlöd ezt a profilt?",
                  ["Törlés", "Mégse"]) != 0:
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
# Saját szerver (a saját gépeden futó TeamSpeak 3 szerver)
# ---------------------------------------------------------------------------

TS_SERVER_VERSION = "3.13.9"
DOWNLOAD_BASE = "https://files.teamspeak-services.com/releases/server/{v}/"
OWN_FILE = CONFIG_DIR / "own_server.json"
MAX_SLOTS = 12

OWN_DEFAULT = {
    "install_dir": str(Path.home() / "TS Admin szerver"),
    "version": "", "license_accepted": False, "admin_password": "",
    "name": "Saját TeamSpeak szerver", "maxclients": MAX_SLOTS,
    "join_password": "", "voice_port": 9987, "filetransfer_port": 30033,
    "query_port": 10011, "autostart": False, "duckdns_domain": "",
    "duckdns_token": "", "admin_token": "", "windows_autostart": False,
    "remote_manage": False,
}


def load_own() -> dict:
    try:
        data = json.loads(OWN_FILE.read_text(encoding="utf-8"))
        return dict(OWN_DEFAULT, **data)
    except (OSError, ValueError):
        return dict(OWN_DEFAULT)


def save_own(cfg: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    OWN_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False),
                        encoding="utf-8")


def server_package(version=TS_SERVER_VERSION):
    """(letöltendő fájl neve, futtatható fájl neve) az aktuális rendszerhez."""
    system = platform.system()
    if system == "Windows":
        return f"teamspeak3-server_win64-{version}.zip", "ts3server.exe"
    if system == "Linux":
        return f"teamspeak3-server_linux_amd64-{version}.tar.bz2", "ts3server"
    if system == "Darwin":
        return f"teamspeak3-server_mac-{version}.zip", "ts3server"
    raise RuntimeError(f"Ezen a rendszeren ({system}) nem tudom telepíteni a "
                       "szervert.")


def own_exe(cfg) -> Path:
    return Path(cfg["install_dir"]) / server_package()[1]


def own_installed(cfg) -> bool:
    try:
        return own_exe(cfg).is_file()
    except RuntimeError:
        return False


def install_server(cfg: dict, progress=lambda done, total: None):
    """Letölti és kicsomagolja a hivatalos TeamSpeak 3 szervert.
    Frissítésnél az adatbázis (beállítások, csatornák) megmarad."""
    fname, exe = server_package()
    url = DOWNLOAD_BASE.format(v=TS_SERVER_VERSION) + fname
    target = Path(cfg["install_dir"])
    target.mkdir(parents=True, exist_ok=True)
    archive = target / ("_letoltes_" + fname)
    unpack = target / "_kicsomagolas"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": APP_NAME})
        with urllib.request.urlopen(req, timeout=30) as r, \
                open(archive, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                progress(done, total)
        shutil.rmtree(unpack, ignore_errors=True)
        if fname.endswith(".zip"):
            with zipfile.ZipFile(archive) as z:
                z.extractall(unpack)
        else:
            with tarfile.open(archive) as t:
                if hasattr(tarfile, "data_filter"):
                    t.extractall(unpack, filter="data")
                else:
                    t.extractall(unpack)
        found = [p for p in unpack.rglob(exe) if p.is_file()]
        if not found:
            raise RuntimeError("A letöltött csomagban nem találom a "
                               "szervert.")
        src = found[0].parent
        for item in src.iterdir():
            dest = target / item.name
            if dest.is_dir():
                shutil.rmtree(dest)
            elif dest.exists():
                dest.unlink()
            shutil.move(str(item), str(dest))
    finally:
        shutil.rmtree(unpack, ignore_errors=True)
        try:
            archive.unlink()
        except OSError:
            pass
    exe_path = target / exe
    if platform.system() != "Windows":
        exe_path.chmod(0o755)
    cfg["version"] = TS_SERVER_VERSION


def own_running(cfg) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(cfg["query_port"])),
                                      timeout=0.4):
            return True
    except OSError:
        return False


def server_command(cfg) -> list:
    return [
        str(own_exe(cfg)), "license_accepted=1",
        f"serveradmin_password={cfg['admin_password']}",
        f"default_voice_port={cfg['voice_port']}",
        "query_ip=127.0.0.1", f"query_port={cfg['query_port']}",
        "filetransfer_ip=0.0.0.0",
        f"filetransfer_port={cfg['filetransfer_port']}",
    ] + ([
        # távoli kezelés: titkosított SSH query a helyi hálózat felé
        "query_protocols=raw,ssh", "query_ssh_ip=0.0.0.0",
        f"query_ssh_port={REMOTE_QUERY_PORT}",
    ] if cfg.get("remote_manage") else ["query_protocols=raw"])


def start_server(cfg: dict):
    """Elindítja a szervert a háttérben (ablak nélkül), és megvárja,
    amíg elérhető lesz."""
    if not cfg.get("admin_password"):
        alphabet = string.ascii_letters + string.digits
        cfg["admin_password"] = "".join(secrets.choice(alphabet)
                                        for _ in range(16))
    folder = Path(cfg["install_dir"])
    (folder / ".ts3server_license_accepted").touch()
    write_allowlist(cfg)
    if is_windows():
        write_start_script(cfg)
    env = os.environ.copy()
    lib_var = {"Linux": "LD_LIBRARY_PATH",
               "Darwin": "DYLD_LIBRARY_PATH"}.get(platform.system())
    if lib_var:
        env[lib_var] = str(folder) + os.pathsep + env.get(lib_var, "")
    log = open(folder / "ts_admin_inditas.log", "ab")
    kwargs = dict(cwd=str(folder), stdout=log, stderr=subprocess.STDOUT,
                  stdin=subprocess.DEVNULL, env=env)
    if platform.system() == "Windows":
        # nincs fekete ablak, és a program bezárása után is futhat tovább
        kwargs["creationflags"] = 0x08000000 | 0x00000200
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(server_command(cfg), **kwargs)
    log.close()
    deadline = time.time() + 60
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if own_running(cfg):
            # pár másodpercig figyeljük, hogy nem áll-e le rögtön
            for _ in range(6):
                time.sleep(0.5)
                if proc.poll() is not None:
                    break
            else:
                return proc
        time.sleep(0.5)
    if proc.poll() is None:
        raise RuntimeError("A szerver nem indult el 60 másodperc alatt.")
    log_text = ""
    try:
        files = [folder / "ts_admin_inditas.log"] + sorted(
            (folder / "logs").glob("*.log"),
            key=lambda x: x.stat().st_mtime)[-2:]
        for f in files:
            if f.exists():
                log_text += f.read_text(errors="replace")[-20000:]
    except OSError:
        pass
    if "already running instance" in log_text:
        raise RuntimeError(
            "Ezen a gépen már fut egy másik TeamSpeak szerver. Ingyenes "
            "licenccel egyszerre csak egy futhat – állítsd le a másikat.")
    if "bind failed" in log_text or "Address in use" in log_text:
        raise RuntimeError(
            "A szerver portja foglalt (valószínűleg már fut egy TeamSpeak "
            "szerver vagy más program ugyanezen a porton).")
    raise RuntimeError(
        "A szerver leállt indulás közben. Részletek: "
        f"{folder / 'ts_admin_inditas.log'} és a 'logs' mappa.")


def own_query(cfg) -> TSQuery:
    q = TSQuery(RawTransport("127.0.0.1", int(cfg["query_port"])))
    q.cmd("login", client_login_name="serveradmin",
          client_login_password=cfg["admin_password"])
    return q


def _token_cmds(q, sgid):
    """Admin kulcs létrehozása (új és régi parancsnévvel is)."""
    for name in ("tokenadd", "privilegekeyadd"):
        try:
            res = q.cmd(name, tokentype=0, tokenid1=sgid, tokenid2=0,
                        tokendescription="TS Admin – saját admin kulcs")
            return res[0]["token"]
        except QueryError as e:
            last = e
    raise last


def _token_exists(q, token) -> bool:
    for name in ("tokenlist", "privilegekeylist"):
        try:
            return any(t.get("token") == token for t in q.cmd(name))
        except QueryError:
            continue
    return True


def configure_server(cfg: dict, new_token=False) -> dict:
    """Beállítja a nevet, a létszámot, a jelszót, és gondoskodik róla,
    hogy legyen admin kulcs a saját TeamSpeak kliensedhez."""
    q = own_query(cfg)
    try:
        servers = q.cmd("serverlist")
        if not servers:
            res = q.cmd("servercreate", virtualserver_name=cfg["name"],
                        virtualserver_port=cfg["voice_port"])[0]
            sid = res["sid"]
        else:
            sid = servers[0]["virtualserver_id"]
            if servers[0].get("virtualserver_status") != "online":
                q.cmd("serverstart", sid=sid)
        q.cmd("use", sid=sid)
        slots = max(1, min(MAX_SLOTS, int(cfg["maxclients"])))
        q.cmd("serveredit", virtualserver_name=cfg["name"],
              virtualserver_maxclients=slots,
              virtualserver_reserved_slots=0,
              virtualserver_password=cfg.get("join_password", ""))
        used = False
        if cfg.get("admin_token") and not _token_exists(q, cfg["admin_token"]):
            cfg["admin_token"] = ""
            used = True
        if new_token or (not cfg.get("admin_token") and not used and
                         not cfg.get("admin_token_used")):
            groups = q.cmd("servergrouplist")
            admin = next((g["sgid"] for g in groups
                          if g.get("type") == "1" and
                          g.get("name") == "Server Admin"), None)
            if admin is None:
                admin = next((g["sgid"] for g in groups
                              if g.get("type") == "1" and
                              "admin" in g.get("name", "").lower()), "6")
            cfg["admin_token"] = _token_cmds(q, admin)
            cfg["admin_token_used"] = False
        elif used:
            cfg["admin_token_used"] = True
        info = q.cmd("serverinfo")[0]
        return {"sid": sid, "online": int(info.get(
            "virtualserver_clientsonline", 0)) - int(info.get(
                "virtualserver_queryclientsonline", 0))}
    finally:
        q.close()


def stop_server(cfg: dict, proc=None):
    try:
        q = own_query(cfg)
        q.cmd("serverprocessstop")
        q.t.close()
    except Exception:
        if proc is None:
            raise
    deadline = time.time() + 15
    while time.time() < deadline and own_running(cfg):
        time.sleep(0.3)
    if proc is not None:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


# ---- hálózat: saját IP, DuckDNS, UPnP ------------------------------------

_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # nem küld csomagot, csak útvonalat keres
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def public_ip() -> str:
    with urllib.request.urlopen("https://api.ipify.org", timeout=10) as r:
        return r.read().decode().strip()


def duckdns_name(domain: str) -> str:
    d = domain.strip().lower()
    for prefix in ("https://", "http://"):
        if d.startswith(prefix):
            d = d[len(prefix):]
    d = d.strip("/")
    if d.endswith(".duckdns.org"):
        d = d[:-len(".duckdns.org")]
    return d


def duckdns_update(domain: str, token: str):
    sub = duckdns_name(domain)
    if not sub or not token.strip():
        raise RuntimeError("Add meg a DuckDNS nevet és a tokent.")
    url = "https://www.duckdns.org/update?" + urllib.parse.urlencode(
        {"domains": sub, "token": token.strip(), "ip": ""})
    with urllib.request.urlopen(url, timeout=15) as r:
        answer = r.read().decode().strip()
    if not answer.startswith("OK"):
        raise RuntimeError("A DuckDNS nem fogadta el: ellenőrizd, hogy a név "
                           "és a token pontosan egyezik-e a duckdns.org "
                           "oldalon látottal.")


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr in ipaddress.ip_network("100.64.0.0/10")


def upnp_find_gateway(timeout=3.0):
    """Megkeresi a routert UPnP-vel. (vezérlő URL, szolgáltatás típus)."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           "MAN: \"ssdp:discover\"\r\nMX: 2\r\n"
           "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                         socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    locations = []
    try:
        sock.sendto(msg.encode(), ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = sock.recvfrom(65536)
            except socket.timeout:
                break
            for line in data.decode(errors="replace").split("\r\n"):
                if line.lower().startswith("location:"):
                    loc = line.split(":", 1)[1].strip()
                    if loc not in locations:
                        locations.append(loc)
    finally:
        sock.close()
    for loc in locations:
        gw = upnp_gateway_from_location(loc)
        if gw:
            return gw
    return None


def upnp_gateway_from_location(loc):
    """A router leírásából kikeresi a port-nyitásra használható szolgáltatást."""
    try:
        with _DIRECT.open(loc, timeout=5) as r:
            xml = r.read()
        root = ET.fromstring(xml)
    except Exception:
        return None
    base = loc
    for el in root.iter():
        if el.tag.endswith("URLBase") and el.text:
            base = el.text.strip()
    for svc in root.iter():
        if not svc.tag.endswith("service"):
            continue
        stype = ctrl = None
        for child in svc:
            if child.tag.endswith("serviceType"):
                stype = (child.text or "").strip()
            elif child.tag.endswith("controlURL"):
                ctrl = (child.text or "").strip()
        if stype and ctrl and ("WANIPConnection" in stype or
                               "WANPPPConnection" in stype):
            return urllib.parse.urljoin(base, ctrl), stype
    return None


def upnp_call(ctrl, stype, action, args=None) -> dict:
    body = "".join(f"<{k}>{v}</{k}>" for k, v in (args or {}).items())
    envelope = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f'<s:Body><u:{action} xmlns:u="{stype}">{body}</u:{action}>'
        '</s:Body></s:Envelope>')
    req = urllib.request.Request(ctrl, data=envelope.encode(), headers={
        "Content-Type": 'text/xml; charset="utf-8"',
        "SOAPAction": f'"{stype}#{action}"'})
    try:
        with _DIRECT.open(req, timeout=8) as r:
            xml = r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"A router elutasította ({action}, "
                           f"HTTP {e.code}).") from None
    out = {}
    for el in ET.fromstring(xml).iter():
        tag = el.tag.split("}")[-1]
        if tag.startswith("New"):
            out[tag] = (el.text or "").strip()
    return out


def upnp_open_ports(cfg) -> dict:
    gw = upnp_find_gateway()
    if not gw:
        raise RuntimeError(
            "Nem találtam UPnP-t támogató routert. Vagy ki van kapcsolva a "
            "routeren, vagy nem tudja – ilyenkor kézzel kell beállítani a "
            "port-továbbítást (lásd az útmutatót).")
    ctrl, stype = gw
    me = local_ip()
    for port, proto in ((cfg["voice_port"], "UDP"),
                        (cfg["filetransfer_port"], "TCP")):
        upnp_call(ctrl, stype, "AddPortMapping", {
            "NewRemoteHost": "", "NewExternalPort": port,
            "NewProtocol": proto, "NewInternalPort": port,
            "NewInternalClient": me, "NewEnabled": 1,
            "NewPortMappingDescription": "TeamSpeak (TS Admin)",
            "NewLeaseDuration": 0})
    wan = ""
    try:
        wan = upnp_call(ctrl, stype, "GetExternalIPAddress").get(
            "NewExternalIPAddress", "")
    except Exception:
        pass
    return {"local_ip": me, "wan_ip": wan}


# ---- folyamatos üzem: indulás a Windows-zal, távoli kezelés ---------------

TASK_SERVER = "TS Admin\\TeamSpeak szerver"
TASK_DUCK = "TS Admin\\DuckDNS frissites"
REMOTE_QUERY_PORT = 10022
LAN_RANGES = ["127.0.0.1", "::1", "10.0.0.0/8", "172.16.0.0/12",
              "192.168.0.0/16"]


def is_windows() -> bool:
    return platform.system() == "Windows"


def write_allowlist(cfg):
    """Flood-védelem alóli kivétel: a saját gép, és távoli kezelésnél a
    helyi hálózat (különben a gyakori frissítés miatt kitilthatna)."""
    ips = LAN_RANGES if cfg.get("remote_manage") else ["127.0.0.1"]
    (Path(cfg["install_dir"]) / "query_ip_allowlist.txt").write_text(
        "\n".join(ips) + "\n", encoding="ascii")


def write_start_script(cfg) -> Path:
    """Indító fájl, amit a Windows feladatütemező futtat gépinduláskor."""
    folder = Path(cfg["install_dir"])
    args = " ".join(server_command(cfg)[1:])
    script = folder / "ts_szerver_inditas.cmd"
    script.write_text(
        "@echo off\r\n"
        "rem A TS Admin hozta letre. Ne szerkeszd, a program felulirja.\r\n"
        "cd /d \"%~dp0\"\r\n"
        "if not exist \".ts3server_license_accepted\" "
        "type nul > \".ts3server_license_accepted\"\r\n"
        f"\"%~dp0{own_exe(cfg).name}\" {args}\r\n", encoding="utf-8")
    return script


def write_duck_script(cfg) -> Path:
    """DuckDNS frissítő, amit a Windows 5 percenként futtat (a program
    nélkül is)."""
    folder = Path(cfg["install_dir"])
    script = folder / "duckdns_frissites.cmd"
    sub = duckdns_name(cfg.get("duckdns_domain", ""))
    token = (cfg.get("duckdns_token") or "").strip()
    lines = ["@echo off",
             "rem A TS Admin hozta letre. Ne szerkeszd, a program felulirja."]
    if sub and token:
        url = "https://www.duckdns.org/update?" + urllib.parse.urlencode(
            {"domains": sub, "token": token, "ip": ""})
        url = url.replace("%", "%%")  # parancsfájlban a % különleges jel
        lines.append(f"\"%SystemRoot%\\System32\\curl.exe\" -s -o "
                     f"\"%~dp0duckdns_valasz.txt\" \"{url}\"")
    else:
        lines.append("rem Nincs beallitva DuckDNS.")
    script.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
    return script


def windows_user() -> str:
    user = os.environ.get("USERNAME", "")
    domain = os.environ.get("USERDOMAIN", "")
    return f"{domain}\\{user}" if domain else user


def _task_xml(description, triggers, command, workdir) -> str:
    """Feladatütemező XML. A szerver a saját felhasználóddal fut, jelszó
    tárolása nélkül (S4U), bejelentkezés nélkül is; nincs 3 napos időkorlát,
    és akkumulátorról is fut."""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{xml_escape(description)}</Description>
  </RegistrationInfo>
  <Triggers>
{triggers}
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{xml_escape(windows_user())}</UserId>
      <LogonType>S4U</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{xml_escape(str(command))}"</Command>
      <WorkingDirectory>{xml_escape(str(workdir))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _firewall_rules(cfg):
    rules = [("TS Admin - TeamSpeak hang (UDP)", "UDP", cfg["voice_port"],
              "any"),
             ("TS Admin - TeamSpeak fajlatvitel (TCP)", "TCP",
              cfg["filetransfer_port"], "any")]
    if cfg.get("remote_manage"):
        rules.append(("TS Admin - TeamSpeak tavoli kezeles (TCP)", "TCP",
                      REMOTE_QUERY_PORT, "localsubnet"))
    return rules


ALL_FW_RULE_NAMES = ["TS Admin - TeamSpeak hang (UDP)",
                     "TS Admin - TeamSpeak fajlatvitel (TCP)",
                     "TS Admin - TeamSpeak tavoli kezeles (TCP)"]


def _run_elevated(script: Path, marker: Path, log: Path, timeout=120):
    """Rendszergazdaként futtat egy .cmd fájlt (a Windows rákérdez)."""
    import ctypes
    for f in (marker, log):
        try:
            f.unlink()
        except OSError:
            pass
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", "cmd.exe", f'/c ""{script}""', None, 0)
    if rc <= 32:
        raise RuntimeError("Nem kaptam rendszergazdai engedélyt. Amikor a "
                           "Windows megkérdezi, hogy engedélyezed-e a "
                           "módosítást, nyomj 'Igen'-t.")
    deadline = time.time() + timeout
    while time.time() < deadline:
        if marker.exists():
            time.sleep(0.3)
            result = marker.read_text(errors="replace").strip()
            details = log.read_text(errors="replace") if log.exists() else ""
            if result.startswith("OK"):
                return details
            raise RuntimeError("A beállítás nem sikerült. Részletek:\n\n"
                               + details[-1500:])
        time.sleep(0.5)
    raise RuntimeError("Nem jött válasz a beállításból (lejárt az idő).")


def windows_autostart(cfg, enable: bool) -> str:
    """Be- vagy kikapcsolja, hogy a szerver (és a DuckDNS frissítés) a
    Windows indulásakor magától induljon, bejelentkezés nélkül is."""
    if not is_windows():
        raise RuntimeError("Ez a funkció csak Windowson érhető el.")
    folder = Path(cfg["install_dir"])
    marker = folder / "_beallitas_eredmeny.txt"
    log = folder / "_beallitas_naplo.txt"
    setup = folder / "_beallitas.cmd"
    q = '"'
    lines = ["@echo off", "chcp 65001 >nul",
             f"set LOG={q}{log}{q}", "echo TS Admin beallitas > %LOG%"]
    for name in (TASK_SERVER, TASK_DUCK):
        lines.append(f"schtasks /Delete /F /TN \"{name}\" >> %LOG% 2>&1")
    for name in ALL_FW_RULE_NAMES:
        lines.append(f"netsh advfirewall firewall delete rule "
                     f"name=\"{name}\" >> %LOG% 2>&1")
    if enable:
        if not cfg.get("admin_password"):
            raise RuntimeError("Előbb indítsd el egyszer a szervert az "
                               "'Indítás' gombbal.")
        start = write_start_script(cfg)
        duck = write_duck_script(cfg)
        write_allowlist(cfg)
        server_xml = folder / "_feladat_szerver.xml"
        duck_xml = folder / "_feladat_duckdns.xml"
        server_xml.write_text(_task_xml(
            "TeamSpeak szerver indítása gépinduláskor (TS Admin)",
            "    <BootTrigger>\n      <Enabled>true</Enabled>\n"
            "      <Delay>PT30S</Delay>\n    </BootTrigger>",
            start, folder), encoding="utf-16")
        duck_xml.write_text(_task_xml(
            "DuckDNS cím frissítése 5 percenként (TS Admin)",
            "    <BootTrigger>\n      <Enabled>true</Enabled>\n"
            "      <Delay>PT1M</Delay>\n    </BootTrigger>\n"
            "    <TimeTrigger>\n      <Repetition>\n"
            "        <Interval>PT5M</Interval>\n"
            "        <StopAtDurationEnd>false</StopAtDurationEnd>\n"
            "      </Repetition>\n"
            "      <StartBoundary>2025-01-01T00:00:00</StartBoundary>\n"
            "      <Enabled>true</Enabled>\n    </TimeTrigger>",
            duck, folder), encoding="utf-16")
        lines += [
            f"schtasks /Create /F /TN \"{TASK_SERVER}\" /XML \"{server_xml}\""
            " >> %LOG% 2>&1",
            "if errorlevel 1 goto hiba",
            f"schtasks /Create /F /TN \"{TASK_DUCK}\" /XML \"{duck_xml}\""
            " >> %LOG% 2>&1",
            "if errorlevel 1 goto hiba",
        ]
        for name, proto, port, remote in _firewall_rules(cfg):
            lines.append(
                f"netsh advfirewall firewall add rule name=\"{name}\" "
                f"dir=in action=allow protocol={proto} localport={port} "
                f"remoteip={remote} >> %LOG% 2>&1")
            lines.append("if errorlevel 1 goto hiba")
    lines += [f"echo OK> {q}{marker}{q}", "exit /b 0", ":hiba",
              f"echo HIBA> {q}{marker}{q}", "exit /b 1"]
    setup.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
    try:
        return _run_elevated(setup, marker, log)
    finally:
        for f in (setup, folder / "_feladat_szerver.xml",
                  folder / "_feladat_duckdns.xml"):
            try:
                f.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Fő ablak
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Értesítés: szól, ha egy figyelt haver feljön
# ---------------------------------------------------------------------------

_TOAST_PS = (
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI."
    "Notifications, ContentType=WindowsRuntime] > $null;"
    "$x=[Windows.UI.Notifications.ToastNotificationManager]::"
    "GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::"
    "ToastText02);$t=$x.GetElementsByTagName('text');"
    "$t.Item(0).AppendChild($x.CreateTextNode($env:TSA_TITLE)) > $null;"
    "$t.Item(1).AppendChild($x.CreateTextNode($env:TSA_MSG)) > $null;"
    "$n=[Windows.UI.Notifications.ToastNotification]::new($x);"
    "[Windows.UI.Notifications.ToastNotificationManager]::"
    "CreateToastNotifier('TS Admin').Show($n);"
)


def notify_windows(title: str, msg: str) -> bool:
    """Windows Műveletközpont értesítés, külső csomag nélkül (PowerShell).
    Igaz, ha sikerült elindítani; hamis minden más rendszeren."""
    if platform.system() != "Windows":
        return False
    env = dict(os.environ, TSA_TITLE=str(title)[:120], TSA_MSG=str(msg)[:250])
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle",
             "Hidden", "-Command", _TOAST_PS],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=0x08000000)  # CREATE_NO_WINDOW
        return True
    except OSError:
        return False


def friend_present(friend: dict, clients):
    """Ha a figyelt haver fent van, a megjelenő nevét adja, különben None.
    Elsődlegesen az egyedi azonosító (UID) alapján, különben név szerint."""
    uid = (friend.get("uid") or "").strip()
    name = (friend.get("name") or "").strip().lower()
    for c in clients:
        if c.get("client_type") == "1":  # query kliens (bot), nem ember
            continue
        nick = c.get("client_nickname", "")
        if uid and c.get("client_unique_identifier") == uid:
            return nick or friend.get("name")
        if not uid and name and nick.lower() == name:
            return nick or friend.get("name")
    return None


def friend_key(friend: dict) -> str:
    uid = (friend.get("uid") or "").strip()
    return uid or ("n:" + (friend.get("name") or "").strip().lower())


# ---------------------------------------------------------------------------
# Témák (nappali / éjszakai mód)
# ---------------------------------------------------------------------------

SETTINGS_FILE = CONFIG_DIR / "beallitasok.json"

THEMES = {
    "light": {
        "bg": "#f1f1f1", "fg": "#1b1b1b", "field": "#ffffff",
        "field_fg": "#1b1b1b", "sel": "#cfe0ff", "sel_fg": "#000000",
        "tree": "#ffffff", "tree_fg": "#1b1b1b", "head": "#e4e4e4",
        "tab": "#dedede", "btn": "#e4e4e4", "btn_active": "#d4d4d4",
        "border": "#bdbdbd", "muted": "#5a5a5a", "accent": "#2a6fb0",
        "ok": "#0a7a2a", "bad": "#b00000", "warn": "#9a6000",
        "spacer": "#888888", "away": "#999999",
    },
    "dark": {
        "bg": "#1f2329", "fg": "#e6e6e6", "field": "#2b3039",
        "field_fg": "#e6e6e6", "sel": "#3a5a8c", "sel_fg": "#ffffff",
        "tree": "#262b32", "tree_fg": "#e6e6e6", "head": "#2f353d",
        "tab": "#2b3039", "btn": "#333a44", "btn_active": "#3d4650",
        "border": "#3a4049", "muted": "#9aa0aa", "accent": "#6fb0ff",
        "ok": "#5fd38a", "bad": "#ff6b6b", "warn": "#e2b45e",
        "spacer": "#808892", "away": "#878d98",
    },
}


def load_settings() -> dict:
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_settings(data: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                             encoding="utf-8")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.icon = make_icon(self)
        self.iconphoto(True, self.icon)
        if platform.system() == "Windows":
            try:                                  # valódi tálcaikon (nem Python)
                ico = CONFIG_DIR / "tsadmin.ico"
                write_ico(ico)
                self.iconbitmap(default=str(ico))
            except Exception:
                pass
        self.geometry("1120x780")
        self.minsize(800, 480)
        self._style = ttk.Style(self)
        if "clam" in self._style.theme_names():
            self._style.theme_use("clam")
        self._style.configure("Treeview", rowheight=22)
        self.settings = load_settings()
        self.theme_name = self.settings.get("theme", "light")
        _t = THEMES[self.theme_name]
        # a felületépítés ezeket már használja:
        self.ok, self.bad, self.warn = _t["ok"], _t["bad"], _t["warn"]
        self.muted, self.accent = _t["muted"], _t["accent"]
        self.watch = [dict(w) for w in self.settings.get("watch", [])]
        self._friends_online = None
        self._minimized = False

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
        self._apply_theme(self.theme_name)
        self._reload_profile_combo()
        self.after(100, self._poll_results)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Unmap>", self._on_visibility)
        self.bind("<Map>", self._on_visibility)
        auto = next((p for p in self.profiles if p.get("autoconnect") and
                     p.get("save_password") and p.get("password")), None)
        if auto:
            self.profile_var.set(auto["name"])
            self.after(500, self._connect)

    # ---- háttérszál ---------------------------------------------------
    def _worker(self):
        while True:
            fn, ok, fail = self.jobs.get()
            try:
                res = fn()
                self.results.put((ok, res))
            except Exception as e:  # noqa: BLE001
                self.results.put((fail, e))
            finally:
                # lopakodó módban a feladat végén azonnal kilépünk
                release = getattr(self.query, "release", None)
                if release:
                    try:
                        release()
                    except Exception:
                        pass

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
    def _toggle_theme(self):
        self.theme_name = "dark" if self.night.get() else "light"
        self.settings["theme"] = self.theme_name
        save_settings(self.settings)
        self._apply_theme(self.theme_name)

    def _theme_walk(self, w, t):
        for ch in w.winfo_children():
            cls = ch.winfo_class()
            try:
                if cls == "Listbox":
                    ch.configure(bg=t["field"], fg=t["field_fg"],
                                 selectbackground=t["sel"],
                                 selectforeground=t["sel_fg"],
                                 highlightbackground=t["border"])
                elif cls == "Text":
                    ch.configure(bg=t["field"], fg=t["field_fg"],
                                 insertbackground=t["fg"],
                                 selectbackground=t["sel"],
                                 selectforeground=t["sel_fg"],
                                 highlightbackground=t["border"])
                elif cls == "Canvas":
                    ch.configure(bg=t["bg"], highlightbackground=t["bg"])
                elif cls in ("Toplevel", "Tk"):
                    ch.configure(background=t["bg"])
            except tk.TclError:
                pass
            self._theme_walk(ch, t)

    def apply_theme_to(self, widget):
        """Egy külön ablak (pl. párbeszéd) színezése az aktuális témára."""
        t = THEMES.get(self.theme_name, THEMES["light"])
        try:
            widget.configure(background=t["bg"])
        except tk.TclError:
            pass
        self._theme_walk(widget, t)

    def _apply_theme(self, name):
        t = THEMES.get(name, THEMES["light"])
        self.theme_name = name
        self.ok, self.bad, self.warn = t["ok"], t["bad"], t["warn"]
        self.muted, self.accent = t["muted"], t["accent"]
        s = self._style
        s.configure(".", background=t["bg"], foreground=t["fg"],
                    fieldbackground=t["field"], bordercolor=t["border"],
                    lightcolor=t["border"], darkcolor=t["border"])
        s.configure("TFrame", background=t["bg"])
        s.configure("TLabel", background=t["bg"], foreground=t["fg"])
        s.configure("Muted.TLabel", background=t["bg"], foreground=t["muted"])
        s.configure("TButton", background=t["btn"], foreground=t["fg"],
                    bordercolor=t["border"])
        s.map("TButton",
              background=[("active", t["btn_active"]), ("disabled", t["bg"])],
              foreground=[("disabled", t["muted"])])
        s.configure("Big.TButton", background=t["btn"], foreground=t["fg"])
        s.map("Big.TButton", background=[("active", t["btn_active"])])
        s.configure("TCheckbutton", background=t["bg"], foreground=t["fg"])
        s.map("TCheckbutton", background=[("active", t["bg"])],
              foreground=[("disabled", t["muted"])])
        s.configure("TLabelframe", background=t["bg"], bordercolor=t["border"])
        s.configure("TLabelframe.Label", background=t["bg"],
                    foreground=t["fg"])
        s.configure("TNotebook", background=t["bg"], bordercolor=t["border"])
        s.configure("TNotebook.Tab", background=t["tab"], foreground=t["fg"],
                    bordercolor=t["border"])
        s.map("TNotebook.Tab", background=[("selected", t["bg"])],
              foreground=[("selected", t["fg"])])
        s.configure("TEntry", fieldbackground=t["field"],
                    foreground=t["field_fg"], insertcolor=t["fg"],
                    bordercolor=t["border"])
        s.map("TEntry", fieldbackground=[("readonly", t["bg"])],
              foreground=[("readonly", t["muted"])])
        s.configure("TSpinbox", fieldbackground=t["field"],
                    foreground=t["field_fg"], background=t["btn"],
                    arrowcolor=t["fg"], insertcolor=t["fg"],
                    bordercolor=t["border"])
        s.configure("TCombobox", fieldbackground=t["field"],
                    foreground=t["field_fg"], background=t["btn"],
                    arrowcolor=t["fg"], bordercolor=t["border"])
        s.map("TCombobox",
              fieldbackground=[("readonly", t["field"])],
              foreground=[("readonly", t["field_fg"])],
              selectbackground=[("readonly", t["sel"])],
              selectforeground=[("readonly", t["sel_fg"])])
        s.configure("Treeview", background=t["tree"], fieldbackground=t["tree"],
                    foreground=t["tree_fg"])
        s.map("Treeview", background=[("selected", t["sel"])],
              foreground=[("selected", t["sel_fg"])])
        s.configure("Treeview.Heading", background=t["head"],
                    foreground=t["fg"], bordercolor=t["border"])
        s.map("Treeview.Heading", background=[("active", t["head"])])
        s.configure("TScrollbar", background=t["btn"], troughcolor=t["bg"],
                    arrowcolor=t["fg"], bordercolor=t["border"])
        s.map("TScrollbar", background=[("active", t["btn_active"])])
        s.configure("TProgressbar", background=t["accent"],
                    troughcolor=t["field"], bordercolor=t["border"])
        self.configure(background=t["bg"])
        self.option_add("*TCombobox*Listbox.background", t["field"])
        self.option_add("*TCombobox*Listbox.foreground", t["field_fg"])
        self.option_add("*TCombobox*Listbox.selectBackground", t["sel"])
        self.option_add("*TCombobox*Listbox.selectForeground", t["sel_fg"])
        self._theme_walk(self, t)
        self.tree.tag_configure("spacer", foreground=t["spacer"])
        self.tree.tag_configure("away", foreground=t["away"])
        self.tree.tag_configure("query", foreground=t["accent"])
        self.tree.tag_configure("channel", foreground=t["fg"])
        # a státuszsor színét frissen tartjuk
        cur = str(self.status.cget("foreground"))
        if cur in ("#a00", "#b00000", "#ff6b6b"):
            self.status.configure(foreground=self.bad)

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
        self.night = tk.BooleanVar(value=(self.theme_name == "dark"))
        ttk.Checkbutton(top, text="🌙 Éjszakai mód", variable=self.night,
                        command=self._toggle_theme).pack(side="right")
        bottom = ttk.Frame(self, padding=(8, 0, 8, 6))
        bottom.pack(side="bottom", fill="x")
        self.status = ttk.Label(bottom, text="Nincs kapcsolat",
                                foreground=self.bad)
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
        self._build_welcome(tf)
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

        self._build_own_tab()
        self._build_notify_tab()
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab)

    # ---- saját szerver fül ---------------------------------------------
    def _build_own_tab(self):
        self.own = load_own()
        self.own_proc = None
        self.own_busy = False
        self.duck_last = 0.0

        outer = ttk.Frame(self.nb)
        self.nb.add(outer, text="Saját szerver")
        tab = self._scrollable(outer)
        tab.columnconfigure(0, weight=1, uniform="c")
        tab.columnconfigure(1, weight=1, uniform="c")
        left = ttk.Frame(tab)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        right = ttk.Frame(tab)
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        # 1. telepítés
        f1 = ttk.LabelFrame(left, text="1. Telepítés", padding=8)
        f1.pack(fill="x")
        self.own_install_label = ttk.Label(f1, text="")
        self.own_install_label.pack(anchor="w")
        self.own_progress = ttk.Progressbar(f1, mode="determinate")
        self.own_progress.pack(fill="x", pady=4)
        row = ttk.Frame(f1)
        row.pack(fill="x")
        self.btn_install = ttk.Button(row, text="Letöltés és telepítés",
                                      command=self._own_install)
        self.btn_install.pack(side="left")
        ttk.Button(row, text="Mappa megnyitása",
                   command=self._own_open_folder).pack(side="left", padx=4)

        # 2. beállítások
        f2 = ttk.LabelFrame(left, text="2. Beállítások", padding=8)
        f2.pack(fill="x", pady=8)
        f2.columnconfigure(1, weight=1)
        self.own_name = tk.StringVar(value=self.own["name"])
        self.own_slots = tk.IntVar(value=self.own["maxclients"])
        self.own_joinpw = tk.StringVar(value=self.own["join_password"])
        self.own_autostart = tk.BooleanVar(value=self.own["autostart"])
        ttk.Label(f2, text="Szerver neve:").grid(row=0, column=0, sticky="w")
        ttk.Entry(f2, textvariable=self.own_name).grid(row=0, column=1,
                                                       sticky="we", pady=2)
        ttk.Label(f2, text=f"Létszám (max. {MAX_SLOTS}):").grid(
            row=1, column=0, sticky="w")
        ttk.Spinbox(f2, from_=1, to=MAX_SLOTS, width=5,
                    textvariable=self.own_slots).grid(row=1, column=1,
                                                      sticky="w", pady=2)
        ttk.Label(f2, text="Belépési jelszó (nem kötelező):").grid(
            row=2, column=0, sticky="w")
        ttk.Entry(f2, textvariable=self.own_joinpw).grid(row=2, column=1,
                                                         sticky="we", pady=2)
        ttk.Checkbutton(f2, text="Szerver indítása, amikor ez a program "
                        "elindul", variable=self.own_autostart).grid(
            row=3, column=0, columnspan=2, sticky="w", pady=2)
        ttk.Button(f2, text="Beállítások mentése",
                   command=self._own_save_settings).grid(
            row=4, column=1, sticky="e", pady=(4, 0))

        # 3. futtatás
        f3 = ttk.LabelFrame(left, text="3. Szerver futtatása", padding=8)
        f3.pack(fill="x")
        self.own_state = ttk.Label(f3, text="", font=("TkDefaultFont", 10,
                                                      "bold"))
        self.own_state.pack(anchor="w")
        row = ttk.Frame(f3)
        row.pack(fill="x", pady=(6, 0))
        self.btn_own_start = ttk.Button(row, text="Indítás",
                                        command=self._own_start)
        self.btn_own_start.pack(side="left")
        self.btn_own_stop = ttk.Button(row, text="Leállítás",
                                       command=self._own_stop)
        self.btn_own_stop.pack(side="left", padx=4)
        self.btn_own_manage = ttk.Button(row, text="Kezelés (Élő nézet)",
                                         command=self._own_manage)
        self.btn_own_manage.pack(side="left")

        # admin kulcs
        f4 = ttk.LabelFrame(left, text="Admin jog a saját TeamSpeak "
                            "kliensedben", padding=8)
        f4.pack(fill="x", pady=8)
        self.own_token = tk.StringVar(value=self.own.get("admin_token", ""))
        ttk.Entry(f4, textvariable=self.own_token, state="readonly").pack(
            fill="x")
        row = ttk.Frame(f4)
        row.pack(fill="x", pady=4)
        ttk.Button(row, text="Másolás", command=lambda: self._copy(
            self.own_token.get())).pack(side="left")
        ttk.Button(row, text="Új kulcs", command=self._own_new_token).pack(
            side="left", padx=4)
        self.own_token_hint = ttk.Label(
            f4, style="Muted.TLabel", wraplength=420, justify="left", text="")
        self.own_token_hint.pack(anchor="w")

        # 4. haverok
        f5 = ttk.LabelFrame(right, text="4. Így csatlakoznak a haverok",
                            padding=8)
        f5.pack(fill="x")
        self.own_address = tk.StringVar(value="")
        ttk.Entry(f5, textvariable=self.own_address, state="readonly",
                  font=("TkDefaultFont", 11, "bold")).pack(fill="x")
        row = ttk.Frame(f5)
        row.pack(fill="x", pady=4)
        ttk.Button(row, text="Cím másolása", command=lambda: self._copy(
            self.own_address.get())).pack(side="left")
        ttk.Button(row, text="Nyilvános IP lekérdezése",
                   command=self._own_public_ip).pack(side="left", padx=4)
        self.own_public = ""

        f6 = ttk.LabelFrame(right, text="Állandó cím – DuckDNS (ingyenes)",
                            padding=8)
        f6.pack(fill="x", pady=8)
        f6.columnconfigure(1, weight=1)
        ttk.Label(f6, wraplength=440, justify="left", style="Muted.TLabel",
                  text="duckdns.org → belépés → név megadása ('add domain') "
                       "→ ide a nevet és a tokent. Utána magától frissül."
                  ).grid(
            row=0, column=0, columnspan=2, sticky="w")
        self.duck_domain = tk.StringVar(value=self.own["duckdns_domain"])
        self.duck_token = tk.StringVar(value=self.own["duckdns_token"])
        ttk.Label(f6, text="Név:").grid(row=1, column=0, sticky="w")
        ttk.Entry(f6, textvariable=self.duck_domain).grid(
            row=1, column=1, sticky="we", pady=2)
        ttk.Label(f6, text="Token:").grid(row=2, column=0, sticky="w")
        ttk.Entry(f6, textvariable=self.duck_token, show="*").grid(
            row=2, column=1, sticky="we", pady=2)
        row = ttk.Frame(f6)
        row.grid(row=3, column=0, columnspan=2, sticky="we", pady=(4, 0))
        ttk.Button(row, text="Mentés és frissítés most",
                   command=self._own_duck_now).pack(side="left")
        self.duck_status = ttk.Label(row, text="")
        self.duck_status.pack(side="left", padx=8)

        f7 = ttk.LabelFrame(right, text="Router: port-továbbítás", padding=8)
        f7.pack(fill="x")
        ttk.Button(f7, text="Automatikus port-nyitás (UPnP)",
                   command=self._own_upnp).pack(anchor="w")
        self.own_router_text = ttk.Label(f7, wraplength=440, justify="left",
                                         text="")
        self.own_router_text.pack(anchor="w", pady=(6, 0))
        self._build_always_on(right)

        self._own_update_texts()
        self.after(500, self._own_tick)
        if self.own.get("autostart") and own_installed(self.own):
            self.after(800, lambda: self._own_start(auto=True))

    def _build_always_on(self, parent):
        f8 = ttk.LabelFrame(parent, text="Folyamatos üzem (ha nem ülsz a "
                            "gépnél)", padding=8)
        f8.pack(fill="x", pady=8)
        row = ttk.Frame(f8)
        row.pack(fill="x")
        self.btn_winauto = ttk.Button(row, command=self._own_toggle_winauto)
        self.btn_winauto.pack(side="left")
        self.winauto_label = ttk.Label(row, text="")
        self.winauto_label.pack(side="left", padx=8)
        self.own_remote = tk.BooleanVar(value=bool(self.own.get(
            "remote_manage")))
        ttk.Checkbutton(f8, text="Kezelés másik gépről (otthoni hálózatból)",
                        variable=self.own_remote,
                        command=self._own_toggle_remote).pack(anchor="w",
                                                              pady=(6, 0))
        self.remote_info = ttk.Label(f8, style="Muted.TLabel", wraplength=440,
                                     justify="left", text="")
        self.remote_info.pack(anchor="w")
        row = ttk.Frame(f8)
        row.pack(fill="x")
        self.btn_copy_adminpw = ttk.Button(
            row, text="Admin jelszó másolása",
            command=lambda: self._copy(self.own.get("admin_password", "")))
        self.btn_copy_adminpw.pack(side="left", pady=(4, 0))
        self._own_update_always_on()

    def _own_update_always_on(self):
        on = bool(self.own.get("windows_autostart"))
        if not is_windows():
            self.btn_winauto.config(text="Indulás a Windows-zal",
                                    state="disabled")
            self.winauto_label.config(text="(csak Windowson)",
                                      foreground=self.muted)
        else:
            self.btn_winauto.config(
                text="Kikapcsolás" if on else
                "Indulás a Windows-zal (bejelentkezés nélkül is)",
                state="normal")
            self.winauto_label.config(
                text="BE: gépinduláskor magától indul" if on else "",
                foreground=self.ok)
        if self.own_remote.get():
            try:
                me = local_ip()
            except Exception:
                me = "?"
            self.remote_info.config(
                text="A másik gépen a TS Admin profilja: cím "
                     f"{me}, protokoll ssh, query port {REMOTE_QUERY_PORT}, "
                     "szerver port "
                     f"{self.own['voice_port']}, felhasználó serveradmin, "
                     "jelszó: az alábbi gombbal másolható. (A másik gépen "
                     "egyszer kell: py -m pip install paramiko)")
            self.btn_copy_adminpw.pack(side="left", pady=(4, 0))
        else:
            self.remote_info.config(text="")
            self.btn_copy_adminpw.pack_forget()

    def _own_toggle_remote(self):
        self.own["remote_manage"] = self.own_remote.get()
        save_own(self.own)
        self._own_update_always_on()
        notes = []
        if own_running(self.own):
            notes.append("Indítsd újra a szervert (Leállítás, majd "
                         "Indítás), hogy érvénybe lépjen.")
        if self.own.get("windows_autostart"):
            notes.append("Kapcsold ki, majd be a 'Indulás a Windows-zal' "
                         "opciót, hogy a tűzfalszabály is frissüljön.")
        if notes:
            messagebox.showinfo(APP_NAME, "\n\n".join(notes), parent=self)

    def _own_toggle_winauto(self):
        enable = not self.own.get("windows_autostart")
        if enable and not self.own.get("admin_password"):
            messagebox.showinfo(APP_NAME, "Előbb indítsd el egyszer a "
                                "szervert az 'Indítás' gombbal.", parent=self)
            return
        self._own_read_settings()
        if enable and not choose(
                self, APP_NAME,
                "A szerver ezután a gép bekapcsolásakor magától elindul, "
                "akkor is, ha senki nem jelentkezik be, és a DuckDNS címet is "
                "a Windows frissíti 5 percenként.\n\nEhhez a Windows "
                "rendszergazdai engedélyt fog kérni: ott nyomj 'Igen'-t.",
                ["Mehet", "Mégse"]) == 0:
            return
        self.btn_winauto.config(state="disabled")
        self.winauto_label.config(text="Beállítás…", foreground=self.warn)

        def ok(_):
            self.own["windows_autostart"] = enable
            save_own(self.own)
            self._own_update_always_on()
            messagebox.showinfo(
                APP_NAME, "Kész. A következő gépinduláskor a szerver magától "
                "elindul." if enable else "Kikapcsolva: a szerver már nem "
                "indul a Windows-zal.", parent=self)

        def fail(e):
            self._own_update_always_on()
            messagebox.showerror(APP_NAME, str(e), parent=self)

        self._own_thread(lambda: windows_autostart(self.own, enable), ok, fail)

    def _scrollable(self, outer):
        """Görgethető terület (kis képernyőn, pl. laptopon is elfér)."""
        bg = ttk.Style(self).lookup("TFrame", "background") or None
        canvas = tk.Canvas(outer, highlightthickness=0, background=bg)
        sb = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas, padding=8)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        def on_inner(_e):
            canvas.configure(scrollregion=canvas.bbox("all"))
            need = inner.winfo_reqheight() > canvas.winfo_height()
            if need and not sb.winfo_ismapped():
                sb.pack(side="right", fill="y")
            elif not need and sb.winfo_ismapped():
                sb.pack_forget()

        def on_canvas(e):
            canvas.itemconfigure(win, width=e.width)
            on_inner(e)

        def on_wheel(e):
            if inner.winfo_reqheight() > canvas.winfo_height():
                step = -1 if (getattr(e, "delta", 0) > 0 or
                              getattr(e, "num", 0) == 4) else 1
                canvas.yview_scroll(step * 2, "units")

        inner.bind("<Configure>", on_inner)
        canvas.bind("<Configure>", on_canvas)
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            outer.bind_all(seq, lambda e: on_wheel(e) if str(
                self.nb.select()) == str(outer) else None, add="+")
        return inner

    def _copy(self, text):
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.status.config(text="Vágólapra másolva", foreground=self.ok)

    def _own_update_texts(self):
        cfg = self.own
        if own_installed(cfg):
            self.own_install_label.config(
                text=f"Telepítve: TeamSpeak 3 szerver "
                     f"{cfg.get('version') or ''}\n{cfg['install_dir']}")
            self.btn_install.config(text="Újratelepítés / frissítés")
        else:
            self.own_install_label.config(
                text="Még nincs telepítve. Kb. 10 MB-os letöltés a hivatalos "
                     "TeamSpeak oldalról.")
            self.btn_install.config(text="Letöltés és telepítés")
        port = int(cfg["voice_port"])
        suffix = "" if port == 9987 else f":{port}"
        duck = duckdns_name(cfg.get("duckdns_domain", ""))
        if duck:
            self.own_address.set(f"{duck}.duckdns.org{suffix}")
        elif self.own_public:
            self.own_address.set(f"{self.own_public}{suffix}")
        else:
            self.own_address.set("(kattints: Nyilvános IP lekérdezése)")
        tok = cfg.get("admin_token", "")
        self.own_token.set(tok)
        if tok:
            self.own_token_hint.config(
                text="Lépj fel a szerveredre a TeamSpeak klienseddel, majd: "
                     "Jogosultságok (Permissions) → Jogosultsági kulcs "
                     "használata (Use Privilege Key) → illeszd be ezt a "
                     "kulcsot. A kulcs egyszer használható.")
        elif cfg.get("admin_token_used"):
            self.own_token_hint.config(
                text="A kulcsot már felhasználtad. Ha kell új (pl. új gépről "
                     "is admin akarsz lenni), kattints az 'Új kulcs' gombra.")
        else:
            self.own_token_hint.config(
                text="A kulcs a szerver első indítása után jelenik meg itt.")
        try:
            me = local_ip()
        except Exception:
            me = "a géped helyi IP-címe"
        self.own_router_text.config(
            text="Kézzel (routerben, pl. 192.168.0.1 / 192.168.1.1 → "
                 f"Port-továbbítás): UDP {cfg['voice_port']} és "
                 f"TCP {cfg['filetransfer_port']}  →  {me}")

    def _own_tick(self):
        running = own_running(self.own)
        if not self.own_busy:
            if running:
                self.own_state.config(text="● A szerver fut", foreground=self.ok)
            elif own_installed(self.own):
                self.own_state.config(text="● Leállítva", foreground=self.bad)
            else:
                self.own_state.config(text="Előbb telepítsd a szervert.",
                                      foreground=self.muted)
        inst = own_installed(self.own)
        idle = not self.own_busy
        self.btn_own_start.config(
            state="normal" if idle and inst and not running else "disabled")
        self.btn_own_stop.config(
            state="normal" if idle and running else "disabled")
        self.btn_own_manage.config(state="normal" if running else "disabled")
        self.btn_install.config(
            state="normal" if idle and not running else "disabled")
        # DuckDNS frissítés 5 percenként, amíg a szerver fut
        if running and self.own.get("duckdns_domain") and \
                self.own.get("duckdns_token") and \
                time.time() - self.duck_last > 300:
            self._own_duck_update(silent=True)
        self.after(3000, self._own_tick)

    def _own_thread(self, fn, ok=None, fail=None):
        def run():
            try:
                self.results.put((ok, fn()))
            except Exception as e:  # noqa: BLE001
                self.results.put((fail or self._own_error, e))
        threading.Thread(target=run, daemon=True).start()

    def _own_error(self, e):
        self.own_busy = False
        messagebox.showerror(APP_NAME, str(e), parent=self)

    def _own_set_busy(self, text):
        self.own_busy = True
        self.own_state.config(text=text, foreground=self.warn)

    def _own_open_folder(self):
        folder = Path(self.own["install_dir"])
        if not folder.exists():
            return
        if platform.system() == "Windows":
            os.startfile(str(folder))  # noqa: S606
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", str(folder)])
        else:
            subprocess.Popen(["xdg-open", str(folder)])

    def _own_license_ok(self) -> bool:
        if self.own.get("license_accepted"):
            return True
        ok = choose(
            self, "TeamSpeak licenc",
            "A TeamSpeak 3 szervert a TeamSpeak Systems GmbH adja ki. "
            "Licenc nélkül, nem kereskedelmi célra ingyenesen használható "
            "legfeljebb 32 férőhellyel és 1 virtuális szerverrel.\n\n"
            "A teljes licencszöveg telepítés után a szerver mappájában "
            "található (LICENSE fájl), illetve: teamspeak.com\n\n"
            "Elfogadod a TeamSpeak szerver licencfeltételeit?",
            ["Elfogadom", "Mégse"]) == 0
        if ok:
            self.own["license_accepted"] = True
            save_own(self.own)
        return ok

    def _own_install(self):
        if not self._own_license_ok():
            return
        self._own_set_busy("Letöltés…")
        self.own_progress.config(value=0, maximum=100)

        def progress(done, total):
            if total:
                pct = done * 100 / total
                self.results.put((lambda v: self.own_progress.config(
                    value=v), pct))

        def ok(_):
            self.own_busy = False
            self.own_progress.config(value=100)
            save_own(self.own)
            self._own_update_texts()
            messagebox.showinfo(APP_NAME, "A szerver telepítve. Most "
                                "kattints az 'Indítás' gombra.", parent=self)

        def fail(e):
            self.own_progress.config(value=0)
            self._own_error(RuntimeError(f"A telepítés nem sikerült:\n{e}"))

        self._own_thread(lambda: install_server(self.own, progress), ok, fail)

    def _own_read_settings(self):
        try:
            slots = int(self.own_slots.get())
        except (tk.TclError, ValueError):
            slots = MAX_SLOTS
        slots = max(1, min(MAX_SLOTS, slots))
        self.own_slots.set(slots)
        self.own.update(name=self.own_name.get().strip() or
                        OWN_DEFAULT["name"], maxclients=slots,
                        join_password=self.own_joinpw.get(),
                        autostart=self.own_autostart.get(),
                        duckdns_domain=duckdns_name(self.duck_domain.get()),
                        duckdns_token=self.duck_token.get().strip())
        save_own(self.own)
        if is_windows() and own_installed(self.own):
            try:
                write_duck_script(self.own)  # a Windows-feladat ezt futtatja
            except OSError:
                pass

    def _own_save_settings(self):
        self._own_read_settings()
        if own_running(self.own):
            def ok(_):
                save_own(self.own)
                self._own_update_texts()
                self.status.config(text="Szerverbeállítások mentve",
                                   foreground=self.ok)
            self._own_thread(lambda: configure_server(self.own), ok)
        else:
            self.status.config(text="Beállítások mentve (indításkor "
                               "érvényesülnek)", foreground=self.ok)

    def _own_start(self, auto=False):
        if self.own_busy or own_running(self.own):
            return
        if not self._own_license_ok():
            return
        self._own_read_settings()
        self._own_set_busy("Indítás…")

        def job():
            proc = start_server(self.own)
            save_own(self.own)  # a generált admin jelszó miatt
            configure_server(self.own)
            save_own(self.own)
            return proc

        def ok(proc):
            self.own_proc = proc
            self.own_busy = False
            self._own_update_texts()
            self._own_sync_profile()
            if self.own.get("duckdns_domain") and \
                    self.own.get("duckdns_token"):
                self._own_duck_update(silent=True)
            self.status.config(text="A saját szerver elindult",
                               foreground=self.ok)

        def fail(e):
            if auto:
                self.own_busy = False
                self.status.config(text=f"A saját szerver nem indult: {e}",
                                   foreground=self.bad)
            else:
                self._own_error(e)

        self._own_thread(job, ok, fail)

    def _own_stop(self):
        if self.own_busy:
            return
        if self.profile and self.profile.get("own") and self.query:
            self._disconnect()
        self._own_set_busy("Leállítás…")
        proc = self.own_proc

        def ok(_):
            self.own_proc = None
            self.own_busy = False
            self.status.config(text="A saját szerver leállt",
                               foreground=self.ok)

        self._own_thread(lambda: stop_server(self.own, proc), ok)

    def _own_new_token(self):
        if not own_running(self.own):
            messagebox.showinfo(APP_NAME, "Új kulcshoz a szervernek futnia "
                                "kell.", parent=self)
            return

        def ok(_):
            save_own(self.own)
            self._own_update_texts()

        self._own_thread(lambda: configure_server(self.own, new_token=True),
                         ok)

    def _own_sync_profile(self):
        """A saját szerverhez tartozó profil (automatikusan, jelszóval)."""
        prof = next((p for p in self.profiles if p.get("own")), None)
        if prof is None:
            prof = dict(DEFAULT_PROFILE, name="Saját szerver", own=True)
            self.profiles.insert(0, prof)
        prof.update(host="127.0.0.1", protocol="raw",
                    query_port=int(self.own["query_port"]),
                    server_port=int(self.own["voice_port"]), server_id="",
                    username="serveradmin",
                    password=self.own["admin_password"], save_password=True)
        save_profiles(self.profiles)
        self._reload_profile_combo()
        return prof

    def _own_manage(self):
        prof = self._own_sync_profile()
        self.profile_var.set(prof["name"])
        self.nb.select(0)
        self._connect()

    def _own_public_ip(self):
        def ok(ip):
            self.own_public = ip
            self._own_update_texts()
            note = ""
            if is_private_ip(ip):
                note = ("\n\nEz nem nyilvános cím – úgy tűnik, a "
                        "szolgáltatód CGNAT-ot használ, így kívülről nem "
                        "érhető el a géped.")
            self.status.config(text=f"Nyilvános IP: {ip}", foreground=self.ok)
            if note:
                messagebox.showwarning(APP_NAME, f"Nyilvános IP: {ip}{note}",
                                       parent=self)

        self._own_thread(public_ip, ok, lambda e: messagebox.showerror(
            APP_NAME, f"Nem sikerült lekérdezni: {e}", parent=self))

    def _own_duck_now(self):
        self._own_read_settings()
        self._own_update_texts()
        self._own_duck_update(silent=False)

    def _own_duck_update(self, silent):
        self.duck_last = time.time()
        domain, token = self.own["duckdns_domain"], self.own["duckdns_token"]

        def ok(_):
            self.duck_status.config(
                text=f"Frissítve {datetime.now().strftime('%H:%M')}",
                foreground=self.ok)

        def fail(e):
            self.duck_status.config(text="Hiba a frissítéskor",
                                    foreground=self.bad)
            if not silent:
                messagebox.showerror(APP_NAME, f"DuckDNS: {e}", parent=self)

        self._own_thread(lambda: duckdns_update(domain, token), ok, fail)

    def _own_upnp(self):
        self.status.config(text="Router keresése…", foreground=self.warn)

        def ok(res):
            wan = res.get("wan_ip", "")
            msg = (f"A portok megnyitva a routeren ({res['local_ip']} "
                   f"gépre): UDP {self.own['voice_port']}, "
                   f"TCP {self.own['filetransfer_port']}.")
            if wan and is_private_ip(wan):
                msg += ("\n\nFIGYELEM: a router külső címe ({}) nem "
                        "nyilvános IP. Ez CGNAT-ot vagy dupla routert "
                        "jelent: kívülről így sem lesz elérhető a szerver. "
                        "Kérj nyilvános IP-t a szolgáltatódtól (sokszor "
                        "ingyenes, csak kérni kell).").format(wan)
                messagebox.showwarning(APP_NAME, msg, parent=self)
            else:
                messagebox.showinfo(APP_NAME, msg, parent=self)
            self.status.config(text="Port-nyitás kész", foreground=self.ok)

        def fail(e):
            self.status.config(text="Automatikus port-nyitás nem sikerült",
                               foreground=self.bad)
            messagebox.showwarning(APP_NAME, str(e), parent=self)

        self._own_thread(lambda: upnp_open_ports(self.own), ok, fail)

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
    def _cooldown_connect(self, sec=6):
        """A Csatlakozás gomb pár másodpercig letiltva marad (flood-védelem),
        közben visszaszámlál. Így nem lehet gyorsan újrapróbálni, ami a
        szerver flood-tiltását váltaná ki."""
        if getattr(self, "_cooldown_job", None):
            self.after_cancel(self._cooldown_job)
            self._cooldown_job = None
        self._cooldown_left = int(sec)
        self.btn_connect.config(state="disabled")
        self._cooldown_tick()

    def _cooldown_tick(self):
        if self.query:                      # közben sikerült csatlakozni
            self.btn_connect.config(text="Csatlakozás")
            self._cooldown_job = None
            return
        if self._cooldown_left <= 0:
            self.btn_connect.config(state="normal", text="Csatlakozás")
            self._cooldown_job = None
            return
        self.btn_connect.config(text=f"Várj {self._cooldown_left} mp")
        self._cooldown_left -= 1
        self._cooldown_job = self.after(1000, self._cooldown_tick)

    def _connect(self):
        if getattr(self, "_cooldown_job", None):   # még tart a várakozás
            return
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
        if self.query:
            self._disconnect()
        self.status.config(text="Csatlakozás…", foreground=self.warn)
        self.btn_connect.config(state="disabled")

        stealth = bool(prof.get("stealth"))

        def job():
            q = connect(prof, pw)
            groups = {g["sgid"]: g["name"]
                      for g in q.cmd("servergrouplist")}
            if stealth:
                q.close()
                q = StealthQuery(prof, pw)
            return q, groups

        def ok(res):
            self.query, self.groups = res
            self.profile = prof
            self.refresh_count = 0
            self._friends_online = None
            mode = "lopakodó mód" if stealth else "láthatatlanul"
            try:
                if stealth and int(self.interval.get()) < 10:
                    self.interval.set(10)
            except (tk.TclError, ValueError):
                pass
            self.status.config(text=f"Kapcsolódva: {prof['name']} "
                               f"({mode})", foreground=self.ok)
            self.welcome.place_forget()
            self.btn_disconnect.config(state="normal")
            self._refresh()

        def fail(e):
            self.status.config(text="Nincs kapcsolat", foreground=self.bad)
            # flood-védelem: pár másodpercig ne lehessen újrapróbálni
            self._cooldown_connect(6)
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
        self.status.config(text=text, foreground=self.bad)
        self.btn_connect.config(state="normal")
        self.btn_disconnect.config(state="disabled")
        self.clients, self.channels = {}, []
        self._friends_online = None
        self.tree.delete(*self.tree.get_children())
        self.server_label.config(text="")
        self.count_label.config(text="")
        self._show_welcome()

    def _on_visibility(self, e):
        if e.widget is self:
            self._minimized = self.state() in ("iconic", "withdrawn")

    def _build_notify_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="Értesítés")
        self.notify_on = tk.BooleanVar(
            value=bool(self.settings.get("notify_on")))
        self.notify_interval = tk.IntVar(
            value=int(self.settings.get("notify_interval", 30)))
        self.notify_anyone = tk.BooleanVar(
            value=bool(self.settings.get("notify_anyone")))
        self.notify_leave = tk.BooleanVar(
            value=bool(self.settings.get("notify_leave", True)))
        ttk.Checkbutton(
            tab, text="Értesítés bekapcsolva",
            variable=self.notify_on, command=self._notify_save).pack(
            anchor="w")
        ttk.Checkbutton(
            tab, text="Szóljon, ha BÁRKI feljön a szerverre (nem csak a "
                      "figyelt haverok)",
            variable=self.notify_anyone, command=self._notify_anyone_changed
            ).pack(anchor="w", pady=(2, 0))
        ttk.Checkbutton(
            tab, text="Lelépéskor is szóljon",
            variable=self.notify_leave, command=self._notify_save).pack(
            anchor="w", pady=(2, 0))
        ttk.Label(tab, style="Muted.TLabel", wraplength=600, justify="left",
                  text="Ehhez a programnak csatlakozva kell lennie arra a "
                       "szerverre, amelyiken figyelsz (válaszd ki fent a "
                       "listából, majd Csatlakozás). Minimalizálva is figyel, "
                       "és ilyenkor ritkábban kérdez le, hogy alig terhelje a "
                       "gépet. A legjobb a lopakodó mód + automatikus "
                       "csatlakozás a profilnál. Ha a BÁRKI opció be van "
                       "kapcsolva, a lenti figyelt-lista nem számít, mindenki "
                       "feljövetelére szól.").pack(anchor="w", pady=(2, 10))
        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True)
        lf = ttk.LabelFrame(body, text="Figyelt haverok", padding=8)
        lf.pack(side="left", fill="both", expand=True)
        self.friend_list = tk.Listbox(lf, height=12, exportselection=False)
        self.friend_list.pack(fill="both", expand=True)
        btns = ttk.Frame(lf)
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="A fent lévőkből…",
                   command=self._friend_add_online).pack(side="left")
        ttk.Button(btns, text="Név szerint…",
                   command=self._friend_add_name).pack(side="left", padx=4)
        ttk.Button(btns, text="Törlés",
                   command=self._friend_remove).pack(side="left")
        side = ttk.Frame(body, padding=(14, 0))
        side.pack(side="left", fill="y")
        ttk.Label(side, text="Értesítés módja:").pack(anchor="w")
        self.notify_mode = tk.StringVar(
            value=self.settings.get("notify_mode", "bubble"))
        ttk.Radiobutton(side, text="Program buborék", value="bubble",
                        variable=self.notify_mode,
                        command=self._notify_save).pack(anchor="w")
        ttk.Radiobutton(side, text="Windows értesítés", value="windows",
                        variable=self.notify_mode,
                        command=self._notify_save).pack(anchor="w")
        ttk.Label(side, style="Muted.TLabel", wraplength=190, justify="left",
                  text="A „Ne zavarjanak” a Windows értesítést elnyeli, a "
                       "program buborékot nem. Ha a teszt nem jön elő, "
                       "válaszd a buborékot.").pack(anchor="w", pady=(2, 10))
        ttk.Label(side, text="Ellenőrzés minimalizálva (mp):").pack(anchor="w")
        ttk.Spinbox(side, from_=10, to=600, width=6,
                    textvariable=self.notify_interval,
                    command=self._notify_save).pack(anchor="w", pady=(0, 10))
        ttk.Button(side, text="Teszt értesítés", command=lambda: self._notify(
            "TS Admin", "Így néz ki az értesítés.")).pack(anchor="w")
        ttk.Button(side, text="Kis méret (háttérben figyel)",
                   command=self.iconify).pack(anchor="w", pady=(10, 0))
        self._refresh_friend_list()

    def _refresh_friend_list(self):
        self.friend_list.delete(0, "end")
        for f in self.watch:
            suffix = "" if f.get("uid") else "   (név szerint)"
            self.friend_list.insert("end", f.get("name", "?") + suffix)

    def _notify_save(self):
        self.settings["notify_on"] = bool(self.notify_on.get())
        if hasattr(self, "notify_anyone"):
            self.settings["notify_anyone"] = bool(self.notify_anyone.get())
        if hasattr(self, "notify_leave"):
            self.settings["notify_leave"] = bool(self.notify_leave.get())
        if hasattr(self, "notify_mode"):
            self.settings["notify_mode"] = self.notify_mode.get()
        try:
            self.settings["notify_interval"] = max(
                10, int(self.notify_interval.get()))
        except (tk.TclError, ValueError):
            self.settings["notify_interval"] = 30
        self.settings["watch"] = self.watch
        save_settings(self.settings)

    def _notify_anyone_changed(self):
        self._notify_save()
        self._friends_online = None  # új alapállás, ne szóljon a már fent lévőkre

    def _friend_add_online(self):
        people = sorted(
            (c for c in self.clients.values()
             if c.get("client_type") != "1"),
            key=lambda c: c.get("client_nickname", "").lower())
        if not people:
            messagebox.showinfo(
                APP_NAME, "Most senki nem látszik fent. Csatlakozz a "
                "szerverre (Élő nézet), vagy add hozzá név szerint.",
                parent=self)
            return
        labels = [c.get("client_nickname", "") for c in people]
        idx = self._pick_from("Kit figyeljek?", labels)
        if idx is None:
            return
        c = people[idx]
        self._friend_append(c.get("client_unique_identifier", ""),
                            c.get("client_nickname", ""))

    def _friend_add_name(self):
        name = simpledialog.askstring(
            APP_NAME, "A haver neve (pontosan, ahogy a szerveren látszik):",
            parent=self)
        if name and name.strip():
            self._friend_append("", name.strip())

    def _friend_append(self, uid, name):
        new = {"uid": uid, "name": name}
        if any(friend_key(f) == friend_key(new) for f in self.watch):
            messagebox.showinfo(APP_NAME, f"'{name}' már a listán van.",
                                parent=self)
            return
        self.watch.append(new)
        self._notify_save()
        self._refresh_friend_list()
        self._friends_online = None  # ne szóljon rögtön a már fent lévőre

    def _friend_remove(self):
        sel = self.friend_list.curselection()
        if not sel:
            return
        del self.watch[sel[0]]
        self._notify_save()
        self._refresh_friend_list()

    def _pick_from(self, title, labels):
        win = tk.Toplevel(self)
        win.title(title)
        win.transient(self)
        res = {"i": None}
        ttk.Label(win, text=title, padding=8).pack(anchor="w")
        lb = tk.Listbox(win, width=40, height=min(16, max(4, len(labels))))
        lb.pack(fill="both", expand=True, padx=8)
        for s_ in labels:
            lb.insert("end", s_)
        lb.selection_set(0)

        def ok():
            sel = lb.curselection()
            res["i"] = sel[0] if sel else None
            win.destroy()

        row = ttk.Frame(win, padding=8)
        row.pack(anchor="e")
        ttk.Button(row, text="Hozzáadás", command=ok).pack(side="left")
        ttk.Button(row, text="Mégse", command=win.destroy).pack(side="left",
                                                                padx=4)
        lb.bind("<Double-1>", lambda e: ok())
        self.apply_theme_to(win)
        win.grab_set()
        self.wait_window(win)
        return res["i"]

    def _watch_targets(self, clients, anyone):
        """Kulcs -> megjelenő név azokra, akikre szólnunk kell."""
        online = {}
        if anyone:
            for c in clients:
                if c.get("client_type") == "1":   # query bot, nem ember
                    continue
                uid = c.get("client_unique_identifier", "")
                nick = c.get("client_nickname", "?")
                online[uid or ("n:" + nick.lower())] = nick
        else:
            for f in self.watch:
                disp = friend_present(f, clients)
                if disp:
                    online[friend_key(f)] = disp
        return online

    def _check_friends(self):
        anyone = bool(getattr(self, "notify_anyone", None)
                      and self.notify_anyone.get())
        if not anyone and not self.watch:
            self._friends_online = None
            return
        clients = list(self.clients.values())
        online = self._watch_targets(clients, anyone)
        prev = self._friends_online
        self._friends_online = dict(online)
        if prev is None or not self.notify_on.get():
            return
        for key, disp in online.items():
            if key not in prev:
                if anyone:
                    self._notify("Valaki feljött",
                                 f"{disp} fent van a szerveren.")
                else:
                    self._notify("Haver online",
                                 f"{disp} feljött a szerverre.")
        if getattr(self, "notify_leave", None) and self.notify_leave.get():
            for key, disp in prev.items():
                if key not in online:
                    self._notify("Lelépett",
                                 f"{disp} lelépett a szerverről.")

    def _notify(self, title, msg):
        try:
            self.bell()
        except tk.TclError:
            pass
        mode = self.settings.get("notify_mode", "bubble")
        if mode == "windows" and notify_windows(title, msg):
            return
        self._tk_toast(title, msg)

    def _tk_toast(self, title, msg):
        t = THEMES.get(self.theme_name, THEMES["light"])
        win = tk.Toplevel(self)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        frame = tk.Frame(win, bg=t["accent"], bd=0)
        frame.pack(fill="both", expand=True)
        inner = tk.Frame(frame, bg=t["field"], bd=0)
        inner.pack(fill="both", expand=True, padx=2, pady=2)
        tk.Label(inner, text=title, bg=t["field"], fg=t["fg"],
                 font=("TkDefaultFont", 10, "bold"),
                 anchor="w").pack(fill="x", padx=12, pady=(10, 0))
        tk.Label(inner, text=msg, bg=t["field"], fg=t["fg"],
                 wraplength=300, justify="left",
                 anchor="w").pack(fill="x", padx=12, pady=(2, 10))
        win.update_idletasks()
        w, h = win.winfo_width(), win.winfo_height()
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        win.geometry(f"+{sw - w - 20}+{sh - h - 60}")
        try:                                   # jöjjön elő játék közben is
            win.lift()
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        for wdg in (win, frame, inner):
            wdg.bind("<Button-1>", lambda e: win.destroy())
        win.after(4000, lambda: win.winfo_exists() and win.destroy())

    def _build_welcome(self, parent):
        """Kezdőpanel az üres lista helyén: itt választod ki, mivel kezdesz."""
        style = ttk.Style(self)
        style.configure("Big.TButton", font=("TkDefaultFont", 11),
                        padding=(18, 14))
        self.welcome = ttk.Frame(parent, padding=24, relief="groove")
        ttk.Label(self.welcome, text="Mit szeretnél csinálni?",
                  font=("TkDefaultFont", 14, "bold")).pack(pady=(0, 4))
        ttk.Label(self.welcome, style="Muted.TLabel", justify="center",
                  text="Mindkettő benne van a programban: bármikor válthatsz,"
                       "\nés egyszerre is használhatod őket.").pack(
            pady=(0, 16))
        row = ttk.Frame(self.welcome)
        row.pack()
        ttk.Button(row, style="Big.TButton", command=self._welcome_existing,
                   text="Meglévő szerver kezelése\n(ahol admin vagy, "
                        "láthatatlanul)").pack(side="left", padx=8)
        ttk.Button(row, style="Big.TButton", command=self._welcome_own,
                   text="Saját szerver a gépemen\n(max. 12 fő, ingyenes)"
                   ).pack(side="left", padx=8)
        self.welcome_hint = ttk.Label(self.welcome, style="Muted.TLabel",
                                      justify="center", text="")
        self._show_welcome()

    def _show_welcome(self):
        if self.profiles:
            self.welcome_hint.config(
                text="Mentett szerverhez: válaszd ki fent a listából, és "
                     "kattints a Csatlakozás gombra.")
            self.welcome_hint.pack(pady=(14, 0))
        else:
            self.welcome_hint.pack_forget()
        self.welcome.place(relx=0.5, rely=0.42, anchor="center")

    def _welcome_existing(self):
        if self.profiles and self.profile_var.get():
            self._connect()
        else:
            self._open_profiles()

    def _welcome_own(self):
        self.nb.select(self.nb.index("end") - 1)

    def _choose(self, title, text, options):
        return choose(self, title, text, options)

    def _on_close(self):
        if own_running(self.own) and not self.own_busy:
            ans = self._choose(
                APP_NAME, "A saját szervered még fut. Mi legyen vele?\n\n"
                "Ha tovább fut, a haverok továbbra is be tudnak lépni, de az "
                "állandó (DuckDNS) cím addig nem frissül, amíg újra el nem "
                "indítod ezt a programot.",
                ["Leállítás és kilépés", "Fusson tovább, kilépés", "Mégse"])
            if ans is None or ans == 2:
                return
            if ans == 0:
                if self.query:
                    try:
                        self.query.close()
                    except Exception:
                        pass
                    self.query = None
                try:
                    stop_server(self.own, self.own_proc)
                except Exception:
                    pass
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
            self._check_friends()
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
                                   foreground=self.warn)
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
        if self._minimized:
            try:
                sec = max(sec, int(self.notify_interval.get()))
            except (tk.TclError, ValueError, AttributeError):
                sec = max(sec, 30)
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
                self.status.config(text=done_text, foreground=self.ok)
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
            win.after_idle(lambda: self.apply_theme_to(win))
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
        win.after_idle(lambda: self.apply_theme_to(win))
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
        win.after_idle(lambda: self.apply_theme_to(win))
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
        if choose(self, APP_NAME, "Feloldod a kijelölt bant?",
                  ["Feloldás", "Mégse"]) != 0:
            return
        q, banid = self.query, sel[0]

        def ok(_):
            self.status.config(text="Ban feloldva", foreground=self.ok)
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


GHOST_ICON = [
    "................",
    ".....######.....",
    "...##########...",
    "..############..",
    ".##############.",
    ".###..####..###.",
    ".###..####..###.",
    ".##############.",
    ".##############.",
    ".######..######.",
    ".#####....#####.",
    ".##############.",
    ".##############.",
    ".##############.",
    ".##.###..###.##.",
    ".#...#....#...#.",
]


def make_icon(master, scale=4) -> tk.PhotoImage:
    """Kis szellem ikon (fájl nélkül, kódból rajzolva)."""
    size = len(GHOST_ICON) * scale
    img = tk.PhotoImage(master=master, width=size, height=size)
    colors = {"#": "#ffffff", ".": "#2b4a7a"}
    rows = []
    for line in GHOST_ICON:
        row = " ".join(colors[c] for c in line for _ in range(scale))
        rows.extend(["{" + row + "}"] * scale)
    img.put(" ".join(rows))
    return img


def write_ico(path, sizes=(16, 32)):
    """Valódi .ico fájl a szellem ikonból (átlátszó háttérrel), csomag nélkül.
    A Windows tálca ehhez igazodik; az iconphoto önmagában nem mindig elég."""
    import struct
    body = (0x2f, 0x6f, 0xb0)  # kék test (R, G, B)
    grid = GHOST_ICON
    n = len(grid)
    images = []
    for s in sizes:
        sc = max(1, s // n)
        w = h = n * sc
        px = bytearray()
        for y in range(h - 1, -1, -1):          # alulról felfelé
            gy = y // sc
            for x in range(w):
                if grid[gy][x // sc] == "#":
                    px += bytes((body[2], body[1], body[0], 0xff))
                else:
                    px += bytes((0, 0, 0, 0))     # átlátszó
        stride = ((w + 31) // 32) * 4
        mask = bytes(stride * h)                  # csupa 0: az alfa dönt
        hdr = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0,
                          len(px) + len(mask), 0, 0, 0, 0)
        images.append((w, h, hdr + bytes(px) + mask))
    out = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    offset = 6 + 16 * len(images)
    for (w, h, data) in images:
        out += struct.pack("<BBBBHHII", 0 if w >= 256 else w,
                           0 if h >= 256 else h, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for (_, _, data) in images:
        out += data
    with open(path, "wb") as f:
        f.write(out)
    return path


def set_windows_app_id():
    """Saját tálcacsoport Windowson: különben a tálca az összes Python
    programot egy csoportba (és egy másik program nevén) mutatja."""
    if platform.system() != "Windows":
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "TSAdmin.TeamSpeakKezelo")
    except Exception:
        pass


def main():
    set_windows_app_id()
    App().mainloop()


if __name__ == "__main__":
    main()
