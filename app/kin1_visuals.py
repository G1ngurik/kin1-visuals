# kin1 visuals — CS2 external visuals (PyQt6 + ctypes RPM)
# pip install PyQt6
#
# Запуск:  python kin1_visuals.py
# Сборка:  build.bat  (PyInstaller --onefile --windowed)
#
# Поток приложения:
#   Экран входа / регистрации  ->  экран инжекта (загрузка)  ->  основное меню
#
# Горячие клавиши (активны после входа):
#   F2 — снежная песочница (лепить снег, снежки, снеговиков)
#   F5 — фильтр команд · F6 — никнеймы · F7 — снаплайны · F8 — ESP вкл/выкл · F9 — выход

import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac
import json
import math
import os
import queue
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from functools import lru_cache

from PyQt6.QtCore import (Qt, QTimer, QRectF, QRect, QPointF, QSize, QThread, pyqtSignal,
                          QVariantAnimation, QEasingCurve, QPropertyAnimation,
                          QAbstractAnimation, QEvent)
from PyQt6.QtGui import (QColor, QPainter, QPen, QBrush, QFont, QFontMetrics, QFontMetricsF,
                         QGuiApplication, QPainterPath, QLinearGradient, QRadialGradient,
                         QPolygonF, QConicalGradient, QPixmap, QGradient, QCursor,
                         QShortcut, QKeySequence)
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QFrame, QLabel, QVBoxLayout,
                             QHBoxLayout, QGridLayout, QStackedWidget, QPushButton, QLineEdit,
                             QSlider, QFileDialog, QGraphicsOpacityEffect, QSizePolicy,
                             QListWidget, QListWidgetItem)

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    pass

# ===================== OFFSETS =====================
DW_LOCAL_PLAYER_CONTROLLER = 0x2536300
DW_LOCAL_PLAYER_PAWN       = 0x255EAB8
DW_VIEW_MATRIX             = 0x25643D0
DW_ENTITY_LIST_FALLBACK    = 0x27145B0

M_H_PLAYER_PAWN            = 0x92C
M_I_PENDING_TEAM_NUM       = 0x850
M_ISZ_PLAYER_NAME          = 0x6FC

M_I_HEALTH                 = 0x34C
M_I_TEAM_NUM               = 0x3E7
M_LIFE_STATE               = 0x354
M_P_GAME_SCENE_NODE        = 0x330
M_VEC_ABS_ORIGIN           = 0xC8

ENTITY_HEAD_OFFSET         = 72.0
CHUNK_STRIDE               = 0x70
CONTROLLER_SLOTS           = 65

PROCESS_VM_READ            = 0x0010
PROCESS_QUERY_INFORMATION  = 0x0400
TH32CS_SNAPPROCESS         = 0x00000002
TH32CS_SNAPMODULE          = 0x00000008
TH32CS_SNAPMODULE32        = 0x00000010

GWL_EXSTYLE                = -20
WS_EX_TRANSPARENT          = 0x00000020
WS_EX_TOOLWINDOW           = 0x00000080
WS_EX_NOACTIVATE           = 0x08000000
WS_EX_LAYERED              = 0x00080000

VK_F2 = 0x71
VK_F5, VK_F6, VK_F7, VK_F8, VK_F9 = 0x74, 0x75, 0x76, 0x77, 0x78

C_TEAM_T  = "#ff9a3c"
C_TEAM_CT = "#5fb4ff"

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

user32.GetWindowLongW.argtypes = [wt.HWND, ctypes.c_int]
user32.GetWindowLongW.restype = ctypes.c_long
user32.SetWindowLongW.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_long]
user32.SetWindowLongW.restype = ctypes.c_long
user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int,
                                ctypes.c_int, ctypes.c_int, wt.UINT]
user32.SetWindowPos.restype = wt.BOOL
user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
user32.GetAsyncKeyState.restype = ctypes.c_short

WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
user32.EnumWindows.argtypes = [WNDENUMPROC, wt.LPARAM]
user32.EnumWindows.restype = wt.BOOL
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL
user32.IsIconic.argtypes = [wt.HWND]
user32.IsIconic.restype = wt.BOOL
user32.GetClientRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
user32.GetClientRect.restype = wt.BOOL
user32.ClientToScreen.argtypes = [wt.HWND, ctypes.POINTER(wt.POINT)]
user32.ClientToScreen.restype = wt.BOOL


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("GlblcntUsage", wt.DWORD), ("ProccntUsage", wt.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)), ("modBaseSize", wt.DWORD),
        ("hModule", wt.HMODULE), ("szModule", wt.WCHAR * 256),
        ("szExePath", wt.WCHAR * 260),
    ]


kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.ReadProcessMemory.restype = wt.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wt.HANDLE, wt.LPCVOID, wt.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
]


def find_pid(name):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == wt.HANDLE(-1).value:
        return 0
    pe = PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(pe)
    pid = 0
    if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
        while True:
            if pe.szExeFile.lower() == name.lower():
                pid = pe.th32ProcessID
                break
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    kernel32.CloseHandle(snap)
    return pid


def get_module_info(pid, mod_name):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == wt.HANDLE(-1).value:
        return 0, 0
    me = MODULEENTRY32W()
    me.dwSize = ctypes.sizeof(me)
    base = size = 0
    if kernel32.Module32FirstW(snap, ctypes.byref(me)):
        while True:
            if me.szModule.lower() == mod_name.lower():
                base = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value or 0
                size = me.modBaseSize
                break
            if not kernel32.Module32NextW(snap, ctypes.byref(me)):
                break
    kernel32.CloseHandle(snap)
    return base, size


def get_client_rect_screen(hwnd):
    """(x, y, w, h) клиентской области окна в экранных координатах или None."""
    try:
        rc = wt.RECT()
        if not user32.GetClientRect(hwnd, ctypes.byref(rc)):
            return None
        w = int(rc.right - rc.left)
        h = int(rc.bottom - rc.top)
        if w <= 0 or h <= 0:
            return None
        pt = wt.POINT(0, 0)
        if not user32.ClientToScreen(hwnd, ctypes.byref(pt)):
            return None
        return (int(pt.x), int(pt.y), w, h)
    except Exception:
        return None


def find_game_window(pid):
    """Клиентская область главного видимого окна процесса игры (экранные координаты)."""
    if not pid:
        return None
    best = [None]

    def _cb(hwnd, lparam):
        try:
            p = wt.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
            if p.value != pid or not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
                return True
            r = get_client_rect_screen(hwnd)
            if r is None or r[2] < 320 or r[3] < 200:
                return True
            if r[0] < -10000 or r[1] < -10000:
                return True
            cur = best[0]
            if cur is None or r[2] * r[3] > cur[2] * cur[3]:
                best[0] = r
        except Exception:
            pass
        return True

    try:
        user32.EnumWindows(WNDENUMPROC(_cb), 0)
    except Exception:
        return None
    return best[0]


def validate_entity_list(mem, client, off, lc=0):
    """Проверяет, что client+off действительно указывает на список сущностей.

    Нужно, чтобы не «прилипнуть» к неверному оффсету (например, если скан
    запускался во время загрузки карты, когда контроллер ещё не создан).
    """
    if not off:
        return False
    try:
        el = mem.u64(client + off)
        if not plausible_heap(el):
            return False
        first = mem.u64(el + 0x10)
        if not plausible_heap(first):
            return False
        block = mem.read(first, CONTROLLER_SLOTS * CHUNK_STRIDE)
        if len(block) != CONTROLLER_SLOTS * CHUNK_STRIDE:
            return False
        if lc:
            for i in range(1, CONTROLLER_SLOTS):
                o = i * CHUNK_STRIDE
                if int.from_bytes(block[o:o + 8], "little") == lc:
                    return True
            return False
        return True
    except Exception:
        return False


class Memory:
    def __init__(self, pid):
        self.handle = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not self.handle:
            raise RuntimeError(f"OpenProcess failed: {ctypes.get_last_error()}")

    def close(self):
        if self.handle:
            try:
                kernel32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None

    def read(self, addr, size):
        if not self.handle:
            return b""
        buf = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(self.handle, ctypes.c_void_p(addr),
                                          buf, size, ctypes.byref(read)):
            return b""
        return buf.raw

    def u64(self, addr):
        b = self.read(addr, 8)
        return int.from_bytes(b, "little") if len(b) == 8 else 0

    def vec3(self, addr):
        b = self.read(addr, 12)
        if len(b) != 12:
            return (0.0, 0.0, 0.0)
        return (
            ctypes.c_float.from_buffer_copy(b[0:4]).value,
            ctypes.c_float.from_buffer_copy(b[4:8]).value,
            ctypes.c_float.from_buffer_copy(b[8:12]).value,
        )

    def matrix(self, addr):
        b = self.read(addr, 64)
        if len(b) != 64:
            return None
        f = [ctypes.c_float.from_buffer_copy(b[i * 4:(i + 1) * 4]).value for i in range(16)]
        return [f[0:4], f[4:8], f[8:12], f[12:16]]

    def cstring(self, ptr, maxlen=64):
        if not plausible_ptr(ptr):
            return ""
        b = self.read(ptr, maxlen)
        if not b:
            return ""
        end = b.find(b"\x00")
        if end >= 0:
            b = b[:end]
        try:
            return b.decode("utf-8", errors="ignore").strip()
        except Exception:
            return ""


def plausible_heap(p):
    return 0x10000000000 < p < 0x7FF000000000

def plausible_ptr(p):
    return 0x10000 < p < 0x7FFFFFFFFFFF


def w2s(vm, x, y, z, sw, sh):
    cx = x * vm[0][0] + y * vm[0][1] + z * vm[0][2] + vm[0][3]
    cy = x * vm[1][0] + y * vm[1][1] + z * vm[1][2] + vm[1][3]
    cw = x * vm[3][0] + y * vm[3][1] + z * vm[3][2] + vm[3][3]
    if cw < 0.01:
        return None
    return ((sw * 0.5) * (cx / cw + 1.0), (sh * 0.5) * (1.0 - cy / cw))


def find_dw_entity_list(mem, client, lc):
    if not plausible_heap(lc):
        return 0
    start, size = 0x2400000, 0x400000
    data = mem.read(client + start, size)
    if len(data) != size:
        return 0
    seen = set()
    cands = []
    for i in range(0, len(data) - 8, 8):
        val = int.from_bytes(data[i:i + 8], "little")
        if plausible_heap(val) and (val & 0xF) == 0 and val not in seen:
            seen.add(val)
            cands.append((i, val))
    for pos, ptr in cands[:4000]:
        chunk = mem.u64(ptr + 0x10)
        if not plausible_heap(chunk):
            continue
        block = mem.read(chunk, CONTROLLER_SLOTS * CHUNK_STRIDE)
        if len(block) != CONTROLLER_SLOTS * CHUNK_STRIDE:
            continue
        for j in range(1, CONTROLLER_SLOTS):
            ent = int.from_bytes(block[j * CHUNK_STRIDE:j * CHUNK_STRIDE + 8], "little")
            if ent == lc:
                return start + pos
    return 0


# ===================== DATA =====================
class PlayerSnap:
    __slots__ = ("x", "y", "z", "health", "team", "name", "ping",
                 "helmet", "defuser", "dist", "uid")

    def __init__(self, x, y, z, health, team, name, ping, helmet, defuser, dist, uid=0):
        self.x = x; self.y = y; self.z = z
        self.health = health; self.team = team
        self.name = name; self.ping = ping
        self.helmet = helmet; self.defuser = defuser
        self.dist = dist
        # адрес контроллера — стабильный идентификатор игрока между кадрами
        self.uid = uid


class Snapshot:
    __slots__ = ("vm", "players", "local_team", "rect")

    def __init__(self, vm, players, local_team, rect=None):
        self.vm = vm
        self.players = players
        self.local_team = local_team
        self.rect = rect  # (x, y, w, h) клиентской области окна игры в экранных координатах


# ===================== READER =====================
class EspReader(QThread):
    snapshot_ready = pyqtSignal(object)
    status_ready = pyqtSignal(dict)

    def __init__(self):
        super().__init__()
        self.running = True
        self.mem = None
        self.client = 0
        self.pid = 0
        self.dw_entity = DW_ENTITY_LIST_FALLBACK
        self.state = "OFFLINE"
        self.force_attach = False
        self.fail_count = 0
        self._last_attach_try = 0.0
        self.game_rect = None
        self._rect_at = 0.0

    def request_attach(self):
        self.force_attach = True

    def _detach(self):
        if self.mem is not None:
            self.mem.close()
        self.mem = None
        self.client = 0
        self.pid = 0
        self.dw_entity = DW_ENTITY_LIST_FALLBACK
        self.game_rect = None

    def _emit_status(self):
        self.status_ready.emit({
            "state": self.state, "pid": self.pid,
            "client": self.client, "entity": self.dw_entity,
        })

    def _attach(self):
        self._detach()
        self.state = "SCANNING"
        self._emit_status()
        pid = find_pid("cs2.exe")
        if not pid:
            self.state = "NO TARGET"
            self._emit_status()
            return
        try:
            mem = Memory(pid)
        except Exception:
            self.state = "OPEN FAILED"
            self._emit_status()
            return
        base, _ = get_module_info(pid, "client.dll")
        if not base:
            mem.close()
            self.state = "CLIENT MISSING"
            self._emit_status()
            return
        lc = mem.u64(base + DW_LOCAL_PLAYER_CONTROLLER)
        if not plausible_heap(lc):
            # Игра ещё грузится (контроллер не создан) — ждём и пробуем снова.
            mem.close()
            self.state = "SCANNING"
            self._emit_status()
            return
        ent = find_dw_entity_list(mem, base, lc)
        if not ent and validate_entity_list(mem, base, DW_ENTITY_LIST_FALLBACK, lc):
            ent = DW_ENTITY_LIST_FALLBACK
        if not ent:
            # Список сущностей ещё не готов/не найден — не привязываемся к мусору.
            mem.close()
            self.state = "SCANNING"
            self._emit_status()
            return
        self.mem = mem
        self.client = base
        self.pid = pid
        self.dw_entity = ent
        self.state = "LINKED"
        self.fail_count = 0
        self._emit_status()

    def _read_snapshot(self):
        mem, client = self.mem, self.client
        vm = mem.matrix(client + DW_VIEW_MATRIX)
        el = mem.u64(client + self.dw_entity)
        lc = mem.u64(client + DW_LOCAL_PLAYER_CONTROLLER)
        lp = mem.u64(client + DW_LOCAL_PLAYER_PAWN)
        if not vm or not plausible_ptr(el):
            return None

        lx = ly = lz = 0.0
        if plausible_ptr(lp):
            ln = mem.u64(lp + M_P_GAME_SCENE_NODE)
            if plausible_ptr(ln):
                lx, ly, lz = mem.vec3(ln + M_VEC_ABS_ORIGIN)

        local_team = 0
        if plausible_ptr(lc):
            b = mem.read(lc + M_I_PENDING_TEAM_NUM, 1)
            if len(b) == 1:
                local_team = b[0]

        players = []
        first = mem.u64(el + 0x10)
        if plausible_ptr(first):
            block = mem.read(first, CONTROLLER_SLOTS * CHUNK_STRIDE)
            if len(block) == CONTROLLER_SLOTS * CHUNK_STRIDE:
                chunk_cache = {0: first}
                for i in range(1, CONTROLLER_SLOTS):
                    off = i * CHUNK_STRIDE
                    ctrl = int.from_bytes(block[off:off + 8], "little")
                    if not plausible_ptr(ctrl):
                        continue

                    cb = mem.read(ctrl + 0x6F0, 0x260)
                    if len(cb) != 0x260:
                        continue

                    handle = int.from_bytes(cb[0x23C:0x240], "little")
                    if handle in (0, 0xFFFFFFFF):
                        continue

                    chunk_index = (handle & 0x7FFF) >> 9
                    chunk = chunk_cache.get(chunk_index)
                    if chunk is None:
                        chunk = mem.u64(el + 8 * chunk_index + 0x10)
                        chunk_cache[chunk_index] = chunk
                    if not plausible_ptr(chunk):
                        continue

                    pawn = mem.u64(chunk + CHUNK_STRIDE * (handle & 0x1FF))
                    if not plausible_ptr(pawn) or pawn == lp:
                        continue

                    pb = mem.read(pawn + 0x330, 0xC0)
                    if len(pb) != 0xC0:
                        continue
                    node = int.from_bytes(pb[0:8], "little")
                    health = int.from_bytes(pb[0x1C:0x20], "little", signed=True)
                    life = pb[0x24]
                    team = pb[0xB7]
                    if health <= 0 or health > 200 or life != 0 or team not in (2, 3):
                        continue
                    if not plausible_ptr(node):
                        continue

                    ox, oy, oz = mem.vec3(node + M_VEC_ABS_ORIGIN)
                    if ox == 0.0 and oy == 0.0 and oz == 0.0:
                        continue

                    # Ник хранится inline в контроллере: CCSPlayerController + 0x6F0 + 0x0C (M_ISZ_PLAYER_NAME).
                    raw_name = mem.read(ctrl + 0x6F0 + 0x0C, 48)
                    name = ""
                    if raw_name:
                        z = raw_name.find(b"\x00")
                        if z >= 0:
                            raw_name = raw_name[:z]
                        name = raw_name.decode("utf-8", errors="ignore").strip()
                    ping = int.from_bytes(cb[0x148:0x14C], "little", signed=True)
                    defuser = cb[0x250] != 0
                    helmet = cb[0x251] != 0
                    dist = math.sqrt((ox - lx) ** 2 + (oy - ly) ** 2 + (oz - lz) ** 2) / 100.0

                    players.append(PlayerSnap(ox, oy, oz, health, team, name,
                                              ping, helmet, defuser, dist, uid=ctrl))
        if time.perf_counter() - self._rect_at > 0.25:
            self._rect_at = time.perf_counter()
            self.game_rect = find_game_window(self.pid)
        return Snapshot(vm, players, local_team, self.game_rect)

    def run(self):
        while self.running:
            t0 = time.perf_counter()
            try:
                now = time.perf_counter()
                if self.force_attach or (self.mem is None and now - self._last_attach_try > 1.0):
                    self.force_attach = False
                    self._last_attach_try = now
                    self._attach()

                if self.mem is not None:
                    snap = self._read_snapshot()
                    if snap is None:
                        self.fail_count += 1
                        if self.fail_count > 300:
                            self._detach()
                            self.state = "LOST"
                            self._emit_status()
                    else:
                        self.fail_count = 0
                        self.snapshot_ready.emit(snap)
                else:
                    time.sleep(0.12)
            except Exception:
                traceback.print_exc()
                self._detach()
                self.state = "ERR"
                self._emit_status()
            dt = time.perf_counter() - t0
            time.sleep(max(0.004, 0.016 - dt))
        self._detach()


# ===================== THEME =====================
ACCENTS = [
    ("Лайм",   "#c8ff3d", "#35e0ff"),
    ("Циан",   "#35e0ff", "#7c7cff"),
    ("Фиалка", "#a78bfa", "#ff7ad9"),
    ("Закат",  "#ff8a3d", "#ffd23d"),
    ("Роза",   "#ff5c8a", "#ffa24d"),
    ("Мороз",  "#8be9ff", "#c4b5fd"),
]
ACCENT_PAIRS = {a: b for _, a, b in ACCENTS}
DEFAULT_ACCENT = ACCENTS[0][1]

# ---- зимнее оформление ----
WINTER_YEAR = 2027
WINTER_COLORS = ["#ff5c6e", "#ffd166", "#7cf29a", "#7fe4ff", "#c4a7ff", "#ff8fd0"]


class Theme:
    def __init__(self):
        self.bg0 = "#05070a"
        self.bg1 = "#080c12"
        self.panel = "#0b1118"
        self.card = "#101823"
        self.card2 = "#0a1017"
        self.border = "#1a2634"
        self.line = "#15202c"
        self.track = "#0a1018"
        self.text = "#eef3f9"
        self.text2 = "#bcc7d6"
        self.dim = "#77859b"
        self.muted = "#46566b"
        self.danger = "#ff4d6b"
        self.warn = "#ffb547"
        self.ok = "#3ddc8a"
        self.accent = DEFAULT_ACCENT
        self.accent2 = ACCENT_PAIRS[DEFAULT_ACCENT]
        self.winter = True

    def set_accent(self, hexv):
        hexv = (hexv or "").strip().lower()
        if not re.match(r"^#[0-9a-f]{6}$", hexv):
            hexv = DEFAULT_ACCENT
        self.accent = hexv
        self.accent2 = ACCENT_PAIRS.get(hexv, "#35e0ff")

    def set_winter(self, on):
        self.winter = bool(on)


theme = Theme()


def clamp(v, lo=0.0, hi=1.0):
    return lo if v < lo else hi if v > hi else v


def qc(hexv, a=1.0):
    c = QColor(hexv)
    c.setAlphaF(clamp(a))
    return c


def rgba(hexv, a=1.0):
    c = QColor(hexv)
    return f"rgba({c.red()},{c.green()},{c.blue()},{int(clamp(a) * 255)})"


def mixc(c1, c2, t):
    t = clamp(t)
    a = QColor(c1) if not isinstance(c1, QColor) else c1
    b = QColor(c2) if not isinstance(c2, QColor) else c2
    return QColor(int(a.red() + (b.red() - a.red()) * t),
                  int(a.green() + (b.green() - a.green()) * t),
                  int(a.blue() + (b.blue() - a.blue()) * t),
                  int(a.alpha() + (b.alpha() - a.alpha()) * t))


def hexof(c):
    c = QColor(c)
    return f"#{c.red():02x}{c.green():02x}{c.blue():02x}"


def luminance(hexv):
    c = QColor(hexv)
    return (0.299 * c.red() + 0.587 * c.green() + 0.114 * c.blue()) / 255.0


@lru_cache(maxsize=256)
def f_ui(size, weight=None, spacing=None, italic=False):
    f = QFont("Segoe UI")
    f.setPointSizeF(size)
    if weight is not None:
        f.setWeight(weight)
    if italic:
        f.setItalic(True)
    if spacing is not None:
        f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
    return f


@lru_cache(maxsize=256)
def f_mono(size, bold=False, spacing=None):
    f = QFont("Consolas")
    f.setPointSizeF(size)
    f.setBold(bold)
    if spacing is not None:
        f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
    return f


def stop_anim(obj, attr):
    a = getattr(obj, attr, None)
    if a is not None:
        try:
            a.stop()
        except Exception:
            pass
    setattr(obj, attr, None)


def start_anim(obj, attr, start, end, setter, dur=180,
               easing=QEasingCurve.Type.OutCubic, done=None):
    stop_anim(obj, attr)
    a = QVariantAnimation(obj)
    a.setDuration(int(dur))
    a.setStartValue(float(start))
    a.setEndValue(float(end))
    a.setEasingCurve(easing)
    a.valueChanged.connect(lambda v: setter(float(v)))
    if done is not None:
        a.finished.connect(done)
    setattr(obj, attr, a)
    a.start()
    return a


def repaint_tree(root):
    try:
        root.update()
        for w in root.findChildren(QWidget):
            w.update()
    except Exception:
        pass


# ===================== QSS =====================
def build_qss():
    a = theme.accent
    a2 = theme.accent2
    w = bool(theme.winter)
    row_bg = "#0b1a2d" if w else theme.track
    row_border = "rgba(139,233,255,0.26)" if w else theme.border
    row_focus_bg = "#11243c" if w else "#0f1822"
    row_focus_border = a if w else a
    tip_bg = "#0a1626" if w else theme.panel
    tip_border = "rgba(139,233,255,0.36)" if w else theme.border
    track_bg = "#0a1729" if w else theme.track
    groove_bg = "#0a1729" if w else theme.track
    handle_border = a
    return f"""
QLineEdit#field {{
    background: transparent;
    border: none;
    color: {theme.text};
    padding: 0;
    font-family: 'Segoe UI';
    font-size: 10.5pt;
    selection-background-color: {rgba(a, 0.40)};
    selection-color: #ffffff;
}}
QLineEdit#field:disabled {{ color: {theme.muted}; }}
QLineEdit#chatEdit {{
    background: transparent;
    border: none;
    color: #eef5fd;
    padding: 2px 4px;
    font-family: 'Segoe UI';
    font-size: 10pt;
    selection-background-color: {rgba(a, 0.40)};
    selection-color: #ffffff;
}}
QLineEdit#chatEdit:disabled {{ color: {theme.muted}; }}
QLineEdit#rowedit {{
    background: {row_bg};
    border: 1px solid {row_border};
    border-radius: 8px;
    padding: 2px 10px;
    color: {theme.text};
    font-family: 'Consolas';
    font-size: 9pt;
    selection-background-color: {rgba(a, 0.40)};
    selection-color: #ffffff;
}}
QLineEdit#rowedit:focus {{ border: 1px solid {row_focus_border}; background: {row_focus_bg}; }}
QPushButton#link {{
    background: transparent;
    border: none;
    color: {a};
    font-family: 'Segoe UI';
    font-size: 9pt;
    font-weight: 600;
    padding: 2px;
}}
QPushButton#link:hover {{ color: {hexof(mixc(a, "#ffffff", 0.35))}; }}
QSlider::groove:horizontal {{ height: 4px; background: {groove_bg}; border-radius: 2px; }}
QSlider::sub-page:horizontal {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {a}, stop:1 {a2});
    border-radius: 2px;
}}
QSlider::add-page:horizontal {{ background: {track_bg}; border-radius: 2px; }}
QSlider::handle:horizontal {{
    width: 15px; height: 15px; margin: -5.5px 0;
    border-radius: 7.5px; background: #ffffff; border: 3px solid {handle_border};
}}
QSlider::handle:horizontal:hover {{ border: 3px solid {a2}; }}
QToolTip {{
    background: {tip_bg}; color: {theme.text}; border: 1px solid {tip_border};
    padding: 5px 8px; font-family: 'Segoe UI'; font-size: 9pt;
}}
"""


def apply_qss(app=None):
    app = app or QApplication.instance()
    if app is not None:
        app.setStyleSheet(build_qss())


# ===================== PAINT HELPERS =====================
def rrect(rect, radius):
    path = QPainterPath()
    path.addRoundedRect(QRectF(rect), radius, radius)
    return path


def _as_color(c):
    if isinstance(c, QColor):
        return c
    if isinstance(c, QBrush) or isinstance(c, QGradient):
        return c
    try:
        return QColor(c)
    except Exception:
        return QColor("#ffffff")


def fill_rrect(p, rect, radius, brush, border=None, bw=1.0):
    path = rrect(rect, radius)
    if brush is not None:
        if isinstance(brush, QBrush):
            b = brush
        elif isinstance(brush, QColor):
            b = QBrush(brush)
        elif isinstance(brush, (QGradient, QPixmap)):
            b = QBrush(brush)
        else:
            b = QBrush(_as_color(brush))
        p.fillPath(path, b)
    if border is not None:
        bc = border if isinstance(border, QColor) else QColor(border)
        p.setPen(QPen(bc, bw))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)


def draw_logo(p, cx, cy, size, glow=True, angle=0.0, hat=False):
    """Брендовый знак: ромб с градиентом и вырезом (зимой — в колпаке Деда Мороза)."""
    p.save()
    if glow:
        g = QRadialGradient(QPointF(cx, cy), size * 1.25)
        g.setColorAt(0.0, qc(theme.accent, 0.26))
        g.setColorAt(0.55, qc(theme.accent2, 0.08))
        g.setColorAt(1.0, qc(theme.accent, 0.0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawEllipse(QPointF(cx, cy), size * 1.25, size * 1.25)
    p.translate(cx, cy)
    p.rotate(45.0 + angle)
    half = size * 0.5
    outer = QRectF(-half, -half, size, size)
    grad = QLinearGradient(-half, -half, half, half)
    grad.setColorAt(0.0, QColor(theme.accent))
    grad.setColorAt(1.0, QColor(theme.accent2))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(grad))
    p.drawRoundedRect(outer, size * 0.24, size * 0.24)
    inner = size * 0.50
    p.setBrush(QColor(theme.bg0))
    p.drawRoundedRect(QRectF(-inner / 2, -inner / 2, inner, inner), size * 0.10, size * 0.10)
    core = size * 0.17
    p.setBrush(QColor("#ffffff"))
    p.drawRoundedRect(QRectF(-core / 2, -core / 2, core, core), core * 0.3, core * 0.3)
    p.restore()
    if hat and theme.winter:
        draw_santa_hat(p, cx - size * 0.05, cy - size * 0.50, size * 1.02, tilt=0.10)


def pen_c(color, width, round_cap=True, round_join=False):
    pen = QPen(QColor(color), width)
    if round_cap:
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    if round_join:
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    return pen


def draw_check(p, cx, cy, s, color, width=2.0):
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    path.moveTo(cx - s * 0.5, cy + s * 0.02)
    path.lineTo(cx - s * 0.12, cy + s * 0.38)
    path.lineTo(cx + s * 0.55, cy - s * 0.36)
    p.drawPath(path)


def draw_cross(p, cx, cy, s, color, width=2.0):
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.drawLine(QPointF(cx - s / 2, cy - s / 2), QPointF(cx + s / 2, cy + s / 2))
    p.drawLine(QPointF(cx + s / 2, cy - s / 2), QPointF(cx - s / 2, cy + s / 2))


def draw_chevron(p, cx, cy, s, color, width=1.8, direction="right"):
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    path = QPainterPath()
    if direction == "right":
        path.moveTo(cx - s * 0.28, cy - s * 0.5)
        path.lineTo(cx + s * 0.28, cy)
        path.lineTo(cx - s * 0.28, cy + s * 0.5)
    else:
        path.moveTo(cx + s * 0.28, cy - s * 0.5)
        path.lineTo(cx - s * 0.28, cy)
        path.lineTo(cx + s * 0.28, cy + s * 0.5)
    p.drawPath(path)


def draw_spinner(p, cx, cy, r, t, color, width=2.2):
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    rect = QRectF(cx - r, cy - r, r * 2, r * 2)
    start = int((-t * 300) * 16)
    p.drawArc(rect, start, int(110 * 16))


def draw_dot_grid(p, rect, step=32, alpha=0.05, ox=0.0, oy=0.0):
    """Точечная сетка с плавным затуханием к краям."""
    p.save()
    p.setPen(Qt.PenStyle.NoPen)
    rect = QRectF(rect)
    cx, cy = rect.center().x(), rect.center().y()
    maxd = math.hypot(rect.width(), rect.height()) * 0.55
    col = QColor("#9fb4cc")
    y = rect.top() + ((oy % step))
    while y < rect.bottom():
        x = rect.left() + ((ox % step))
        while x < rect.right():
            d = math.hypot(x - cx, y - cy) / maxd
            a = clamp(1.0 - d) ** 1.5 * alpha
            if a > 0.004:
                col.setAlphaF(a)
                p.setBrush(col)
                p.drawEllipse(QPointF(x, y), 1.0, 1.0)
            x += step
        y += step
    p.restore()


_BLOB_SPRITES = {}


def _blob_sprite(hexcolor):
    """Кэшированный спрайт мягкого радиального пятна (рисуется один раз на цвет)."""
    key = QColor(hexcolor).rgba()
    pm = _BLOB_SPRITES.get(key)
    if pm is None:
        size = 256
        pm = QPixmap(size, size)
        pm.fill(Qt.GlobalColor.transparent)
        bp = QPainter(pm)
        bp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        g = QRadialGradient(QPointF(size / 2.0, size / 2.0), size / 2.0)
        g.setColorAt(0.0, qc(hexcolor, 1.0))
        g.setColorAt(0.45, qc(hexcolor, 0.42))
        g.setColorAt(1.0, qc(hexcolor, 0.0))
        bp.setPen(Qt.PenStyle.NoPen)
        bp.setBrush(QBrush(g))
        bp.drawEllipse(QRectF(0, 0, size, size))
        bp.end()
        _BLOB_SPRITES[key] = pm
    return pm


def draw_blob(p, cx, cy, radius, hexcolor, alpha):
    """Мягкое цветовое пятно: спрайт вместо пересчёта радиального градиента каждый кадр."""
    if radius <= 0.1 or alpha <= 0.0005:
        return
    pm = _blob_sprite(hexcolor)
    p.save()
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    p.setOpacity(p.opacity() * clamp(alpha))
    p.drawPixmap(QRectF(cx - radius, cy - radius, radius * 2.0, radius * 2.0),
                 pm, QRectF(0, 0, pm.width(), pm.height()))
    p.restore()


# ===================== WINTER / NEW YEAR DECOR =====================
def draw_snowflake(p, cx, cy, r, color="#eaf6ff", alpha=1.0, rot=0.0, width=1.4, glow=False):
    """Шестилучевая снежинка с боковыми веточками."""
    if r <= 0.2 or alpha <= 0.004:
        return
    p.save()
    p.translate(cx, cy)
    p.rotate(math.degrees(rot))
    if glow:
        g = QRadialGradient(QPointF(0, 0), r * 1.6)
        g.setColorAt(0.0, qc(color, 0.22 * alpha))
        g.setColorAt(1.0, qc(color, 0.0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawEllipse(QPointF(0, 0), r * 1.6, r * 1.6)
    pen = QPen(qc(color, clamp(alpha)), float(width))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    for k in range(6):
        p.save()
        p.rotate(k * 60.0)
        p.drawLine(QPointF(0, 0), QPointF(0, -r))
        for fr, bl in ((0.48, 0.30), (0.74, 0.22)):
            by = -r * fr
            blen = r * bl
            p.drawLine(QPointF(0, by), QPointF(-blen, by - blen))
            p.drawLine(QPointF(0, by), QPointF(blen, by - blen))
        p.restore()
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc(color, clamp(alpha * 0.95)))
    p.drawEllipse(QPointF(0, 0), max(0.8, r * 0.10), max(0.8, r * 0.10))
    p.restore()


def draw_star(p, cx, cy, r, color="#ffe29a", alpha=1.0, rot=0.0, inner=0.42, glow=True):
    """Пятиконечная звезда (угол поворота в радианах, 0 — луч вверх)."""
    if r <= 0.2 or alpha <= 0.004:
        return
    p.save()
    p.translate(cx, cy)
    if glow:
        g = QRadialGradient(QPointF(0, 0), r * 2.4)
        g.setColorAt(0.0, qc(color, 0.30 * alpha))
        g.setColorAt(1.0, qc(color, 0.0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawEllipse(QPointF(0, 0), r * 2.4, r * 2.4)
    p.rotate(math.degrees(rot))
    poly = QPolygonF()
    for i in range(10):
        ang = -math.pi / 2 + i * math.pi / 5
        rr = r if i % 2 == 0 else r * inner
        poly.append(QPointF(math.cos(ang) * rr, math.sin(ang) * rr))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc(color, clamp(alpha)))
    p.drawPolygon(poly)
    p.restore()


def draw_frost(p, w, h, strength=1.0, flakes=True):
    """Морозная дымка по углам экрана и ледяные снежинки на кромках."""
    draw_blob(p, 0, h, 360, "#8fd8ff", 0.085 * strength)
    draw_blob(p, w, h, 320, "#b8a7ff", 0.060 * strength)
    draw_blob(p, w, 0, 300, "#8fd8ff", 0.065 * strength)
    draw_blob(p, 0, 0, 240, "#cfe9ff", 0.045 * strength)
    if flakes:
        draw_snowflake(p, 42, h - 46, 26, "#dff3ff", 0.10 * strength, rot=0.3, width=1.2)
        draw_snowflake(p, w - 50, h - 42, 19, "#dff3ff", 0.085 * strength, rot=-0.2, width=1.1)
        draw_snowflake(p, w - 36, 34, 14, "#dff3ff", 0.075 * strength, rot=0.5, width=1.0)


def draw_garland(p, x0, x1, y, sag, t, count=26, alpha=1.0, bulb_r=3.0, phase=0.0):
    """Гирлянда из мерцающих лампочек вдоль верхней кромки."""
    if x1 - x0 < 60:
        return
    path = QPainterPath()
    path.moveTo(x0, y)
    path.quadTo((x0 + x1) / 2.0, y + sag * 2.0, x1, y)
    p.save()
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(QPen(qc("#ffffff", 0.11 * alpha), 1.1))
    p.drawPath(path)
    # хвойные веточки вдоль провода
    sprigs = max(2, count // 2)
    p.setPen(QPen(qc("#2f8a63", 0.62 * alpha), 1.15, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    for i in range(sprigs):
        u = (i + 0.25) / sprigs
        if u >= 0.99:
            continue
        pt = path.pointAtPercent(u)
        for ang in (-0.95, -0.32, 0.32, 0.95):
            p.drawLine(QPointF(pt.x(), pt.y() + 0.6),
                       QPointF(pt.x() + math.sin(ang) * 6.4, pt.y() + 1.0 + math.cos(ang) * 4.6))
    for i in range(count):
        u = (i + 0.5) / count
        pt = path.pointAtPercent(u)
        col = WINTER_COLORS[i % len(WINTER_COLORS)]
        tw = 0.55 + 0.45 * math.sin(t * 2.4 + i * 1.87 + phase)
        tw = clamp(tw, 0.05, 1.0)
        # крепление
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc("#0b121b", 0.9 * alpha))
        p.drawRoundedRect(QRectF(pt.x() - 2.0, pt.y() - 2.0, 4.0, 4.0), 1.2, 1.2)
        # свечение (кэшированный спрайт вместо радиального градиента на каждую лампочку)
        draw_blob(p, pt.x(), pt.y() + bulb_r * 0.9, bulb_r * 5.2, col, 0.38 * tw * alpha)
        p.setPen(Qt.PenStyle.NoPen)
        # лампочка
        cyb = pt.y() + bulb_r * 1.15
        p.setBrush(qc(col, alpha * (0.62 + 0.38 * tw)))
        p.drawEllipse(QPointF(pt.x(), cyb), bulb_r, bulb_r * 1.15)
        p.setBrush(qc("#ffffff", alpha * (0.35 + 0.5 * tw)))
        p.drawEllipse(QPointF(pt.x() - bulb_r * 0.28, cyb - bulb_r * 0.35), bulb_r * 0.34, bulb_r * 0.34)
    p.restore()


def draw_holiday_badge(p, x, y, text, t, height=24.0, fs=6.6):
    """Праздничная плашка «С Новым годом» с мерцающей звездой. Возвращает ширину."""
    f = f_mono(fs, True, spacing=1.1)
    tw = QFontMetricsF(f).horizontalAdvance(text)
    w = tw + 40.0
    h = float(height)
    r = QRectF(x, y, w, h)
    p.save()
    g0 = QRadialGradient(QPointF(x + 20, y + h / 2), w * 0.85)
    g0.setColorAt(0.0, qc("#ffd166", 0.15))
    g0.setColorAt(1.0, qc("#ffd166", 0.0))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(g0))
    p.drawRoundedRect(r.adjusted(-10, -6, 10, 6), (h + 12) / 2, (h + 12) / 2)
    g = QLinearGradient(x, y, x + w, y + h)
    g.setColorAt(0.0, qc("#ffd166", 0.17))
    g.setColorAt(1.0, qc(theme.accent, 0.08))
    fill_rrect(p, r, h / 2, QBrush(g), qc("#ffd166", 0.48), 1.0)
    twk = 0.62 + 0.38 * math.sin(t * 2.6)
    draw_star(p, x + 16, y + h / 2, 6.4 * (0.86 + 0.14 * twk), "#ffe29a",
              0.55 + 0.45 * twk, rot=math.sin(t * 0.8) * 0.25, glow=True)
    p.setFont(f)
    p.setPen(QColor("#ffeab4"))
    p.drawText(QRectF(x + 28, y, tw + 8, h),
               Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)
    p.restore()
    return w


def draw_tree(p, cx, base_y, size, t=0.0, alpha=0.22):
    """Декоративная новогодняя ёлка: ярусные силуэты, огоньки и звезда."""
    h = float(size)
    p.save()
    # ствол
    tw_ = h * 0.075
    fill_rrect(p, QRectF(cx - tw_ / 2, base_y - h * 0.10, tw_, h * 0.10), 2.0,
               qc("#d9b98a", alpha * 0.45), qc("#d9b98a", alpha * 1.1), 1.0)
    tiers = ((0.05, 0.44, 0.52), (0.27, 0.69, 0.74), (0.50, 0.93, 0.98))
    for k, (t0, t1, wf) in enumerate(tiers):
        apex_y = base_y - h + t0 * h * 0.96
        bot_y = base_y - h + t1 * h * 0.96
        half = wf * h * 0.5
        poly = QPolygonF([QPointF(cx, apex_y),
                          QPointF(cx + half, bot_y),
                          QPointF(cx - half, bot_y)])
        g = QLinearGradient(cx, apex_y, cx, bot_y)
        g.setColorAt(0.0, qc(theme.accent, alpha * 0.34))
        g.setColorAt(1.0, qc(theme.accent2, alpha * 0.10))
        p.setPen(QPen(qc("#dff6ff", alpha * 1.15), 1.2))
        p.setBrush(QBrush(g))
        p.drawPolygon(poly)
        # снежная кромка
        p.setPen(QPen(qc("#ffffff", alpha * 0.85), 1.6))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawLine(QPointF(cx - half * 0.72, bot_y - 1.2), QPointF(cx - half * 0.25, bot_y - 1.2))
        p.drawLine(QPointF(cx + half * 0.18, bot_y - 1.2), QPointF(cx + half * 0.70, bot_y - 1.2))
        # огоньки-шарики
        for j in range(4):
            u = (j + 0.5) / 4.0
            yy = apex_y + (bot_y - apex_y) * (0.42 + 0.16 * j)
            span = half * (0.42 + 0.16 * j) * 0.72
            xx = cx + (u - 0.5) * 2.0 * span * (1 if (j + k) % 2 == 0 else -1) * 0.6
            col = WINTER_COLORS[(j + k * 2) % len(WINTER_COLORS)]
            tw = 0.5 + 0.5 * math.sin(t * 2.2 + (j + k * 3) * 1.4)
            orb_a = clamp(alpha * 4.2) * (0.55 + 0.45 * tw)
            draw_blob(p, xx, yy, 8.0, col, 0.30 * orb_a)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(col, orb_a))
            p.drawEllipse(QPointF(xx, yy), 2.6, 2.6)
            p.setBrush(qc("#ffffff", orb_a * 0.8))
            p.drawEllipse(QPointF(xx - 0.8, yy - 0.8), 0.9, 0.9)
    # верхушка
    star_y = base_y - h * 0.97 - h * 0.045
    draw_star(p, cx, star_y, h * 0.062, "#ffe29a", clamp(alpha * 4.4), rot=math.sin(t * 0.9) * 0.18, glow=True)
    p.restore()


def draw_santa_hat(p, cx, cy, s, tilt=-0.12, t=0.0, alpha=1.0):
    """Колпак Деда Мороза: (cx, cy) — центр меховой опушки, s — ширина."""
    if s < 4 or alpha <= 0.004:
        return
    p.save()
    p.translate(cx, cy)
    w = float(s)
    p.rotate(math.degrees(tilt) + math.sin(t * 1.3) * 1.6)
    cone = QPainterPath()
    cone.moveTo(-w * 0.48, 0)
    cone.cubicTo(-w * 0.34, -w * 0.52, w * 0.10, -w * 0.78, w * 0.62, -w * 0.42)
    cone.cubicTo(w * 0.34, -w * 0.40, w * 0.24, -w * 0.16, w * 0.48, 0)
    cone.closeSubpath()
    g = QLinearGradient(-w * 0.4, -w * 0.6, w * 0.5, 0)
    g.setColorAt(0.0, qc("#ff7583", alpha))
    g.setColorAt(0.6, qc("#e03a4f", alpha))
    g.setColorAt(1.0, qc("#a8203a", alpha))
    p.setPen(QPen(qc("#7d1626", 0.55 * alpha), 1.0))
    p.setBrush(QBrush(g))
    p.drawPath(cone)
    hl = QPainterPath()
    hl.moveTo(-w * 0.27, -w * 0.15)
    hl.quadTo(-w * 0.11, -w * 0.43, w * 0.20, -w * 0.47)
    p.setPen(QPen(qc("#ffffff", 0.30 * alpha), max(1.2, w * 0.05), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawPath(hl)
    # помпон
    px, py = w * 0.66, -w * 0.43
    draw_blob(p, px, py, w * 0.28, "#eaf6ff", 0.32 * alpha)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc("#f6fcff", alpha))
    p.drawEllipse(QPointF(px, py), w * 0.155, w * 0.155)
    p.setBrush(qc("#c9e2f5", 0.78 * alpha))
    p.drawEllipse(QPointF(px + w * 0.04, py + w * 0.05), w * 0.07, w * 0.058)
    # меховая опушка
    p.setBrush(qc("#f8fdff", alpha))
    p.drawRoundedRect(QRectF(-w * 0.56, -w * 0.11, w * 1.12, w * 0.25), w * 0.125, w * 0.125)
    for k in range(5):
        xx = -w * 0.46 + k * w * 0.23
        p.setBrush(qc("#cfe8f8", 0.6 * alpha))
        p.drawEllipse(QPointF(xx + w * 0.08, w * 0.11), w * 0.06, w * 0.042)
    p.restore()


def draw_snowman(p, cx, base_y, size, t=0.0, alpha=1.0):
    """Снеговик в колпаке и шарфе."""
    if size < 10 or alpha <= 0.004:
        return
    h = float(size)
    p.save()
    # тень
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc("#02060c", 0.35 * alpha))
    p.drawEllipse(QPointF(cx, base_y + 1), h * 0.36, h * 0.055)
    balls = ((base_y - h * 0.26, h * 0.285), (base_y - h * 0.61, h * 0.205), (base_y - h * 0.86, h * 0.148))
    for cy_, r_ in balls:
        g = QRadialGradient(QPointF(cx - r_ * 0.35, cy_ - r_ * 0.40), r_ * 1.5)
        g.setColorAt(0.0, qc("#ffffff", 0.96 * alpha))
        g.setColorAt(0.55, qc("#e2f2fd", 0.94 * alpha))
        g.setColorAt(1.0, qc("#a9cdea", 0.90 * alpha))
        p.setPen(QPen(qc("#7fa9cc", 0.55 * alpha), 1.0))
        p.setBrush(QBrush(g))
        p.drawEllipse(QPointF(cx, cy_), r_, r_)
    # пуговицы
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc("#16283d", 0.78 * alpha))
    for dx, dy, rr in ((0, 0.20, 0.022), (0.01, 0.30, 0.020), (0.0, 0.39, 0.018)):
        p.drawEllipse(QPointF(cx + dx * h, base_y - dy * h), rr * h, rr * h)
    # руки-веточки
    p.setPen(QPen(qc("#7a5233", 0.85 * alpha), max(1.4, h * 0.022), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    for sgn in (-1, 1):
        ax0, ay0 = cx + sgn * h * 0.15, base_y - h * 0.64
        ax1, ay1 = cx + sgn * h * 0.36, base_y - h * 0.72
        p.drawLine(QPointF(ax0, ay0), QPointF(ax1, ay1))
        p.drawLine(QPointF(ax1, ay1), QPointF(ax1 + sgn * h * 0.07, ay1 - h * 0.07))
        p.drawLine(QPointF(ax1, ay1), QPointF(ax1 + sgn * h * 0.085, ay1 + h * 0.025))
    # шарф
    sc = QPainterPath()
    sc.moveTo(cx - h * 0.15, base_y - h * 0.725)
    sc.cubicTo(cx - h * 0.06, base_y - h * 0.685, cx + h * 0.07, base_y - h * 0.685, cx + h * 0.15, base_y - h * 0.725)
    sc.lineTo(cx + h * 0.15, base_y - h * 0.672)
    sc.cubicTo(cx + h * 0.06, base_y - h * 0.640, cx - h * 0.06, base_y - h * 0.640, cx - h * 0.15, base_y - h * 0.672)
    sc.closeSubpath()
    p.setPen(QPen(qc("#8f1d30", 0.6 * alpha), 1.0))
    p.setBrush(qc("#e8455a", 0.94 * alpha))
    p.drawPath(sc)
    tail = QPainterPath()
    tail.moveTo(cx + h * 0.075, base_y - h * 0.678)
    tail.cubicTo(cx + h * 0.15, base_y - h * 0.63, cx + h * 0.17 + math.sin(t * 1.6) * h * 0.012, base_y - h * 0.56,
                 cx + h * 0.145 + math.sin(t * 1.6) * h * 0.015, base_y - h * 0.50)
    tail.lineTo(cx + h * 0.085 + math.sin(t * 1.6) * h * 0.015, base_y - h * 0.515)
    tail.cubicTo(cx + h * 0.105, base_y - h * 0.58, cx + h * 0.08, base_y - h * 0.63, cx + h * 0.03, base_y - h * 0.668)
    tail.closeSubpath()
    p.setBrush(qc("#d93a50", 0.92 * alpha))
    p.drawPath(tail)
    # лицо
    hy = base_y - h * 0.86
    hr = h * 0.148
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc("#122238", 0.92 * alpha))
    p.drawEllipse(QPointF(cx - hr * 0.36, hy - hr * 0.12), hr * 0.10, hr * 0.12)
    p.drawEllipse(QPointF(cx + hr * 0.36, hy - hr * 0.12), hr * 0.10, hr * 0.12)
    # морковка
    nose = QPolygonF([QPointF(cx, hy + hr * 0.06), QPointF(cx + hr * 0.86, hy + hr * 0.24), QPointF(cx, hy + hr * 0.30)])
    p.setBrush(qc("#ff9142", 0.96 * alpha))
    p.drawPolygon(nose)
    # улыбка
    p.setBrush(qc("#122238", 0.75 * alpha))
    for k in range(5):
        u = k / 4.0
        ang = math.pi * (0.18 + 0.64 * u)
        p.drawEllipse(QPointF(cx + math.cos(ang) * hr * 0.44, hy + hr * 0.36 + math.sin(ang) * hr * 0.22 - hr * 0.2),
                      hr * 0.06, hr * 0.06)
    # колпак
    draw_santa_hat(p, cx, hy - hr * 0.78, hr * 2.55, tilt=-0.08, t=t, alpha=alpha)
    p.restore()


def draw_gift(p, x, y, w, h, color="#ff5c6e", t=0.0, alpha=1.0, ribbon="#ffe29a"):
    """Подарочная коробка с бантом."""
    if w < 6 or h < 6 or alpha <= 0.004:
        return
    p.save()
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc("#02060c", 0.30 * alpha))
    p.drawEllipse(QPointF(x + w * 0.5, y + h + 1.5), w * 0.62, max(1.8, h * 0.10))
    g = QLinearGradient(x, y, x + w, y + h)
    g.setColorAt(0.0, qc(hexof(mixc(color, "#ffffff", 0.22)), 0.95 * alpha))
    g.setColorAt(1.0, qc(hexof(mixc(color, "#000000", 0.22)), 0.92 * alpha))
    lid_h = max(3.0, h * 0.24)
    fill_rrect(p, QRectF(x, y + lid_h, w, h - lid_h), max(1.5, w * 0.07), QBrush(g), qc("#000000", 0.28 * alpha), 1.0)
    g2 = QLinearGradient(x, y, x + w, y + lid_h)
    g2.setColorAt(0.0, qc(hexof(mixc(color, "#ffffff", 0.32)), 0.97 * alpha))
    g2.setColorAt(1.0, qc(hexof(mixc(color, "#000000", 0.05)), 0.95 * alpha))
    fill_rrect(p, QRectF(x - w * 0.05, y, w * 1.10, lid_h), max(1.5, w * 0.07), QBrush(g2), qc("#000000", 0.25 * alpha), 1.0)
    # лента
    rw = max(2.2, w * 0.15)
    p.setBrush(qc(ribbon, 0.92 * alpha))
    p.drawRect(QRectF(x + w * 0.5 - rw / 2, y, rw, h))
    p.drawRect(QRectF(x - w * 0.05, y + lid_h * 0.32, w * 1.10, max(1.8, lid_h * 0.34)))
    # бант
    p.setPen(QPen(qc(hexof(mixc(ribbon, "#b8860b", 0.4)), 0.7 * alpha), 1.0))
    p.setBrush(qc(ribbon, 0.92 * alpha))
    bw = w * 0.34
    bh = max(3.0, h * 0.20)
    p.drawEllipse(QPointF(x + w * 0.5 - bw * 0.52, y - bh * 0.25), bw * 0.52, bh * 0.62)
    p.drawEllipse(QPointF(x + w * 0.5 + bw * 0.52, y - bh * 0.25), bw * 0.52, bh * 0.62)
    p.setBrush(qc(hexof(mixc(ribbon, "#ff9a3d", 0.35)), 0.96 * alpha))
    p.drawEllipse(QPointF(x + w * 0.5, y + 0.4), max(1.6, w * 0.09), max(1.6, w * 0.09))
    p.restore()


def draw_moon(p, cx, cy, r, t=0.0, alpha=1.0):
    """Луна с мягким сиянием."""
    if r < 2 or alpha <= 0.004:
        return
    p.save()
    draw_blob(p, cx, cy, r * 5.0, "#9fd0ff", 0.16 * alpha)
    draw_blob(p, cx, cy, r * 2.6, "#d6ecff", 0.22 * alpha)
    g = QRadialGradient(QPointF(cx - r * 0.30, cy - r * 0.32), r * 1.55)
    g.setColorAt(0.0, qc("#fffdf0", 0.98 * alpha))
    g.setColorAt(0.55, qc("#e9f2ff", 0.94 * alpha))
    g.setColorAt(1.0, qc("#b8cdea", 0.82 * alpha))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(g))
    p.drawEllipse(QPointF(cx, cy), r, r)
    # кратеры
    for dx, dy, rr in ((-0.28, -0.12, 0.20), (0.24, 0.22, 0.16), (0.12, -0.34, 0.11), (-0.30, 0.32, 0.12)):
        p.setBrush(qc("#9fb9da", 0.28 * alpha))
        p.drawEllipse(QPointF(cx + dx * r, cy + dy * r), rr * r, rr * r)
        p.setBrush(qc("#ffffff", 0.34 * alpha))
        p.drawEllipse(QPointF(cx + dx * r - rr * r * 0.22, cy + dy * r - rr * r * 0.22), rr * r * 0.55, rr * r * 0.55)
    p.restore()


def draw_stars(p, w, h, t, count=44, seed=77, alpha=1.0, y_max=0.60):
    """Мерцающие звёзды на ночном небе."""
    if count <= 0 or alpha <= 0.004:
        return
    rnd = random.Random(seed)
    p.save()
    for i in range(count):
        x = rnd.uniform(4, max(8.0, w - 4))
        y = rnd.uniform(6, max(12.0, h * y_max))
        r = rnd.uniform(0.55, 1.7)
        ph = rnd.uniform(0.0, 6.283)
        sp = rnd.uniform(1.1, 3.2)
        tw = 0.35 + 0.65 * (0.5 + 0.5 * math.sin(t * sp + ph))
        col = "#ffe9b0" if i % 6 == 0 else "#eaf4ff"
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc(col, 0.78 * tw * alpha))
        p.drawEllipse(QPointF(x, y), r * (0.6 + 0.5 * tw), r * (0.6 + 0.5 * tw))
        if i % 8 == 0:
            L = r * (2.8 + 1.5 * tw)
            p.setPen(QPen(qc(col, 0.50 * tw * alpha), 0.9))
            p.drawLine(QPointF(x - L, y), QPointF(x + L, y))
            p.drawLine(QPointF(x, y - L), QPointF(x, y + L))
            p.setPen(Qt.PenStyle.NoPen)
    p.restore()


def draw_aurora(p, w, h, t, alpha=1.0, top=0.0, height=None, ribbons=3):
    """Северное сияние: волнистые полупрозрачные ленты."""
    if w < 20 or alpha <= 0.004:
        return
    hh = float(height) if height else float(h)
    p.save()
    bands = (
        (top + hh * 0.13, hh * 0.085, 0.105, ("#58ffd6", "#3fa9ff"), 0.0),
        (top + hh * 0.24, hh * 0.100, 0.080, ("#6a8dff", "#c48bff"), 1.9),
        (top + hh * 0.34, hh * 0.075, 0.060, ("#ff7ad9", "#55e6ff"), 3.7),
    )
    for b in range(min(ribbons, len(bands))):
        yb, thick, amp_alpha, colors, phase = bands[b]
        if hh < 150:
            yb = top + hh * (0.10 + b * 0.12)
            thick = hh * 0.08
        n = 26
        top_pts, bot_pts = [], []
        for i in range(n + 1):
            u = i / n
            x = -24 + (w + 48) * u
            wave = (math.sin(u * 5.2 + t * 0.30 + phase) * 0.55
                    + math.sin(u * 10.5 - t * 0.21 + phase * 1.7) * 0.22
                    + math.sin(u * 2.1 + t * 0.13 + phase * 0.6) * 0.35)
            y = yb + wave * thick
            ray = 0.58 + 0.42 * math.sin(u * 23.0 + t * 0.55 + phase * 2.0)
            ray = 0.30 + 0.70 * ray * (0.65 + 0.35 * math.sin(u * 4.0 + t * 0.4 + phase))
            top_pts.append(QPointF(x, y - thick * 1.15 * ray))
            bot_pts.append(QPointF(x, y + thick * 0.20))
        band = QPainterPath()
        band.moveTo(top_pts[0])
        for pt in top_pts[1:]:
            band.lineTo(pt)
        for pt in reversed(bot_pts):
            band.lineTo(pt)
        band.closeSubpath()
        g = QLinearGradient(0, yb - thick * 1.3, 0, yb + thick * 0.35)
        g.setColorAt(0.0, qc(colors[0], 0.0))
        g.setColorAt(0.30, qc(colors[0], 0.30 * amp_alpha / 0.105 * 0.85 * alpha))
        g.setColorAt(0.62, qc(colors[1], 0.42 * amp_alpha / 0.105 * 0.85 * alpha))
        g.setColorAt(1.0, qc(colors[1], 0.0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawPath(band)
    # мягкое свечение под лентами
    draw_blob(p, w * 0.30, top + hh * 0.16, max(140.0, hh * 0.34), "#4dffd2", 0.055 * alpha)
    draw_blob(p, w * 0.68, top + hh * 0.20, max(140.0, hh * 0.36), "#8f7dff", 0.060 * alpha)
    p.restore()


def draw_winter_sky(p, w, h, t, strength=1.0, stars=44, aurora=True, moon=None,
                    seed=11, star_max=0.60, aurora_h=None):
    """Ночное зимнее небо: градиент, звёзды, сияние и луна."""
    if w < 20 or h < 20:
        return
    p.save()
    g = QLinearGradient(0, 0, w * 0.30, h)
    g.setColorAt(0.0, QColor("#0a1a36"))
    g.setColorAt(0.42, QColor("#08152b"))
    g.setColorAt(1.0, QColor("#040b18"))
    p.fillRect(QRectF(0, 0, w, h), QBrush(g))
    draw_blob(p, w * 0.18, h * 0.10, max(260.0, h * 0.55), "#2b5fa8", 0.13 * strength)
    draw_blob(p, w * 0.86, h * 0.68, max(240.0, h * 0.45), "#4a3a9c", 0.10 * strength)
    if stars:
        draw_stars(p, w, h, t, count=stars, seed=seed, alpha=0.95 * strength, y_max=star_max)
    if aurora:
        draw_aurora(p, w, h, t, alpha=0.90 * strength, top=0.0, height=aurora_h)
    if moon:
        draw_moon(p, moon[0], moon[1], moon[2], t=t, alpha=strength)
    p.restore()


def draw_pines(p, base_y, x0, x1, count, seed=3, t=0.0, color="#0b2036", alpha=1.0, max_h=58, snow=True):
    """Лес из елей на горизонте."""
    if count <= 0 or x1 - x0 < 10 or alpha <= 0.004:
        return
    rnd = random.Random(seed)
    p.save()
    for i in range(count):
        u = (i + 0.5) / count + rnd.uniform(-0.28, 0.28) / count
        x = x0 + (x1 - x0) * clamp(u)
        th = max_h * rnd.uniform(0.52, 1.0)
        sway = math.sin(t * 0.55 + i * 1.7) * 0.7
        # ствол
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc(mixc(color, "#000000", 0.25), alpha))
        p.drawRect(QRectF(x - th * 0.045, base_y - th * 0.16, th * 0.09, th * 0.18))
        # ярусы
        for k in range(3):
            top_y = base_y - th + th * 0.30 * k
            half = th * (0.20 + 0.085 * k)
            bot_y = base_y - th * 0.30 + th * 0.28 * k + th * 0.04
            if k == 2:
                bot_y = base_y - th * 0.06
            ax = x + sway * (0.4 + 0.3 * k)
            poly = QPolygonF([QPointF(ax, top_y), QPointF(x + half, bot_y), QPointF(x - half, bot_y)])
            g = QLinearGradient(x, top_y, x, bot_y)
            g.setColorAt(0.0, qc(mixc(color, "#3a7ca8", 0.30), 0.96 * alpha))
            g.setColorAt(1.0, qc(color, 0.96 * alpha))
            p.setBrush(QBrush(g))
            p.drawPolygon(poly)
            if snow:
                p.setPen(QPen(qc("#dff2ff", 0.46 * alpha), 1.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                p.drawLine(QPointF(ax, top_y + 1.4), QPointF(x - half * 0.72, bot_y - 1.4))
                p.setPen(Qt.PenStyle.NoPen)
    p.restore()


def draw_snow_hills(p, w, h, base_y, t=0.0, alpha=1.0, tint="#dff1ff", sparkles=True):
    """Снежные сугробы у нижнего края (заполняют область до низа h)."""
    if w < 20 or h <= base_y + 2 or alpha <= 0.004:
        return
    p.save()
    layers = (
        (0.0, 15.0, 0.16, 0.26, 0.22, "0.0.0.0"),
        (11.0, 11.0, 0.20, 0.17, -0.19, ""),
        (23.0, 7.0, 0.25, 0.11, 0.14, ""),
    )
    for k, (dy, amp, a_top, a_bot, speed, _) in enumerate(layers):
        y0 = base_y + dy
        if y0 >= h - 1:
            continue
        crest = QPainterPath()
        crest.moveTo(-10, y0 + math.sin(t * speed + k * 1.3) * 3.0)
        n = 5
        for i in range(n):
            xa = -10 + (w + 20) * i / n
            xb = -10 + (w + 20) * (i + 1) / n
            lift = amp * (0.55 + 0.45 * math.sin(i * 2.2 + k * 1.4 + 1.0))
            yb0 = y0 + math.sin(t * speed + (i + 1) * 1.15 + k * 0.8) * 4.2
            ya0 = y0 + math.sin(t * speed + i * 1.15 + k * 0.8) * 4.2
            crest.cubicTo(xa + (xb - xa) * 0.32, ya0 - lift, xa + (xb - xa) * 0.68, yb0 - lift * 0.85, xb, yb0)
        fill = QPainterPath(crest)
        fill.lineTo(w + 10, h + 2)
        fill.lineTo(-10, h + 2)
        fill.closeSubpath()
        g = QLinearGradient(0, y0 - amp, 0, h)
        g.setColorAt(0.0, qc(tint, a_top * alpha))
        g.setColorAt(1.0, qc(mixc(tint, "#3f74a8", 0.55), a_bot * alpha))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawPath(fill)
        p.setPen(QPen(qc("#ffffff", 0.38 * alpha * (1.0 - k * 0.22)), 1.25))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(crest)
    if sparkles:
        rnd = random.Random(909)
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(18):
            x = rnd.uniform(10, max(12.0, w - 10))
            yy = rnd.uniform(base_y + 14, min(float(h) - 4, base_y + max(26.0, (h - base_y) * 0.85)))
            tw = 0.30 + 0.70 * (0.5 + 0.5 * math.sin(t * rnd.uniform(1.4, 3.0) + i * 1.9))
            p.setBrush(qc("#ffffff", 0.66 * tw * alpha))
            p.drawEllipse(QPointF(x, yy), 1.15, 1.15)
    p.restore()


def draw_snowcap(p, rect, radius=16.0, depth=5.0, alpha=1.0, seed=1, tint="#f2fbff"):
    """Шапка из снега на верхней кромке карточки."""
    if rect.width() < 40 or depth <= 0.2 or alpha <= 0.004:
        return
    rnd = random.Random(seed)
    p.save()
    clip = rrect(QRectF(rect.left() - 0.5, rect.top() - 0.5, rect.width() + 1.0, depth + 3.0),
                 max(2.0, radius * 0.72))
    p.setClipPath(clip, Qt.ClipOperation.IntersectClip)
    p.setPen(Qt.PenStyle.NoPen)
    x = rect.left() + max(radius * 0.55, depth * 2.0)
    end = rect.right() - max(radius * 0.55, depth * 2.0)
    while x < end:
        ww = rnd.uniform(depth * 3.6, depth * 6.8)
        hh = depth * rnd.uniform(0.62, 1.28)
        yy = rect.top() + rnd.uniform(0.1, 1.7)
        p.setBrush(qc(tint, alpha * rnd.uniform(0.42, 0.76)))
        p.drawEllipse(QPointF(min(x, end), yy), ww * 0.5, hh)
        x += ww * rnd.uniform(0.42, 0.60)
    p.restore()


def draw_ornament(p, cx, cy, r, color="#ff5c6e", t=0.0, alpha=1.0, string_from=None):
    """Ёлочный шар на ниточке."""
    if r < 1 or alpha <= 0.004:
        return
    p.save()
    top = cy - r * 1.18
    if string_from is not None and string_from < top:
        p.setPen(QPen(qc("#cfe2f5", 0.42 * alpha), 1.0))
        p.drawLine(QPointF(cx, string_from), QPointF(cx, top - r * 0.30))
    # колпачок
    p.setPen(QPen(qc("#b8860b", 0.75 * alpha), 0.9))
    p.setBrush(qc("#e7b95a", 0.95 * alpha))
    p.drawRoundedRect(QRectF(cx - r * 0.30, top - r * 0.36, r * 0.60, r * 0.42), r * 0.14, r * 0.14)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(qc("#ffe29a", 0.9 * alpha))
    p.drawEllipse(QPointF(cx, top - r * 0.42), r * 0.18, r * 0.18)
    # шар
    g = QRadialGradient(QPointF(cx - r * 0.32, cy - r * 0.36), r * 1.60)
    g.setColorAt(0.0, qc("#ffffff", 0.92 * alpha))
    g.setColorAt(0.22, qc(hexof(mixc(color, "#ffffff", 0.42)), 0.96 * alpha))
    g.setColorAt(0.68, qc(color, 0.95 * alpha))
    g.setColorAt(1.0, qc(hexof(mixc(color, "#000000", 0.48)), 0.92 * alpha))
    p.setBrush(QBrush(g))
    p.drawEllipse(QPointF(cx, cy), r, r)
    # блик
    p.setBrush(qc("#ffffff", 0.55 * alpha))
    p.drawEllipse(QPointF(cx - r * 0.34, cy - r * 0.40), r * 0.22, r * 0.14)
    # мерцание
    tw = 0.5 + 0.5 * math.sin(t * 2.3 + cx * 0.05)
    p.setBrush(qc("#ffffff", 0.70 * (0.35 + 0.65 * tw) * alpha))
    p.drawEllipse(QPointF(cx + r * 0.30, cy - r * 0.44), r * 0.07, r * 0.07)
    p.restore()


def make_snow(n=54, seed=2027, big_every=5):
    """Детерминированный набор снежинок для снегопада."""
    rnd = random.Random(seed)
    flakes = []
    for i in range(n):
        big = (big_every > 0 and i % big_every == 0)
        flakes.append({
            "x": rnd.random(),
            "ph": rnd.random(),
            "sp": rnd.uniform(0.022, 0.048) if big else rnd.uniform(0.035, 0.078),
            "amp": rnd.uniform(0.012, 0.042),
            "fr": rnd.uniform(0.45, 1.25),
            "r": rnd.uniform(2.3, 3.8) if big else rnd.uniform(0.7, 1.8),
            "a": rnd.uniform(0.16, 0.36) if big else rnd.uniform(0.16, 0.52),
            "big": big,
            "rot": rnd.random() * 6.28,
            "rv": rnd.uniform(-0.55, 0.55),
            "sw": rnd.uniform(0.6, 1.5),
        })
    return flakes


def paint_snow(p, flakes, x, y, w, h, t, strength=1.0, dyn=None):
    """Рисует падающий снег в прямоугольнике (x, y, w, h). dyn — смещения от курсора."""
    if w < 10 or h < 10:
        return
    p.save()
    p.setClipRect(QRectF(x, y, w, h), Qt.ClipOperation.IntersectClip)
    for idx, q in enumerate(flakes):
        cyc = (q["ph"] + t * q["sp"]) % 1.16
        d = dyn[idx] if (dyn is not None and idx < len(dyn)) else None
        dx = d["dx"] if d is not None else 0.0
        dy = d["dy"] if d is not None else 0.0
        yy = y + (cyc - 0.08) * h + dy
        xx = x + q["x"] * w + math.sin(t * q["fr"] * q["sw"] + q["ph"] * 6.28) * q["amp"] * w + dx
        fade = clamp((1.13 - cyc) / 0.12) * clamp(cyc / 0.05)
        a = q["a"] * fade * strength
        if a <= 0.012:
            continue
        if q["big"]:
            draw_snowflake(p, xx, yy, q["r"] * 2.15, "#eaf6ff", a, rot=q["rot"] + t * q["rv"], width=1.05)
        else:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc("#ffffff", a))
            p.drawEllipse(QPointF(xx, yy), q["r"], q["r"])
    p.restore()


class SnowLayer(QWidget):
    """Интерактивный снегопад: сугробы, снежки и снеговики."""
    playClosed = pyqtSignal()

    PUSH = 5600.0     # сила отталкивания от курсора, px/s^2
    WIND = 9.0        # снос ветром за курсором
    SWIRL = 1700.0    # закручивание при зажатой кнопке мыши
    RADIUS = 168.0    # радиус влияния курсора

    def __init__(self, parent=None, top_level=False, cfg=None):
        super().__init__(parent)
        self.cfg = cfg if cfg is not None else {}
        if top_level:
            # Отдельное прозрачное окно-спутник: снег перерисовывается независимо
            # и не заставляет всё главное окно перерисовываться 60 раз в секунду.
            self.setWindowFlags(
                Qt.WindowType.FramelessWindowHint |
                Qt.WindowType.Tool |
                Qt.WindowType.NoDropShadowWindowHint)
            self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self._t0 = time.perf_counter()
        self._last = time.perf_counter()
        self._enabled = True
        self._flakes = make_snow(220, 2027, 5)
        self._dyn = [{"dx": 0.0, "dy": 0.0, "vx": 0.0, "vy": 0.0, "cyc": -1.0} for _ in self._flakes]
        self._burst = []
        self._trail = []
        self._rnd = random.Random(4242)
        self._ptr = None
        self._ptr_g = None
        self._ptr_t = 0.0
        self._ptr_vx = 0.0
        self._ptr_vy = 0.0
        self._ptr_down = False
        # ---- снежная песочница ----
        self._interactive = False
        self._dragging = False
        self._last_mouse = None
        self._mouse = None
        self._snowballs = 0
        self._balls = []
        self._snowmen = []
        self._action_msg = ""
        self._action_started = 0.0
        self._action_until = 0.0
        self.DRIFT_COLS = 140
        self.DRIFT_MAX = 175.0
        n = self.DRIFT_COLS
        self._drift_cap = [
            15.0 + 9.0 * (0.5 + 0.5 * math.sin(i * 0.105 + 0.7))
            + 8.0 * (0.5 + 0.5 * math.sin(i * 0.24 + 2.2))
            + 3.5 * (0.5 + 0.5 * math.sin(i * 0.55 + 1.1))
            for i in range(n)
        ]
        self._drift = [c * 0.38 for c in self._drift_cap]
        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)

    # ---------- настройки из конфига ----------
    def _cfg_val(self, key, default, lo, hi):
        try:
            v = int(self.cfg.get(key, default))
        except Exception:
            v = default
        return max(lo, min(hi, v))

    def active_flake_count(self):
        return self._cfg_val("snow_intensity", 100, 20, 220)

    def _settle_factor(self):
        return self._cfg_val("snow_settle", 100, 0, 220) / 100.0

    # ---------- управление ----------
    def set_enabled(self, on):
        self._enabled = bool(on)
        if not self._enabled and self._interactive:
            self.set_interactive(False)
        if self._enabled and self.isVisible():
            self._last = time.perf_counter()
            self._ptr_g = None
            self._timer.start()
        else:
            self._timer.stop()
            self._ptr = None
            self._ptr_vx = 0.0
            self._ptr_vy = 0.0
            self._ptr_down = False
            self._trail = []
        self.update()

    def showEvent(self, e):
        super().showEvent(e)
        self._t0 = time.perf_counter()
        self._last = self._t0
        self._ptr_g = None
        self._apply_native_flags()
        if self._enabled:
            self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    # ---------- режим песочницы ----------
    def _apply_native_flags(self):
        """WS_EX_TRANSPARENT включается/выключается на лету (клик-сквозь ↔ ввод)."""
        if not self.isWindow():
            return
        try:
            hwnd = int(self.winId())
            ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            ex |= WS_EX_TOOLWINDOW | WS_EX_LAYERED
            if self._interactive:
                ex &= ~(WS_EX_TRANSPARENT | WS_EX_NOACTIVATE)
            else:
                ex |= WS_EX_TRANSPARENT | WS_EX_NOACTIVATE
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex)
            user32.SetWindowPos(hwnd, wt.HWND(0), 0, 0, 0, 0,
                                0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020)
        except Exception:
            pass

    def set_interactive(self, on):
        on = bool(on) and self._enabled and bool(theme.winter)
        if on == self._interactive:
            return
        self._interactive = on
        self._dragging = False
        self._last_mouse = None
        if on:
            self._mouse = QPointF(self.mapFromGlobal(QCursor.pos()))
            self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, False)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            self.setCursor(Qt.CursorShape.CrossCursor)
            if not self.isVisible():
                self.show()
            self.raise_()
            self._apply_native_flags()
            self.activateWindow()
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            self._say("Песочница включена: двигай снег, лепи снежки и снеговиков")
        else:
            self.setCursor(Qt.CursorShape.ArrowCursor)
            self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            self._apply_native_flags()
            self.clearFocus()
            par = self.parent()
            if isinstance(par, QWidget):
                try:
                    par.activateWindow()
                except Exception:
                    pass
            self._action_msg = ""
            self._action_until = 0.0
        self.update()

    # ---------- взаимодействие ----------
    def pointer_click(self, pos):
        """Клик по окну: снежный вихрь из искр и снежинок в точке pos."""
        if not self._enabled or not theme.winter:
            return
        x, y = float(pos.x()), float(pos.y())
        self._burst.append({"kind": 2, "x": x, "y": y, "vx": 0.0, "vy": -14.0, "life": 1.0,
                            "max": 0.42, "r": 8.0, "rot": 0.0, "rv": 2.4, "a": 0.9, "col": "#ffe29a"})
        for i in range(22):
            ang = self._rnd.uniform(0.0, 6.283)
            sp = self._rnd.uniform(90.0, 390.0)
            kind = 0 if i % 4 == 0 else (2 if i % 7 == 0 else 1)
            self._burst.append({
                "kind": kind,
                "x": x + math.cos(ang) * 4.0, "y": y + math.sin(ang) * 4.0,
                "vx": math.cos(ang) * sp, "vy": math.sin(ang) * sp - 55.0,
                "life": 1.0, "max": self._rnd.uniform(0.55, 1.10),
                "r": self._rnd.uniform(2.0, 3.8) if kind == 0 else self._rnd.uniform(1.2, 2.6),
                "rot": self._rnd.uniform(0.0, 6.28), "rv": self._rnd.uniform(-4.5, 4.5),
                "a": self._rnd.uniform(0.55, 0.95),
                "col": self._rnd.choice(["#ffe29a", "#8be9ff", "#ffffff", "#ff9fb0"]),
            })
        # толчок ближайшим снежинкам
        R = self.RADIUS * 1.2
        n = self.active_flake_count()
        for q, d in zip(self._flakes[:n], self._dyn[:n]):
            bx, by = self._flakes_pos(q, d)
            rx, ry = bx - x, by - y
            dist = math.hypot(rx, ry)
            if dist < R:
                k = 1.0 - dist / R
                nx, ny = rx / (dist + 0.001), ry / (dist + 0.001)
                d["vx"] += nx * 900.0 * k + self._rnd.uniform(-80, 80)
                d["vy"] += ny * 900.0 * k - 140.0 * k
        self.update()

    def simulate_wind(self, pos, vx, vy, down=False, frames=14, dt=0.016):
        """Программный вдув ветра (для тестов и демо)."""
        self._ptr = QPointF(pos)
        self._ptr_vx = float(vx)
        self._ptr_vy = float(vy)
        self._ptr_down = bool(down)
        for _ in range(int(frames)):
            self._wind_step(float(dt))
        self.update()

    # ================= снежная песочница =================
    def _say(self, msg, dur=2.4):
        self._action_msg = str(msg)
        now = time.time()
        self._action_started = now
        self._action_until = now + float(dur)
        self.update()

    def _col_at(self, x, w):
        if w < 1:
            return 0
        return int(clamp(float(x) / float(w), 0.0, 0.9999) * self.DRIFT_COLS)

    def _height_at(self, x, w):
        return self._drift[self._col_at(x, w)]

    def _surface_y(self, x, w, h):
        return float(h) - self._height_at(x, w)

    def _snow_at(self, pos, margin=24.0):
        w, h = float(self.width()), float(self.height())
        if w < 10 or h < 10:
            return False
        x = clamp(float(pos.x()), 0.0, w - 0.1)
        return float(pos.y()) >= self._surface_y(x, w, h) - margin

    def _deposit_at(self, x, amount, spread=3):
        w = float(self.width())
        if w < 10 or amount <= 0:
            return
        i0 = self._col_at(x, w)
        n = self.DRIFT_COLS
        ks = list(range(-spread, spread + 1))
        ws = [max(0.12, 1.0 - abs(k) / (spread + 1.0)) for k in ks]
        wsum = sum(ws) or 1.0
        for k, wgt in zip(ks, ws):
            j = i0 + k
            if 0 <= j < n:
                room = self.DRIFT_MAX - self._drift[j]
                if room > 0:
                    self._drift[j] += min(amount * wgt / wsum, room)

    def _settle_drift(self, dt):
        # мягкое естественное накопление снега до профиля сугроба
        sf = self._settle_factor()
        if sf <= 0.0:
            return
        k = 1.0 - math.exp(-dt * 0.055 * sf)
        for i, cap in enumerate(self._drift_cap):
            if self._drift[i] < cap:
                self._drift[i] += (cap - self._drift[i]) * k

    def _snow_available(self, x, radius_px):
        w = float(self.width())
        if w < 10:
            return 0.0
        n = self.DRIFT_COLS
        cw = w / n
        ix = self._col_at(x, w)
        r = max(1, int(round(radius_px / cw)))
        total = 0.0
        for j in range(max(0, ix - r), min(n, ix + r + 1)):
            wgt = max(0.1, 1.0 - abs(j - ix) / (r + 1.0))
            total += max(0.0, self._drift[j] - 1.0) * wgt
        return total

    def _take_snow(self, x, radius_px, max_total):
        w = float(self.width())
        if w < 10 or max_total <= 0:
            return 0.0
        n = self.DRIFT_COLS
        cw = w / n
        ix = self._col_at(x, w)
        r = max(1, int(round(radius_px / cw)))
        cols = list(range(max(0, ix - r), min(n, ix + r + 1)))
        weights = {j: max(0.1, 1.0 - abs(j - ix) / (r + 1.0)) for j in cols}
        avail = sum(max(0.0, self._drift[j] - 1.0) * weights[j] for j in cols)
        if avail <= 0.01:
            return 0.0
        frac = min(1.0, max_total / avail)
        removed = 0.0
        for j in cols:
            take = max(0.0, self._drift[j] - 1.0) * weights[j] * frac
            self._drift[j] -= take
            removed += take
        return removed

    def _push_snow(self, frm, to):
        """Двигает снег: забирает под курсором и сгребает в сторону движения."""
        w = float(self.width())
        if w < 10:
            return
        dx = float(to.x() - frm.x())
        dy = float(to.y() - frm.y())
        speed = math.hypot(dx, dy)
        if speed < 0.5:
            return
        removed = self._take_snow(float(to.x()), 34.0, min(7.0, 1.2 + speed * 0.045))
        if removed <= 0.01:
            return
        push = 34.0 * (1.0 if dx >= 0 else -1.0)
        self._deposit_at(float(to.x()) + push, removed,
                         spread=max(2, int(32.0 / (w / self.DRIFT_COLS))))
        if speed > 22.0 and self._rnd.random() < 0.35:
            self._burst_at(float(to.x()), float(to.y()), count=2, power=0.35)

    def _burst_at(self, x, y, count=8, power=1.0):
        for i in range(int(count)):
            ang = self._rnd.uniform(0.0, 6.283)
            sp = self._rnd.uniform(40.0, 260.0) * power
            kind = 0 if i % 5 == 0 else 1
            self._burst.append({
                "kind": kind,
                "x": x + self._rnd.uniform(-6.0, 6.0), "y": y + self._rnd.uniform(-6.0, 6.0),
                "vx": math.cos(ang) * sp, "vy": math.sin(ang) * sp - 60.0 * power,
                "life": 1.0, "max": self._rnd.uniform(0.35, 0.75),
                "r": self._rnd.uniform(1.6, 3.2) if kind == 0 else self._rnd.uniform(1.2, 2.4),
                "rot": self._rnd.uniform(0.0, 6.28), "rv": self._rnd.uniform(-5.0, 5.0),
                "a": self._rnd.uniform(0.55, 0.95),
                "col": self._rnd.choice(["#ffffff", "#dff2ff", "#8be9ff", "#eaf6ff"]),
            })

    def _gather_snowball(self, pos):
        if self._snowballs >= 8:
            self._say("В руках уже 8 снежков — бросай!")
            return
        if self._take_snow(float(pos.x()), 26.0, 12.0) < 4.0:
            self._say("Тут мало снега — подожди сугроб или сгреби снег сюда")
            return
        self._snowballs += 1
        self._burst_at(float(pos.x()), float(pos.y()), count=6, power=0.65)
        self._say(f"Снежок слеплен · в запасе {self._snowballs}")

    def _throw_at(self, target):
        if self._snowballs <= 0:
            self._say("Сначала слепи снежок: ПКМ по сугробу")
            return False
        w, h = float(self.width()), float(self.height())
        if self._snowmen:
            sm = self._snowmen[-1]
            ox = float(sm["x"])
            oy = h - self._height_at(ox, w) - 128.0
        else:
            ox, oy = w * 0.5, h - 96.0
        tx, ty = float(target.x()), float(target.y())
        g = 1500.0
        dist = math.hypot(tx - ox, ty - oy)
        tflight = max(0.5, min(1.15, dist / 850.0))
        vx = (tx - ox) / tflight
        vy = (ty - oy - 0.5 * g * tflight * tflight) / tflight
        self._balls.append({"x": ox, "y": oy, "px": ox, "py": oy,
                            "vx": vx, "vy": vy, "r": 10.5, "trail": [], "age": 0.0})
        self._snowballs -= 1
        self._burst_at(ox, oy, count=5, power=0.5)
        self.update()
        return True

    def _update_balls(self, dt):
        if not self._balls:
            return
        w, h = float(self.width()), float(self.height())
        g = 1500.0
        alive = []
        for b in self._balls:
            b["age"] = b.get("age", 0.0) + dt
            b["trail"].append((b["x"], b["y"]))
            if len(b["trail"]) > 9:
                b["trail"].pop(0)
            b["py"], b["px"] = b["y"], b["x"]
            b["vy"] += g * dt
            b["x"] += b["vx"] * dt
            b["y"] += b["vy"] * dt
            hit = False
            if b["age"] > 0.06 and w > 10 and 0.0 <= b["x"] <= w:
                surf = self._surface_y(b["x"], w, h)
                if b["y"] >= surf - b["r"] * 0.2:
                    self._deposit_at(b["x"], 5.5, spread=3)
                    self._burst_at(b["x"], surf, count=12, power=0.9)
                    hit = True
            if not hit and (-60.0 <= b["x"] <= w + 60.0) and (-240.0 <= b["y"] <= h + 60.0):
                alive.append(b)
        self._balls = alive

    def _build_snowman_at(self, pos):
        w, h = float(self.width()), float(self.height())
        if w < 10 or h < 10:
            return False
        if len(self._snowmen) >= 4:
            self._say("На экране уже 4 снеговика — максимум")
            return False
        x = clamp(float(pos.x()), 92.0, w - 92.0)
        if self._snow_available(x, 78.0) < 120.0:
            self._say("Мало снега для снеговика — подожди сугроб или сгреби снег сюда")
            return False
        self._take_snow(x, 78.0, 180.0)
        self._snowmen.append({"x": x, "seed": self._rnd.uniform(0.0, 6.28),
                              "built": time.time()})
        self._burst_at(x, h - self._height_at(x, w) - 80.0, count=16, power=0.9)
        self._say("Снеговик слеплен! Снежки теперь летят из его рук")
        self.update()
        return True

    # ---------- ввод песочницы ----------
    def mousePressEvent(self, e):
        if not self._interactive:
            return
        pos = QPointF(e.position())
        self._mouse = pos
        if e.button() == Qt.MouseButton.LeftButton:
            if self._snow_at(pos, margin=26.0):
                self._dragging = True
                self._last_mouse = QPointF(pos)
            elif self._snowballs > 0:
                self._throw_at(pos)
            else:
                self._say("ПКМ по сугробу — слепить снежок, затем ЛКМ по воздуху — бросок")
        elif e.button() == Qt.MouseButton.RightButton:
            if self._snow_at(pos, margin=34.0):
                self._gather_snowball(pos)
            else:
                self._say("Наведись на сугроб и нажми ПКМ, чтобы слепить снежок")
        self.update()

    def mouseMoveEvent(self, e):
        if not self._interactive:
            return
        pos = QPointF(e.position())
        self._mouse = pos
        if self._dragging and self._last_mouse is not None:
            if self._snow_at(pos, margin=30.0):
                self._push_snow(self._last_mouse, pos)
            self._last_mouse = QPointF(pos)
        self.update()

    def mouseReleaseEvent(self, e):
        if not self._interactive:
            return
        if e.button() == Qt.MouseButton.LeftButton:
            self._dragging = False
            self._last_mouse = None

    def keyPressEvent(self, e):
        if not self._interactive:
            super().keyPressEvent(e)
            return
        if e.key() == Qt.Key.Key_Escape:
            self.playClosed.emit()
        elif e.key() == Qt.Key.Key_C:
            pos = self._mouse if self._mouse is not None else QPointF(QCursor.pos())
            self._build_snowman_at(pos)
        else:
            super().keyPressEvent(e)

    def _flakes_pos(self, q, d):
        t = time.perf_counter() - self._t0
        cyc = (q["ph"] + t * q["sp"]) % 1.16
        bx = q["x"] * self.width() + math.sin(t * q["fr"] * q["sw"] + q["ph"] * 6.28) * q["amp"] * self.width()
        by = (cyc - 0.08) * self.height()
        return bx + d["dx"], by + d["dy"]

    # ---------- физика ----------
    def _poll_pointer(self):
        g = QCursor.pos()
        now = time.perf_counter()
        if self._ptr_g is not None:
            sdt = now - self._ptr_t
            if 0.001 <= sdt <= 0.25:
                vx = (g.x() - self._ptr_g.x()) / sdt
                vy = (g.y() - self._ptr_g.y()) / sdt
                if abs(vx) < 7000.0 and abs(vy) < 7000.0:
                    self._ptr_vx = self._ptr_vx * 0.50 + vx * 0.50
                    self._ptr_vy = self._ptr_vy * 0.50 + vy * 0.50
        self._ptr_g = g
        self._ptr_t = now
        local = QPointF(self.mapFromGlobal(g))
        inside = (-40.0 <= local.x() <= self.width() + 40.0 and
                  -40.0 <= local.y() <= self.height() + 40.0)
        if inside and self._enabled and theme.winter:
            self._ptr = local
            down = bool(QApplication.mouseButtons() & Qt.MouseButton.LeftButton)
            self._ptr_down = down
        else:
            self._ptr = None
            self._ptr_down = False

    def _wind_step(self, dt):
        w, h = float(self.width()), float(self.height())
        if w < 10 or h < 10:
            return
        t = time.perf_counter() - self._t0
        # затухание ветра
        dk = math.exp(-dt * 5.0)
        self._ptr_vx *= dk
        self._ptr_vy *= dk
        if abs(self._ptr_vx) < 3.0:
            self._ptr_vx = 0.0
        if abs(self._ptr_vy) < 3.0:
            self._ptr_vy = 0.0
        pactive = self._ptr is not None
        px, py = (self._ptr.x(), self._ptr.y()) if pactive else (0.0, 0.0)
        pvx, pvy = self._ptr_vx, self._ptr_vy
        # шлейф за быстрым движением курсора
        if pactive and (abs(pvx) > 120.0 or abs(pvy) > 120.0):
            self._trail.append([px, py, 1.0])
            if len(self._trail) > 24:
                self._trail = self._trail[-24:]
        for tr in self._trail:
            tr[2] -= dt * 2.4
        self._trail = [tr for tr in self._trail if tr[2] > 0.03]
        R = self.RADIUS
        drag = math.exp(-dt * 2.1)
        spring = 2.6
        n = self.active_flake_count()
        sf = self._settle_factor()
        for q, d in zip(self._flakes[:n], self._dyn[:n]):
            cyc = (q["ph"] + t * q["sp"]) % 1.16
            bx = q["x"] * w + math.sin(t * q["fr"] * q["sw"] + q["ph"] * 6.28) * q["amp"] * w
            if d["cyc"] < 0.0:
                d["cyc"] = cyc
            elif cyc < d["cyc"] - 0.4:
                # снежинка упала на сугроб — наметаем немного снега и запускаем её заново
                if sf > 0.0:
                    self._deposit_at(bx, (4.2 if q["big"] else 2.2) * sf, spread=3)
                d["dx"] = d["dy"] = d["vx"] = d["vy"] = 0.0
            d["cyc"] = cyc
            by = (cyc - 0.08) * h
            x = bx + d["dx"]
            y = by + d["dy"]
            ax = ay = 0.0
            if pactive:
                rx = x - px
                ry = y - py
                dist = math.hypot(rx, ry)
                if dist < R:
                    k = 1.0 - dist / R
                    k2 = k * k
                    nx = rx / (dist + 0.001)
                    ny = ry / (dist + 0.001)
                    if self._ptr_down:
                        # при зажатой мыши снег закручивается вокруг курсора
                        ax += nx * self.PUSH * k2 * 1.15 - ny * self.SWIRL * k
                        ay += ny * self.PUSH * k2 * 1.15 + nx * self.SWIRL * k
                    else:
                        ax += nx * self.PUSH * k2
                        ay += ny * self.PUSH * k2
                    ax += pvx * self.WIND * k
                    ay += pvy * self.WIND * k
            ax -= d["dx"] * spring
            ay -= d["dy"] * spring
            d["vx"] = (d["vx"] + ax * dt) * drag
            d["vy"] = (d["vy"] + ay * dt) * drag
            d["dx"] += d["vx"] * dt
            d["dy"] += d["vy"] * dt
            m = math.hypot(d["dx"], d["dy"])
            if m > 190.0:
                d["dx"] *= 190.0 / m
                d["dy"] *= 190.0 / m
                d["vx"] *= 0.55
                d["vy"] *= 0.55

    def _burst_step(self, dt):
        if not self._burst:
            return
        drag = math.exp(-dt * 2.0)
        for b in self._burst:
            b["life"] -= dt / b["max"]
            b["vx"] *= drag
            b["vy"] = b["vy"] * drag + 85.0 * dt
            b["x"] += b["vx"] * dt
            b["y"] += b["vy"] * dt
            b["rot"] += b["rv"] * dt
        self._burst = [b for b in self._burst if b["life"] > 0.0]

    def _tick(self):
        now = time.perf_counter()
        dt = clamp(now - self._last, 0.001, 0.05)
        self._last = now
        if not self._enabled or not theme.winter:
            return
        self._poll_pointer()
        self._wind_step(dt)
        self._burst_step(dt)
        self._settle_drift(dt)
        self._update_balls(dt)
        self.update()

    # ---------- отрисовка песочницы ----------
    def _drift_edge(self, i, w):
        n = self.DRIFT_COLS
        hh = (self._drift[max(0, i - 1)] + 2.0 * self._drift[i] + self._drift[min(n - 1, i + 1)]) / 4.0
        return (i + 0.5) * w / n, hh

    def _paint_drift(self, p, w, h, t):
        n = self.DRIFT_COLS
        path = QPainterPath()
        edge = QPainterPath()
        path.moveTo(0.0, h + 2.0)
        for i in range(n):
            x, hh = self._drift_edge(i, w)
            path.lineTo(x, h - hh)
            if i == 0:
                edge.moveTo(x, h - hh)
            else:
                edge.lineTo(x, h - hh)
        path.lineTo(w, h + 2.0)
        path.closeSubpath()
        g = QLinearGradient(0, h - 70, 0, h)
        g.setColorAt(0.0, QColor(250, 254, 255, 246))
        g.setColorAt(0.45, QColor(224, 243, 255, 250))
        g.setColorAt(1.0, QColor(164, 207, 247, 252))
        p.fillPath(path, QBrush(g))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(255, 255, 255, 220), 1.5))
        p.drawPath(edge)
        # мерцающие крупинки на сугробе
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(0, n, 5):
            hh = self._drift[i]
            if hh > 4.0:
                xx = (i + 0.5) * w / n + math.sin(t * 0.7 + i * 1.7) * (w / n) * 1.3
                yy = h - hh * (0.35 + 0.25 * (0.5 + 0.5 * math.sin(t * 1.3 + i)))
                tw = 0.5 + 0.5 * math.sin(t * 2.2 + i * 0.9)
                p.setBrush(qc("#ffffff", 0.25 + 0.45 * tw))
                p.drawEllipse(QPointF(xx, yy), 1.1, 1.1)

    def _paint_snowmen(self, p, w, h, t):
        for sm in self._snowmen:
            self._paint_snowman(p, sm, w, h, t)

    def _paint_snowman(self, p, sm, w, h, t):
        x = float(sm["x"])
        ground = h - self._height_at(x, w) + 2.0
        bob = math.sin(t * 1.5 + sm.get("seed", 0.0)) * 1.2
        r1, r2, r3 = 42.0, 31.0, 23.0
        y1 = ground - r1 * 0.92 + bob * 0.3
        y2 = y1 - r1 * 0.92 - r2 * 0.55 + bob * 0.6
        y3 = y2 - r2 * 0.92 - r3 * 0.55 + bob
        # тень
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(8, 24, 46, 65))
        p.drawEllipse(QPointF(x, ground - 2), r1 * 1.12, r1 * 0.30)

        def snowball(cx, cy, r):
            g = QRadialGradient(QPointF(cx - r * 0.34, cy - r * 0.38), r * 1.45)
            g.setColorAt(0.0, QColor("#ffffff"))
            g.setColorAt(0.55, QColor("#eef8ff"))
            g.setColorAt(1.0, QColor("#b9d7f3"))
            p.setBrush(QBrush(g))
            p.setPen(QPen(QColor(140, 185, 230, 115), 1.2))
            p.drawEllipse(QPointF(cx, cy), r, r)

        # руки-веточки
        p.setPen(QPen(QColor("#6b4a2f"), 3.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        arm_y = y2 - r2 * 0.15
        for sgn in (-1, 1):
            ex = x + sgn * (r2 + 34)
            ey = arm_y - 18
            p.drawLine(QPointF(x + sgn * r2 * 0.9, arm_y), QPointF(ex, ey))
            p.drawLine(QPointF(ex - sgn * 10, ey + 8), QPointF(ex, ey))
            p.drawLine(QPointF(ex - sgn * 12, ey - 2), QPointF(ex - sgn * 2, ey - 12))
        snowball(x, y1, r1)
        snowball(x, y2, r2)
        snowball(x, y3, r3)
        # пуговицы
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#24374f"))
        for k in (-0.42, 0.0, 0.42):
            p.drawEllipse(QPointF(x, y2 + k * r2 * 1.2), 3.0, 3.0)
        # шарф в цвет акцента
        p.setBrush(QColor(theme.accent))
        p.drawRoundedRect(QRectF(x - r2 * 0.72, y2 - r2 * 0.96, r2 * 1.44, 9.0), 4.5, 4.5)
        p.drawRoundedRect(QRectF(x + r2 * 0.35, y2 - r2 * 0.80, 11.0, 30.0), 5.0, 5.0)
        # глаза
        p.setBrush(QColor("#102236"))
        ey2 = y3 - r3 * 0.15
        for sgn in (-1, 1):
            p.drawEllipse(QPointF(x + sgn * r3 * 0.36, ey2), 2.8, 3.1)
        p.setBrush(qc("#ffffff", 0.9))
        p.drawEllipse(QPointF(x - r3 * 0.36 + 0.8, ey2 - 0.9), 0.9, 0.9)
        p.drawEllipse(QPointF(x + r3 * 0.36 + 0.8, ey2 - 0.9), 0.9, 0.9)
        # морковка
        carrot = QPainterPath()
        carrot.moveTo(x - 1.5, y3 + 1.5)
        carrot.lineTo(x + r3 * 0.95, y3 + 5.5)
        carrot.lineTo(x - 1.0, y3 + 9.0)
        carrot.closeSubpath()
        p.setBrush(QColor("#ff8a2b"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawPath(carrot)
        # улыбка
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor("#2a4057"), 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(QRectF(x - r3 * 0.46, y3 + r3 * 0.12, r3 * 0.92, r3 * 0.62),
                  int(200 * 16), int(140 * 16))
        # новогодний колпак
        hat_y = y3 - r3 * 0.78
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#ffffff"))
        p.drawRoundedRect(QRectF(x - r3 * 1.02, hat_y, r3 * 2.04, 8.0), 4.0, 4.0)
        cone = QPainterPath()
        cone.moveTo(x - r3 * 0.9, hat_y + 2.0)
        cone.cubicTo(x - r3 * 0.75, hat_y - r3 * 1.25, x + r3 * 0.15, hat_y - r3 * 1.55,
                     x + r3 * 1.08, hat_y - r3 * 0.72)
        cone.cubicTo(x + r3 * 0.55, hat_y - r3 * 0.62, x + r3 * 0.35, hat_y - r3 * 0.25,
                     x + r3 * 0.85, hat_y + 2.0)
        cone.closeSubpath()
        p.setBrush(QColor("#ef2547"))
        p.drawPath(cone)
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QPointF(x + r3 * 1.12, hat_y - r3 * 0.74), 6.5, 6.5)

    def _paint_balls(self, p, t):
        for b in self._balls:
            trail = b.get("trail") or []
            for idx, (tx, ty) in enumerate(trail):
                frac = (idx + 1) / max(1, len(trail))
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc("#ffffff", 0.30 * frac))
                rr = b["r"] * (0.25 + 0.55 * frac)
                p.drawEllipse(QPointF(tx, ty), rr, rr)
            r = b["r"]
            g = QRadialGradient(QPointF(b["x"] - r * 0.35, b["y"] - r * 0.4), r * 1.4)
            g.setColorAt(0.0, QColor("#ffffff"))
            g.setColorAt(0.6, QColor("#e9f5ff"))
            g.setColorAt(1.0, QColor("#a9cdf0"))
            p.setPen(QPen(QColor(140, 185, 230, 170), 1.0))
            p.setBrush(QBrush(g))
            p.drawEllipse(QPointF(b["x"], b["y"]), r, r)

    def _paint_hud(self, p, w, h, t):
        if not self._interactive:
            return
        title = "СНЕЖНАЯ ПЕСОЧНИЦА"
        stats = f"СНЕЖКОВ: {self._snowballs}   ·   СНЕГОВИКОВ: {len(self._snowmen)}"
        help_txt = ("ЛКМ по сугробу — двигать снег   ·   ПКМ по сугробу — слепить снежок   ·   "
                    "ЛКМ в воздухе — бросок   ·   C — снеговик   ·   Esc — выход")
        f1 = f_ui(9.2, QFont.Weight.DemiBold, spacing=0.4)
        f2 = f_ui(8.0)
        fm1 = QFontMetricsF(f1)
        fm2 = QFontMetricsF(f2)
        need = max(fm1.horizontalAdvance(title) + fm1.horizontalAdvance(stats) + 70.0,
                   fm2.horizontalAdvance(help_txt) + 44.0, 460.0)
        bw = min(w - 28.0, need + 20.0)
        bar = QRectF(w / 2.0 - bw / 2.0, 10.0, bw, 60.0)
        fill_rrect(p, bar, 18, QColor(5, 11, 21, 220), qc(theme.accent, 0.42), 1.0)
        p.setFont(f1)
        draw_snowflake(p, bar.left() + 25, bar.top() + 19, 7.0, theme.accent, 0.95,
                       rot=t * 0.4, width=1.4)
        p.setPen(QColor(theme.accent))
        p.drawText(QRectF(bar.left() + 42, bar.top() + 6, bw - 64, 26),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, title)
        p.setPen(QColor(theme.text2))
        p.drawText(QRectF(bar.left() + 22, bar.top() + 6, bw - 44, 26),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, stats)
        p.setFont(f2)
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(bar.left() + 22, bar.top() + 31, bw - 44, 22),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, help_txt)
        # временное сообщение
        now = time.time()
        if self._action_msg and now < self._action_until:
            na = clamp(min((now - self._action_started) / 0.12,
                           (self._action_until - now) / 0.35))
            if na > 0.01:
                f3 = f_ui(8.8, QFont.Weight.DemiBold)
                tw = QFontMetricsF(f3).horizontalAdvance(self._action_msg)
                pill = QRectF(w / 2.0 - tw / 2.0 - 20, bar.bottom() + 8, tw + 40, 28)
                p.save()
                p.setOpacity(p.opacity() * na)
                fill_rrect(p, pill, 14, QColor(8, 14, 24, 215), qc(theme.accent2, 0.40), 1.0)
                p.setFont(f3)
                p.setPen(QColor(theme.text))
                p.drawText(pill, Qt.AlignmentFlag.AlignCenter, self._action_msg)
                p.restore()

    def _paint_cursor_ball(self, p):
        if not (self._interactive and self._mouse is not None and self._snowballs > 0):
            return
        r = 9.0
        cx, cy = self._mouse.x() + 18.0, self._mouse.y() + 18.0
        g = QRadialGradient(QPointF(cx - r * 0.35, cy - r * 0.4), r * 1.4)
        g.setColorAt(0.0, QColor("#ffffff"))
        g.setColorAt(0.6, QColor("#e8f4ff"))
        g.setColorAt(1.0, QColor("#9cc6ee"))
        p.setPen(QPen(QColor(255, 255, 255, 160), 1.0))
        p.setBrush(QBrush(g))
        p.drawEllipse(QPointF(cx, cy), r, r)

    # ---------- отрисовка ----------
    def paintEvent(self, e):
        if not self._enabled or not theme.winter:
            return
        w, h = float(self.width()), float(self.height())
        if w < 10 or h < 10:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setClipPath(rrect(QRectF(0, 0, w, h), 18))
        t = time.perf_counter() - self._t0
        self._paint_drift(p, w, h, t)
        self._paint_snowmen(p, w, h, t)
        n = self.active_flake_count()
        paint_snow(p, self._flakes[:n], 0.0, 0.0, w, h, t, 1.0, dyn=self._dyn[:n])
        # шлейф ветра
        if self._trail:
            p.setPen(Qt.PenStyle.NoPen)
            for tx, ty, life in self._trail:
                lf = clamp(life)
                p.setBrush(qc("#dff2ff", 0.24 * lf * lf))
                p.drawEllipse(QPointF(tx, ty), 1.2 + 1.6 * lf, 1.2 + 1.6 * lf)
        # вихрь от клика
        for b in self._burst:
            a = clamp(b["life"]) * b["a"]
            if a <= 0.01:
                continue
            if b["kind"] == 0:
                draw_snowflake(p, b["x"], b["y"], b["r"] * 1.9, "#f2fbff", a, rot=b["rot"], width=1.0)
            elif b["kind"] == 1:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc("#ffffff", a))
                p.drawEllipse(QPointF(b["x"], b["y"]), b["r"], b["r"])
            else:
                draw_star(p, b["x"], b["y"], b["r"] * (0.5 + 0.5 * clamp(b["life"])), b["col"],
                          a, rot=b["rot"], glow=False)
        # лёгкое кольцо вокруг активного курсора
        if self._ptr is not None and theme.winter:
            spd = math.hypot(self._ptr_vx, self._ptr_vy)
            if spd > 35.0 or self._ptr_down:
                k = clamp(max(spd / 850.0, 0.35 if self._ptr_down else 0.0))
                rad = 20.0 + 5.0 * math.sin(t * 5.0) + (6.0 if self._ptr_down else 0.0)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(qc("#eaf6ff", 0.08 + 0.14 * k), 1.2))
                p.drawEllipse(self._ptr, rad, rad)
                p.setPen(QPen(qc("#ffffff", 0.12 + 0.20 * k), 1.0))
                for k2 in range(3):
                    a0 = int((t * 140.0 * (1 if k2 % 2 == 0 else -1) + k2 * 120.0) * 16)
                    p.drawArc(QRectF(self._ptr.x() - rad - 5, self._ptr.y() - rad - 5,
                                     (rad + 5) * 2, (rad + 5) * 2), a0, int(46 * 16))
        self._paint_balls(p, t)
        self._paint_cursor_ball(p)
        self._paint_hud(p, w, h, t)


class SnowPreview(QWidget):
    """Живое превью снегопада: мгновенно реагирует на слайдеры интенсивности и наметения."""

    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self._flakes = make_snow(72, 777, 6)
        self._t0 = time.perf_counter()
        self.setMinimumHeight(92)
        self.setMaximumHeight(120)
        self._timer = QTimer(self)
        self._timer.setInterval(33)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self.update)

    def showEvent(self, e):
        super().showEvent(e)
        self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def _val(self, key, default, lo, hi):
        try:
            v = int(self.cfg.get(key, default))
        except Exception:
            v = default
        return max(lo, min(hi, v))

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        if w < 20 or h < 20:
            return
        t = time.perf_counter() - self._t0
        path = rrect(QRectF(0.5, 0.5, w - 1, h - 1), 12)
        g = QLinearGradient(0, 0, 0, h)
        g.setColorAt(0.0, QColor("#0a1524"))
        g.setColorAt(1.0, QColor("#0d1e33"))
        p.fillPath(path, QBrush(g))
        p.save()
        p.setClipPath(path)
        si = self._val("snow_intensity", 100, 20, 220)
        n = max(4, int(len(self._flakes) * si / 220.0))
        paint_snow(p, self._flakes[:n], 0.0, 0.0, w, h, t, 0.9)
        sf = self._val("snow_settle", 100, 0, 220) / 100.0
        depth = 2.0 + 18.0 * min(1.5, sf)
        drift = QPainterPath()
        drift.moveTo(0.0, h + 2.0)
        for i in range(25):
            x = i * w / 24.0
            hh = depth * (0.65 + 0.35 * math.sin(i * 0.55 + 1.2))
            drift.lineTo(x, h - hh)
        drift.lineTo(w, h + 2.0)
        drift.closeSubpath()
        dg = QLinearGradient(0, h - depth - 6, 0, h)
        dg.setColorAt(0.0, QColor(248, 252, 255, 235))
        dg.setColorAt(1.0, QColor(170, 210, 246, 240))
        p.fillPath(drift, QBrush(dg))
        p.restore()
        p.setPen(QPen(qc("#8be9ff", 0.25), 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)
        p.setFont(f_mono(6.6, True, spacing=1.2))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(10, 6, w - 20, 14),
                   Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                   "ПРЕВЬЮ · ЖИВОЙ СНЕГ")


# ===================== BASE WIDGETS =====================
class ToggleSwitch(QWidget):
    toggled = pyqtSignal(bool)

    def __init__(self, value=False, parent=None):
        super().__init__(parent)
        self._value = bool(value)
        self._pos = 1.0 if self._value else 0.0
        self._hover = 0.0
        self._sprite = None
        self._sprite_key = None
        self.setFixedSize(46, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)

    def value(self):
        return self._value

    def set_value(self, v, emit=False):
        v = bool(v)
        if v == self._value:
            return
        self._value = v
        self._animate()
        if emit:
            self.toggled.emit(v)

    def _animate(self):
        target = 1.0 if self._value else 0.0
        start_anim(self, "_anim", self._pos, target, self._set_pos, 280,
                   QEasingCurve.Type.OutBack)

    def _set_pos(self, v):
        self._pos = v
        self.update()

    def hitButton(self):
        return True

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 140)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 160)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._value = not self._value
            self._animate()
            self.toggled.emit(self._value)

    def paintEvent(self, e):
        t = clamp(self._pos)
        hov = clamp(self._hover)
        # В спокойном состоянии (вкл/выкл, без hover) тумблер рисуется один раз
        # и кэшируется спрайтом — анимация и hover по-прежнему рисуются динамически.
        if (t <= 0.001 or t >= 0.999) and hov <= 0.001:
            on = t > 0.5
            dpr = max(1.0, float(self.devicePixelRatioF()))
            key = (on, self.width(), self.height(), round(dpr, 2), theme.accent,
                   theme.accent2, bool(theme.winter))
            if self._sprite is None or self._sprite_key != key:
                pm = QPixmap(max(1, int(round(self.width() * dpr))),
                             max(1, int(round(self.height() * dpr))))
                pm.setDevicePixelRatio(dpr)
                pm.fill(Qt.GlobalColor.transparent)
                cp = QPainter(pm)
                cp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
                self._paint_switch(cp, float(self.width()), float(self.height()),
                                   1.0 if on else 0.0, 0.0)
                cp.end()
                self._sprite = pm
                self._sprite_key = key
            p = QPainter(self)
            p.drawPixmap(0, 0, self._sprite)
            p.end()
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self._paint_switch(p, float(self.width()), float(self.height()), t, hov)
        p.end()

    def _paint_switch(self, p, w, h, t, hov):
        track = QRectF(1, 1, w - 2, h - 2)
        on_col = mixc(mixc("#111a25", theme.accent, t), "#ffffff", 0.10 * hov)
        off_col = mixc("#111a25", "#1b2836", hov * 0.8)
        col = mixc(off_col, on_col, clamp(t * 1.4))
        # мягкое свечение включённого состояния
        if t > 0.02:
            kx = 3 + 18 + (w - 6 - 18) * t
            g = QRadialGradient(QPointF(kx, h / 2), 22)
            g.setColorAt(0.0, qc(theme.accent, 0.28 * t))
            g.setColorAt(1.0, qc(theme.accent, 0.0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(g))
            p.drawEllipse(QPointF(kx, h / 2), 22, 22)
        border = mixc(theme.border, theme.accent, 0.55 * t)
        border = mixc(border, "#ffffff", 0.12 * hov)
        if theme.winter:
            border = mixc(border, "#bfe8ff", 0.18)
            wg = QLinearGradient(1, 0, w - 1, 0)
            wg.setColorAt(0.0, mixc("#0c1e35", theme.accent, clamp(t * 1.1)))
            wg.setColorAt(1.0, mixc("#0c1e35", theme.accent2, clamp(t * 1.1)))
            fill_rrect(p, track, (h - 2) / 2, QBrush(wg), border, 1.0)
            # снежинки на треке
            for j, fx in enumerate((10.0, 15.5, 22.0)):
                a = (0.42 - 0.18 * t) * (1.0 - j * 0.18)
                draw_snowflake(p, fx, h / 2 + (j - 1) * 2.6, 2.5, "#dff2ff", max(0.0, a), rot=0.2 * j, width=0.9)
        else:
            fill_rrect(p, track, (h - 2) / 2, col, border, 1.0)
        # бегунок
        d = 18.0
        kx = 3 + (w - 6 - d) * t + d / 2
        ky = h / 2 + 0.5
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(0, 0, 0, 60))
        p.drawEllipse(QPointF(kx, ky + 1.2), d / 2, d / 2)
        if theme.winter:
            kg = QRadialGradient(QPointF(kx - 3.0, ky - 3.4), d * 0.95)
            knob = mixc("#9fc3e6", "#ffffff", clamp(t * 1.2 + 0.1))
            kg.setColorAt(0.0, mixc(knob, "#ffffff", 0.35))
            kg.setColorAt(1.0, mixc(knob, "#8fb6dc", 0.28))
            p.setBrush(QBrush(kg))
        else:
            knob = mixc("#8b97a8", "#ffffff", clamp(t * 1.2))
            p.setBrush(knob)
        p.drawEllipse(QPointF(kx, ky), d / 2, d / 2)
        if theme.winter:
            # гравировка-снежинка на бегунке
            sc = theme.accent2 if t > 0.4 else "#3f5f86"
            draw_snowflake(p, kx, ky, 4.6, sc, 0.85, rot=0.26, width=1.0)
        else:
            # блик на бегунке
            p.setBrush(QColor(255, 255, 255, 90 if t < 0.5 else 0))
            p.drawEllipse(QRectF(kx - 6, ky - 6.5, 7, 5))


class EyeButton(QWidget):
    toggled = pyqtSignal(bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._on = False
        self._hover = 0.0
        self.setFixedSize(30, 30)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Показать / скрыть пароль")

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._on = not self._on
            self.toggled.emit(self._on)
            self.update()

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 120)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 140)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        cx, cy = self.width() / 2, self.height() / 2
        col = mixc(theme.dim, theme.accent, self._hover)
        pen = QPen(col, 1.6)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        path = QPainterPath()
        path.moveTo(cx - 8.5, cy)
        path.quadTo(cx, cy - 8.5, cx + 8.5, cy)
        path.quadTo(cx, cy + 8.5, cx - 8.5, cy)
        p.drawPath(path)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(col)
        p.drawEllipse(QPointF(cx, cy), 2.7, 2.7)
        if not self._on:
            p.setPen(QPen(mixc(col, theme.danger, 0.35), 1.8))
            p.drawLine(QPointF(cx - 8, cy + 8), QPointF(cx + 8, cy - 8))


class NeonInput(QFrame):
    textChanged = pyqtSignal(str)
    returnPressed = pyqtSignal()
    submitted = pyqtSignal()

    def __init__(self, placeholder="", password=False, glyph="", parent=None):
        super().__init__(parent)
        self._focus = 0.0
        self._err = 0.0
        self._hover = 0.0
        self._err_on = False
        self._glyph = glyph
        self._password = password
        self.setFixedHeight(46)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(38 if glyph else 15, 0, 8 if password else 12, 0)
        lay.setSpacing(4)

        self.edit = QLineEdit()
        self.edit.setObjectName("field")
        self.edit.setPlaceholderText(placeholder)
        self.edit.setFont(f_ui(10.5))
        if password:
            self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        lay.addWidget(self.edit, 1)

        if password:
            self.eye = EyeButton()
            self.eye.toggled.connect(self._toggle_eye)
            lay.addWidget(self.eye, 0, Qt.AlignmentFlag.AlignVCenter)

        self.edit.textChanged.connect(self._on_text)
        self.edit.returnPressed.connect(self._on_return)
        self.edit.installEventFilter(self)

    def _toggle_eye(self, on):
        self.edit.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password)
        self.edit.setFocus()

    def _on_text(self, t):
        if self._err_on and t:
            self.set_error(False)
        self.textChanged.emit(t)

    def _on_return(self):
        self.returnPressed.emit()
        self.submitted.emit()

    def eventFilter(self, obj, ev):
        if obj is self.edit:
            if ev.type() == QEvent.Type.FocusIn:
                start_anim(self, "_fa", self._focus, 1.0, self._set_focus, 200)
            elif ev.type() == QEvent.Type.FocusOut:
                start_anim(self, "_fa", self._focus, 0.0, self._set_focus, 220)
        return super().eventFilter(obj, ev)

    def _set_focus(self, v):
        self._focus = v
        self.update()

    def _set_err(self, v):
        self._err = v
        self.update()

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def enterEvent(self, e):
        start_anim(self, "_hva", self._hover, 1.0, self._set_hover, 130)

    def leaveEvent(self, e):
        start_anim(self, "_hva", self._hover, 0.0, self._set_hover, 150)

    def text(self):
        return self.edit.text()

    def setText(self, t):
        self.edit.setText(t)

    def set_error(self, on=True, animate=True):
        on = bool(on)
        if on == self._err_on and animate:
            return
        self._err_on = on
        if animate:
            start_anim(self, "_ea", self._err, 1.0 if on else 0.0, self._set_err, 220)
        else:
            self._err = 1.0 if on else 0.0
            self.update()

    def focus(self):
        self.edit.setFocus()
        self.edit.selectAll()

    def set_editable(self, on):
        self.edit.setEnabled(on)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(1, 1, w - 2, h - 2)
        f, er, hov = clamp(self._focus), clamp(self._err), clamp(self._hover)
        # фон
        if theme.winter:
            bg = mixc("#0a1a2e", "#122a47", max(f * 0.9, hov * 0.25))
            if er > 0.01:
                bg = mixc(bg, "#2a1118", er * 0.85)
            gbg = QLinearGradient(0, 0, 0, h)
            gbg.setColorAt(0.0, mixc(bg, "#8be9ff", 0.075))
            gbg.setColorAt(0.45, bg)
            gbg.setColorAt(1.0, mixc(bg, "#050d1a", 0.35))
            fill_rrect(p, r, 12, QBrush(gbg))
            # морозный блик сверху
            p.setPen(QPen(qc("#eaf6ff", 0.10 + 0.10 * f + 0.05 * hov), 1.0))
            p.drawLine(QPointF(r.left() + 14, r.top() + 1.2), QPointF(r.right() - 14, r.top() + 1.2))
            # маленькая снежинка в углу
            if er > 0.5:
                sc = theme.danger
            else:
                sc = mixc(theme.muted, "#bfe8ff", 0.55 + 0.35 * max(f, hov * 0.5))
            draw_snowflake(p, w - 13, 9.5, 4.4, hexof(sc), 0.55 + 0.35 * max(f, hov * 0.4), rot=0.3, width=0.9)
        else:
            bg = mixc(theme.track, "#0f1a25", f * 0.9)
            if er > 0.01:
                bg = mixc(bg, "#2a1118", er * 0.85)
            fill_rrect(p, r, 12, bg)
        # свечение
        if f > 0.01 or er > 0.01:
            glow_col = theme.danger if er > 0.5 else theme.accent
            ga = max(f * 0.16, er * 0.18) * (1.0 if er > 0.5 else 1.0)
            p.setPen(QPen(qc(glow_col, ga), 3.2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r.adjusted(-0.6, -0.6, 0.6, 0.6), 12.6, 12.6)
        # рамка
        border = mixc(theme.border, theme.accent, max(f, hov * 0.30))
        if er > 0.01:
            border = mixc(border, theme.danger, er)
        p.setPen(QPen(border, 1.2 + 0.5 * f))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(r, 12, 12)
        # глиф слева
        if self._glyph:
            gf = f_mono(9.5, True)
            p.setFont(gf)
            gcol = mixc(theme.muted, theme.accent, max(f, hov * 0.3))
            if er > 0.01:
                gcol = mixc(gcol, theme.danger, er)
            p.setPen(gcol)
            p.drawText(QRectF(13, 0, 20, h), Qt.AlignmentFlag.AlignCenter, self._glyph)


class CheckBox(QWidget):
    toggled = pyqtSignal(bool)

    def __init__(self, text="", checked=False, parent=None):
        super().__init__(parent)
        self._checked = bool(checked)
        self._t = 1.0 if self._checked else 0.0
        self._hover = 0.0
        self._text = text
        self._font = f_ui(9.2)
        fm = QFontMetricsF(self._font)
        self.setFixedSize(int(30 + fm.horizontalAdvance(text) + 6), 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def isChecked(self):
        return self._checked

    def setChecked(self, v, emit=False):
        v = bool(v)
        if v == self._checked:
            return
        self._checked = v
        start_anim(self, "_an", self._t, 1.0 if v else 0.0, self._set_t, 200)
        if emit:
            self.toggled.emit(v)

    def _set_t(self, v):
        self._t = v
        self.update()

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 120)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 140)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.setChecked(not self._checked)
            self.toggled.emit(self._checked)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t, hov = clamp(self._t), clamp(self._hover)
        box = QRectF(1.5, 3, 18, 18)
        if t > 0.02:
            p.setPen(QPen(qc(theme.accent, 0.22 * t * (1.0 + hov)), 4))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(box.adjusted(-1.2, -1.2, 1.2, 1.2), 7.5, 7.5)
        fill = mixc(theme.track, theme.accent, t)
        border = mixc(mixc(theme.border, "#3a4c62", hov * 0.8), theme.accent, t)
        fill_rrect(p, box, 5.5, fill, border, 1.3)
        if t > 0.05:
            p.save()
            p.setOpacity(clamp(t * 1.3))
            draw_check(p, box.center().x(), box.center().y(), 9.5, "#06100a", 2.1)
            p.restore()
        p.setFont(self._font)
        p.setPen(mixc(theme.text2, theme.text, t * 0.8))
        p.drawText(QRectF(29, 0, self.width() - 29, self.height()),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._text)


class Segmented(QWidget):
    changed = pyqtSignal(object)

    def __init__(self, options, value=None, width=204, height=32, parent=None):
        super().__init__(parent)
        self._opts = list(options)
        self._idx = 0
        for i, (_, v) in enumerate(self._opts):
            if v == value:
                self._idx = i
                break
        self._pos = float(self._idx)
        self._hover = -1
        self.setFixedSize(int(width), int(height))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMouseTracking(True)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def value(self):
        return self._opts[self._idx][1] if self._opts else None

    def set_value(self, v, emit=False):
        for i, (_, val) in enumerate(self._opts):
            if val == v:
                if i != self._idx:
                    old = self._pos
                    self._idx = i
                    start_anim(self, "_pa", old, float(i), self._set_pos, 220)
                    if emit:
                        self.changed.emit(v)
                return

    def _set_pos(self, v):
        self._pos = v
        self.update()

    def _index_at(self, x):
        if not self._opts:
            return -1
        ow = (self.width() - 6.0) / len(self._opts)
        i = int((x - 3.0) // ow)
        return max(0, min(len(self._opts) - 1, i))

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.set_value(self._opts[self._index_at(e.position().x())][1], emit=True)

    def mouseMoveEvent(self, e):
        i = self._index_at(e.position().x())
        if i != self._hover:
            self._hover = i
            self.update()

    def leaveEvent(self, e):
        self._hover = -1
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        track = QRectF(0.5, 0.5, w - 1, h - 1)
        fill_rrect(p, track, h / 2, theme.track, theme.border, 1.0)
        n = max(1, len(self._opts))
        ow = (w - 6.0) / n
        px = 3.0 + self._pos * ow
        pill = QRectF(px + 0.5, 3.5, ow - 1.0, h - 7.0)
        g = QLinearGradient(pill.topLeft(), pill.topRight())
        g.setColorAt(0.0, QColor(theme.accent))
        g.setColorAt(1.0, mixc(theme.accent, theme.accent2, 0.35))
        fill_rrect(p, pill, (h - 7.0) / 2, QBrush(g))
        f = f_ui(8.2, QFont.Weight.DemiBold, spacing=0.9)
        p.setFont(f)
        for i, (label, _) in enumerate(self._opts):
            r = QRectF(3.0 + i * ow, 0, ow, h)
            if i == self._idx:
                p.setPen(QColor("#06100a"))
            elif i == self._hover:
                p.setPen(QColor(theme.text))
            else:
                p.setPen(QColor(theme.dim))
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, label)


class AccentPicker(QWidget):
    changed = pyqtSignal(str)

    def __init__(self, current, parent=None):
        super().__init__(parent)
        self._items = [(a, b) for _, a, b in ACCENTS]
        self._cur = current
        self._hover = -1
        self._t = 0.0
        self.setFixedSize(len(self._items) * 38, 46)
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def set_current(self, hexv):
        self._cur = hexv
        self.update()

    def mouseMoveEvent(self, e):
        i = int(e.position().x() // 38)
        i = i if 0 <= i < len(self._items) else -1
        if i != self._hover:
            self._hover = i
            self.update()

    def leaveEvent(self, e):
        self._hover = -1
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            i = int(e.position().x() // 38)
            if 0 <= i < len(self._items):
                self._cur = self._items[i][0]
                self.changed.emit(self._cur)
                self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        cy = self.height() / 2
        for i, (a, b) in enumerate(self._items):
            cx = 19 + i * 38
            active = (a.lower() == (self._cur or "").lower())
            if active:
                g = QRadialGradient(QPointF(cx, cy), 24)
                g.setColorAt(0.0, qc(a, 0.30))
                g.setColorAt(1.0, qc(a, 0.0))
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(g))
                p.drawEllipse(QPointF(cx, cy), 24, 24)
                p.setPen(QPen(qc(a, 0.95), 1.8))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(cx, cy), 16.5, 16.5)
            elif i == self._hover:
                p.setPen(QPen(qc("#ffffff", 0.35), 1.4))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(cx, cy), 16.0, 16.0)
            g2 = QLinearGradient(cx - 11, cy - 11, cx + 11, cy + 11)
            g2.setColorAt(0.0, QColor(a))
            g2.setColorAt(1.0, QColor(b))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(g2))
            p.drawEllipse(QPointF(cx, cy), 11, 11)
            if active:
                draw_check(p, cx, cy, 8.5, "#07100a" if luminance(a) > 0.55 else "#ffffff", 2.0)
            if theme.winter:
                if i == len(self._items) - 1:
                    # значок «Мороз» — снежинка на ободе
                    draw_snowflake(p, cx + 8.6, cy - 8.6, 4.6, "#ffffff", 0.95, rot=0.26, width=1.0)
                if active:
                    draw_snowflake(p, cx, 4.2, 3.3, "#eaf6ff", 0.9, rot=0.26, width=1.0)


class AccentPreview(QWidget):
    """Живое превью выбранного акцента."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(56)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        g = QLinearGradient(0, 0, w, h)
        g.setColorAt(0.0, qc(theme.accent, 0.16))
        g.setColorAt(0.55, qc(theme.accent2, 0.07))
        g.setColorAt(1.0, qc(theme.accent, 0.02))
        fill_rrect(p, r, 12, QBrush(g), qc(theme.accent, 0.28), 1.0)
        if theme.winter:
            # зимние снежинки по верхней кромке превью
            tt = time.perf_counter()
            p.save()
            p.setClipPath(rrect(r, 12))
            for j, (sx, sy, sr) in enumerate(((w - 22, 9, 5.2), (w - 44, 14, 3.8),
                                              (w - 62, 8, 4.4), (w - 84, 13, 3.0))):
                draw_snowflake(p, sx, sy, sr, "#eaf6ff", 0.42 - j * 0.05,
                               rot=tt * (0.18 + j * 0.06), width=0.9)
            p.restore()
        # декоративные дуги
        p.save()
        p.setClipPath(rrect(r, 12))
        for k in range(3):
            p.setPen(QPen(qc(theme.accent, 0.10 - k * 0.025), 1.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(QPointF(w - 30, h / 2), 30 + k * 20, 30 + k * 20)
        p.restore()
        narrow = w < 430
        bw = 92.0 if narrow else 104.0
        bx, by, bh = 14.0, h / 2 - 15, 30.0
        g2 = QLinearGradient(bx, by, bx + bw, by)
        g2.setColorAt(0.0, QColor(theme.accent))
        g2.setColorAt(1.0, mixc(theme.accent, theme.accent2, 0.5))
        fill_rrect(p, QRectF(bx, by, bw, bh), 9, QBrush(g2))
        p.setFont(f_ui(8.0 if narrow else 8.4, QFont.Weight.Bold, spacing=1.0))
        p.setPen(QColor("#06100a"))
        p.drawText(QRectF(bx, by, bw, bh), Qt.AlignmentFlag.AlignCenter, "KIN1")
        tx = bx + bw + 12
        fill_rrect(p, QRectF(tx, by + 3, 46, 24), 12, QColor(theme.accent))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QPointF(tx + 33, by + 15), 8.5, 8.5)
        hx = tx + 56
        if narrow:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(theme.accent2))
            p.drawEllipse(QPointF(hx + 4, by + 15), 3.0, 3.0)
            p.setFont(f_mono(8.2, True, spacing=0.4))
            p.setPen(QColor(theme.text2))
            fm = QFontMetricsF(p.font())
            txt = fm.elidedText(theme.accent.upper(), Qt.TextElideMode.ElideRight, max(0.0, w - hx - 18))
            p.drawText(QRectF(hx + 13, by, w - hx - 20, bh),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, txt)
        else:
            p.setFont(f_mono(9.0, True, spacing=0.6))
            p.setPen(QColor(theme.text2))
            p.drawText(QRectF(hx, by, w - hx - 14, bh),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                       f"{theme.accent.upper()}  →  {theme.accent2.upper()}")


class GlowButton(QWidget):
    clicked = pyqtSignal()

    def __init__(self, text, kind="primary", height=46, parent=None):
        super().__init__(parent)
        self._text = text
        self._kind = kind
        self._hover = 0.0
        self._press = 0.0
        self._down = False
        self._busy = False
        self._avail = True
        self._spin = 0.0
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)

    def _tick(self):
        self._spin += 0.09
        self.update()

    def setText(self, t):
        self._text = t
        self.update()

    def text(self):
        return self._text

    def set_busy(self, busy):
        self._busy = bool(busy)
        if self._busy:
            self._spin = 0.0
            self._timer.start()
        else:
            self._timer.stop()
        self.update()

    def set_available(self, ok):
        self._avail = bool(ok)
        self._timer.stop() if not ok and not self._busy else None
        self.setCursor(Qt.CursorShape.PointingHandCursor if ok else Qt.CursorShape.ArrowCursor)
        self.update()

    def enterEvent(self, e):
        if self._avail:
            start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 170)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 200)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def _set_press(self, v):
        self._press = v
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self._avail and not self._busy:
            self._down = True
            start_anim(self, "_pa", self._press, 1.0, self._set_press, 90)

    def mouseReleaseEvent(self, e):
        was = self._down
        self._down = False
        start_anim(self, "_pa", self._press, 0.0, self._set_press, 200)
        if was and self._avail and not self._busy and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        hov = clamp(self._hover) if self._avail else 0.0
        press = clamp(self._press) if self._avail else 0.0
        r = QRectF(1.5, 1.5 + press * 1.2, w - 3.0, h - 3.0 - press * 1.2)
        rad = min(13.0, r.height() / 2)
        dim = 1.0 if self._avail else 0.55
        if self._kind == "primary":
            if hov > 0.01 or self._busy:
                gp = r.adjusted(-1, -1, 1, 1)
                p.setPen(QPen(qc(theme.accent, (0.10 + 0.16 * hov) * dim), 4.0))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawRoundedRect(gp, rad + 1.5, rad + 1.5)
            c1 = mixc(theme.accent, "#ffffff", 0.14 * hov)
            c2 = mixc(mixc(theme.accent, theme.accent2, 0.60), "#ffffff", 0.12 * hov)
            if press > 0.01:
                c1 = mixc(c1, "#000000", 0.12 * press)
                c2 = mixc(c2, "#000000", 0.12 * press)
            g = QLinearGradient(r.topLeft(), r.topRight())
            g.setColorAt(0.0, c1)
            g.setColorAt(1.0, c2)
            p.save()
            if not self._avail:
                p.setOpacity(0.62)
            fill_rrect(p, r, rad, QBrush(g))
            p.setPen(QPen(qc("#ffffff", 0.30), 1.0))
            p.drawLine(QPointF(r.left() + rad, r.top() + 1.3), QPointF(r.right() - rad, r.top() + 1.3))
            if theme.winter and w > 120:
                tt = time.perf_counter()
                for j, (fx, fy, fr) in enumerate(((18.0, h * 0.50, 5.6), (w - 20.0, h * 0.42, 4.6),
                                                  (w - 38.0, h * 0.68, 3.0), (34.0, h * 0.72, 2.8))):
                    tw = 0.55 + 0.45 * math.sin(tt * 2.6 + j * 1.7)
                    draw_snowflake(p, fx, fy + press * 1.2, fr * (0.8 + 0.25 * tw), "#ffffff",
                                   (0.55 + 0.35 * tw) * dim, rot=tt * (0.25 + 0.1 * j) + j, width=1.0)
            p.restore()
            p.setFont(f_ui(10.0, QFont.Weight.Bold, spacing=1.1))
            p.setPen(QColor("#06100a"))
        elif self._kind == "danger":
            fill = qc(theme.danger, (0.10 + 0.10 * hov) * dim)
            border = qc(theme.danger, (0.40 + 0.35 * hov) * dim)
            fill_rrect(p, r, rad, fill, border, 1.0)
            if theme.winter and w > 140:
                draw_snowflake(p, 20, h / 2 + press * 1.2, 5.0, "#ff9fb0", 0.55 + 0.3 * hov,
                               rot=time.perf_counter() * 0.3, width=1.0)
            p.setFont(f_ui(9.6, QFont.Weight.DemiBold, spacing=1.0))
            p.setPen(mixc(theme.danger, "#ffffff", 0.35 + 0.25 * hov))
        else:
            fill = qc("#ffffff", (0.040 + 0.045 * hov) * dim)
            border = mixc(theme.border, theme.accent, (0.15 + 0.55 * hov) * dim)
            fill_rrect(p, r, rad, fill, border, 1.0)
            if theme.winter and w > 140:
                tt = time.perf_counter()
                draw_snowflake(p, 20, h / 2 + press * 1.2, 5.4, theme.accent, 0.55 + 0.35 * hov,
                               rot=tt * 0.3, width=1.0)
                draw_snowflake(p, w - 22, h * 0.5, 3.6, "#eaf6ff", 0.30 + 0.25 * hov,
                               rot=-tt * 0.24 + 0.4, width=0.9)
            p.setFont(f_ui(9.6, QFont.Weight.DemiBold, spacing=1.0))
            p.setPen(mixc(theme.text2, "#ffffff", hov))
        fm = QFontMetricsF(p.font())
        tw = fm.horizontalAdvance(self._text)
        if self._busy:
            cx = w / 2 - tw / 2 - 15
            draw_spinner(p, cx, h / 2, 6.5, self._spin, "#06100a" if self._kind == "primary" else theme.accent, 2.0)
            p.setPen(QColor("#06100a") if self._kind == "primary" else QColor(theme.text))
            p.setFont(f_ui(9.4, QFont.Weight.DemiBold, spacing=1.0))
        p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, self._text)


class TitleButton(QWidget):
    clicked = pyqtSignal()

    def __init__(self, kind="min", text="", width=34, height=30, parent=None):
        super().__init__(parent)
        self._kind = kind
        self._text = text
        self._hover = 0.0
        self._press = 0.0
        self._down = False
        self.setFixedSize(width, height)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 130)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 160)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def _set_press(self, v):
        self._press = v
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._down = True
            start_anim(self, "_pa", self._press, 1.0, self._set_press, 80)

    def mouseReleaseEvent(self, e):
        was = self._down
        self._down = False
        start_anim(self, "_pa", self._press, 0.0, self._set_press, 180)
        if was and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        hov = clamp(self._hover)
        r = QRectF(1, 1, w - 2, h - 2)
        is_close = (self._kind == "close")
        bg = qc(theme.danger, 0.20 * hov) if is_close else qc("#ffffff", 0.075 * hov)
        if hov > 0.01:
            fill_rrect(p, r, 9, bg, qc(theme.danger, 0.35 * hov) if is_close else qc("#ffffff", 0.07 * hov), 1.0)
        col = (mixc(theme.dim, "#ff8ea1", hov) if is_close else mixc(theme.dim, theme.text, hov))
        cx, cy = w / 2, h / 2 + clamp(self._press) * 0.8
        if self._kind == "min":
            p.setPen(pen_c(col, 1.7))
            p.drawLine(QPointF(cx - 6, cy + 1), QPointF(cx + 6, cy + 1))
        elif self._kind == "close":
            draw_cross(p, cx, cy, 10, col, 1.8)
        elif self._kind == "power":
            p.setPen(pen_c(col, 1.7))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawArc(QRectF(cx - 6.5, cy - 6.5, 13, 13), int(120 * 16), int(300 * 16))
            p.drawLine(QPointF(cx, cy - 7.5), QPointF(cx, cy - 1))
        elif self._kind == "text":
            p.setFont(f_ui(8.6, QFont.Weight.DemiBold, spacing=0.8))
            p.setPen(col)
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, self._text)


class NavButton(QWidget):
    clicked = pyqtSignal(str)

    def __init__(self, key, code, label, parent=None):
        super().__init__(parent)
        self.key = key
        self._code = code
        self._label = label
        self._a = 0.0
        self._hover = 0.0
        self._press = 0.0
        self._down = False
        self._badge = 0
        self.setFixedSize(70, 62)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self.setToolTip(label)

    def set_active(self, on, animate=True):
        target = 1.0 if on else 0.0
        if animate:
            start_anim(self, "_aa", self._a, target, self._set_a, 240)
        else:
            self._a = target
            self.update()

    def set_badge(self, n):
        n = max(0, int(n or 0))
        if n != self._badge:
            self._badge = n
            self.update()

    def _set_a(self, v):
        self._a = v
        self.update()

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def _set_press(self, v):
        self._press = v
        self.update()

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 140)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 180)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._down = True
            start_anim(self, "_pa", self._press, 1.0, self._set_press, 80)

    def mouseReleaseEvent(self, e):
        was = self._down
        self._down = False
        start_anim(self, "_pa", self._press, 0.0, self._set_press, 200)
        if was and self.rect().contains(e.position().toPoint()):
            self.clicked.emit(self.key)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        t, hov, pr = clamp(self._a), clamp(self._hover), clamp(self._press)
        r = QRectF(1, 1, w - 2, h - 2)
        if t > 0.01:
            g = QLinearGradient(0, 0, 0, h)
            g.setColorAt(0.0, qc(theme.accent, 0.13 * t))
            g.setColorAt(1.0, qc(theme.accent, 0.04 * t))
            fill_rrect(p, r, 15, QBrush(g), qc(theme.accent, 0.34 * t), 1.0)
            # светящийся индикатор слева
            p.setPen(QPen(qc(theme.accent, 0.22 * t), 5.0))
            p.drawLine(QPointF(2, h / 2 - 12), QPointF(2, h / 2 + 12))
            p.setPen(pen_c(theme.accent, 2.6))
            p.drawLine(QPointF(2, h / 2 - 13), QPointF(2, h / 2 + 13))
        if hov > 0.01 and t < 0.99:
            fill_rrect(p, r, 15, qc("#ffffff", 0.035 * hov * (1.0 - t)))
        dy = pr * 1.0
        p.setFont(f_mono(9.2, True, spacing=0.5))
        p.setPen(mixc(mixc(theme.muted, theme.text2, hov * 0.6), theme.accent, t))
        p.drawText(QRectF(0, 10 + dy, w, 16), Qt.AlignmentFlag.AlignCenter, self._code)
        lf = f_ui(6.8, QFont.Weight.DemiBold, spacing=0.4)
        ltxt = self._label.upper()
        lw = QFontMetricsF(lf).horizontalAdvance(ltxt)
        if lw > w - 14 and lw > 0:
            lf = f_ui(max(5.2, 6.8 * (w - 14) / lw), QFont.Weight.DemiBold, spacing=0.2)
        p.setFont(lf)
        p.setPen(mixc(mixc(theme.dim, theme.text, hov * 0.5), theme.text, t))
        p.drawText(QRectF(1, 30 + dy, w - 2, 16), Qt.AlignmentFlag.AlignCenter, ltxt)
        if t > 0.05:
            if theme.winter:
                draw_snowflake(p, w - 10, 11, 3.8, theme.accent, 0.92 * t,
                               rot=time.perf_counter() * 0.35, width=1.0)
            else:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(theme.accent, 0.9 * t))
                p.drawEllipse(QPointF(w - 10, 11), 1.8, 1.8)
        if self._badge > 0:
            btxt = "99+" if self._badge > 99 else str(self._badge)
            bw = max(17.0, 8.0 + 6.0 * len(btxt))
            br = QRectF(w - bw - 3, 3, bw, 15)
            bg = QLinearGradient(br.topLeft(), br.topRight())
            bg.setColorAt(0.0, QColor("#ff6b7c"))
            bg.setColorAt(1.0, QColor("#d93a52"))
            fill_rrect(p, br, 7.5, QBrush(bg), qc("#ffe3e7", 0.65), 1.0)
            p.setFont(f_mono(6.6, True))
            p.setPen(QColor("#ffffff"))
            p.drawText(br, Qt.AlignmentFlag.AlignCenter, btxt)


class GlyphBadge(QWidget):
    def __init__(self, glyph="◆", parent=None):
        super().__init__(parent)
        self._glyph = glyph
        self.setFixedSize(28, 28)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        r = QRectF(0.5, 0.5, 27, 27)
        if theme.winter:
            g = QRadialGradient(9, 8, 28)
            g.setColorAt(0.0, qc("#bfeaff", 0.22))
            g.setColorAt(0.55, qc(theme.accent, 0.14))
            g.setColorAt(1.0, qc(theme.accent2, 0.10))
            fill_rrect(p, r, 9, QBrush(g), qc("#bfe8ff", 0.44), 1.0)
            draw_snowflake(p, 22.8, 5.4, 3.4, "#eaf6ff", 0.72, rot=0.26, width=0.9)
            # снежная шапка на верхней кромке
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc("#f2fbff", 0.55))
            p.drawEllipse(QPointF(9.5, 1.4), 6.2, 2.2)
        else:
            fill_rrect(p, r, 9, qc(theme.accent, 0.13), qc(theme.accent, 0.32), 1.0)
        f = QFont("Segoe UI Symbol")
        f.setPointSizeF(9.0)
        f.setBold(True)
        p.setFont(f)
        p.setPen(QColor(theme.accent))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, self._glyph)


class KeyCap(QWidget):
    def __init__(self, text, parent=None):
        super().__init__(parent)
        self._text = text
        self._font = f_mono(7.8, True, spacing=0.5)
        fm = QFontMetricsF(self._font)
        self.setFixedSize(int(fm.horizontalAdvance(text) + 20), 24)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(0.5, 0.5, w - 1, h - 3.5)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#081426" if theme.winter else "#0a121a"))
        p.drawRoundedRect(QRectF(0.5, 2.5, w - 1, h - 3), 6.5, 6.5)
        if theme.winter:
            fill_rrect(p, r, 6.5, QColor("#132943"), QColor("#3d6b96"), 1.0)
            p.setPen(QPen(qc("#eaf6ff", 0.22), 1.0))
            p.drawLine(QPointF(6, 2.0), QPointF(w - 6, 2.0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc("#eaf6ff", 0.45))
            for fx, fr in ((7.0, 2.4), (w - 8.0, 2.0)):
                p.drawEllipse(QPointF(fx, 1.6), fr, 1.5)
        else:
            fill_rrect(p, r, 6.5, QColor("#142030"), QColor("#2a3b50"), 1.0)
        p.setFont(self._font)
        p.setPen(QColor("#dcecff" if theme.winter else "#d7e2ef"))
        p.drawText(QRectF(0, 0, w, h - 3), Qt.AlignmentFlag.AlignCenter, self._text)


class Row(QWidget):
    clicked = pyqtSignal()

    def __init__(self, label, control=None, value=None, hint=None, clickable=False,
                 height=34, parent=None):
        super().__init__(parent)
        self._hover = 0.0
        self._clickable = clickable
        self._down = False
        self.setFixedHeight(int(height))
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 0, 10, 0)
        lay.setSpacing(10)

        self.lbl = QLabel(label)
        self.lbl.setFont(f_ui(9.5))
        self.lbl.setStyleSheet(f"color:{theme.text2}; background:transparent;")
        if hint:
            self.lbl.setToolTip(hint)
        lay.addWidget(self.lbl)
        lay.addStretch(1)

        self.val = None
        if value is not None:
            self.val = QLabel(str(value))
            self.val.setFont(f_mono(8.8))
            self.val.setStyleSheet(f"color:{theme.dim}; background:transparent;")
            self.val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            lay.addWidget(self.val)

        if control is not None:
            lay.addWidget(control, 0, Qt.AlignmentFlag.AlignVCenter)

        self._arrow = None
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self._arrow = QLabel("→")
            self._arrow.setFont(f_ui(10.5, QFont.Weight.DemiBold))
            self._arrow.setStyleSheet(f"color:{theme.muted}; background:transparent;")
            lay.addWidget(self._arrow)
            lay.setSpacing(4)

    def set_value_text(self, t):
        if self.val is not None:
            self.val.setText(str(t))

    def set_value_color(self, hexv):
        if self.val is not None:
            self.val.setStyleSheet(f"color:{hexv}; background:transparent;")

    def enterEvent(self, e):
        if self._clickable:
            start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 130)

    def leaveEvent(self, e):
        if self._clickable:
            start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 160)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def mousePressEvent(self, e):
        if self._clickable and e.button() == Qt.MouseButton.LeftButton:
            self._down = True
            self.update()

    def mouseReleaseEvent(self, e):
        if self._clickable:
            was = self._down
            self._down = False
            self.update()
            if was and self.rect().contains(e.position().toPoint()):
                self.clicked.emit()

    def paintEvent(self, e):
        if self._hover > 0.01 or self._down:
            p = QPainter(self)
            p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            w, h = float(self.width()), float(self.height())
            r = QRectF(0, 3, w, h - 6)
            hov = clamp(self._hover)
            fill_rrect(p, r, 9, qc(theme.accent, (0.10 if self._down else 0.045 + 0.03 * hov)),
                       qc(theme.accent, 0.22 * hov), 1.0)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(theme.accent, 0.9 * hov))
            p.drawRoundedRect(QRectF(4, h / 2 - 7, 2.4, 14), 1.2, 1.2)


class Card(QFrame):
    def __init__(self, title, tag=None, glyph="◆", parent=None):
        super().__init__(parent)
        self._hover = 0.0
        self._footer = None
        self._title = str(title)
        self._wseed = (sum(ord(ch) for ch in str(title)) % 97) + 3
        self._bg_cache = None
        self._bg_key = None
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        v = QVBoxLayout(self)
        v.setContentsMargins(18, 14, 18, 10)
        v.setSpacing(0)

        hdr = QHBoxLayout()
        hdr.setContentsMargins(2, 0, 2, 6)
        hdr.setSpacing(10)
        hdr.addWidget(GlyphBadge(glyph))
        t = QLabel(title.upper())
        t.setFont(f_ui(9.0, QFont.Weight.DemiBold, spacing=1.7))
        t.setStyleSheet("color:#dee7f2; background:transparent;")
        hdr.addWidget(t)
        hdr.addStretch(1)
        if tag:
            tg = QLabel(tag.upper())
            tf = f_mono(7.0, True, spacing=0.9)
            tg.setFont(tf)
            tw = int(QFontMetricsF(tf).horizontalAdvance(tag.upper()) + 26)
            tg.setFixedSize(max(44, tw), 22)
            tg.setAlignment(Qt.AlignmentFlag.AlignCenter)
            tg.setStyleSheet(f"color:{theme.dim}; background:{rgba('#ffffff', 0.035)}; "
                             f"border:1px solid {rgba('#ffffff', 0.06)}; border-radius:10px;")
            hdr.addWidget(tg)
        v.addLayout(hdr)
        self._v = v

    def add_row(self, label, control=None, value=None, hint=None, on_click=None, height=31):
        r = Row(label, control, value, hint, clickable=on_click is not None, height=height)
        if on_click is not None:
            r.clicked.connect(on_click)
        self._v.addWidget(r)
        return r

    def add_widget(self, w, spacing=0, align=None):
        if spacing:
            self._v.addSpacing(spacing)
        if align is None:
            self._v.addWidget(w)
        else:
            self._v.addWidget(w, 0, align)
        return w

    def add_note(self, text, top=4, bottom=2):
        if top:
            self._v.addSpacing(top)
        lbl = QLabel(text)
        lbl.setWordWrap(True)
        lbl.setFont(f_ui(8.5))
        lbl.setStyleSheet(f"color:{theme.dim}; background:transparent;")
        lbl.setContentsMargins(10, 0, 10, 0)
        self._v.addWidget(lbl)
        if bottom:
            self._v.addSpacing(bottom)
        return lbl

    def set_footer(self, text):
        self._footer = text
        self._v.addStretch(1)
        self._v.addSpacing(14)
        self.update()

    def add_stretch(self):
        self._v.addStretch(1)

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, self._set_hover, 200)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, self._set_hover, 260)

    def _set_hover(self, v):
        self._hover = v
        self.update()

    def paintEvent(self, e):
        w, h = float(self.width()), float(self.height())
        hov = clamp(self._hover)
        win = bool(theme.winter)
        # В спокойном состоянии (без hover) фон карточки рисуется один раз и кэшируется.
        # Раньше это были градиент, два радиальных пятна, снежинки и рамка на каждом кадре.
        if hov <= 0.001:
            dpr = max(1.0, float(self.devicePixelRatioF()))
            key = (self.width(), self.height(), round(dpr, 2), theme.accent,
                   theme.accent2, win, self._footer, self._wseed)
            if self._bg_cache is None or self._bg_key != key:
                pm = QPixmap(max(1, int(round(w * dpr))), max(1, int(round(h * dpr))))
                pm.setDevicePixelRatio(dpr)
                pm.fill(Qt.GlobalColor.transparent)
                cp = QPainter(pm)
                cp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
                self._paint_bg(cp, w, h, 0.0, win)
                cp.end()
                self._bg_cache = pm
                self._bg_key = key
            p = QPainter(self)
            p.drawPixmap(0, 0, self._bg_cache)
            p.end()
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self._paint_bg(p, w, h, hov, win)
        p.end()

    def _paint_bg(self, p, w, h, hov, win):
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        if hov > 0.01:
            p.setPen(QPen(qc(mixc(theme.accent, "#8be9ff", 0.45) if win else theme.accent, 0.11 * hov), 3.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r.adjusted(0.5, 0.5, -0.5, -0.5), 16, 16)
        g = QLinearGradient(0, 0, w * 0.35, h)
        if win:
            c_top = mixc("#0f2339", theme.accent, 0.05 + 0.025 * hov)
            c_mid = QColor("#0b1a2e")
            c_bot = QColor("#071222")
            g.setColorAt(0.0, c_top)
            g.setColorAt(0.45, c_mid)
            g.setColorAt(1.0, c_bot)
        else:
            g.setColorAt(0.0, mixc(theme.card, theme.accent, 0.035 + 0.02 * hov))
            g.setColorAt(1.0, QColor(theme.card2))
        path = rrect(r, 16)
        p.fillPath(path, QBrush(g))
        if win:
            # мягкое ледяное сияние в правом верхнем углу
            p.save()
            p.setClipPath(path)
            draw_blob(p, w - 30, 10, min(210.0, w * 0.55), "#7fd8ff", 0.065 + 0.03 * hov)
            draw_blob(p, 12, h - 6, min(150.0, w * 0.42), theme.accent, 0.04)
            p.restore()
            p.setPen(QPen(mixc(mixc(theme.border, "#6fb6e0", 0.42), "#bfeaff", 0.35 * hov), 1.0))
            p.drawPath(path)
            # снежная шапка на верхней кромке
            draw_snowcap(p, r, 16.0, 4.8, 0.82, seed=self._wseed)
        else:
            p.setPen(QPen(mixc(theme.border, theme.accent, 0.50 * hov), 1.0))
            p.drawPath(path)
        # верхний блик
        hl = QLinearGradient(r.left() + 18, 0, r.right() - 18, 0)
        hl.setColorAt(0.0, qc("#ffffff", 0.0))
        hl.setColorAt(0.5, qc("#cfefff" if win else "#ffffff", 0.16 + 0.08 * hov))
        hl.setColorAt(1.0, qc("#ffffff", 0.0))
        p.setPen(QPen(QBrush(hl), 1.0))
        p.drawLine(QPointF(r.left() + 18, 1.8), QPointF(r.right() - 18, 1.8))
        # маленькие снежинки в углах
        if win and w > 140 and h > 90:
            tt = time.perf_counter()
            draw_snowflake(p, w - 22, h - 18, 6.5, "#dff2ff", 0.17 + 0.08 * hov,
                           rot=tt * 0.16, width=1.0)
            draw_snowflake(p, w - 40, h - 26, 3.6, "#dff2ff", 0.14, rot=-tt * 0.2 + 0.4, width=0.9)
        if self._footer:
            if win:
                draw_snowflake(p, 23.5, h - 17.5, 4.6, theme.accent, 0.88, rot=0.26, width=1.0)
            else:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(theme.accent, 0.80))
                p.drawRoundedRect(QRectF(21, h - 20, 5, 5), 1.5, 1.5)
            p.setFont(f_mono(6.9, True, spacing=0.8))
            p.setPen(mixc(theme.muted, "#9cc7ea", 0.45) if win else QColor(theme.muted))
            fm = QFontMetricsF(p.font())
            ftxt = fm.elidedText(self._footer.upper(), Qt.TextElideMode.ElideRight, w - 62)
            p.drawText(QRectF(34, h - 27, w - 54, 18),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, ftxt)


STATE_COLORS = {
    "LINKED": ("#3ddc8a", "LINKED"),
    "SCANNING": ("#c8ff3d", "SCAN"),
    "NO TARGET": ("#ffb547", "NO TARGET"),
    "CLIENT MISSING": ("#ffb547", "NO CLIENT"),
    "OPEN FAILED": ("#ff4d6b", "DENIED"),
    "LOST": ("#ff4d6b", "LOST"),
    "ERR": ("#ff4d6b", "ERROR"),
    "OFFLINE": ("#77859b", "OFFLINE"),
}


def state_color(state):
    if state == "SCANNING":
        return theme.accent
    return STATE_COLORS.get(state, ("#77859b", state))[0]


def state_short(state):
    return STATE_COLORS.get(state, ("#77859b", state))[1]


class StatusPill(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._state = "OFFLINE"
        self._t0 = time.perf_counter()
        self.setFixedSize(156, 30)
        self._timer = QTimer(self)
        self._timer.setInterval(33)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)

    def showEvent(self, e):
        super().showEvent(e)
        self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def _tick(self):
        self.update()

    def set_state(self, state):
        if state != self._state:
            self._state = state
            self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        t = time.perf_counter() - self._t0
        col = QColor(state_color(self._state))
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        if theme.winter:
            bg = QLinearGradient(0, 0, w, 0)
            bg.setColorAt(0.0, QColor("#0d1f36"))
            bg.setColorAt(1.0, QColor("#091528"))
            fill_rrect(p, r, h / 2, QBrush(bg), qc(mixc(col, "#bfe8ff", 0.35), 0.46), 1.0)
        else:
            fill_rrect(p, r, h / 2, QColor("#0c141d"), qc(col, 0.32), 1.0)
        cx, cy = 17.0, h / 2
        if self._state in ("LINKED", "SCANNING"):
            ph = (t * (1.4 if self._state == "LINKED" else 2.4)) % 1.0
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(col, 0.30 * (1.0 - ph)))
            rad = 4 + ph * 8
            p.drawEllipse(QPointF(cx, cy), rad, rad)
        p.setBrush(col)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(cx, cy), 3.6, 3.6)
        p.setFont(f_mono(8.0, True, spacing=0.8))
        p.setPen(mixc(col, "#ffffff", 0.35))
        p.drawText(QRectF(30, 0, w - 48, h),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   state_short(self._state))
        if theme.winter:
            draw_snowflake(p, w - 17, h / 2, 5.0, mixc(col, "#eaf6ff", 0.45), 0.72,
                           rot=t * 0.3, width=1.0)


class UserChip(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._name = ""
        self.setFixedSize(166, 32)

    def set_user(self, name):
        self._name = name or ""
        self.setToolTip(f"Аккаунт · {self._name}" if self._name else "")
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        cy = h / 2
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        if theme.winter:
            bg = QLinearGradient(0, 0, w, 0)
            bg.setColorAt(0.0, QColor(12, 28, 49, 215))
            bg.setColorAt(1.0, QColor(9, 20, 36, 195))
            fill_rrect(p, r, 11, QBrush(bg), qc("#9fdcff", 0.24), 1.0)
        else:
            fill_rrect(p, r, 11, qc("#ffffff", 0.035), qc("#ffffff", 0.07), 1.0)
        g = QLinearGradient(4, 4, 28, 28)
        g.setColorAt(0.0, QColor(theme.accent))
        g.setColorAt(1.0, QColor(theme.accent2))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawEllipse(QPointF(18, cy), 11, 11)
        if theme.winter:
            draw_santa_hat(p, 19.0, cy - 7.6, 20.0, tilt=0.08)
        initials = "".join(ch for ch in self._name[:2]).upper() or "K1"
        p.setFont(f_ui(7.2, QFont.Weight.Bold))
        p.setPen(QColor("#06100a"))
        p.drawText(QRectF(7, 0, 22, h), Qt.AlignmentFlag.AlignCenter, initials)
        p.setFont(f_ui(8.8, QFont.Weight.DemiBold))
        p.setPen(QColor("#e6f2ff") if theme.winter else QColor(theme.text2))
        fm = QFontMetricsF(p.font())
        if theme.winter:
            draw_snowflake(p, w - 15, cy, 4.8, "#eaf6ff", 0.52,
                           rot=time.perf_counter() * 0.25, width=1.0)
            name = fm.elidedText(self._name, Qt.TextElideMode.ElideRight, w - 66)
            p.drawText(QRectF(36, 0, w - 58, h),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, name)
        else:
            name = fm.elidedText(self._name, Qt.TextElideMode.ElideRight, w - 50)
            p.drawText(QRectF(36, 0, w - 44, h),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, name)


class Toast(QWidget):
    def __init__(self, parent):
        super().__init__(parent)
        self._msg = ""
        self._kind = "info"
        self._t = 0.0
        self._w = 200
        self._h = 38
        self._tx = 0
        self._ty = 64
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.hide()
        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self._hide_now)

    def show_message(self, msg, kind="info"):
        self._msg = str(msg)
        self._kind = kind
        self._hide_timer.stop()
        fm = QFontMetricsF(f_ui(9.2, QFont.Weight.DemiBold))
        self._w = int(fm.horizontalAdvance(self._msg) + (84 if theme.winter else 66))
        self.resize(self._w, self._h)
        par = self.parentWidget()
        self._tx = max(8, (par.width() - self._w) // 2)
        self._ty = 66
        self.move(self._tx, self._ty - 24)
        self._t = 0.0
        self.show()
        self.raise_()
        start_anim(self, "_ta", 0.0, 1.0, self._set_t, 260)
        self._hide_timer.start(2300)

    def _hide_now(self):
        start_anim(self, "_ta", self._t, 0.0, self._set_t, 200, QEasingCurve.Type.InCubic,
                   done=self._after_hide)

    def _after_hide(self):
        if self._t <= 0.01:
            self.hide()

    def _set_t(self, v):
        self._t = v
        self.move(self._tx, int(self._ty - (1.0 - v) * 24))
        self.setWindowOpacity(1.0)
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        t = clamp(self._t)
        col = {"ok": theme.ok, "warn": theme.warn, "danger": theme.danger}.get(self._kind, theme.accent)
        p.setOpacity(t)
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        p.setPen(QPen(qc(col, 0.20 * t), 4.5))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(r.adjusted(-0.5, -0.5, 0.5, 0.5), h / 2, h / 2)
        if theme.winter:
            bg = QLinearGradient(0, 0, w, h)
            bg.setColorAt(0.0, QColor(13, 31, 54, 248))
            bg.setColorAt(1.0, QColor(8, 20, 38, 246))
            fill_rrect(p, r, h / 2, QBrush(bg), qc(mixc(col, "#bfe8ff", 0.35), 0.55), 1.0)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(col, 0.20))
            p.drawEllipse(QPointF(21, h / 2), 9.5, 9.5)
            draw_snowflake(p, 21, h / 2, 5.4, mixc(col, "#ffffff", 0.55), 0.95,
                           rot=time.perf_counter() * 0.4, width=1.1)
            # снежная пыль у правого края
            for k, (fx, fy, fr) in enumerate(((w - 16, h / 2 - 4, 1.3), (w - 23, h / 2 + 5, 1.0),
                                              (w - 30, h / 2 - 6, 0.8))):
                p.setBrush(qc("#eaf6ff", 0.35 - k * 0.07))
                p.drawEllipse(QPointF(fx, fy), fr, fr)
            p.setFont(f_ui(9.2, QFont.Weight.DemiBold))
            p.setPen(QColor("#f2f9ff"))
            p.drawText(QRectF(40, 0, w - 64, h),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._msg)
            return
        fill_rrect(p, r, h / 2, QColor(12, 20, 30, 245), qc(col, 0.45), 1.0)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc(col, 0.22))
        p.drawEllipse(QPointF(21, h / 2), 8, 8)
        p.setBrush(QColor(col))
        p.drawEllipse(QPointF(21, h / 2), 3.2, 3.2)
        p.setFont(f_ui(9.2, QFont.Weight.DemiBold))
        p.setPen(QColor(theme.text))
        p.drawText(QRectF(38, 0, w - 50, h),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self._msg)


# ===================== OVERLAY =====================
class Overlay(QWidget):
    def __init__(self, cfg):
        super().__init__(None)
        self.cfg = cfg
        self.snap = None
        self.status = {"state": "OFFLINE"}
        self.drawn = 0
        self.notice = ""
        self.notice_started = 0.0
        self._notice_until = 0.0
        self._snow = make_snow(64, 404, 6)
        self._snow_t0 = time.perf_counter()
        self._esp_states = {}
        self._last_paint = time.perf_counter()

        flags = (Qt.WindowType.FramelessWindowHint |
                 Qt.WindowType.WindowStaysOnTopHint |
                 Qt.WindowType.Tool |
                 Qt.WindowType.WindowTransparentForInput |
                 Qt.WindowType.WindowDoesNotAcceptFocus)
        self.setWindowFlags(flags)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            self.setGeometry(screen.virtualGeometry())

        # Периодически подтверждаем topmost: игра может перекрыть оверлей своим окном.
        self._top_timer = QTimer(self)
        self._top_timer.setInterval(1200)
        self._top_timer.timeout.connect(self._keep_on_top)
        # Снег, пульс статуса и затухание уведомлений должны быть плавными даже без игры.
        self._anim_timer = QTimer(self)
        self._anim_timer.setInterval(33)
        self._anim_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._anim_timer.timeout.connect(self._anim_step)
        # Отдельный 60 Гц таймер для плавной интерполяции ESP, пока игра связана.
        self._esp_timer = QTimer(self)
        self._esp_timer.setInterval(16)
        self._esp_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._esp_timer.timeout.connect(self._esp_step)

    def _anim_step(self):
        snap_ok = self.snap is not None and self.status.get("state") == "LINKED"
        if not snap_ok or (self.notice and time.time() < self._notice_until + 0.4):
            self.update()

    def _esp_step(self):
        # перерисовка нужна и при выключенном ESP: снег, водяной знак и статус тоже анимированы
        if self._esp_states or self.status.get("state") == "LINKED":
            self.update()

    def _sync_screen(self):
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return
        geo = screen.virtualGeometry()
        if self.geometry() != geo:
            self.setGeometry(geo)

    def _keep_on_top(self):
        self._sync_screen()
        try:
            hwnd = int(self.winId())
            user32.SetWindowPos(hwnd, wt.HWND(-1), 0, 0, 0, 0,
                                0x0001 | 0x0002 | 0x0010)
        except Exception:
            pass

    def showEvent(self, e):
        super().showEvent(e)
        try:
            self._sync_screen()
            hwnd = int(self.winId())
            ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            ex |= WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex)
            user32.SetWindowPos(hwnd, wt.HWND(-1), 0, 0, 0, 0,
                                0x0001 | 0x0002 | 0x0010)
        except Exception:
            traceback.print_exc()
        self._top_timer.start()
        self._anim_timer.start()
        self._esp_timer.start()

    def hideEvent(self, e):
        try:
            self._top_timer.stop()
            self._anim_timer.stop()
            self._esp_timer.stop()
        except Exception:
            pass
        super().hideEvent(e)

    def _viewport_rect(self):
        """Прямоугольник отрисовки ESP в локальных координатах оверлея: (x, y, w, h).

        Если игра найдена — это клиентская область окна cs2.exe (работает и в окне,
        и в оконном полноэкранном режиме с любым разрешением). Иначе — весь экран.
        """
        ox, oy = float(self.x()), float(self.y())
        rect = getattr(self.snap, "rect", None) if self.snap is not None else None
        if rect:
            rx, ry, rw, rh = rect
            if rw > 0 and rh > 0:
                return float(rx) - ox, float(ry) - oy, float(rw), float(rh)
        W, H = float(self.width()), float(self.height())
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            g = screen.geometry()
            x0 = max(0.0, float(g.x()) - ox)
            y0 = max(0.0, float(g.y()) - oy)
            x1 = min(W, float(g.x() + g.width()) - ox)
            y1 = min(H, float(g.y() + g.height()) - oy)
            if x1 > x0 and y1 > y0:
                return x0, y0, x1 - x0, y1 - y0
        return 0.0, 0.0, W, H

    def set_snapshot(self, snap):
        self.snap = snap
        self.update()

    def set_status(self, st):
        self.status = st
        if st.get("state") != "LINKED":
            self.snap = None
            self.drawn = 0
        self.update()

    def reset_state(self):
        self.snap = None
        self.drawn = 0
        self._esp_states = {}
        self.update()

    def notify(self, msg):
        self.notice = msg
        now = time.time()
        self.notice_started = now
        self._notice_until = now + 2.0
        self.update()
        QTimer.singleShot(2350, self.update)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        W = float(self.width())
        H = float(self.height())
        vx, vy, vw, vh = self._viewport_rect()
        cfg = self.cfg
        alpha = clamp(float(cfg.get("hud_alpha", 100)) / 100.0, 0.15, 1.0)
        p.setOpacity(alpha)
        accent = QColor(theme.accent)

        # ---- зимний снегопад поверх игры ----
        if cfg.get("winter", True) and theme.winter:
            tt = time.perf_counter() - self._snow_t0
            try:
                si = max(20, min(220, int(cfg.get("snow_intensity", 100))))
            except Exception:
                si = 100
            n = max(6, int(len(self._snow) * si / 220.0))
            paint_snow(p, self._snow[:n], vx, vy, vw, vh, tt, 0.7)
            draw_snowflake(p, vx + vw - 44, vy + 44, 14, "#eaf6ff", 0.10, rot=tt * 0.12, width=1.1)
            draw_snowflake(p, vx + vw - 86, vy + vh - 46, 20, "#eaf6ff", 0.085, rot=-tt * 0.10, width=1.2)
            draw_snowflake(p, vx + 40, vy + vh - 40, 12, "#eaf6ff", 0.075, rot=tt * 0.09, width=1.0)

        # ---- всплывающее уведомление ----
        if self.notice and time.time() < self._notice_until:
            now = time.time()
            na = clamp(min((now - self.notice_started) / 0.14,
                           (self._notice_until - now) / 0.35))
            if na > 0.01:
                p.save()
                p.setOpacity(p.opacity() * na)
                f = f_ui(9.6, QFont.Weight.DemiBold)
                fm = QFontMetricsF(f)
                tw = fm.horizontalAdvance(self.notice)
                pill = QRectF(vx + vw / 2 - tw / 2 - 30, vy + 18, tw + 52, 32)
                fill_rrect(p, pill, 16, QColor(8, 13, 19, 205), qc(accent, 0.45), 1.0)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(accent)
                p.drawEllipse(QPointF(pill.left() + 17, pill.center().y()), 3.0, 3.0)
                p.setFont(f)
                p.setPen(QColor("#ffffff"))
                p.drawText(QRectF(pill.left() + 28, pill.top(), tw + 18, pill.height()),
                           Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self.notice)
                p.restore()

        # ---- статус-строка ----
        if cfg.get("alerts", True):
            st = self.status.get("state", "OFFLINE")
            col = QColor(state_color(st))
            text = f"kin1  ·  {st.lower()}  ·  drawn {self.drawn}"
            f = f_mono(8.4, True, spacing=0.5)
            fm = QFontMetricsF(f)
            tw = fm.horizontalAdvance(text)
            pill = QRectF(vx + 16, vy + 16, tw + 46, 28)
            fill_rrect(p, pill, 14, QColor(6, 10, 15, 185), qc(col, 0.34), 1.0)
            cx, cy = pill.left() + 17, pill.center().y()
            if st == "LINKED":
                ph = (time.time() * 1.3) % 1.0
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(col, 0.35 * (1.0 - ph)))
                p.drawEllipse(QPointF(cx, cy), 3.5 + ph * 6.0, 3.5 + ph * 6.0)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawEllipse(QPointF(cx, cy), 3.3, 3.3)
            p.setFont(f)
            p.setPen(mixc(col, "#ffffff", 0.35))
            p.drawText(QRectF(pill.left() + 29, pill.top(), tw + 14, pill.height()),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)

        # ---- водяной знак ----
        if cfg.get("watermark", True):
            txt = cfg.get("watermark_text") or "kin1 // external"
            f = f_mono(10.0, True, spacing=1.2)
            fm = QFontMetricsF(f)
            tw = fm.horizontalAdvance(txt)
            tx = vx + vw - 22 - tw
            ty = vy + vh - 22
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(6, 10, 15, 110))
            p.drawRoundedRect(QRectF(tx - 28, ty - 17, tw + 42, 26), 8, 8)
            if cfg.get("winter", True) and theme.winter:
                draw_snowflake(p, tx - 15, ty - 4, 7.2, accent.name(), 0.92,
                               rot=(time.perf_counter() - self._snow_t0) * 0.35, width=1.5)
            else:
                p.save()
                p.translate(tx - 16, ty - 4)
                p.rotate(45)
                p.setBrush(accent)
                p.drawRoundedRect(QRectF(-5, -5, 10, 10), 2.5, 2.5)
                p.setBrush(QColor(6, 10, 15, 255))
                p.drawRoundedRect(QRectF(-2.2, -2.2, 4.4, 4.4), 1.0, 1.0)
                p.restore()
            p.setFont(f)
            p.setPen(qc(accent, 0.92))
            p.drawText(int(tx), int(ty), txt)

        snap = self.snap
        vm = getattr(snap, "vm", None) if snap is not None else None
        esp_on = bool(cfg.get("esp_enabled", True)) and snap is not None and bool(vm)
        now = time.perf_counter()
        dt = clamp(now - self._last_paint, 0.0, 0.08)
        self._last_paint = now
        cx, cy = vx + vw / 2.0, vy + vh
        p.save()
        p.setClipRect(QRectF(vx, vy, vw, vh))

        if cfg.get("fov_circle", False) and (esp_on or self._esp_states):
            r = float(cfg.get("fov_radius", 120))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(qc(accent, 0.12), 6.0))
            p.drawEllipse(QPointF(vx + vw / 2, vy + vh / 2), r, r)
            p.setPen(QPen(qc(accent, 0.60), 1.2))
            p.drawEllipse(QPointF(vx + vw / 2, vy + vh / 2), r, r)

        active = set()
        if esp_on:
            tf = int(cfg.get("team_filter", 0) or 0)
            for idx, pl in enumerate(snap.players):
                if not cfg.get("show_teammates", False) and pl.team == snap.local_team:
                    continue
                if tf and pl.team != tf:
                    continue
                foot = w2s(vm, pl.x, pl.y, pl.z, vw, vh)
                head = w2s(vm, pl.x, pl.y, pl.z + ENTITY_HEAD_OFFSET, vw, vh)
                if not foot or not head:
                    continue
                foot = (foot[0] + vx, foot[1] + vy)
                head = (head[0] + vx, head[1] + vy)
                bh = abs(foot[1] - head[1])
                if bh < 6.0 or bh > 1600.0:
                    continue
                bw = bh * 0.46
                x = foot[0] - bw / 2.0
                y = head[1]
                if x + bw < vx or x > vx + vw or y + bh < vy or y > vy + vh:
                    continue
                key = pl.uid or (pl.team, pl.name or f"anon{idx}")
                active.add(key)
                st = self._esp_states.get(key)
                if st is None:
                    st = {"foot": [float(foot[0]), float(foot[1])],
                          "head": [float(head[0]), float(head[1])],
                          "alpha": 0.0, "health": float(pl.health), "dist": float(pl.dist),
                          "name": pl.name, "team": pl.team, "ping": pl.ping,
                          "helmet": bool(pl.helmet), "defuser": bool(pl.defuser)}
                    self._esp_states[key] = st
                else:
                    # 0 — мгновенно, 100 — очень плавно; экспоненциальное сглаживание
                    try:
                        smooth = clamp(float(cfg.get("esp_smooth", 55)) / 100.0)
                    except Exception:
                        smooth = 0.55
                    rate = 34.0 - 28.0 * smooth
                    k = 1.0 - math.exp(-dt * rate)
                    jump = math.hypot(foot[0] - st["foot"][0], foot[1] - st["foot"][1])
                    if jump > max(260.0, vw * 0.28):
                        # телепорт/респаун: не тащим рамку через весь экран
                        st["foot"][0], st["foot"][1] = float(foot[0]), float(foot[1])
                        st["head"][0], st["head"][1] = float(head[0]), float(head[1])
                        st["health"] = float(pl.health)
                        st["dist"] = float(pl.dist)
                    else:
                        st["foot"][0] += (foot[0] - st["foot"][0]) * k
                        st["foot"][1] += (foot[1] - st["foot"][1]) * k
                        st["head"][0] += (head[0] - st["head"][0]) * k
                        st["head"][1] += (head[1] - st["head"][1]) * k
                    dk = 1.0 - math.exp(-dt * 12.0)
                    st["health"] += (float(pl.health) - st["health"]) * dk
                    st["dist"] += (float(pl.dist) - st["dist"]) * dk
                    st["name"] = pl.name
                    st["ping"] = pl.ping
                    st["helmet"] = bool(pl.helmet)
                    st["defuser"] = bool(pl.defuser)
                    st["team"] = pl.team
                st["alpha"] = min(1.0, st["alpha"] + dt / 0.16)

        # игроки, которых больше нет в кадре (или ESP выключен), плавно растворяются
        for key in list(self._esp_states.keys()):
            if key not in active:
                st = self._esp_states[key]
                st["alpha"] -= dt / 0.24
                if st["alpha"] <= 0.0:
                    del self._esp_states[key]

        drawn = 0
        for st in list(self._esp_states.values()):
            a_state = clamp(st["alpha"])
            if a_state <= 0.015:
                continue
            foot = st["foot"]
            head = st["head"]
            bh = abs(foot[1] - head[1])
            if bh < 6.0 or bh > 1600.0:
                continue
            bw = bh * 0.46
            x = foot[0] - bw / 2.0
            y = head[1]
            if x + bw < vx or x > vx + vw or y + bh < vy or y > vy + vh:
                continue
            color = QColor(C_TEAM_T if st["team"] == 2 else C_TEAM_CT)
            p.save()
            p.setOpacity(p.opacity() * a_state)

            if cfg.get("esp_snaplines", True):
                g = QLinearGradient(cx, cy, foot[0], foot[1] + bh)
                g.setColorAt(0.0, qc(accent, 0.55))
                g.setColorAt(1.0, qc(color, 0.85))
                p.setPen(QPen(QBrush(g), 1.2))
                p.drawLine(QPointF(cx, cy), QPointF(foot[0], foot[1] + bh))

            if cfg.get("esp_box", True):
                p.setBrush(QColor(5, 9, 13, 28))
                p.setPen(QPen(qc(color, 0.55), 1.0))
                p.drawRect(QRectF(x, y, bw, bh))

            if cfg.get("esp_corners", True):
                t = max(5.0, min(22.0, bh * 0.10))
                x2, y2 = x + bw, y + bh
                segs = [
                    ((x, y), (x + t, y)), ((x, y), (x, y + t)),
                    ((x2 - t, y), (x2, y)), ((x2, y), (x2, y + t)),
                    ((x, y2 - t), (x, y2)), ((x, y2), (x + t, y2)),
                    ((x2 - t, y2), (x2, y2)), ((x2, y2 - t), (x2, y2)),
                ]
                for a, b in segs:
                    p.setPen(pen_c(qc(color, 0.22), 4.6))
                    p.drawLine(QPointF(*a), QPointF(*b))
                for a, b in segs:
                    p.setPen(pen_c(color, 2.0))
                    p.drawLine(QPointF(*a), QPointF(*b))

            if cfg.get("esp_head", True):
                r = max(3.0, bh * 0.055)
                p.setPen(QPen(qc(color, 0.22), 4.0))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(foot[0], head[1]), r, r)
                p.setPen(QPen(color, 1.2))
                p.drawEllipse(QPointF(foot[0], head[1]), r, r)

            health = st["health"]
            if cfg.get("esp_hp_bar", True):
                frac = max(0.0, min(1.0, health / 100.0))
                if health > 50:
                    hc = QColor("#3ddc8a")
                elif health > 25:
                    hc = QColor("#ffb547")
                else:
                    hc = QColor("#ff4d6b")
                bar_w = max(3.6, bw * 0.075)
                bx = x - bar_w - 5
                p.setPen(QPen(QColor(255, 255, 255, 28), 1.0))
                p.setBrush(QColor(6, 10, 15, 160))
                p.drawRoundedRect(QRectF(bx, y, bar_w, bh), 2.0, 2.0)
                if frac > 0:
                    fh = max(2.0, bh * frac)
                    p.setPen(Qt.PenStyle.NoPen)
                    p.setBrush(hc)
                    p.drawRoundedRect(QRectF(bx + 1, y + bh - fh, bar_w - 2, fh), 1.2, 1.2)
                    p.setBrush(QColor(255, 255, 255, 80))
                    p.drawRoundedRect(QRectF(bx + 1.6, y + bh - fh + 1.2, 1.2, max(0.0, fh - 2.4)), 0.6, 0.6)
                if cfg.get("esp_hp_text", True):
                    hp_txt = str(int(round(health)))
                    p.setFont(f_mono(8.2, True))
                    p.setPen(QColor(0, 0, 0, 170))
                    p.drawText(QRectF(bx - 36, y - 15, 32, 14),
                               Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, hp_txt)
                    p.setPen(QColor("#ffffff"))
                    p.drawText(QRectF(bx - 36, y - 16, 32, 14),
                               Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, hp_txt)

            name = st["name"]
            if cfg.get("esp_name", True) and name:
                f = f_ui(9.0, QFont.Weight.DemiBold)
                fm = QFontMetricsF(f)
                tw = fm.horizontalAdvance(name)
                nr = QRectF(foot[0] - tw / 2 - 7, y - 28, tw + 14, 19)
                fill_rrect(p, nr, 6, QColor(6, 10, 15, 175), qc(color, 0.38), 1.0)
                p.setFont(f)
                p.setPen(mixc(color, "#ffffff", 0.55))
                p.drawText(nr, Qt.AlignmentFlag.AlignCenter, name)

            if cfg.get("esp_dist", True):
                txt = f"{st['dist']:.0f} m"
                f = f_mono(8.2, True)
                fm = QFontMetricsF(f)
                tw = fm.horizontalAdvance(txt)
                dr = QRectF(foot[0] - tw / 2 - 6, y + bh + 5, tw + 12, 17)
                fill_rrect(p, dr, 6, QColor(6, 10, 15, 150))
                p.setFont(f)
                p.setPen(QColor("#dbe4ef"))
                p.drawText(dr, Qt.AlignmentFlag.AlignCenter, txt)

            if cfg.get("esp_flags", True):
                flags = []
                if st["helmet"]:
                    flags.append("H")
                if st["defuser"]:
                    flags.append("D")
                if st["ping"] > 0:
                    flags.append(f"{st['ping']}ms")
                fy = y
                for fl in flags:
                    f = f_mono(7.8, True)
                    fm = QFontMetricsF(f)
                    fw = fm.horizontalAdvance(fl)
                    fr = QRectF(x + bw + 6, fy, fw + 12, 16)
                    fill_rrect(p, fr, 5, QColor(6, 10, 15, 165), qc(color, 0.30), 1.0)
                    p.setFont(f)
                    p.setPen(mixc(color, "#ffffff", 0.30))
                    p.drawText(fr, Qt.AlignmentFlag.AlignCenter, fl)
                    fy += 19

            p.restore()
            drawn += 1

        p.restore()
        self.drawn = drawn


# ===================== CONFIG =====================
DEFAULTS = {
    "esp_enabled": True,
    "esp_box": True,
    "esp_corners": True,
    "esp_head": True,
    "esp_hp_bar": True,
    "esp_hp_text": True,
    "esp_name": True,
    "esp_dist": True,
    "esp_snaplines": True,
    "esp_flags": True,
    "esp_smooth": 55,
    "team_filter": 0,
    "show_teammates": False,
    "watermark": True,
    "watermark_text": "kin1 // external",
    "alerts": True,
    "fov_circle": False,
    "fov_radius": 120,
    "hud_alpha": 100,
    "accent": DEFAULT_ACCENT,
    "winter": True,
    "music": False,
    "volume": 50,
    "snow_intensity": 100,
    "snow_settle": 100,
    "net_relay_url": "http://127.0.0.1:8765",
}


def default_cfg():
    return dict(DEFAULTS)


def app_base_dir():
    """Writable per-user data dir for frozen builds; source dir during development."""
    if not getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(__file__))
    root = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    target = os.path.join(root, "KIN1 Visuals")
    os.makedirs(target, exist_ok=True)
    legacy = os.path.dirname(os.path.abspath(sys.executable))
    for name in ("kin1_config.json", "kin1_accounts.json", "kin1_session.json", "kin1_chat_history.json"):
        src = os.path.join(legacy, name)
        dst = os.path.join(target, name)
        if os.path.isfile(src) and not os.path.exists(dst):
            try:
                shutil.copy2(src, dst)
            except OSError:
                pass
    return target


def resource_base_dir():
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _same_file_content(src, dst):
    try:
        if os.path.getsize(src) != os.path.getsize(dst):
            return False
        with open(src, "rb") as a, open(dst, "rb") as b:
            while True:
                ca, cb = a.read(1024 * 1024), b.read(1024 * 1024)
                if ca != cb:
                    return False
                if not ca:
                    return True
    except OSError:
        return False


def prepare_embedded_relay():
    """Extract bundled relay files once and return exe path plus optional config override."""
    src_dir = resource_base_dir()
    relay_dir = os.path.join(app_base_dir(), "relay")
    os.makedirs(relay_dir, exist_ok=True)
    exe_src = os.path.join(src_dir, "kin1_relay.exe")
    exe_dst = os.path.join(relay_dir, "kin1_relay.exe")
    if not os.path.isfile(exe_src):
        raise FileNotFoundError("kin1_relay.exe is not bundled")
    if os.path.abspath(exe_src) != os.path.abspath(exe_dst) and not _same_file_content(exe_src, exe_dst):
        tmp = exe_dst + ".tmp"
        shutil.copy2(exe_src, tmp)
        try:
            os.replace(tmp, exe_dst)
        except OSError:
            if not os.path.isfile(exe_dst):
                raise
            try:
                os.remove(tmp)
            except OSError:
                pass

    cfg_src = os.path.join(src_dir, "kin1_relay.json")
    cfg_dst = os.path.join(relay_dir, "kin1_relay.json")
    if not os.path.exists(cfg_dst) and os.path.isfile(cfg_src):
        shutil.copy2(cfg_src, cfg_dst)

    # An explicit config next to the application overrides the bundled template.
    exe_dir = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else src_dir
    external_cfg = os.path.join(exe_dir, "kin1_relay.json")
    config_arg = external_cfg if os.path.isfile(external_cfg) else None
    return exe_dst, config_arg


def _relay_healthy(url):
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/api/health", timeout=0.8) as r:
            data = json.loads(r.read().decode("utf-8", "replace") or "{}")
            return bool(data.get("ok"))
    except Exception:
        return False


def start_embedded_relay(url):
    """Start local relay if needed; never spawn a second copy on an occupied healthy port."""
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1") or _relay_healthy(url):
        return None
    exe_path, config_arg = prepare_embedded_relay()
    cmd = [exe_path, "--host", "127.0.0.1", "--port", str(parsed.port or 8765)]
    if config_arg:
        cmd.extend(["--config", config_arg])
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(cmd, cwd=os.path.dirname(exe_path),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=flags)


def stop_embedded_relay(proc):
    """Stop the whole onefile process tree so its child cannot keep port 8765."""
    if proc is None or proc.poll() is not None:
        return
    try:
        if sys.platform.startswith("win"):
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5, creationflags=flags, check=False)
        else:
            proc.terminate()
            proc.wait(3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def cfg_path():
    return os.path.join(app_base_dir(), "kin1_config.json")


def load_saved_cfg(cfg):
    path = cfg_path()
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k in DEFAULTS:
                if k in data:
                    cfg[k] = data[k]
    except Exception:
        pass


# ===================== ACCOUNTS =====================
USERNAME_RE = re.compile(r"^[A-Za-z0-9_\u0400-\u04FF]{3,16}$")


class AccountStore:
    """Локальное хранилище аккаунтов: PBKDF2-HMAC-SHA256 + случайная соль."""

    ITERATIONS = 150_000

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.accounts_path = os.path.join(base_dir, "kin1_accounts.json")
        self.session_path = os.path.join(base_dir, "kin1_session.json")
        self._users = {}
        self._load()
        self._seed_defaults()

      # ---- persistence ----
    def _load(self):
        try:
            with open(self.accounts_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            users = data.get("users", {}) if isinstance(data, dict) else {}
            self._users = {str(k).lower(): v for k, v in users.items()
                           if isinstance(v, dict) and "hash" in v and "salt" in v}
        except Exception:
            self._users = {}

    # ---- seeding: kin1=owner, FUOFT=admin ----
    _SEED = (
        ("kin1",  "Dody1234",  "owner"),
        ("FUOFT", "11hel8510", "admin"),
    )

    def _seed_defaults(self):
        """Один раз создаёт дефолтные аккаунты. Существующие не перезаписываются."""
        changed = False
        for name, pw, role in self._SEED:
            key = name.lower()
            if key in self._users:
                if "role" not in self._users[key]:
                    self._users[key]["role"] = role
                    changed = True
                continue
            salt = secrets.token_hex(16)
            self._users[key] = {
                "name": name,
                "salt": salt,
                "hash": self._hash(pw, salt),
                "created": datetime.now().strftime("%d.%m.%Y %H:%M"),
                "role": role,
            }
            changed = True
        if changed:
            try:
                self._save()
            except Exception:
                pass

    def get_role(self, name):
        rec = self.get(name)
        return (rec or {}).get("role", "user")

    def _load_raw(self):
        try:
            with open(self.accounts_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self):
        """Атомарно сохраняет базу аккаунтов в kin1_accounts.json (только хэши и соли)."""
        tmp = self.accounts_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"users": self._users}, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.accounts_path)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except Exception:
                    pass

    # ---- hashing ----
    @classmethod
    def _hash(cls, password, salt_hex):
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   bytes.fromhex(salt_hex), cls.ITERATIONS).hex()

    # ---- validation ----
    @staticmethod
    def validate_username(name):
        name = (name or "").strip()
        if not name:
            return "Введите логин"
        if not USERNAME_RE.match(name):
            return "Логин: 3–16 символов — буквы, цифры или _"
        return None

    @staticmethod
    def validate_password(password):
        if not password:
            return "Введите пароль"
        if len(password) < 6:
            return "Пароль: минимум 6 символов"
        if len(password) > 64:
            return "Пароль: максимум 64 символа"
        return None

    @staticmethod
    def password_score(password):
        """0..4 — грубая оценка надёжности для индикатора."""
        if not password:
            return 0
        score = 0
        if len(password) >= 6:
            score += 1
        if len(password) >= 10:
            score += 1
        kinds = sum(bool(re.search(p, password)) for p in
                    (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
        if kinds >= 2:
            score += 1
        if kinds >= 3 and len(password) >= 8:
            score += 1
        return min(4, score)

    # ---- api ----
    def exists(self, name):
        return (name or "").strip().lower() in self._users

    def register(self, name, password, confirm=None):
        name = (name or "").strip()
        err = self.validate_username(name)
        if err:
            return False, err
        err = self.validate_password(password)
        if err:
            return False, err
        if confirm is not None and password != confirm:
            return False, "Пароли не совпадают"
        key = name.lower()
        if key in self._users:
            return False, "Этот логин уже занят"
        salt = secrets.token_hex(16)
        rec = {
            "name": name,
            "salt": salt,
            "hash": self._hash(password, salt),
            "created": datetime.now().strftime("%d.%m.%Y %H:%M"),
            "role": "user",
        }
        self._users[key] = rec
        try:
            self._save()
        except Exception:
            self._users.pop(key, None)
            return False, "Не удалось сохранить аккаунт"
        return True, ""

    def verify(self, name, password):
        name = (name or "").strip()
        if not name:
            return False, "Введите логин", None
        if not password:
            return False, "Введите пароль", None
        rec = self._users.get(name.lower())
        if rec is None:
            return False, "Аккаунт не найден — зарегистрируйтесь", None
        calc = self._hash(password, rec["salt"])
        if not hmac.compare_digest(calc, rec["hash"]):
            return False, "Неверный пароль", None
        return True, "", rec

    def get(self, name):
        return self._users.get((name or "").strip().lower())

    def count(self):
        """Количество пользовательских аккаунтов (встроенные kin1/FUOFT не считаются)."""
        seeds = {n.lower() for n, _pw, _role in self._SEED}
        return len([k for k in self._users if k not in seeds])

    def total_count(self):
        return len(self._users)

    # ---- session ----
    def _token(self, rec):
        raw = f"{rec['name']}|{rec['salt']}|{rec['hash']}|kin1-session"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def save_session(self, name):
        rec = self.get(name)
        if rec is None:
            return
        try:
            with open(self.session_path, "w", encoding="utf-8") as f:
                json.dump({"user": rec["name"].lower(), "token": self._token(rec),
                           "last": rec["name"]}, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def clear_session(self, keep_last=True):
        last = self.last_user() if keep_last else ""
        try:
            if last:
                with open(self.session_path, "w", encoding="utf-8") as f:
                    json.dump({"last": last}, f, ensure_ascii=False)
            elif os.path.exists(self.session_path):
                os.remove(self.session_path)
        except Exception:
            pass

    def mark_last(self, name):
        rec = self.get(name)
        if rec is None:
            return
        try:
            with open(self.session_path, "w", encoding="utf-8") as f:
                json.dump({"last": rec["name"]}, f, ensure_ascii=False)
        except Exception:
            pass

    def _read_session(self):
        try:
            with open(self.session_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def last_user(self):
        data = self._read_session()
        name = data.get("last") or ""
        rec = self.get(name)
        return rec["name"] if rec else ""

    def load_session(self):
        data = self._read_session()
        user = str(data.get("user") or "")
        token = str(data.get("token") or "")
        if not user or not token:
            return None
        rec = self._users.get(user.lower())
        if rec is None:
            return None
        if hmac.compare_digest(token, self._token(rec)):
            return rec["name"]
        return None


# ===================== RELAY / MESSENGER CORE (0.8.4) =====================
DEFAULT_RELAY_URL = "http://127.0.0.1:8765"
SUPPORT_TZ_HOURS = 10

BUILTIN_STICKERS = [
    {"glyph": "⛄", "label": "Снеговик", "bg": "#2c5d8f", "fg": "#ffffff", "kind": "builtin"},
    {"glyph": "🎄", "label": "Ёлка", "bg": "#1f513d", "fg": "#fff3c4", "kind": "builtin"},
    {"glyph": "🎁", "label": "Подарок", "bg": "#8f2f3f", "fg": "#ffe6b0", "kind": "builtin"},
    {"glyph": "❄", "label": "Снежинка", "bg": "#34557a", "fg": "#eaf6ff", "kind": "builtin"},
    {"glyph": "🎅", "label": "Дед Мороз", "bg": "#7a2333", "fg": "#fff1e0", "kind": "builtin"},
    {"glyph": "⭐", "label": "Звезда", "bg": "#7a5a1e", "fg": "#ffe9a6", "kind": "builtin"},
    {"glyph": "🔔", "label": "Колокольчик", "bg": "#8a6a23", "fg": "#fff6d8", "kind": "builtin"},
    {"glyph": "🕯", "label": "Свеча", "bg": "#5b3b2a", "fg": "#ffe2b8", "kind": "builtin"},
]
STICKER_COLORS = ["#2c5d8f", "#1f513d", "#8f2f3f", "#7a5a1e", "#34557a", "#5a3a7a", "#255c5c", "#6d3b5c"]


def now_ts():
    return time.time()


def support_schedule_text(start=11, end=24):
    return f"{int(start):02d}:00–{int(end) % 24:02d}:00"


def make_msg(role, text="", **kw):
    m = {"role": role, "text": text, "ts": kw.pop("ts", now_ts()), "status": kw.pop("status", "")}
    m.update(kw)
    return m


class ChatStore:
    """Локальная история чатов, стикеры и курсор событий релея (отдельно для каждого аккаунта)."""

    @staticmethod
    def _blank():
        return {"support": [], "dms": {}, "unread": {}, "stickers": [], "seq": {}}

    @staticmethod
    def _merge_blank(v):
        base = ChatStore._blank()
        if isinstance(v, dict):
            for k in base:
                if k in v and isinstance(v[k], type(base[k])):
                    base[k] = v[k]
        return base

    def __init__(self, base_dir):
        self.path = os.path.join(base_dir, "kin1_chat_history.json")
        self._accounts = {}
        self._scope = "default"
        self.data = self._blank()
        self.load()

    def scope(self, user):
        key = str(user or "").strip().lower() or "default"
        if key != self._scope:
            self.save()
            self._scope = key
            self.data = self._accounts.setdefault(self._scope, self._blank())
        return self

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if not isinstance(d, dict):
                return
            if isinstance(d.get("accounts"), dict):
                for k, v in d["accounts"].items():
                    self._accounts[str(k)] = self._merge_blank(v)
            else:
                # старый плоский формат (0.8.0-) → общий профиль
                self._accounts["default"] = self._merge_blank(d)
            self.data = self._accounts.setdefault(self._scope, self._blank())
        except Exception:
            pass

    def save(self):
        self._accounts[self._scope] = self.data
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"version": 2, "accounts": self._accounts}, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)
        except Exception:
            pass

    def support(self):
        return self.data["support"]

    def add_support(self, msg):
        self.data["support"].append(msg)
        self.data["support"] = self.data["support"][-250:]
        self.save()

    def dm(self, nick):
        return self.data["dms"].setdefault(nick, [])

    def add_dm(self, nick, msg):
        lst = self.dm(nick)
        lst.append(msg)
        self.data["dms"][nick] = lst[-250:]
        self.save()

    def dialogs(self):
        out = []
        for nick, msgs in self.data["dms"].items():
            last = msgs[-1] if msgs else {}
            out.append((nick, float(last.get("ts", 0) or 0)))
        out.sort(key=lambda x: -x[1])
        return [n for n, _ in out]

    def unread(self, nick):
        return int(self.data["unread"].get(nick, 0) or 0)

    def set_unread(self, nick, n):
        if n <= 0:
            self.data["unread"].pop(nick, None)
        else:
            self.data["unread"][nick] = int(n)
        self.save()

    def clear_dm(self, nick):
        self.data["dms"].pop(nick, None)
        self.data["unread"].pop(nick, None)
        self.save()

    def stickers(self):
        return list(BUILTIN_STICKERS) + [s for s in self.data.get("stickers", []) if isinstance(s, dict)]

    def add_sticker(self, st):
        st = dict(st)
        st["kind"] = "custom"
        self.data.setdefault("stickers", []).append(st)
        self.save()
        return st

    def seq(self, user):
        return int(self.data.get("seq", {}).get(user, 0) or 0)

    def set_seq(self, user, seq):
        if int(self.data.setdefault("seq", {}).get(user, 0) or 0) != int(seq):
            self.data["seq"][user] = int(seq)
            self.save()


class RelayClient(QThread):
    """Фоновый клиент релея: long-poll событий, отправка сообщений и звонков."""

    stateChanged = pyqtSignal(str, str)      # state, detail
    presenceChanged = pyqtSignal(list)
    supportInfo = pyqtSignal(dict)
    dmReceived = pyqtSignal(dict)
    callEvent = pyqtSignal(dict)
    supportReceived = pyqtSignal(dict)
    supportAck = pyqtSignal(dict)
    sendResult = pyqtSignal(str, str, bool, str)   # kind, id, ok, error

    def __init__(self, store=None, parent=None):
        super().__init__(parent)
        self.store = store
        self._out = queue.Queue()
        self._lock = threading.Lock()
        self._stop = False
        self._url = ""
        self._user = ""
        self._state = "off"
        # One persistent sender: starting/stopping the poll thread must never duplicate POSTs.
        self._sender_thread = threading.Thread(target=self._sender_loop, daemon=True,
                                               name="kin1-sender")
        self._sender_thread.start()

    # ---------- управление из UI-потока ----------
    def configure(self, url, user=None):
        with self._lock:
            self._url = (url or "").strip().rstrip("/")
            if user is not None:
                self._user = str(user or "").strip()
        self._out.put({"type": "wake"})

    def send_dm(self, to, text, sticker=None, mid=None):
        mid = mid or f"m{int(time.time() * 1000)}_{secrets.token_hex(3)}"
        self._out.put({"type": "send", "kind": "dm", "id": mid, "endpoint": "/api/dm",
                       "payload": {"from": self._user, "to": to, "text": text, "sticker": sticker,
                                   "id": mid, "ts": now_ts()}})
        return mid

    def send_support(self, text, mid=None):
        mid = mid or f"s{int(time.time() * 1000)}_{secrets.token_hex(3)}"
        self._out.put({"type": "send", "kind": "support", "id": mid, "endpoint": "/api/support",
                       "payload": {"from": self._user, "text": text, "id": mid, "ts": now_ts()}})
        return mid

    def send_call(self, to, call_id, action, extra=None):
        payload = {"from": self._user, "to": to, "call_id": call_id, "action": action, "ts": now_ts()}
        if extra:
            payload.update(extra)
        self._out.put({"type": "send", "kind": "call", "id": call_id, "endpoint": "/api/call",
                       "payload": payload, "silent": True})
        return call_id

    def stop(self):
        self._stop = True
        self._out.put({"type": "wake"})

    def start(self, *args):
        self._stop = False
        super().start(*args)

    # ---------- сеть ----------
    def _set_state(self, state, detail=""):
        if state != self._state or detail:
            self._state = state
            self.stateChanged.emit(state, detail)

    def _request(self, method, path, payload=None, params=None, timeout=6.0):
        with self._lock:
            base = self._url
        if not base:
            raise RuntimeError("relay url not set")
        url = base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": f"kin1-visuals/{APP_VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read().decode("utf-8", "replace")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                pass
            raise RuntimeError(f"HTTP {e.code}: {body[:160]}")
        except Exception as e:
            raise RuntimeError(str(e) or e.__class__.__name__)

    def _drain_outbox(self):
        while True:
            try:
                item = self._out.get_nowait()
            except queue.Empty:
                break
            if item.get("type") == "wake":
                continue
            try:
                self._request("POST", item["endpoint"], item["payload"], timeout=6.0)
                if not item.get("silent"):
                    self.sendResult.emit(item["kind"], item["id"], True, "")
            except Exception as e:
                if not item.get("silent"):
                    self.sendResult.emit(item["kind"], item["id"], False, str(e))

    def _sender_loop(self):
        while not self._stop:
            try:
                item = self._out.get(timeout=0.2)
            except queue.Empty:
                continue
            if not isinstance(item, dict) or item.get("type") != "send":
                continue
            try:
                self._request("POST", item["endpoint"], item["payload"], timeout=6.0)
                if not item.get("silent"):
                    self.sendResult.emit(item["kind"], item["id"], True, "")
            except Exception as e:
                if not item.get("silent"):
                    self.sendResult.emit(item["kind"], item["id"], False, str(e))

    def _publish_meta(self, d):
        if any(k in d for k in ("support_online", "support_hours", "discord", "online")):
            self.supportInfo.emit({k: d.get(k) for k in
                                   ("support_online", "support_hours", "support_start", "support_end",
                                    "discord", "discord_error", "vlat_time") if k in d})
        if "online" in d and isinstance(d["online"], list):
            self.presenceChanged.emit(list(d["online"]))

    def run(self):
        backoff = 1.0
        while not self._stop:
            with self._lock:
                url, user = self._url, self._user
            if not url or not user:
                time.sleep(0.08)
                continue
            try:
                self._set_state("connecting", "Подключение к серверу…")
                hello = self._request("POST", "/api/hello", {"user": user}, timeout=5.0)
                if not hello.get("ok"):
                    raise RuntimeError(hello.get("error", "hello failed"))
                seq = self.store.seq(user) if self.store is not None else 0
                srv_seq = int(hello.get("seq", 0) or 0)
                if seq <= 0 or seq > srv_seq:
                    seq = srv_seq
                    if self.store is not None:
                        self.store.set_seq(user, seq)
                self._set_state("online", "")
                self._publish_meta(hello)
                backoff = 1.0
            except Exception as e:
                self._set_state("error", str(e)[:120])
                self._sleep(backoff)
                backoff = min(4.0, backoff * 1.5)
                continue

            while not self._stop:
                with self._lock:
                    if (self._url, self._user) != (url, user):
                        break
                try:
                    d = self._request("GET", "/api/events",
                                      params={"user": user, "after": seq, "wait": 2.0}, timeout=8.0)
                    if not d.get("ok"):
                        raise RuntimeError(d.get("error", "poll failed"))
                    for ev in d.get("events", []):
                        try:
                            seq = max(seq, int(ev.get("seq", 0) or 0))
                            if self.store is not None:
                                self.store.set_seq(user, seq)
                            t = ev.get("type")
                            if t == "dm":
                                self.dmReceived.emit(ev)
                            elif t == "call":
                                self.callEvent.emit(ev)
                            elif t == "support":
                                self.supportReceived.emit(ev)
                            elif t == "support_ack":
                                self.supportAck.emit(ev)
                        except Exception:
                            pass
                    self._publish_meta(d)
                    if self._state != "online":
                        self._set_state("online", "")
                except Exception as e:
                    self._set_state("error", str(e)[:120])
                    self._sleep(2.0)
                    break

    def _sleep(self, sec):
        end = time.time() + sec
        while not self._stop and time.time() < end:
            time.sleep(min(0.1, max(0.0, end - time.time())))


# ===================== AUTH / REGISTRATION =====================
class AuthTabs(QWidget):
    changed = pyqtSignal(int)

    def __init__(self, labels, parent=None):
        super().__init__(parent)
        self._labels = list(labels)
        self._idx = 0
        self._pos = 0.0
        self._hover = -1
        self._enabled = True
        self.setFixedHeight(42)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMouseTracking(True)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def set_enabled(self, on):
        self._enabled = bool(on)
        self.setCursor(Qt.CursorShape.PointingHandCursor if on else Qt.CursorShape.ArrowCursor)

    def set_index(self, idx, animate=True):
        idx = max(0, min(len(self._labels) - 1, int(idx)))
        if idx == self._idx:
            return
        old = self._pos
        self._idx = idx
        if animate:
            start_anim(self, "_pa", old, float(idx), self._set_pos, 260)
        else:
            self._pos = float(idx)
            self.update()

    def _set_pos(self, v):
        self._pos = v
        self.update()

    def _ow(self):
        return (self.width() - 8.0) / max(1, len(self._labels))

    def _index_at(self, x):
        i = int((x - 4.0) // self._ow())
        return max(0, min(len(self._labels) - 1, i))

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self._enabled:
            i = self._index_at(e.position().x())
            if i != self._idx:
                self.set_index(i, True)
                self.changed.emit(i)

    def mouseMoveEvent(self, e):
        i = self._index_at(e.position().x())
        if i != self._hover:
            self._hover = i
            self.update()

    def leaveEvent(self, e):
        self._hover = -1
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        fill_rrect(p, r, h / 2, theme.track, theme.border, 1.0)
        ow = self._ow()
        px = 4.0 + self._pos * ow
        pill = QRectF(px + 1.0, 4.0, ow - 2.0, h - 8.0)
        g = QLinearGradient(pill.topLeft(), pill.topRight())
        g.setColorAt(0.0, QColor(theme.accent))
        g.setColorAt(1.0, mixc(theme.accent, theme.accent2, 0.40))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(g))
        p.drawRoundedRect(pill, pill.height() / 2, pill.height() / 2)
        p.setFont(f_ui(8.4, QFont.Weight.Bold, spacing=1.3))
        for i, label in enumerate(self._labels):
            rr = QRectF(4.0 + i * ow, 0, ow, h)
            if i == self._idx:
                p.setPen(QColor("#06100a"))
            elif i == self._hover and self._enabled:
                p.setPen(QColor(theme.text2))
            else:
                p.setPen(QColor(theme.dim))
            p.drawText(rr, Qt.AlignmentFlag.AlignCenter, label)


class StrengthMeter(QWidget):
    LABELS = ["", "СЛАБЫЙ", "СРЕДНИЙ", "ХОРОШИЙ", "НАДЁЖНЫЙ"]
    COLORS = ["#77859b", "#ff4d6b", "#ffb547", "#c8ff3d", "#3ddc8a"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self._score = 0
        self.setFixedHeight(22)

    def set_password(self, pw):
        s = AccountStore.password_score(pw) if pw else 0
        if s != self._score:
            self._score = s
            self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        bar_area = w - 118.0
        gap = 5.0
        bw = (bar_area - gap * 3) / 4.0
        col = self.COLORS[self._score]
        for i in range(4):
            r = QRectF(i * (bw + gap), h / 2 - 2.5, bw, 5.0)
            if i < self._score:
                fill_rrect(p, r, 2.5, QColor(col))
            else:
                fill_rrect(p, r, 2.5, QColor("#18222e"))
        p.setFont(f_ui(7.2, QFont.Weight.DemiBold, spacing=1.0))
        p.setPen(QColor(col if self._score else theme.muted))
        txt = self.LABELS[self._score] if self._score else "НАДЁЖНОСТЬ"
        p.drawText(QRectF(w - 112, 0, 112, h),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, txt)


class AuthCard(QFrame):
    authed = pyqtSignal(str, bool, bool)   # имя, запомнить, создан_новый
    modeChanged = pyqtSignal()
    shakeRequested = pyqtSignal()

    def __init__(self, store, parent=None):
        super().__init__(parent)
        self.store = store
        self.mode = "login"
        self._busy = False
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedWidth(440)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(34, 28, 34, 24)
        lay.setSpacing(0)

        self.tabs = AuthTabs(["ВХОД", "РЕГИСТРАЦИЯ"])
        self.tabs.changed.connect(self._on_tab)
        lay.addWidget(self.tabs)
        lay.addSpacing(22)

        self.title = QLabel("С возвращением")
        self.title.setFont(f_ui(18.5, QFont.Weight.Bold, spacing=0.1))
        self.title.setStyleSheet(f"color:{theme.text}; background:transparent;")
        lay.addWidget(self.title)
        lay.addSpacing(5)
        self.subtitle = QLabel("Войди, чтобы запустить инжект и открыть меню")
        self.subtitle.setFont(f_ui(9.2))
        self.subtitle.setStyleSheet(f"color:{theme.dim}; background:transparent;")
        self.subtitle.setWordWrap(True)
        lay.addWidget(self.subtitle)
        lay.addSpacing(18)

        lay.addWidget(self._flabel("ЛОГИН"))
        lay.addSpacing(7)
        self.in_user = NeonInput("например, erafox", glyph="@")
        self.in_user.returnPressed.connect(self._focus_pass)
        lay.addWidget(self.in_user)
        lay.addSpacing(13)

        lay.addWidget(self._flabel("ПАРОЛЬ"))
        lay.addSpacing(7)
        self.in_pass = NeonInput("минимум 6 символов", password=True, glyph="#")
        self.in_pass.returnPressed.connect(self._on_pass_return)
        self.in_pass.textChanged.connect(self._on_pass_changed)
        lay.addWidget(self.in_pass)
        lay.addSpacing(7)

        self.strength = StrengthMeter()
        lay.addWidget(self.strength)

        self.lbl_confirm = self._flabel("ПОВТОРИТЕ ПАРОЛЬ")
        lay.addWidget(self.lbl_confirm)
        lay.addSpacing(7)
        self.in_confirm = NeonInput("ещё раз", password=True, glyph="#")
        self.in_confirm.returnPressed.connect(self._submit)
        lay.addWidget(self.in_confirm)
        lay.addSpacing(12)

        row_mem = QWidget()
        row_mem.setStyleSheet("background:transparent;")
        hm = QHBoxLayout(row_mem)
        hm.setContentsMargins(0, 0, 0, 0)
        hm.setSpacing(4)
        self.chk_remember = CheckBox("Запомнить меня", True)
        hm.addWidget(self.chk_remember)
        hm.addStretch(1)
        self.btn_forgot = QPushButton("Забыли пароль?")
        self.btn_forgot.setObjectName("link")
        self.btn_forgot.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_forgot.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.btn_forgot.clicked.connect(self._forgot)
        hm.addWidget(self.btn_forgot)
        lay.addWidget(row_mem)
        lay.addSpacing(8)

        self.msg = QLabel("")
        self.msg.setFixedHeight(20)
        self.msg.setFont(f_ui(8.8, QFont.Weight.DemiBold))
        self.msg.setStyleSheet(f"color:{theme.danger}; background:transparent;")
        lay.addWidget(self.msg)
        lay.addSpacing(6)

        self.btn = GlowButton("ВОЙТИ", "primary", 48)
        self.btn.clicked.connect(self._submit)
        lay.addWidget(self.btn)
        lay.addSpacing(14)

        row_sw = QWidget()
        row_sw.setStyleSheet("background:transparent;")
        hs = QHBoxLayout(row_sw)
        hs.setContentsMargins(0, 0, 0, 0)
        hs.setSpacing(2)
        hs.addStretch(1)
        self.lbl_hint = QLabel("Нет аккаунта?")
        self.lbl_hint.setFont(f_ui(8.8))
        self.lbl_hint.setStyleSheet(f"color:{theme.dim}; background:transparent;")
        hs.addWidget(self.lbl_hint)
        self.btn_switch = QPushButton("Создать аккаунт")
        self.btn_switch.setObjectName("link")
        self.btn_switch.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_switch.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.btn_switch.clicked.connect(self._switch_mode)
        hs.addWidget(self.btn_switch)
        hs.addStretch(1)
        lay.addWidget(row_sw)
        lay.addSpacing(10)

        foot = QLabel("ЛОКАЛЬНЫЙ АККАУНТ  ·  PBKDF2-SHA256  ·  150K")
        foot.setFont(f_mono(6.8, True, spacing=1.1))
        foot.setStyleSheet(f"color:{theme.muted}; background:transparent;")
        foot.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(foot)

        self.set_mode("login", initial=True)
        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(50)
        self._pulse_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._pulse_timer.timeout.connect(self.update)

    def showEvent(self, e):
        super().showEvent(e)
        self._pulse_timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._pulse_timer.stop()

    # ---- ui helpers ----
    def _flabel(self, text):
        lbl = QLabel(text)
        lbl.setFont(f_ui(7.3, QFont.Weight.DemiBold, spacing=1.5))
        lbl.setStyleSheet("color:#7f90a8; background:transparent;")
        return lbl

    def _set_msg(self, text, kind="danger"):
        col = {"danger": theme.danger, "warn": theme.warn, "info": theme.dim, "ok": theme.ok}.get(kind, theme.danger)
        self.msg.setStyleSheet(f"color:{col}; background:transparent;")
        self.msg.setText(text)

    def _set_busy(self, busy):
        self._busy = bool(busy)
        self.btn.set_busy(self._busy)
        self.tabs.set_enabled(not self._busy)
        for w in (self.in_user, self.in_pass, self.in_confirm):
            w.set_editable(not self._busy)
        self.btn_forgot.setEnabled(not self._busy)

    def _clear_errors(self):
        for w in (self.in_user, self.in_pass, self.in_confirm):
            w.set_error(False)

    def _on_tab(self, idx):
        if self._busy:
            self.tabs.set_index(1 if self.mode == "register" else 0, animate=False)
            return
        self.set_mode("register" if idx == 1 else "login")

    def _switch_mode(self):
        if self._busy:
            return
        new_mode = "login" if self.mode == "register" else "register"
        self.tabs.set_index(1 if new_mode == "register" else 0, animate=True)
        self.set_mode(new_mode)

    def set_mode(self, mode, initial=False):
        self.mode = "register" if mode == "register" else "login"
        is_reg = self.mode == "register"
        self._set_busy(False)
        self._clear_errors()
        self._set_msg("")
        self.tabs.set_index(1 if is_reg else 0, animate=not initial)
        self.title.setText("Создай аккаунт" if is_reg else "С возвращением")
        self.subtitle.setText("Аккаунт хранится только на этом ПК — без сети и серверов"
                             if is_reg else "Войди, чтобы запустить инжект и открыть меню")
        self.btn.setText("СОЗДАТЬ АККАУНТ И ВОЙТИ" if is_reg else "ВОЙТИ")
        self.lbl_hint.setText("Уже есть аккаунт?" if is_reg else "Нет аккаунта?")
        self.btn_switch.setText("Войти" if is_reg else "Создать аккаунт")
        self.btn_forgot.setVisible(not is_reg)
        self.lbl_confirm.setVisible(is_reg)
        self.in_confirm.setVisible(is_reg)
        self.strength.setVisible(is_reg)
        self.in_pass.edit.setPlaceholderText("придумай пароль" if is_reg else "твой пароль")
        self.in_user.edit.setPlaceholderText("придумай логин" if is_reg else "например, erafox")
        if not initial:
            self.in_pass.setText("")
            self.in_confirm.setText("")
            self.strength.set_password("")
        self.layout().activate()
        self.adjustSize()
        self.modeChanged.emit()

    def reset(self, mode="login", prefill=""):
        self.in_user.setText("")
        self.in_pass.setText("")
        self.in_confirm.setText("")
        self.in_pass.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.in_pass.eye._on = False
        self.in_confirm.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.in_confirm.eye._on = False
        self.chk_remember.setChecked(True)
        self.set_mode(mode, initial=True)
        if prefill and mode == "login":
            self.in_user.setText(prefill)
        self.layout().activate()
        self.adjustSize()

    # ---- focus flow ----
    def _focus_pass(self):
        self.in_pass.focus()

    def _on_pass_changed(self, t):
        if self.mode == "register":
            self.strength.set_password(t)

    def _on_pass_return(self):
        if self.mode == "register":
            self.in_confirm.focus()
        else:
            self._submit()

    def _forgot(self):
        self._set_msg("Аккаунт локальный: если пароль забыт — просто создай новый.", "warn")

    # ---- submit ----
    def _fail(self, fields, message):
        self._clear_errors()
        for w in fields:
            w.set_error(True)
        self._set_msg(message, "danger")
        if fields:
            fields[0].focus()
        self.shakeRequested.emit()

    def _submit(self):
        if self._busy:
            return
        self._clear_errors()
        self._set_msg("")
        u = self.in_user.text().strip()
        p = self.in_pass.text()
        if self.mode == "login":
            if not u:
                self._fail([self.in_user], "Введите логин")
                return
            if not p:
                self._fail([self.in_pass], "Введите пароль")
                return
            self._set_busy(True)
            QTimer.singleShot(380, lambda: self._finish_login(u, p))
        else:
            c = self.in_confirm.text()
            err = self.store.validate_username(u)
            if err:
                self._fail([self.in_user], err)
                return
            err = self.store.validate_password(p)
            if err:
                self._fail([self.in_pass, self.in_confirm] if c else [self.in_pass], err)
                return
            if p != c:
                self._fail([self.in_confirm], "Пароли не совпадают")
                return
            self._set_busy(True)
            QTimer.singleShot(520, lambda: self._finish_register(u, p, c))

    def _finish_login(self, u, p):
        ok, err, rec = self.store.verify(u, p)
        self._set_busy(False)
        if not ok:
            if rec is None and "не найден" in err:
                self._fail([self.in_user], err)
            else:
                self._fail([self.in_pass], err)
            return
        remember = self.chk_remember.isChecked()
        if remember:
            self.store.save_session(rec["name"])
        else:
            self.store.mark_last(rec["name"])
        self.authed.emit(rec["name"], remember, False)

    def _finish_register(self, u, p, c):
        ok, err = self.store.register(u, p, c)
        self._set_busy(False)
        if not ok:
            if "логин" in err.lower() or "занят" in err.lower():
                self._fail([self.in_user], err)
            elif "совпадают" in err.lower():
                self._fail([self.in_confirm], err)
            else:
                self._fail([self.in_pass, self.in_confirm], err)
            return
        rec = self.store.get(u)
        remember = self.chk_remember.isChecked()
        if remember:
            self.store.save_session(rec["name"])
        else:
            self.store.mark_last(rec["name"])
        self.authed.emit(rec["name"], remember, True)

    # ---- painting ----
    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(3, 3, w - 6, h - 6)
        win = bool(theme.winter)
        pulse = 0.5 + 0.5 * math.sin(time.perf_counter() * 1.7)
        # внешнее свечение
        p.setPen(QPen(qc("#8be9ff" if win else theme.accent,
                          (0.11 if win else 0.10) + 0.05 * pulse), 5.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(1.5, 1.5, w - 3, h - 3), 23, 23)
        g = QLinearGradient(0, 0, w * 0.25 if win else 0, h)
        if win:
            g.setColorAt(0.0, QColor("#122a44"))
            g.setColorAt(0.45, QColor("#0c1c31"))
            g.setColorAt(1.0, QColor("#071324"))
        else:
            g.setColorAt(0.0, QColor("#111b28"))
            g.setColorAt(0.45, QColor("#0d151f"))
            g.setColorAt(1.0, QColor("#090f16"))
        path = rrect(r, 21)
        p.fillPath(path, QBrush(g))
        if win:
            p.save()
            p.setClipPath(path)
            draw_blob(p, w - 26, 4, 250, "#7fd8ff", 0.10)
            draw_blob(p, 0, h, 230, theme.accent2, 0.085)
            draw_blob(p, 0, 0, 180, theme.accent, 0.05)
            p.restore()
        # акцентная линия сверху
        hl = QLinearGradient(r.left() + 28, 0, r.right() - 28, 0)
        hl.setColorAt(0.0, qc(theme.accent, 0.0))
        hl.setColorAt(0.5, qc(mixc(theme.accent, "#eaf6ff", 0.45) if win else theme.accent,
                               (0.92 if win else 0.85) + 0.06 * pulse))
        hl.setColorAt(1.0, qc(theme.accent2, 0.0))
        p.setPen(QPen(QBrush(hl), 1.6))
        p.drawLine(QPointF(r.left() + 28, 4.3), QPointF(r.right() - 28, 4.3))
        # рамка
        if win:
            p.setPen(QPen(mixc(mixc(theme.border, "#6fb6e0", 0.45), theme.accent, 0.12), 1.0))
        else:
            p.setPen(QPen(mixc(theme.border, theme.accent, 0.22), 1.0))
        p.drawPath(path)
        if win:
            # снежная шапка на верхней кромке и морозные снежинки в углах
            draw_snowcap(p, r, 21.0, 5.2, 0.9, seed=17)
            tt = time.perf_counter()
            draw_snowflake(p, 22, h - 20, 8.0, "#dff2ff", 0.22, rot=tt * 0.15, width=1.0)
            draw_snowflake(p, w - 24, h - 24, 5.0, theme.accent, 0.34, rot=-tt * 0.2 + 0.3, width=1.0)


class AuthScreen(QWidget):
    authed = pyqtSignal(str, bool, bool)
    closeRequested = pyqtSignal()

    def __init__(self, store, parent=None):
        super().__init__(parent)
        self.store = store
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._t0 = time.perf_counter()
        self._part_t = self._t0
        self._scene_cache = None
        self._scene_key = None
        self._drag = None
        self._card_y = None
        self._geo_anim = None
        self._shake_anim = None
        self._particles = self._make_particles(34)

        self.card = AuthCard(store, self)
        self.card.authed.connect(self.authed)
        self.card.modeChanged.connect(self._on_mode_changed)
        self.card.shakeRequested.connect(self._shake)

        self.btn_min = TitleButton("min", parent=self)
        self.btn_min.clicked.connect(lambda: self.window().showMinimized())
        self.btn_close = TitleButton("close", parent=self)
        self.btn_close.clicked.connect(self.closeRequested)

        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)

    def _make_particles(self, n):
        rnd = random.Random(1337)
        out = []
        for _ in range(n):
            out.append({
                "x": rnd.random(), "y": rnd.random(),
                "vx": (rnd.random() - 0.5) * 0.014,
                "vy": (rnd.random() - 0.5) * 0.014,
                "r": rnd.uniform(0.9, 2.1),
                "ph": rnd.random() * 6.283,
            })
        return out

    def _tick(self):
        now = time.perf_counter()
        dt = clamp(now - self._part_t, 0.0, 0.05)
        self._part_t = now
        for q in self._particles:
            q["x"] += q["vx"] * dt
            q["y"] += q["vy"] * dt
            if q["x"] < -0.03:
                q["x"] = 1.03
            elif q["x"] > 1.03:
                q["x"] = -0.03
            if q["y"] < -0.03:
                q["y"] = 1.03
            elif q["y"] > 1.03:
                q["y"] = -0.03
        self.update()

    def showEvent(self, e):
        super().showEvent(e)
        self._t0 = time.perf_counter()
        self._part_t = self._t0
        self._timer.start()
        self._place_card(False)

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def reset(self, mode="login"):
        prefill = self.store.last_user() if mode == "login" else ""
        self.card.reset(mode, prefill)
        self._place_card(False)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        W, H = self.width(), self.height()
        self.btn_min.move(W - 86, 14)
        self.btn_close.move(W - 48, 14)
        self._place_card(False)

    def _refresh_card_size(self):
        self.card.layout().activate()
        h = self.card.sizeHint().height()
        self.card.resize(self.card.width(), h)
        return h

    def _card_target(self):
        W, H = self.width(), self.height()
        h = self._refresh_card_size()
        w = self.card.width()
        x = W - 60 - w
        if x < 600:
            x = max(16, W - 28 - w)
        y = max(22, (H - h) // 2)
        return x, y

    def _place_card(self, animate=False):
        x, y = self._card_target()
        self._card_y = y
        if animate and self.isVisible() and self.card.isVisible():
            p0 = QPointF(self.card.pos())
            p1 = QPointF(x, y)
            stop_anim(self, "_geo_anim")
            a = QVariantAnimation(self)
            a.setDuration(280)
            a.setStartValue(p0)
            a.setEndValue(p1)
            a.setEasingCurve(QEasingCurve.Type.OutCubic)
            a.valueChanged.connect(lambda v: self.card.move(int(v.x()), int(v.y())))
            self._geo_anim = a
            a.start()
        else:
            self.card.move(x, y)

    def _on_mode_changed(self):
        self._place_card(True)

    def _scene_pixmap(self):
        """Кэш статичной зимней сцены (ели, сугробы, мороз) — рисуется один раз."""
        key = (self.width(), self.height(), round(float(self.devicePixelRatioF()), 2),
               theme.accent, theme.accent2, bool(theme.winter))
        if self._scene_cache is not None and self._scene_key == key:
            return self._scene_cache
        w, h = float(self.width()), float(self.height())
        if w < 20 or h < 20:
            return None
        dpr = max(1.0, float(self.devicePixelRatioF()))
        pm = QPixmap(int(w * dpr), int(h * dpr))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)
        sp = QPainter(pm)
        sp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        sp.setClipPath(rrect(QRectF(0, 0, w, h), 20))
        draw_pines(sp, h - 96, -20, w * 0.62, 13, seed=41, t=0.0, color="#0c2540",
                   alpha=0.92, max_h=72, snow=True)
        draw_snow_hills(sp, w, h, h - 104, t=0.0, alpha=1.0, tint="#e4f4ff", sparkles=True)
        draw_frost(sp, w, h, 1.0, flakes=False)
        sp.end()
        self._scene_cache = pm
        self._scene_key = key
        return pm

    def _paint_telemetry(self, p, x, y, w, h, t):
        """Живая голо-панель телеметрии на экране входа."""
        app = clamp((t - 0.55) / 0.8)
        ease = 1.0 - (1.0 - app) ** 3
        if ease <= 0.01:
            return
        p.save()
        p.setOpacity(ease)
        p.translate(x, y)
        rect = QRectF(0, 0, w, h)
        fill_rrect(p, rect, 18, QColor(6, 14, 26, 172), qc(theme.accent, 0.26), 1.0)
        # угловые скобки
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(qc(theme.accent, 0.85), 1.6))
        L = 13.0
        for cx, cy, sx, sy in ((1, 1, 1, 1), (w - 1, 1, -1, 1),
                               (1, h - 1, 1, -1), (w - 1, h - 1, -1, -1)):
            p.drawLine(QPointF(cx, cy), QPointF(cx + sx * L, cy))
            p.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * L))
        # заголовок
        p.setFont(f_mono(6.8, True, spacing=1.4))
        p.setPen(qc(theme.accent, 0.95))
        p.drawText(QRectF(16, 10, w * 0.55, 14),
                   Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, "TELEMETRY  //  LIVE")
        blink = 0.35 + 0.65 * (0.5 + 0.5 * math.sin(t * 3.4))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc("#ff5c6e", blink))
        p.drawEllipse(QPointF(160, 17), 2.6, 2.6)
        p.setFont(f_mono(6.4, True, spacing=1.0))
        p.setPen(qc(theme.dim, 0.9))
        p.drawText(QRectF(w * 0.45, 10, w * 0.55 - 16, 14),
                   Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                   "UPLINK STABLE · 60 HZ")
        # осциллограф
        gx, gy, gw, gh = 16.0, 34.0, w * 0.58, h - 50.0
        p.setPen(QPen(qc("#ffffff", 0.055), 1.0))
        for i in range(1, 6):
            xx = gx + gw * i / 6.0
            p.drawLine(QPointF(xx, gy), QPointF(xx, gy + gh))
        mid = gy + gh * 0.5
        p.setPen(QPen(qc("#ffffff", 0.07), 1.0))
        p.drawLine(QPointF(gx, mid), QPointF(gx + gw, mid))
        wave = QPainterPath()
        N = 64
        for i in range(N):
            u = i / (N - 1.0)
            px = gx + u * gw
            sig = (0.42 * math.sin(u * 17.0 + t * 2.8)
                   + 0.24 * math.sin(u * 41.0 - t * 4.1 + t * 0.7)
                   + 0.16 * math.sin(u * 7.0 + t * 1.3)
                   + 0.09 * math.sin(u * 73.0 + t * 6.2))
            py = mid - sig * gh * 0.36
            if i == 0:
                wave.moveTo(px, py)
            else:
                wave.lineTo(px, py)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(qc(theme.accent, 0.16), 4.0, Qt.PenStyle.SolidLine,
                       Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(wave)
        wg = QLinearGradient(gx, 0, gx + gw, 0)
        wg.setColorAt(0.0, QColor(theme.accent))
        wg.setColorAt(1.0, QColor(theme.accent2))
        p.setPen(QPen(QBrush(wg), 1.6, Qt.PenStyle.SolidLine,
                      Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(wave)
        # бегущая точка сигнала
        ex = gx + gw
        sig_end = (0.42 * math.sin(17.0 + t * 2.8)
                   + 0.24 * math.sin(41.0 - t * 4.1 + t * 0.7)
                   + 0.16 * math.sin(7.0 + t * 1.3)
                   + 0.09 * math.sin(73.0 + t * 6.2))
        ey = mid - sig_end * gh * 0.36
        pulse = 0.5 + 0.5 * math.sin(t * 4.0)
        draw_blob(p, ex, ey, 14.0 + pulse * 4.0, theme.accent, 0.55)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QPointF(ex, ey), 2.2, 2.2)
        # модули справа
        bx = gx + gw + 22.0
        bw2 = w - bx - 16.0
        mods = (("ESP", 0.82, theme.accent), ("HUD", 0.64, theme.accent2),
                ("SYNC", 0.93, "#ffd166"))
        for i, (name, base, col) in enumerate(mods):
            yy = gy + i * (gh / 3.0)
            val = clamp(base + 0.10 * math.sin(t * 2.4 + i * 1.7)
                        + 0.05 * math.sin(t * 5.1 + i))
            p.setFont(f_mono(6.4, True, spacing=0.8))
            p.setPen(qc(theme.dim, 0.9))
            p.drawText(QRectF(bx, yy, bw2, 12),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, name)
            p.drawText(QRectF(bx, yy, bw2, 12),
                       Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                       f"{int(val * 100):02d}%")
            track = QRectF(bx, yy + 15, bw2, 5)
            fill_rrect(p, track, 2.5, QColor(255, 255, 255, 18))
            fill_rrect(p, QRectF(bx, yy + 15, max(4.0, bw2 * val), 5), 2.5, qc(col, 0.9))
        p.restore()

    def _shake(self):
        x, y = self._card_target()
        stop_anim(self, "_geo_anim")
        stop_anim(self, "_shake_anim")
        a = QVariantAnimation(self)
        a.setDuration(420)
        a.setStartValue(0.0)
        a.setEndValue(1.0)
        a.setEasingCurve(QEasingCurve.Type.Linear)

        def on_v(v):
            amp = (1.0 - v) * 13.0
            off = math.sin(v * math.pi * 6.0) * amp
            self.card.move(int(x + off), y)

        a.valueChanged.connect(lambda v: on_v(float(v)))
        a.finished.connect(lambda: self.card.move(x, y))
        self._shake_anim = a
        a.start()

    # ---- window drag on empty area ----
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._drag = e.globalPosition().toPoint() - self.window().frameGeometry().topLeft()

    def mouseMoveEvent(self, e):
        if self._drag is not None and (e.buttons() & Qt.MouseButton.LeftButton):
            self.window().move(e.globalPosition().toPoint() - self._drag)

    def mouseReleaseEvent(self, e):
        self._drag = None

    # ---- painting ----
    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        W, H = float(self.width()), float(self.height())
        t = time.perf_counter() - self._t0
        p.setClipPath(rrect(QRectF(0, 0, W, H), 20))

        # фон
        if theme.winter:
            draw_winter_sky(p, W, H, t, strength=1.0, stars=74, aurora=True,
                            moon=(W * 0.40, H * 0.20, 32), seed=23, star_max=0.74,
                            aurora_h=H * 0.62)
        else:
            g = QLinearGradient(0, 0, W * 0.65, H)
            g.setColorAt(0.0, QColor("#080c12"))
            g.setColorAt(0.5, QColor("#05090d"))
            g.setColorAt(1.0, QColor("#04070a"))
            p.fillRect(QRectF(0, 0, W, H), QBrush(g))

        # плавающие цветовые пятна
        draw_blob(p, W * 0.15 + math.sin(t * 0.21) * 46, H * 0.24 + math.cos(t * 0.17) * 34,
                  390, theme.accent, 0.10 if theme.winter else 0.115)
        draw_blob(p, W * 0.38 + math.cos(t * 0.16) * 52, H * 0.88 + math.sin(t * 0.19) * 30,
                  430, theme.accent2, 0.070 if theme.winter else 0.075)
        draw_blob(p, W * 0.86 + math.sin(t * 0.13) * 34, H * 0.10, 320, theme.accent, 0.05)

        if not theme.winter:
            draw_dot_grid(p, QRectF(0, 0, W, H), 34, 0.075)

        # лёгкий световой скан по диагонали
        sx = ((t * 0.085) % 1.35 - 0.18) * W
        sg = QLinearGradient(sx - 95.0, 0, sx + 95.0, 0)
        sg.setColorAt(0.0, qc(theme.accent, 0.0))
        sg.setColorAt(0.5, qc(theme.accent, 0.032 if theme.winter else 0.045))
        sg.setColorAt(1.0, qc(theme.accent, 0.0))
        p.save()
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(sg))
        p.drawRect(QRectF(sx - 95.0, 0.0, 190.0, H))
        p.restore()

        # ---------- зимнее оформление фона ----------
        if theme.winter:
            scene = self._scene_pixmap()
            if scene is not None:
                p.drawPixmap(0, 0, scene)
            # ёлка, подарки и снеговик в правом нижнем углу
            draw_tree(p, W * 0.83, H - 44, 220, t=t, alpha=0.92)
            draw_gift(p, W * 0.83 - 118, H - 68, 50, 42, color="#ff5c6e", t=t)
            draw_gift(p, W * 0.83 - 76, H - 52, 38, 32, color="#3fa9ff", t=t, ribbon="#ffe29a")
            draw_gift(p, W * 0.83 + 52, H - 60, 46, 38, color="#ffb347", t=t, ribbon="#ff5c6e")
            draw_snowman(p, W * 0.70, H - 66, 86, t=t)
            draw_ornament(p, 592, 196, 13, "#ff5c6e", t=t, string_from=0)
            draw_ornament(p, 584, 292, 9, "#8be9ff", t=t, string_from=0)
            draw_snowflake(p, 612, 56, 33, "#e6f5ff", 0.12, rot=t * 0.12 + 0.2, width=1.2, glow=True)
            draw_snowflake(p, 236, 590, 24, theme.accent, 0.08, rot=-t * 0.10, width=1.2)

        # частицы и связи
        pts = []
        for idx, q in enumerate(self._particles):
            px, py = q["x"] * W, q["y"] * H
            pts.append((px, py))
            tw = 0.45 + 0.55 * (0.5 + 0.5 * math.sin(t * 1.5 + q["ph"]))
            col = theme.accent if idx % 4 == 0 else "#cfe0f5"
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(col, 0.28 * tw))
            p.drawEllipse(QPointF(px, py), q["r"] * (0.7 + 0.3 * tw), q["r"] * (0.7 + 0.3 * tw))
        p.setBrush(Qt.BrushStyle.NoBrush)
        for i in range(len(pts)):
            xi, yi = pts[i]
            for j in range(i + 1, len(pts)):
                xj, yj = pts[j]
                d = math.hypot(xi - xj, yi - yj)
                if d < 132.0:
                    a = (1.0 - d / 132.0) ** 2 * 0.13
                    p.setPen(QPen(qc("#9db6d4", a), 0.9))
                    p.drawLine(QPointF(xi, yi), QPointF(xj, yj))

        # декоративные ромбы слева
        p.save()
        p.translate(W * 0.255, H * 0.54)
        p.rotate(45 + math.sin(t * 0.25) * 5)
        for k, sz in enumerate((H * 0.56, H * 0.42, H * 0.28)):
            p.setPen(QPen(qc(theme.accent, 0.055 + k * 0.022), 1.2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(QRectF(-sz / 2, -sz / 2, sz, sz), sz * 0.16, sz * 0.16)
        p.restore()

        # ---------- левая брендовая колонка ----------
        pulse = 0.5 + 0.5 * math.sin(t * 1.4)
        # голо-кольца вокруг логотипа
        for k, (rr, wd, sp, al) in enumerate(((58.0, 1.4, 34.0, 0.35),
                                              (68.0, 1.0, -24.0, 0.22))):
            pen = QPen(qc(theme.accent if k == 0 else theme.accent2, al), wd,
                       Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            arc_r = QRectF(90.0 - rr, 106.0 - rr, rr * 2.0, rr * 2.0)
            start = (t * sp + k * 110.0) * 16
            p.drawArc(arc_r, int(start), int(70 * 16))
            p.drawArc(arc_r, int(start + 180 * 16), int(34 * 16))
        draw_blob(p, 90, 106, 74.0 + pulse * 6.0, theme.accent, 0.10 + 0.06 * pulse)
        draw_logo(p, 90, 106, 46)
        # мерцающая металлическая надпись KIN1
        brand_font = f_ui(31.0, QFont.Weight.Black, spacing=1.2)
        p.setFont(brand_font)
        kw = QFontMetricsF(brand_font).horizontalAdvance("KIN1")
        shimmer = (t * 0.32) % 1.5 - 0.25
        bg = QLinearGradient(126.0, 0.0, 126.0 + kw, 0.0)
        bg.setColorAt(0.0, QColor("#dcebff"))
        bg.setColorAt(1.0, QColor("#a9d8ff"))
        if -0.05 <= shimmer <= 1.05:
            lo = clamp(shimmer - 0.14, 0.0, 1.0)
            midc = clamp(shimmer, 0.0, 1.0)
            hi2 = clamp(shimmer + 0.14, 0.0, 1.0)
            bg.setColorAt(lo, QColor("#dcebff"))
            bg.setColorAt(midc, QColor("#ffffff"))
            bg.setColorAt(hi2, QColor("#a9d8ff"))
        p.setPen(QPen(QBrush(bg), 1.0))
        p.drawText(QRectF(126, 76, 170, 54),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, "KIN1")
        chip = QRectF(126 + kw + 12, 92, 86, 24)
        fill_rrect(p, chip, 12, qc(theme.accent, 0.10), qc(theme.accent, 0.42), 1.0)
        p.setFont(f_mono(7.4, True, spacing=1.6))
        p.setPen(QColor(theme.accent))
        p.drawText(chip, Qt.AlignmentFlag.AlignCenter, "VISUALS")
        if theme.winter:
            draw_holiday_badge(p, chip.right() + 10, 92, f"С НОВЫМ {WINTER_YEAR} ГОДОМ", t,
                               height=24, fs=6.4)

        p.setFont(f_mono(8.2, True, spacing=2.2))
        p.setPen(qc(theme.accent, 0.92))
        p.drawText(QRectF(66, 156, 460, 18), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                   "ВНЕШНИЕ ВИЗУАЛЫ  ·  CS2")

        p.setFont(f_ui(11.6, QFont.Weight.Normal))
        p.setPen(QColor(theme.text2))
        p.drawText(QRectF(66, 184, 452, 64),
                   int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop | Qt.TextFlag.TextWordWrap),
                   "Чистый интерфейс, мгновенный инжект и полный контроль над оверлеем — в одном приложении.")

        feats = [
            ("◆", "Локальный аккаунт", "Регистрация хранится на этом ПК · PBKDF2-SHA256"),
            ("▲", "Быстрый инжект", "Подключение к cs2.exe и сборка оверлея за пару секунд"),
            ("◎", "Живой оверлей", "ESP, HP-бары, никнеймы, дистанция и снаплайны онлайн"),
        ]
        fy = 286.0
        for i, (glyph, ft, fd) in enumerate(feats):
            # поочерёдное появление
            app = clamp((t - 0.15 - i * 0.12) / 0.45)
            ease = 1.0 - (1.0 - app) ** 3
            if ease <= 0.01:
                continue
            ox = (1.0 - ease) * -16.0
            p.save()
            p.setOpacity(ease)
            box = QRectF(66 + ox, fy, 42, 42)
            fill_rrect(p, box, 13, qc(theme.accent, 0.10), qc(theme.accent, 0.30), 1.0)
            gf = QFont("Segoe UI Symbol")
            gf.setPointSizeF(12.5)
            gf.setBold(True)
            p.setFont(gf)
            p.setPen(QColor(theme.accent))
            p.drawText(box, Qt.AlignmentFlag.AlignCenter, glyph)
            p.setFont(f_ui(10.4, QFont.Weight.DemiBold))
            p.setPen(QColor(theme.text))
            p.drawText(QRectF(124 + ox, fy - 1, 420, 22),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, ft)
            p.setFont(f_ui(8.8))
            p.setPen(QColor(theme.dim))
            p.drawText(QRectF(124 + ox, fy + 20, 430, 20),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, fd)
            p.restore()
            fy += 74.0

        # голографическая телеметрия под фичами
        self._paint_telemetry(p, 66.0, H - 236.0, 462.0, 132.0, t)

        # нижняя строка
        ly = H - 62.0
        lg = QLinearGradient(66, 0, 540, 0)
        lg.setColorAt(0.0, qc("#ffffff", 0.14))
        lg.setColorAt(1.0, qc("#ffffff", 0.0))
        p.setPen(QPen(QBrush(lg), 1.0))
        p.drawLine(QPointF(66, ly), QPointF(540, ly))
        p.setFont(f_mono(7.8, True, spacing=1.2))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(66, ly + 10, 300, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   f"BUILD {APP_VERSION}  ·  PYQT6  ·  WINTER" if theme.winter else f"BUILD {APP_VERSION}  ·  PYQT6")
        p.drawText(QRectF(320, ly + 10, 220, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                   f"© {WINTER_YEAR} KIN1" if theme.winter else "© 2026 KIN1")

        # рамка окна
        p.setClipping(False)
        p.setPen(QPen(qc("#ffffff", 0.09), 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(0.5, 0.5, W - 1, H - 1), 20, 20)


# ===================== INJECT / LOADING SCREEN =====================
INJECT_STEPS = [
    ("Проверка аккаунта",        "Сессия подтверждена · локальное хранилище", 0.00),
    ("Инициализация ядра",       "Загрузка конфигурации и применение акцента",  0.13),
    ("Поиск процесса",           "Сканирование процессов · cs2.exe",            0.26),
    ("Подключение к client.dll", "Чтение памяти · PROCESS_VM_READ",             0.40),
    ("Синхронизация entity list", "Сканирование списка сущностей",              0.54),
    ("Монтаж оверлея",           "Прозрачный слой · topmost · click-through",   0.68),
    ("Запуск модулей",           "ESP · RENDER · INPUT — готовы к работе",      0.82),
]


class InjectScreen(QWidget):
    finished = pyqtSignal()
    closeRequested = pyqtSignal()

    DURATION = 4.4

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setMouseTracking(True)
        self._running = False
        self._done = False
        self._done_at = 0.0
        self._t0 = time.perf_counter()
        self._elapsed = 0.0
        self.progress = 0.0
        self._user = ""
        self._created = False
        self._cfg = {}
        self._logs = []
        self._log_idx = 0
        self._script_logs = []
        self._last_state = None
        self._status = {}
        self._close_hover = False
        self._log_t0 = time.perf_counter()
        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)

    # ---- lifecycle ----
    def start(self, user, cfg, created=False, initial_status=None):
        self._user = user
        self._cfg = cfg
        self._created = bool(created)
        self._status = dict(initial_status or {})
        self._last_state = None
        self._logs = []
        self._log_idx = 0
        self._done = False
        self._done_at = 0.0
        self._t0 = time.perf_counter()
        self._elapsed = 0.0
        self.progress = 0.0
        self._running = True

        a = theme.accent
        logs = []
        if self._created:
            logs.append((0.015, " ok ", "auth", "аккаунт создан · PBKDF2-SHA256"))
        logs += [
            (0.035, "info", "auth", f"сессия подтверждена · user={user}"),
            (0.085, " ok ", "core", "конфиг загружен · kin1_config.json"),
            (0.145, " ok ", "core", f"тема применена · accent {a}"),
            (0.215, "info", "proc", "поиск процесса · cs2.exe"),
            (0.300, "info", "mem ", "открытие процесса · PROCESS_VM_READ"),
            (0.400, "info", "mod ", "поиск модуля · client.dll"),
            (0.500, " ok ", "mod ", "client.dll найден · база получена"),
            (0.590, " ok ", "ent ", "entity list · синхронизация"),
            (0.680, " ok ", "ovr ", "слой создан · click-through"),
            (0.770, " ok ", "mod ", "модули: ESP · RENDER · INPUT"),
            (0.860, " ok ", "hud ", f"hud alpha {int(cfg.get('hud_alpha', 100))}% · accent {a}"),
            (0.940, " ok ", "boot", "инжект завершён · запуск меню"),
        ]
        self._script_logs = sorted(logs, key=lambda x: x[0])
        if initial_status and initial_status.get("state"):
            self._last_state = None
            self.on_status(initial_status)
        self._timer.start()
        self.update()

    def stop(self):
        self._running = False
        self._timer.stop()

    def add_log(self, tag, scope, text):
        t = min(self._elapsed, self.DURATION)
        self._logs.append({"t": t, "tag": tag, "scope": scope, "text": text, "kind": tag.strip()})
        if len(self._logs) > 80:
            self._logs = self._logs[-80:]

    def on_status(self, st):
        state = st.get("state", "")
        self._status = dict(st)
        if not self._running or not state or state == self._last_state:
            return
        self._last_state = state
        if state == "LINKED":
            self.add_log(" ok ", "link", f"цель подключена · pid {st.get('pid', 0)}")
            self.add_log(" ok ", "link", f"client.dll · 0x{int(st.get('client', 0) or 0):X}")
        elif state == "NO TARGET":
            self.add_log("warn", "link", "cs2.exe не найден · ждём в фоне")
        elif state == "SCANNING":
            self.add_log("info", "link", "сканирование процессов…")
        elif state == "OPEN FAILED":
            self.add_log("warn", "link", "нет доступа · запусти от админа")
        elif state == "CLIENT MISSING":
            self.add_log("warn", "link", "client.dll не найден · ждём игру")
        elif state in ("LOST", "ERR"):
            self.add_log("warn", "link", "связь потеряна · переподключение")

    # ---- animation ----
    def _tick(self):
        el = time.perf_counter() - self._t0
        self._elapsed = el
        raw = clamp(el / self.DURATION)
        self.progress = raw * raw * (3.0 - 2.0 * raw)
        while self._log_idx < len(self._script_logs) and \
                self.progress >= self._script_logs[self._log_idx][0]:
            _, tag, scope, text = self._script_logs[self._log_idx]
            self.add_log(tag, scope, text)
            self._log_idx += 1
        if raw >= 1.0 and not self._done:
            self._done = True
            self._done_at = el
        if self._done and el - self._done_at >= 0.62 and self._running:
            self._running = False
            self._timer.stop()
            self.finished.emit()
            return
        self.update()

    # ---- mouse ----
    def _close_rect(self):
        return QRectF(self.width() - 62, 14, 34, 32)

    def mouseMoveEvent(self, e):
        hov = self._close_rect().contains(e.position())
        if hov != self._close_hover:
            self._close_hover = hov
            self.update()

    def leaveEvent(self, e):
        if self._close_hover:
            self._close_hover = False
            self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self._close_rect().contains(e.position()):
            self.closeRequested.emit()

    # ---- helpers ----
    def _step_index(self):
        idx = 0
        for i, (_, _, th) in enumerate(INJECT_STEPS):
            if self.progress >= th - 0.0001:
                idx = i
        return idx

    # ---- painting ----
    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        W, H = float(self.width()), float(self.height())
        t = time.perf_counter() - self._t0
        el = self._elapsed
        prog = clamp(self.progress)
        p.setClipPath(rrect(QRectF(0, 0, W, H), 20))

        # ---------- фон ----------
        g = QLinearGradient(0, 0, W * 0.5, H)
        g.setColorAt(0.0, QColor("#070b10"))
        g.setColorAt(0.55, QColor("#05080c"))
        g.setColorAt(1.0, QColor("#04070a"))
        p.fillRect(QRectF(0, 0, W, H), QBrush(g))
        draw_blob(p, W * 0.14 + math.sin(t * 0.30) * 30, H * 0.28 + math.cos(t * 0.24) * 24,
                  400, theme.accent, 0.105)
        draw_blob(p, W * 0.52 + math.cos(t * 0.22) * 40, H * 0.92, 460, theme.accent2, 0.065)
        draw_blob(p, W * 0.92 + math.sin(t * 0.2) * 25, H * 0.12, 300, theme.accent, 0.045)
        draw_dot_grid(p, QRectF(0, 0, W, H), 34, 0.07, math.sin(t * 0.3) * 4, 0)

        # зимнее оформление
        if theme.winter:
            draw_frost(p, W, H, 0.9, flakes=False)
            draw_snowflake(p, 420 + math.sin(t * 0.4) * 6, 620, 26, "#e6f5ff", 0.10, rot=t * 0.14, width=1.2)
            draw_snowflake(p, 598 + math.cos(t * 0.3) * 5, 528, 15, theme.accent, 0.16, rot=-t * 0.2, width=1.1)
            draw_garland(p, 280, W - 120, 0, 9, t, count=34, alpha=0.75, bulb_r=2.6)

        # сканирующая полоса
        sy = ((t * 0.085) % 1.25) * H - H * 0.12
        sg = QLinearGradient(0, sy - 90, 0, sy + 90)
        sg.setColorAt(0.0, qc(theme.accent, 0.0))
        sg.setColorAt(0.5, qc(theme.accent, 0.055))
        sg.setColorAt(1.0, qc(theme.accent, 0.0))
        p.fillRect(QRectF(0, sy - 90, W, 180), QBrush(sg))
        p.setPen(QPen(qc(theme.accent, 0.10), 1.0))
        p.drawLine(QPointF(0, sy), QPointF(W, sy))

        # ---------- верхняя строка ----------
        draw_logo(p, 56, 32, 22, glow=False)
        p.setFont(f_mono(8.2, True, spacing=1.6))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(80, 18, 420, 28), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   "KIN1  //  BOOT SEQUENCE")
        p.setFont(f_mono(8.0, True, spacing=0.8))
        p.setPen(QColor(theme.muted))
        p.drawText(QRectF(W - 400, 18, 320, 28), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                   f"СЕССИЯ · {self._user.upper()}")
        cr = self._close_rect()
        if self._close_hover:
            fill_rrect(p, cr.adjusted(4, 3, -4, -3), 9, qc(theme.danger, 0.20), qc(theme.danger, 0.35), 1.0)
        draw_cross(p, cr.center().x(), cr.center().y(), 10,
                   "#ff8ea1" if self._close_hover else theme.dim, 1.8)

        # уголки-рамки
        p.setPen(pen_c(qc(theme.accent, 0.28), 1.4))
        for (bx, by, dx, dy) in ((34, 70, 1, 1), (W - 34, 70, -1, 1),
                                 (34, H - 34, 1, -1), (W - 34, H - 34, -1, -1)):
            p.drawLine(QPointF(bx, by), QPointF(bx + dx * 18, by))
            p.drawLine(QPointF(bx, by), QPointF(bx, by + dy * 18))

        # ---------- орб слева ----------
        cx, cy, R = 146.0, 206.0, 76.0
        # внешнее свечение
        draw_blob(p, cx, cy, 150, theme.accent, 0.10 + 0.05 * prog)
        # внешние вращающиеся дуги
        p.setBrush(Qt.BrushStyle.NoBrush)
        rr = QRectF(cx - R - 17, cy - R - 17, (R + 17) * 2, (R + 17) * 2)
        p.setPen(pen_c(qc(theme.accent, 0.45), 1.6))
        p.drawArc(rr, int((-t * 70) * 16), int(64 * 16))
        p.setPen(pen_c(qc(theme.accent2, 0.40), 1.6))
        p.drawArc(rr, int((180 - t * 70) * 16), int(64 * 16))
        # точечные орбиты
        for k in range(3):
            ang = math.radians(t * (55 + k * 28) + k * 120)
            ox, oy = cx + math.cos(ang) * (R + 17), cy + math.sin(ang) * (R + 17)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(theme.accent if k % 2 == 0 else theme.accent2, 0.85))
            p.drawEllipse(QPointF(ox, oy), 2.2, 2.2)
        # трек
        p.setPen(QPen(QColor("#15212e"), 7.0))
        p.drawEllipse(QPointF(cx, cy), R, R)
        # прогресс-дуга
        if prog > 0.002:
            cg = QConicalGradient(QPointF(cx, cy), -t * 50)
            cg.setColorAt(0.0, QColor(theme.accent))
            cg.setColorAt(0.5, QColor(theme.accent2))
            cg.setColorAt(1.0, QColor(theme.accent))
            arc_rect = QRectF(cx - R, cy - R, R * 2, R * 2)
            p.setPen(QPen(QBrush(cg), 7.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(arc_rect, int(90 * 16), int(-360 * prog * 16))
            # светящийся кончик
            ang_end = math.radians(90 - 360 * prog)
            ex, ey = cx + math.cos(ang_end) * R, cy - math.sin(ang_end) * R
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(theme.accent, 0.25))
            p.drawEllipse(QPointF(ex, ey), 9.5, 9.5)
            p.setBrush(QColor("#ffffff"))
            p.drawEllipse(QPointF(ex, ey), 3.4, 3.4)
        # внутренний диск
        ig = QRadialGradient(QPointF(cx - 14, cy - 18), R * 1.15)
        ig.setColorAt(0.0, QColor("#121d2a"))
        ig.setColorAt(1.0, QColor("#080e15"))
        p.setPen(QPen(qc(theme.accent, 0.22), 1.0))
        p.setBrush(QBrush(ig))
        p.drawEllipse(QPointF(cx, cy), R - 10, R - 10)
        # процент в центре
        pct = int(round(prog * 100))
        p.setFont(f_mono(21.0, True, spacing=0.5))
        p.setPen(QColor(theme.text))
        p.drawText(QRectF(cx - R, cy - 26, R * 2, 32), Qt.AlignmentFlag.AlignCenter, f"{pct}%")
        p.setFont(f_mono(6.8, True, spacing=2.0))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(cx - R, cy + 8, R * 2, 16), Qt.AlignmentFlag.AlignCenter, "ИНЖЕКТ")

        # ---------- заголовок этапа ----------
        idx = self._step_index()
        step_title, step_desc, _ = INJECT_STEPS[idx]
        tx = 262.0
        p.setFont(f_mono(8.4, True, spacing=1.8))
        p.setPen(QColor(theme.accent))
        p.drawText(QRectF(tx, 128, 420, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   f"ЭТАП {idx + 1:02d} / {len(INJECT_STEPS):02d}")
        p.setFont(f_ui(19.0, QFont.Weight.Bold, spacing=0.2))
        p.setPen(QColor(theme.text))
        p.drawText(QRectF(tx, 150, 480, 36), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   step_title)
        p.setFont(f_ui(9.6))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(tx, 190, 500, 22), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   step_desc)

        # мини-чипы статуса
        st = self._status or {}
        chips = [
            ("PID", str(st.get("pid", 0)) if st.get("pid") else "—"),
            ("CLIENT.DLL", f"0x{st.get('client', 0):X}" if st.get("client") else "—"),
            ("ENTITY", f"0x{st.get('entity', 0):X}" if st.get("entity") else "—"),
        ]
        chx = tx
        for label, val in chips:
            f1 = f_ui(6.6, QFont.Weight.DemiBold, spacing=1.2)
            f2 = f_mono(8.0, True)
            w1 = QFontMetricsF(f1).horizontalAdvance(label)
            w2 = QFontMetricsF(f2).horizontalAdvance(val)
            cw = max(w1, w2) + 22
            cr2 = QRectF(chx, 228, cw, 42)
            fill_rrect(p, cr2, 10, qc("#ffffff", 0.030), qc("#ffffff", 0.065), 1.0)
            p.setFont(f1)
            p.setPen(QColor(theme.muted))
            p.drawText(QRectF(chx + 11, 233, cw - 16, 12), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, label)
            p.setFont(f2)
            p.setPen(QColor(theme.text2))
            p.drawText(QRectF(chx + 11, 248, cw - 16, 16), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, val)
            chx += cw + 10

        # ---------- список шагов ----------
        sx, sy0 = 62.0, 316.0
        row_h = 38.0
        for i, (title, _, th) in enumerate(INJECT_STEPS):
            ry = sy0 + i * row_h
            nxt = INJECT_STEPS[i + 1][2] if i + 1 < len(INJECT_STEPS) else 0.985
            done = prog >= nxt - 0.0001
            active = (i == idx) and not done
            ccx, ccy = sx + 12, ry + row_h / 2
            if done:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(theme.accent, 0.22))
                p.drawEllipse(QPointF(ccx, ccy), 12, 12)
                p.setBrush(QColor(theme.accent))
                p.drawEllipse(QPointF(ccx, ccy), 9.5, 9.5)
                draw_check(p, ccx, ccy, 8.5, "#06100a", 1.9)
            elif active:
                pulse = 0.5 + 0.5 * math.sin(t * 7.0)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(theme.accent, 0.10 + 0.08 * pulse))
                p.drawEllipse(QPointF(ccx, ccy), 11 + pulse * 4, 11 + pulse * 4)
                p.setPen(QPen(qc(theme.accent, 0.9), 1.6))
                p.setBrush(QBrush(qc(theme.accent, 0.12)))
                p.drawEllipse(QPointF(ccx, ccy), 9.5, 9.5)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(theme.accent))
                p.drawEllipse(QPointF(ccx, ccy), 3.4, 3.4)
            else:
                p.setPen(QPen(QColor("#2a3949"), 1.4))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(ccx, ccy), 9.2, 9.2)
            if done:
                p.setFont(f_ui(9.6))
                p.setPen(QColor(theme.text2))
            elif active:
                p.setFont(f_ui(9.8, QFont.Weight.DemiBold))
                p.setPen(QColor(theme.text))
            else:
                p.setFont(f_ui(9.6))
                p.setPen(QColor(theme.dim))
            p.drawText(QRectF(sx + 36, ry, 420, row_h), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, title)
            if active:
                frac = clamp((prog - th) / max(0.001, nxt - th))
                bar = QRectF(sx + 36, ry + row_h - 7, 300, 2.4)
                fill_rrect(p, bar, 1.2, QColor("#16222f"))
                fill_rrect(p, QRectF(bar.left(), bar.top(), max(4.0, bar.width() * frac), bar.height()),
                           1.2, QColor(theme.accent))
            elif done:
                p.setFont(f_mono(7.4, True))
                p.setPen(QColor(theme.muted))
                p.drawText(QRectF(sx + 412, ry, 62, row_h),
                           Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, "DONE")
            else:
                p.setFont(f_mono(7.4, True))
                p.setPen(QColor("#36475b"))
                p.drawText(QRectF(sx + 412, ry, 62, row_h),
                           Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, "····")

        # ---------- прогресс-бар ----------
        bx, by, bw, bh = 62.0, H - 92.0, W - 124.0, 10.0
        cur_label = "ЗАВЕРШЕНИЕ" if self._done else ("ИНЖЕКТ" if prog > 0.12 else "ИНИЦИАЛИЗАЦИЯ")
        p.setFont(f_mono(8.0, True, spacing=1.8))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(bx, by - 24, 300, 16), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, cur_label)
        p.setPen(QColor(theme.muted))
        p.drawText(QRectF(bx + bw - 300, by - 24, 300, 16),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                   f"KIN1 ENGINE  ·  BUILD {APP_VERSION}" + ("  ·  WINTER" if theme.winter else ""))
        track = QRectF(bx, by, bw, bh)
        fill_rrect(p, track, bh / 2, QColor("#0a1119"), QColor("#1a2837"), 1.0)
        fill_w = max(0.0, bw * prog)
        if fill_w > 4:
            inner = QRectF(bx + 1.5, by + 1.5, max(4.0, fill_w - 3.0), bh - 3.0)
            fg = QLinearGradient(bx, 0, bx + max(bw, 200), 0)
            fg.setColorAt(0.0, QColor(theme.accent))
            fg.setColorAt(1.0, QColor(theme.accent2))
            p.save()
            path = rrect(inner, inner.height() / 2)
            p.setPen(QPen(qc(theme.accent, 0.30), 3.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(inner.adjusted(-0.8, -0.8, 0.8, 0.8), (bh + 1) / 2, (bh + 1) / 2)
            p.fillPath(path, QBrush(fg))
            # бегущий блик внутри заполнения
            p.setClipPath(path, Qt.ClipOperation.IntersectClip)
            sh = (t * 0.55) % 1.0
            shx = inner.left() - 90 + sh * (inner.width() + 180)
            sg2 = QLinearGradient(shx, 0, shx + 70, 0)
            sg2.setColorAt(0.0, qc("#ffffff", 0.0))
            sg2.setColorAt(0.5, qc("#ffffff", 0.42))
            sg2.setColorAt(1.0, qc("#ffffff", 0.0))
            p.fillRect(QRectF(shx, inner.top(), 70, inner.height()), QBrush(sg2))
            p.restore()
            # светящийся кончик
            ex2 = bx + fill_w
            draw_blob(p, ex2, by + bh / 2, 16, theme.accent, 0.55)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#ffffff"))
            p.drawEllipse(QPointF(min(ex2, bx + bw - 3), by + bh / 2), 3.0, 3.0)

        p.setFont(f_mono(7.6, True, spacing=0.8))
        p.setPen(QColor(theme.muted))
        p.drawText(QRectF(bx, H - 58, 520, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   "F2–F9  ·  ГОРЯЧИЕ КЛАВИШИ АКТИВНЫ ПОСЛЕ ЗАПУСКА")
        p.drawText(QRectF(bx + bw - 320, H - 58, 320, 18),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                   "НЕ ЗАКРЫВАЙТЕ ОКНО")

        # ---------- консоль инжекта ----------
        px, py, pw, ph = W - 470.0, 92.0, 424.0, 566.0
        if px > 640:
            panel = QRectF(px, py, pw, ph)
            p.save()
            p.setPen(QPen(qc(theme.accent, 0.06), 8.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(panel.adjusted(1, 1, -1, -1), 17, 17)
            p.restore()
            fill_rrect(p, panel, 16, QColor(7, 12, 18, 232), QColor("#1b2836"), 1.0)
            # шапка консоли
            for k, colr in enumerate(("#ff5f57", "#febc2e", "#28c840")):
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(colr, 0.85))
                p.drawEllipse(QPointF(px + 20 + k * 15, py + 21), 4.0, 4.0)
            p.setFont(f_mono(8.2, True, spacing=1.2))
            p.setPen(QColor(theme.dim))
            p.drawText(QRectF(px + 66, py + 8, 200, 26), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                       "inject.log")
            live = 0.5 + 0.5 * math.sin(t * 5.0)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(theme.accent, 0.25 + 0.25 * live))
            p.drawEllipse(QPointF(px + pw - 58, py + 21), 5.0, 5.0)
            p.setBrush(QColor(theme.accent))
            p.drawEllipse(QPointF(px + pw - 58, py + 21), 2.4, 2.4)
            p.setFont(f_mono(7.6, True, spacing=1.4))
            p.setPen(QColor(theme.accent))
            p.drawText(QRectF(px + pw - 108, py + 8, 42, 26),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, "LIVE")
            p.setPen(QPen(QColor("#17232f"), 1.0))
            p.drawLine(QPointF(px + 1, py + 42), QPointF(px + pw - 1, py + 42))

            line_h = 21.0
            max_lines = int((ph - 60) / line_h)
            vis = self._logs[-max_lines:]
            ty0 = py + 54
            p.setClipPath(rrect(QRectF(px + 2, py + 44, pw - 4, ph - 46), 14), Qt.ClipOperation.IntersectClip)
            for n, lg in enumerate(vis):
                a = clamp((el - lg["t"]) / 0.20)
                if a <= 0.01:
                    continue
                ox = (1.0 - a) * 12.0
                yy = ty0 + n * line_h
                kind = lg["kind"]
                tcol = {"ok": theme.ok, "warn": theme.warn, "info": theme.accent2}.get(kind, theme.dim)
                p.save()
                p.setOpacity(a)
                p.setFont(f_mono(7.6))
                p.setPen(QColor("#40536a"))
                p.drawText(QRectF(px + 16 + ox, yy, 58, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                           f"[{lg['t']:5.2f}s]")
                p.setFont(f_mono(7.8, True))
                p.setPen(QColor(tcol))
                p.drawText(QRectF(px + 76 + ox, yy, 46, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                           f"[{lg['tag']}]")
                p.setPen(QColor(theme.dim))
                p.drawText(QRectF(px + 124 + ox, yy, 40, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                           lg["scope"].upper())
                p.setFont(f_mono(8.0))
                p.setPen(QColor("#c8d4e2"))
                fm = QFontMetricsF(p.font())
                msg = fm.elidedText(lg["text"], Qt.TextElideMode.ElideRight, pw - 138 - 16)
                p.drawText(QRectF(px + 162 + ox, yy, pw - 176, 18),
                           Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, msg)
                p.restore()
            # курсор в конце
            ly = ty0 + len(vis) * line_h
            if ly < py + ph - 16 and int(t * 2.2) % 2 == 0:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(theme.accent, 0.85))
                p.drawRect(QRectF(px + 16, ly + 3, 7, 12))

        # ---------- финальная вспышка ----------
        if self._done:
            k = clamp((el - self._done_at) / 0.62)
            fl = (1.0 - k) ** 2
            if fl > 0.01:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(theme.accent, 0.10 * fl))
                p.drawRect(QRectF(0, 0, W, H))

        # рамка окна
        p.setClipping(False)
        p.setPen(QPen(qc("#ffffff", 0.09), 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(0.5, 0.5, W - 1, H - 1), 20, 20)


# ===================== HERO PANEL (HOME) =====================
def paint_action_button(p, r, text, primary, hov, press):
    hov = clamp(hov)
    press = clamp(press)
    rr = QRectF(r.left(), r.top() + press * 1.2, r.width(), r.height() - press * 1.2)
    rad = 11.0
    if primary:
        if hov > 0.01:
            p.setPen(QPen(qc(theme.accent, 0.10 + 0.16 * hov), 4.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(rr.adjusted(-1, -1, 1, 1), rad + 1.5, rad + 1.5)
        c1 = mixc(theme.accent, "#ffffff", 0.14 * hov)
        c2 = mixc(mixc(theme.accent, theme.accent2, 0.60), "#ffffff", 0.12 * hov)
        if press > 0.01:
            c1 = mixc(c1, "#000000", 0.12 * press)
            c2 = mixc(c2, "#000000", 0.12 * press)
        g = QLinearGradient(rr.topLeft(), rr.topRight())
        g.setColorAt(0.0, c1)
        g.setColorAt(1.0, c2)
        fill_rrect(p, rr, rad, QBrush(g))
        p.setPen(QPen(qc("#ffffff", 0.30), 1.0))
        p.drawLine(QPointF(rr.left() + rad, rr.top() + 1.3), QPointF(rr.right() - rad, rr.top() + 1.3))
        p.setFont(f_ui(8.5, QFont.Weight.Bold, spacing=1.0))
        p.setPen(QColor("#06100a"))
    else:
        fill = qc("#ffffff", 0.040 + 0.045 * hov)
        border = mixc(theme.border, theme.accent, 0.15 + 0.55 * hov)
        fill_rrect(p, rr, rad, fill, border, 1.0)
        p.setFont(f_ui(8.5, QFont.Weight.DemiBold, spacing=1.0))
        p.setPen(mixc(theme.text2, "#ffffff", hov))
    p.drawText(rr, Qt.AlignmentFlag.AlignCenter, text)


HERO_HEADLINES = {
    "LINKED": ("Система активна", "Оверлей работает · цели подсвечиваются в реальном времени"),
    "SCANNING": ("Сканирование…", "Ищем процесс cs2.exe и модуль client.dll"),
    "NO TARGET": ("Ожидание cs2.exe", "Запусти CS2 — подключение произойдёт автоматически"),
    "OPEN FAILED": ("Нет доступа к процессу", "Запусти приложение от имени администратора"),
    "CLIENT MISSING": ("client.dll не найден", "Игра ещё не загрузила модуль — ждём"),
    "LOST": ("Связь потеряна", "Нажми «Переподключиться», чтобы попробовать снова"),
    "ERR": ("Ошибка чтения", "Нажми «Переподключиться», чтобы попробовать снова"),
    "OFFLINE": ("Ожидание подключения", "Нажми «Переподключиться», чтобы начать поиск"),
}


class HeroPanel(QWidget):
    reattach = pyqtSignal()
    open_esp = pyqtSignal()

    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self._st = {"state": "OFFLINE"}
        self.drawn = 0
        self._shown_from = 0.0
        self._shown_to = 0.0
        self._shown_t0 = 0.0
        self._hover_idx = -1
        self._hov = [0.0, 0.0]
        self._prs = [0.0, 0.0]
        self._t0 = time.perf_counter()
        self._bg_cache = None
        self._bg_key = None
        self.setFixedHeight(220)
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.ArrowCursor)
        self._timer = QTimer(self)
        self._timer.setInterval(16)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self.update)

    def showEvent(self, e):
        super().showEvent(e)
        self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def set_status(self, st):
        self._st = dict(st)
        self.update()

    def set_drawn(self, n):
        if n != self.drawn:
            self._shown_from = self._shown_value()
            self._shown_to = float(int(n))
            self._shown_t0 = time.perf_counter()
            self.drawn = int(n)
            self.update()

    def _shown_value(self):
        if self._shown_t0 <= 0.0:
            return float(self._shown_to)
        k = clamp((time.perf_counter() - self._shown_t0) / 0.35)
        return self._shown_from + (self._shown_to - self._shown_from) * (1.0 - (1.0 - k) ** 3)

    def _btn_rects(self):
        w = float(self.width())
        return [QRectF(w - 28 - 206, 56, 206, 40), QRectF(w - 28 - 206, 106, 206, 40)]

    def _hit(self, pos):
        for i, r in enumerate(self._btn_rects()):
            if r.contains(pos):
                return i
        return -1

    def mouseMoveEvent(self, e):
        i = self._hit(e.position())
        if i != self._hover_idx:
            self._hover_idx = i
            self.setCursor(Qt.CursorShape.PointingHandCursor if i >= 0 else Qt.CursorShape.ArrowCursor)
            for k in range(2):
                start_anim(self, f"_ha{k}", self._hov[k], 1.0 if k == i else 0.0,
                           lambda v, kk=k: self._set_hov(kk, v), 160)

    def leaveEvent(self, e):
        self._hover_idx = -1
        self.setCursor(Qt.CursorShape.ArrowCursor)
        for k in range(2):
            start_anim(self, f"_ha{k}", self._hov[k], 0.0,
                       lambda v, kk=k: self._set_hov(kk, v), 190)

    def _set_hov(self, k, v):
        self._hov[k] = v
        self.update()

    def _set_prs(self, k, v):
        self._prs[k] = v
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            i = self._hit(e.position())
            if i >= 0:
                start_anim(self, f"_pa{i}", self._prs[i], 1.0, lambda v, kk=i: self._set_prs(kk, v), 80)

    def mouseReleaseEvent(self, e):
        i = self._hit(e.position())
        for k in range(2):
            if self._prs[k] > 0:
                start_anim(self, f"_pa{k}", self._prs[k], 0.0, lambda v, kk=k: self._set_prs(kk, v), 190)
        if i >= 0 and e.button() == Qt.MouseButton.LeftButton and self._prs[i] > 0.2:
            if i == 0:
                self.reattach.emit()
            else:
                self.open_esp.emit()

    def _bg_pixmap(self, w, h):
        key = (int(w), int(h), round(float(self.devicePixelRatioF()), 2),
               theme.accent, theme.accent2, bool(theme.winter),
               theme.card, theme.card2, theme.border)
        if self._bg_cache is not None and self._bg_key == key:
            return self._bg_cache
        if w < 20 or h < 20:
            return None
        dpr = max(1.0, float(self.devicePixelRatioF()))
        pm = QPixmap(max(1, int(round(w * dpr))), max(1, int(round(h * dpr))))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)
        bp = QPainter(pm)
        bp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        path = rrect(r, 18)
        g = QLinearGradient(0, 0, w * 0.8, h)
        g.setColorAt(0.0, mixc(theme.card, theme.accent, 0.09))
        g.setColorAt(0.45, QColor("#0e1622"))
        g.setColorAt(1.0, QColor(theme.card2))
        bp.fillPath(path, QBrush(g))
        bp.save()
        bp.setClipPath(path)
        draw_blob(bp, 40, 0, 300, theme.accent, 0.10)
        draw_blob(bp, w * 0.72, h + 40, 320, theme.accent2, 0.07)
        # декоративные окружности справа
        for k in range(4):
            bp.setPen(QPen(qc(theme.accent, 0.055 - k * 0.011), 1.0))
            bp.setBrush(Qt.BrushStyle.NoBrush)
            bp.drawEllipse(QPointF(w - 96, 110), 70 + k * 34, 70 + k * 34)
        draw_dot_grid(bp, QRectF(w - 520, 0, 540, h), 26, 0.06)
        if theme.winter:
            draw_blob(bp, w, h, 300, "#8fd8ff", 0.085)
        bp.restore()
        bp.setPen(QPen(mixc(theme.border, theme.accent, 0.34), 1.0))
        bp.setBrush(Qt.BrushStyle.NoBrush)
        bp.drawPath(path)
        hl = QLinearGradient(r.left() + 24, 0, r.right() - 24, 0)
        hl.setColorAt(0.0, qc(theme.accent, 0.0))
        hl.setColorAt(0.3, qc(theme.accent, 0.55))
        hl.setColorAt(1.0, qc("#ffffff", 0.0))
        bp.setPen(QPen(QBrush(hl), 1.4))
        bp.drawLine(QPointF(r.left() + 24, 2.2), QPointF(r.right() - 24, 2.2))
        bp.end()
        self._bg_cache = pm
        self._bg_key = key
        return pm

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        w, h = float(self.width()), float(self.height())
        t = time.perf_counter() - self._t0
        base = self._bg_pixmap(w, h)
        if base is not None:
            p.drawPixmap(0, 0, base)
        # живой световой скан по hero-панели
        p.save()
        p.setClipPath(rrect(QRectF(0.5, 0.5, w - 1, h - 1), 18))
        sweep_x = ((t * 0.12) % 1.4 - 0.2) * w
        sg = QLinearGradient(sweep_x - 90.0, 0.0, sweep_x + 90.0, 0.0)
        sg.setColorAt(0.0, qc(theme.accent, 0.0))
        sg.setColorAt(0.5, qc(theme.accent, 0.075))
        sg.setColorAt(1.0, qc(theme.accent, 0.0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(sg))
        p.drawRect(QRectF(sweep_x - 90.0, 0.0, 180.0, h))
        p.restore()
        if theme.winter:
            p.save()
            p.setClipPath(rrect(QRectF(0.5, 0.5, w - 1, h - 1), 18))
            draw_snowflake(p, w - 152, 68, 17, "#e6f5ff", 0.13, rot=t * 0.16, width=1.1)
            draw_snowflake(p, w - 58, h - 40, 27, "#e6f5ff", 0.11, rot=-t * 0.12 + 0.4, width=1.2)
            p.restore()
            btxt = f"С НОВЫМ {WINTER_YEAR} ГОДОМ"
            bfw = QFontMetricsF(f_mono(6.6, True, spacing=1.1)).horizontalAdvance(btxt) + 40
            draw_holiday_badge(p, w - 24 - bfw, 26, btxt, t, height=24, fs=6.6)

        # -------- кольцо статуса --------
        st = self._st.get("state", "OFFLINE")
        col = QColor(state_color(st))
        cx, cy, R = 106.0, 112.0, 62.0
        p.setBrush(Qt.BrushStyle.NoBrush)
        rr = QRectF(cx - R - 14, cy - R - 14, (R + 14) * 2, (R + 14) * 2)
        p.setPen(pen_c(qc(col, 0.50), 1.7))
        p.drawArc(rr, int((-t * 65) * 16), int(58 * 16))
        p.setPen(pen_c(qc(theme.accent2, 0.42), 1.7))
        p.drawArc(rr, int((180 - t * 65) * 16), int(58 * 16))
        for k in range(2):
            ang = math.radians(t * (48 + k * 36) + k * 180)
            ox, oy = cx + math.cos(ang) * (R + 14), cy + math.sin(ang) * (R + 14)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(col if k == 0 else theme.accent2, 0.9))
            p.drawEllipse(QPointF(ox, oy), 2.2, 2.2)
        # трек
        p.setPen(QPen(QColor("#15212e"), 9.0))
        p.drawEllipse(QPointF(cx, cy), R, R)
        if st in ("LINKED", "SCANNING"):
            cg = QConicalGradient(QPointF(cx, cy), -t * 70)
            cg.setColorAt(0.0, col)
            cg.setColorAt(0.55, QColor(theme.accent2))
            cg.setColorAt(1.0, col)
            span = 360 if st == "LINKED" else 110
            p.setPen(QPen(QBrush(cg), 9.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(QRectF(cx - R, cy - R, R * 2, R * 2), int((-t * 40) * 16), int(-span * 16))
        else:
            # спокойный пунктир ожидания
            p.setPen(pen_c(qc(col, 0.55), 3.0))
            for k in range(12):
                a0 = k * 30 + t * 14
                p.drawArc(QRectF(cx - R, cy - R, R * 2, R * 2), int(a0 * 16), int(10 * 16))
        ig = QRadialGradient(QPointF(cx - 12, cy - 16), R * 1.2)
        ig.setColorAt(0.0, QColor("#131f2d"))
        ig.setColorAt(1.0, QColor("#080e15"))
        p.setPen(QPen(qc(col, 0.28), 1.0))
        p.setBrush(QBrush(ig))
        p.drawEllipse(QPointF(cx, cy), R - 9, R - 9)
        if st == "LINKED":
            num = str(int(round(self._shown_value())))
            ncol = QColor(theme.text)
        else:
            num = "—"
            ncol = QColor(theme.dim)
        p.setFont(f_mono(27.0, True, spacing=0.5))
        p.setPen(ncol)
        p.drawText(QRectF(cx - R, cy - 31, R * 2, 38), Qt.AlignmentFlag.AlignCenter, num)
        p.setFont(f_mono(6.8, True, spacing=1.8))
        p.setPen(QColor(theme.dim))
        p.drawText(QRectF(cx - R, cy + 10, R * 2, 16), Qt.AlignmentFlag.AlignCenter, "В КАДРЕ")

        # -------- текстовая часть --------
        tx = 204.0
        tpill = QRectF(tx, 30, 158, 24)
        fill_rrect(p, tpill, 12, qc(col, 0.10), qc(col, 0.34), 1.0)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(col)
        p.drawEllipse(QPointF(tx + 14, tpill.center().y()), 3.2, 3.2)
        p.setFont(f_mono(7.0, True, spacing=1.5))
        p.setPen(mixc(col, "#ffffff", 0.30))
        p.drawText(QRectF(tx + 24, tpill.top(), 130, tpill.height()),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, "СТАТУС СИСТЕМЫ")

        head, sub = HERO_HEADLINES.get(st, HERO_HEADLINES["OFFLINE"])
        p.setFont(f_ui(19.5, QFont.Weight.Bold, spacing=0.1))
        p.setPen(QColor(theme.text))
        p.drawText(QRectF(tx, 60, w - tx - 250, 34),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, head)
        p.setFont(f_ui(9.4))
        p.setPen(QColor(theme.dim))
        fm = QFontMetricsF(p.font())
        sub_txt = fm.elidedText(sub, Qt.TextElideMode.ElideRight, w - tx - 250)
        p.drawText(QRectF(tx, 96, w - tx - 250, 22),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, sub_txt)

        pid = int(self._st.get("pid", 0) or 0)
        client = int(self._st.get("client", 0) or 0)
        ent = int(self._st.get("entity", 0) or 0)
        p.setFont(f_mono(8.4))
        p.setPen(QColor(theme.dim))
        l1 = f"cs2.exe  ·  pid {pid}" if pid else "cs2.exe  ·  не найден"
        l2 = (f"client.dll 0x{client:X}  ·  entity 0x{ent:X}" if client
              else "client.dll —  ·  entity —")
        p.drawText(QRectF(tx, 124, 420, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, l1)
        p.drawText(QRectF(tx, 142, 420, 18), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, l2)

        chips = ["READ-ONLY RPM", "OVERLAY · TOPMOST",
                 f"FOV {int(self.cfg.get('fov_radius', 120))}px" if self.cfg.get("fov_circle") else "FOV RING · OFF"]
        chx = tx
        fchip = f_mono(7.0, True, spacing=1.0)
        for c in chips:
            cw = QFontMetricsF(fchip).horizontalAdvance(c) + 22
            cr = QRectF(chx, 174, cw, 24)
            fill_rrect(p, cr, 12, qc("#ffffff", 0.030), qc("#ffffff", 0.065), 1.0)
            p.setFont(fchip)
            p.setPen(QColor(theme.dim))
            p.drawText(cr, Qt.AlignmentFlag.AlignCenter, c)
            chx += cw + 8

        # -------- кнопки --------
        rects = self._btn_rects()
        paint_action_button(p, rects[0], "ПЕРЕПОДКЛЮЧИТЬСЯ", True, self._hov[0], self._prs[0])
        paint_action_button(p, rects[1], "НАСТРОЙКИ ВИЗУАЛОВ", False, self._hov[1], self._prs[1])
        p.setFont(f_mono(6.8, True, spacing=1.2))
        p.setPen(QColor(theme.muted))
        p.drawText(QRectF(rects[1].left(), rects[1].bottom() + 10, rects[1].width(), 14),
                   Qt.AlignmentFlag.AlignCenter, "ESP · МАРКЕРЫ · ТРАССИРОВКА")


class Aurora(QWidget):
    """Живой фон основного меню: медленно плывущие цветовые пятна и сетка."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._t0 = time.perf_counter()
        self._base_cache = None
        self._base_key = None
        self._timer = QTimer(self)
        self._timer.setInterval(50)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self.update)

    def showEvent(self, e):
        super().showEvent(e)
        self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def _base_pixmap(self, w, h):
        key = (int(w), int(h), round(float(self.devicePixelRatioF()), 2),
               bool(theme.winter), theme.accent, theme.accent2)
        if self._base_cache is not None and self._base_key == key:
            return self._base_cache
        if w < 20 or h < 20:
            return None
        dpr = max(1.0, float(self.devicePixelRatioF()))
        pm = QPixmap(int(w * dpr), int(h * dpr))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)
        bp = QPainter(pm)
        bp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        bp.setClipPath(rrect(QRectF(0, 0, w, h), 18))
        if theme.winter:
            draw_frost(bp, w, h, 0.9, flakes=False)
        draw_dot_grid(bp, QRectF(0, 0, w, h), 38, 0.040)
        bp.end()
        self._base_cache = pm
        self._base_key = key
        return pm

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        t = time.perf_counter() - self._t0
        p.setClipPath(rrect(QRectF(0, 0, w, h), 18))
        draw_blob(p, w * 0.18 + math.sin(t * 0.22) * 90, h * 0.06 + math.cos(t * 0.18) * 40,
                  470, theme.accent, 0.075)
        draw_blob(p, w * 0.86 + math.cos(t * 0.17) * 70, h * 0.42 + math.sin(t * 0.21) * 80,
                  420, theme.accent2, 0.050)
        draw_blob(p, w * 0.42 + math.sin(t * 0.14) * 60, h * 1.02, 520, theme.accent, 0.040)
        base = self._base_pixmap(w, h)
        if base is not None:
            p.drawPixmap(0, 0, base)


# ===================== MESSENGER / SUPPORT UI (0.8.4) =====================
def initials_of(name, n=2):
    s = "".join(ch for ch in str(name or "").strip() if ch.isalnum())
    return (s[:n] or "K1").upper()


def avatar_gradient(hexv):
    g = QLinearGradient(0, 0, 40, 40)
    g.setColorAt(0.0, mixc(hexv, "#ffffff", 0.22))
    g.setColorAt(1.0, mixc(hexv, "#000000", 0.18))
    return g


def draw_sticker(p, rect, st, alpha=1.0, rot=0.0):
    """Стикер: тёплая новогодняя карточка с крупным символом и подписью."""
    if alpha <= 0.01:
        return
    p.save()
    p.setOpacity(clamp(alpha))
    if rot:
        p.translate(rect.center())
        p.rotate(rot)
        rect = QRectF(-rect.width() / 2, -rect.height() / 2, rect.width(), rect.height())
    bg = str(st.get("bg", "#2c5d8f"))
    fg = str(st.get("fg", "#ffffff"))
    g = QRadialGradient(rect.center().x() - rect.width() * 0.18, rect.top() + rect.height() * 0.16, rect.width() * 1.25)
    g.setColorAt(0.0, mixc(bg, "#ffffff", 0.26))
    g.setColorAt(0.62, QColor(bg))
    g.setColorAt(1.0, mixc(bg, "#000000", 0.32))
    path = rrect(rect.adjusted(0.5, 0.5, -0.5, -0.5), min(rect.width(), rect.height()) * 0.20)
    p.fillPath(path, QBrush(g))
    p.setPen(QPen(qc("#ffffff", 0.30), 1.2))
    p.drawPath(path)
    # снежинки-искры по углам
    draw_snowflake(p, rect.left() + rect.width() * 0.16, rect.top() + rect.height() * 0.17,
                   rect.width() * 0.085, "#ffffff", 0.45, rot=0.2, width=1.0)
    draw_snowflake(p, rect.right() - rect.width() * 0.15, rect.bottom() - rect.height() * 0.26,
                   rect.width() * 0.06, "#ffffff", 0.32, rot=-0.3, width=0.9)
    glyph = str(st.get("glyph", "❄"))[:4] or "❄"
    gf = QFont("Segoe UI Emoji")
    gf.setPointSizeF(max(11.0, rect.height() * 0.34))
    p.setFont(gf)
    p.setPen(QColor(fg))
    p.drawText(QRectF(rect.left(), rect.top() + rect.height() * 0.06, rect.width(), rect.height() * 0.64),
               Qt.AlignmentFlag.AlignCenter, glyph)
    label = str(st.get("label", "") or "").strip()
    if label:
        p.setFont(f_ui(max(6.8, min(8.6, rect.height() * 0.105)), QFont.Weight.DemiBold))
        p.setPen(qc(fg, 0.92))
        p.drawText(QRectF(rect.left() + 5, rect.bottom() - rect.height() * 0.26, rect.width() - 10, rect.height() * 0.20),
                   Qt.AlignmentFlag.AlignCenter, label[:18])
    p.restore()


def format_day(ts):
    try:
        d = datetime.fromtimestamp(float(ts)).date()
    except Exception:
        return "Сегодня"
    today = datetime.now().date()
    delta = (today - d).days
    if delta == 0:
        return "Сегодня"
    if delta == 1:
        return "Вчера"
    return d.strftime("%d.%m.%Y")


class ChatView(QWidget):
    """Лента сообщений: пузыри, стикеры, системные заметки, плавная прокрутка колесом."""

    def __init__(self, mode="support", parent=None):
        super().__init__(parent)
        self.mode = mode
        self.messages = []
        self._items = []
        self._content_h = 0.0
        self._scroll = 0.0
        self._stick = True
        self._t0 = time.perf_counter()
        self.empty_title = "Начни диалог"
        self.empty_sub = "Сообщения появятся здесь"
        self.empty_glyph = "✉"
        self.setMinimumHeight(220)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)

    def set_messages(self, msgs):
        self.messages = list(msgs) if msgs is not None else []
        self._relayout()
        self.scroll_to_bottom()
        self.update()

    def add_message(self, msg):
        mine = msg.get("role") == "me"
        at_bottom = self._stick
        self.messages.append(msg)
        self._relayout()
        if mine or at_bottom:
            self.scroll_to_bottom()
        self.update()

    def replace_message(self, msg_id, **changes):
        for m in self.messages:
            if m.get("id") == msg_id:
                m.update(changes)
                break
        self._relayout()
        self.update()

    def scroll_to_bottom(self):
        self._stick = True
        self._scroll = 0.0
        self.update()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._relayout()

    def wheelEvent(self, e):
        dy = e.angleDelta().y()
        if not dy:
            return
        self._scroll = clamp(self._scroll + dy * 0.55, 0.0, max(0.0, self._content_h - self.height()))
        self._stick = self._scroll <= 0.5
        self.update()

    def _relayout(self):
        w = float(max(200, self.width()))
        pad = 12.0
        avail = w - pad * 2
        max_b = min(max(170.0, avail * 0.70), 430.0)
        f_txt = f_ui(9.4)
        f_sys = f_ui(8.2)
        fm_t = QFontMetricsF(f_txt)
        fm_s = QFontMetricsF(f_sys)
        items = []
        y = 8.0
        prev_day = None
        for m in self.messages:
            if not isinstance(m, dict):
                continue
            ts = float(m.get("ts", 0) or 0)
            if ts > 0:
                day = format_day(ts)
                if day != prev_day:
                    items.append({"kind": "day", "text": day, "y": y})
                    y += 26.0
                    prev_day = day
            role = str(m.get("role", "them"))
            if role == "sys":
                text = str(m.get("text", ""))
                wr = min(avail - 24, 430.0)
                br = fm_s.boundingRect(QRectF(0, 0, wr - 22, 2000),
                                       int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignHCenter), text)
                h = br.height() + 12
                bw = min(wr, br.width() + 34)
                items.append({"kind": "sys", "m": m, "rect": QRectF((w - bw) / 2, y, bw, h)})
                y += h + 8
                continue
            mine = role == "me"
            st = m.get("sticker") if isinstance(m.get("sticker"), dict) else None
            if st:
                bw, bh = 132.0, 132.0
                if m.get("status"):
                    bh += 12
                x = (w - pad - bw) if mine else (pad + 30)
                items.append({"kind": "sticker", "m": m, "mine": mine, "rect": QRectF(x, y, bw, bh)})
                y += bh + 10
                continue
            text = str(m.get("text", ""))
            br = fm_t.boundingRect(QRectF(0, 0, max_b - 26, 4000),
                                   int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop),
                                   text)
            bw = clamp(br.width() + 26, 52.0, max_b)
            bh = br.height() + 34.0
            x = (w - pad - bw) if mine else (pad + 30)
            items.append({"kind": "msg", "m": m, "mine": mine, "rect": QRectF(x, y, bw, bh)})
            y += bh + 8
        self._items = items
        self._content_h = y + 6
        self._scroll = clamp(self._scroll, 0.0, max(0.0, self._content_h - self.height()))

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        path = rrect(r, 14)
        g = QLinearGradient(0, 0, w * 0.25, h)
        if theme.winter:
            g.setColorAt(0.0, QColor("#0c1a2c"))
            g.setColorAt(0.55, QColor("#0a1626"))
            g.setColorAt(1.0, QColor("#081220"))
        else:
            g.setColorAt(0.0, QColor("#0d141d"))
            g.setColorAt(1.0, QColor("#090e15"))
        p.fillPath(path, QBrush(g))
        p.save()
        p.setClipPath(path)
        # едва заметный зимний узор
        if theme.winter:
            draw_blob(p, w - 24, 8, 170, "#6fbfe8", 0.06)
            draw_snowflake(p, w - 34, 30, 15, "#dff2ff", 0.10, rot=0.3, width=1.0)
        if not self.messages:
            self._paint_empty(p, w, h)
            p.restore()
            p.setPen(QPen(qc("#8fc4e6", 0.20), 1.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)
            p.end()
            return
        if not self._items:
            self._relayout()
        max_scroll = max(0.0, self._content_h - h)
        self._scroll = clamp(self._scroll, 0.0, max_scroll)
        top = max_scroll - self._scroll
        p.translate(0, -top)
        vx0, vx1 = -20.0, w + 20.0
        vy0, vy1 = top - 20.0, top + h + 20.0
        for it in self._items:
            kind = it["kind"]
            if kind == "day":
                yy = it["y"]
                if yy > vy1 or yy < vy0 - 30:
                    continue
                f = f_mono(6.8, True, spacing=1.0)
                p.setFont(f)
                tw = QFontMetricsF(f).horizontalAdvance(it["text"].upper()) + 22
                pill = QRectF((w - tw) / 2, yy, tw, 18)
                fill_rrect(p, pill, 9, qc("#ffffff", 0.05), qc("#ffffff", 0.08), 1.0)
                p.setPen(QColor("#8ea6c0"))
                p.drawText(pill, Qt.AlignmentFlag.AlignCenter, it["text"].upper())
                continue
            rr = it["rect"]
            if rr.bottom() < vy0 or rr.top() > vy1:
                continue
            if kind == "sys":
                m = it["m"]
                pill = rrect(rr, min(12.0, rr.height() / 2))
                p.fillPath(pill, qc("#ffffff", 0.055))
                p.setPen(QPen(qc("#9fc4e4", 0.16), 1.0))
                p.drawPath(pill)
                p.setFont(f_ui(8.2))
                p.setPen(Color_winter_dim())
                p.drawText(rr.adjusted(11, 4, -11, -4),
                           int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignCenter), str(m.get("text", "")))
                continue
            m = it["m"]
            mine = it["mine"]
            ts_txt = time.strftime("%H:%M", time.localtime(float(m.get("ts", 0) or 0)))
            if kind == "sticker":
                draw_sticker(p, QRectF(rr.left(), rr.top(), 118, 118), m.get("sticker") or {})
                st_txt = ts_txt
                col = "#8ea6c0"
                if mine and m.get("status"):
                    if m["status"] == "failed":
                        st_txt += " · не отправлено"
                        col = "#ff9fb0"
                    elif m["status"] == "pending":
                        st_txt += " · отправляется…"
                p.setFont(f_mono(6.7, True))
                p.setPen(QColor(col))
                p.drawText(QRectF(rr.left() + 4, rr.top() + 121, 116, 12),
                           (Qt.AlignmentFlag.AlignRight if mine else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter, st_txt)
                continue
            if not mine:
                # аватар собеседника
                ax, ay = rr.left() - 28.0, rr.top() + 1.0
                ag = QLinearGradient(ax, ay, ax + 24, ay + 24)
                if self.mode == "support":
                    ag.setColorAt(0.0, QColor("#ff6b7c"))
                    ag.setColorAt(1.0, QColor("#b02543"))
                    gly = "✉"
                else:
                    ag.setColorAt(0.0, QColor("#4a7fb5"))
                    ag.setColorAt(1.0, QColor("#274a70"))
                    gly = initials_of(m.get("from") or getattr(self, "peer", ""), 1)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(ag))
                p.drawEllipse(QPointF(ax + 12, ay + 13), 12, 12)
                p.setFont(f_ui(7.2, QFont.Weight.Bold))
                p.setPen(QColor("#ffffff"))
                p.drawText(QRectF(ax, ay + 1, 24, 24), Qt.AlignmentFlag.AlignCenter, gly)
            bubble = rrect(rr, 14)
            if mine:
                c1 = mixc(theme.accent, "#ffffff", 0.16)
                c2 = mixc(mixc(theme.accent, theme.accent2, 0.55), "#ffffff", 0.04)
                if theme.winter:
                    c1 = mixc(c1, "#ffe9c9", 0.10)
                    c2 = mixc(c2, "#bcd9f2", 0.12)
                bg = QLinearGradient(rr.topLeft(), rr.bottomRight())
                bg.setColorAt(0.0, c1)
                bg.setColorAt(1.0, c2)
                p.fillPath(bubble, QBrush(bg))
                txt_col = QColor("#0a1622") if luminance(hexof(c1)) > 0.55 else QColor("#ffffff")
                meta_col = QColor(txt_col.red(), txt_col.green(), txt_col.blue(), 150)
            else:
                bg = QLinearGradient(rr.topLeft(), rr.bottomLeft())
                bg.setColorAt(0.0, QColor("#1a3049"))
                bg.setColorAt(1.0, QColor("#122337"))
                p.fillPath(bubble, QBrush(bg))
                p.setPen(QPen(qc("#8fc4e6", 0.20), 1.0))
                p.drawPath(bubble)
                txt_col = QColor("#eef5fd")
                meta_col = QColor("#9fb6cd")
            p.setFont(f_ui(9.4))
            p.setPen(txt_col)
            p.drawText(rr.adjusted(13, 7, -13, -18),
                       int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop),
                       str(m.get("text", "")))
            p.setFont(f_mono(6.6, True))
            meta = ts_txt
            if mine and m.get("status"):
                meta += {"pending": "  ·  отправляется…", "failed": "  ·  не отправлено"}.get(m["status"], "  ·  доставлено")
            p.setPen(QColor("#ff9fb0") if (mine and m.get("status") == "failed") else meta_col)
            p.drawText(rr.adjusted(10, rr.height() - 17, -11, -2),
                       Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, meta)
        p.restore()
        p.setPen(QPen(qc("#8fc4e6", 0.20), 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)
        p.end()

    def _paint_empty(self, p, w, h):
        cx, cy = w / 2, h / 2 - 14
        t = time.perf_counter() - self._t0
        draw_snowflake(p, cx, cy - 18, 26 + 2.0 * math.sin(t * 1.6), "#dff2ff", 0.55, rot=t * 0.18, width=1.4, glow=True)
        p.setFont(f_ui(11.0, QFont.Weight.DemiBold))
        p.setPen(QColor("#dce9f7"))
        p.drawText(QRectF(0, cy + 22, w, 24), Qt.AlignmentFlag.AlignCenter, self.empty_title)
        p.setFont(f_ui(8.6))
        p.setPen(QColor("#7f96ae"))
        p.drawText(QRectF(20, cy + 48, w - 40, 40),
                   int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignHCenter), self.empty_sub)


def Color_winter_dim():
    return QColor("#93aac2")


class RoundButton(QWidget):
    clicked = pyqtSignal()

    def __init__(self, glyph="➤", kind="primary", size=38, parent=None):
        super().__init__(parent)
        self._glyph = glyph
        self._kind = kind
        self._hover = 0.0
        self._down = False
        self._enabled = True
        self.setFixedSize(size, size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def set_glyph(self, g):
        self._glyph = g
        self.update()

    def set_enabled_btn(self, on):
        self._enabled = bool(on)
        self.setCursor(Qt.CursorShape.PointingHandCursor if on else Qt.CursorShape.ArrowCursor)
        self.update()

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, lambda v: (setattr(self, "_hover", v), self.update()), 140)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, lambda v: (setattr(self, "_hover", v), self.update()), 180)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self._enabled:
            self._down = True
            self.update()

    def mouseReleaseEvent(self, e):
        was = self._down
        self._down = False
        self.update()
        if was and self._enabled and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        hov = clamp(self._hover) if self._enabled else 0.0
        r = QRectF(2, 2 + (1.0 if self._down else 0.0), w - 4, h - 4)
        if not self._enabled:
            p.setOpacity(0.45)
        if self._kind == "primary":
            g = QLinearGradient(r.topLeft(), r.topRight())
            g.setColorAt(0.0, mixc(theme.accent, "#ffffff", 0.12 + 0.12 * hov))
            g.setColorAt(1.0, mixc(theme.accent, theme.accent2, 0.55))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(g))
            p.drawEllipse(r)
            p.setPen(QColor("#0a1622") if luminance(theme.accent) > 0.55 else QColor("#ffffff"))
        elif self._kind == "call":
            g = QLinearGradient(r.topLeft(), r.topRight())
            g.setColorAt(0.0, mixc("#3ddc8a", "#ffffff", 0.15 + 0.12 * hov))
            g.setColorAt(1.0, mixc("#2bb673", "#1c8f5a", 0.4))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(g))
            p.drawEllipse(r)
            p.setPen(QColor("#052015"))
        else:
            fill_rrect(p, r, r.height() / 2, qc("#ffffff", 0.05 + 0.06 * hov), qc("#9fc4e4", 0.28 + 0.25 * hov), 1.0)
            p.setPen(QColor("#dce9f7"))
        f = QFont("Segoe UI Symbol")
        f.setPointSizeF(10.5 if self._kind != "primary" else 9.5)
        f.setBold(True)
        p.setFont(f)
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, self._glyph)


class ChatInput(QFrame):
    submitted = pyqtSignal(str)
    stickerToggled = pyqtSignal()

    def __init__(self, placeholder="Сообщение…", with_sticker=False, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._with_sticker = bool(with_sticker)
        h = QHBoxLayout(self)
        h.setContentsMargins(12, 7, 8, 7)
        h.setSpacing(8)
        self.edit = QLineEdit()
        self.edit.setObjectName("chatEdit")
        self.edit.setPlaceholderText(placeholder)
        self.edit.setMaxLength(1500)
        self.edit.returnPressed.connect(self._submit)
        h.addWidget(self.edit, 1)
        if self._with_sticker:
            self.btn_sticker = RoundButton("☺", "ghost", 36)
            self.btn_sticker.setToolTip("Стикеры")
            self.btn_sticker.clicked.connect(self.stickerToggled.emit)
            h.addWidget(self.btn_sticker)
        self.btn_send = RoundButton("➤", "primary", 36)
        self.btn_send.setToolTip("Отправить (Enter)")
        self.btn_send.clicked.connect(self._submit)
        h.addWidget(self.btn_send)

    def _submit(self):
        text = self.edit.text().strip()
        if not text or not self.edit.isEnabled():
            return
        self.edit.clear()
        self.submitted.emit(text)

    def set_enabled_input(self, on):
        self.edit.setEnabled(bool(on))
        self.btn_send.set_enabled_btn(bool(on))
        if self._with_sticker:
            self.btn_sticker.set_enabled_btn(bool(on))

    def set_placeholder(self, text):
        self.edit.setPlaceholderText(text)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        r = QRectF(0.5, 0.5, self.width() - 1, self.height() - 1)
        g = QLinearGradient(0, 0, 0, self.height())
        g.setColorAt(0.0, QColor("#122538"))
        g.setColorAt(1.0, QColor("#0d1c2d"))
        fill_rrect(p, r, r.height() / 2, QBrush(g), qc("#8fc4e6", 0.28), 1.0)


class ChatList(QWidget):
    """Список диалогов: аватары, превью, время, непрочитанные и присутствие."""

    selected = pyqtSignal(str)

    ROW_H = 64

    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows = []
        self._sel = ""
        self._hover_i = -1
        self._scroll = 0.0
        self._t0 = time.perf_counter()
        self.setMouseTracking(True)
        self.setMinimumHeight(210)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_rows(self, rows):
        self._rows = list(rows)
        self._scroll = clamp(self._scroll, 0.0, max(0.0, len(self._rows) * self.ROW_H - self.height()))
        self.update()

    def set_selected(self, nick):
        self._sel = nick or ""
        self.update()

    def wheelEvent(self, e):
        if len(self._rows) * self.ROW_H <= self.height():
            return
        self._scroll = clamp(self._scroll - e.angleDelta().y() * 0.5, 0.0,
                             max(0.0, len(self._rows) * self.ROW_H - self.height()))
        self.update()

    def mouseMoveEvent(self, e):
        i = int((e.position().y() + self._scroll) // self.ROW_H)
        self._hover_i = i if 0 <= i < len(self._rows) else -1
        self.update()

    def leaveEvent(self, e):
        self._hover_i = -1
        self.update()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            i = int((e.position().y() + self._scroll) // self.ROW_H)
            if 0 <= i < len(self._rows):
                self.selected.emit(self._rows[i]["nick"])

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        if not self._rows:
            p.setFont(f_ui(8.8))
            p.setPen(QColor("#7f96ae"))
            p.drawText(QRectF(8, 20, w - 16, 60),
                       int(Qt.TextFlag.TextWordWrap | Qt.AlignmentFlag.AlignHCenter),
                       "Диалогов пока нет.\nВведи ник и нажми «Написать по нику» — начни переписку первым.")
            return
        p.setClipRect(QRectF(0, 0, w, h))
        t = time.perf_counter() - self._t0
        for i, row in enumerate(self._rows):
            y = i * self.ROW_H - self._scroll
            if y + self.ROW_H < -2 or y > h + 2:
                continue
            nick = row["nick"]
            rr = QRectF(2, y + 2, w - 4, self.ROW_H - 4)
            sel = nick.lower() == (self._sel or "").lower()
            hov = (i == self._hover_i)
            if sel:
                g = QLinearGradient(rr.topLeft(), rr.topRight())
                g.setColorAt(0.0, qc(theme.accent, 0.20))
                g.setColorAt(1.0, qc(theme.accent, 0.05))
                fill_rrect(p, rr, 13, QBrush(g), qc(theme.accent, 0.36), 1.0)
                p.setPen(QPen(qc(theme.accent, 0.9), 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                p.drawLine(QPointF(rr.left() + 3.5, rr.top() + 18), QPointF(rr.left() + 3.5, rr.bottom() - 18))
            elif hov:
                fill_rrect(p, rr, 13, qc("#ffffff", 0.045))
            # аватар
            ax, ay = rr.left() + 25.0, rr.top() + rr.height() / 2
            pal = ["#3f74b0", "#8f3b52", "#2f6b5b", "#6b4b9a", "#9a6a2f", "#336b86"]
            hue = pal[sum(ord(c) for c in nick) % len(pal)]
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(avatar_gradient(hue)))
            p.drawEllipse(QPointF(ax, ay), 18, 18)
            p.setFont(f_ui(8.4, QFont.Weight.Bold))
            p.setPen(QColor("#ffffff"))
            p.drawText(QRectF(ax - 18, ay - 18, 36, 36), Qt.AlignmentFlag.AlignCenter, initials_of(nick))
            online = bool(row.get("online"))
            p.setBrush(qc("#3ddc8a" if online else "#5b6f86", 0.98))
            p.setPen(QPen(QColor("#0b1626"), 1.6))
            p.drawEllipse(QPointF(ax + 13, ay + 12), 4.6, 4.6)
            # текст
            unread = int(row.get("unread", 0) or 0)
            right_w = 52.0 if unread > 0 else 44.0
            nm = nick
            p.setFont(f_ui(9.6, QFont.Weight.DemiBold))
            p.setPen(QColor("#f0f6fd"))
            fmn = QFontMetricsF(p.font())
            p.drawText(QRectF(ax + 26, rr.top() + 10, rr.width() - 80 - right_w, 18),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                       fmn.elidedText(nm, Qt.TextElideMode.ElideRight, rr.width() - 80 - right_w))
            prev = str(row.get("preview", "") or "Нет сообщений")
            p.setFont(f_ui(8.3))
            p.setPen(QColor("#9fb4ca") if not unread else QColor("#dbe9f8"))
            fmp = QFontMetricsF(p.font())
            p.drawText(QRectF(ax + 26, rr.top() + 30, rr.width() - 80 - right_w, 20),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                       fmp.elidedText(prev, Qt.TextElideMode.ElideRight, rr.width() - 80 - right_w))
            # время + бейдж
            ts = float(row.get("ts", 0) or 0)
            when = ""
            if ts > 0:
                dt_ = datetime.fromtimestamp(ts)
                when = dt_.strftime("%H:%M") if format_day(ts) == "Сегодня" else dt_.strftime("%d.%m")
            p.setFont(f_mono(6.9, True))
            p.setPen(QColor("#8098b1"))
            p.drawText(QRectF(rr.right() - right_w - 2, rr.top() + 11, right_w, 14),
                       Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, when)
            if unread > 0:
                btxt = "99+" if unread > 99 else str(unread)
                bw = max(20.0, 13.0 + 6.5 * len(btxt))
                badge = QRectF(rr.right() - bw - 8, rr.top() + 31, bw, 18)
                g = QLinearGradient(badge.topLeft(), badge.topRight())
                g.setColorAt(0.0, mixc(theme.accent, "#ffffff", 0.12))
                g.setColorAt(1.0, mixc(theme.accent, theme.accent2, 0.5))
                fill_rrect(p, badge, 9, QBrush(g))
                p.setFont(f_mono(7.0, True))
                p.setPen(QColor("#0a1622") if luminance(theme.accent) > 0.55 else QColor("#ffffff"))
                p.drawText(badge, Qt.AlignmentFlag.AlignCenter, btxt)
            p.setPen(QPen(qc("#ffffff", 0.055), 1.0))
            p.drawLine(QPointF(rr.left() + 60, rr.bottom()), QPointF(rr.right() - 10, rr.bottom()))
        _ = t


class StickerTile(QWidget):
    clicked = pyqtSignal()

    def __init__(self, sticker=None, size=72, parent=None):
        super().__init__(parent)
        self.sticker = sticker
        self._hover = 0.0
        self._down = False
        self.setFixedSize(size, size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def enterEvent(self, e):
        start_anim(self, "_ha", self._hover, 1.0, lambda v: (setattr(self, "_hover", v), self.update()), 120)

    def leaveEvent(self, e):
        start_anim(self, "_ha", self._hover, 0.0, lambda v: (setattr(self, "_hover", v), self.update()), 160)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._down = True

    def mouseReleaseEvent(self, e):
        was = self._down
        self._down = False
        if was and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()

    def paintEvent(self, e):
        if self.sticker is None:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        k = 1.0 + 0.06 * clamp(self._hover) - (0.04 if self._down else 0.0)
        w, h = float(self.width()), float(self.height())
        rw, rh = w * k * 0.9, h * k * 0.9
        rr = QRectF((w - rw) / 2, (h - rh) / 2, rw, rh)
        draw_sticker(p, rr, self.sticker)


class ColorDots(QWidget):
    changed = pyqtSignal(str)

    def __init__(self, colors, current=None, parent=None):
        super().__init__(parent)
        self.colors = list(colors)
        self.current = current or self.colors[0]
        self._hover = -1
        self.setMouseTracking(True)
        self.setFixedSize(len(self.colors) * 28 + 4, 30)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mouseMoveEvent(self, e):
        i = int((e.position().x() - 2) // 28)
        self._hover = i if 0 <= i < len(self.colors) else -1
        self.update()

    def mousePressEvent(self, e):
        i = int((e.position().x() - 2) // 28)
        if 0 <= i < len(self.colors):
            self.current = self.colors[i]
            self.changed.emit(self.current)
            self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setPen(Qt.PenStyle.NoPen)
        for i, c in enumerate(self.colors):
            cx, cy = 16 + i * 28, 15
            if c.lower() == self.current.lower():
                p.setPen(QPen(QColor("#ffffff"), 2.0))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(cx, cy), 12.5, 12.5)
                p.setPen(Qt.PenStyle.NoPen)
            elif i == self._hover:
                p.setPen(QPen(qc("#ffffff", 0.5), 1.4))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(cx, cy), 12.0, 12.0)
                p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(c))
            p.drawEllipse(QPointF(cx, cy), 9.0, 9.0)
            p.setBrush(qc("#ffffff", 0.25))
            p.drawEllipse(QPointF(cx - 3, cy - 3.2), 2.6, 2.0)


class StickerPanel(QFrame):
    """Панель стикеров: готовый новогодний набор + создание собственного стикера."""

    picked = pyqtSignal(dict)
    created = pyqtSignal(dict)

    def __init__(self, store, parent=None):
        super().__init__(parent)
        self.store = store
        self._bg_color = STICKER_COLORS[0]
        self.setFixedSize(392, 300)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        v = QVBoxLayout(self)
        v.setContentsMargins(14, 12, 14, 12)
        v.setSpacing(8)
        self.pages = QStackedWidget()
        self.pages.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        v.addWidget(self.pages)
        self._build_grid_page()
        self._build_make_page()
        self.reload()

    def _build_grid_page(self):
        page = QWidget()
        page.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(8)
        top = QHBoxLayout()
        t = QLabel("СТИКЕРЫ")
        t.setFont(f_mono(7.6, True, spacing=1.4))
        t.setStyleSheet("color:#cfe2f6; background:transparent;")
        top.addWidget(t)
        top.addStretch(1)
        self.btn_make = GlowButton("+ СОЗДАТЬ СТИКЕР", "ghost", 30)
        self.btn_make.setFixedWidth(170)
        self.btn_make.clicked.connect(lambda: self.pages.setCurrentIndex(1))
        top.addWidget(self.btn_make)
        v.addLayout(top)
        self.grid_host = QWidget()
        self.grid_host.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.grid = QGridLayout(self.grid_host)
        self.grid.setContentsMargins(0, 2, 0, 0)
        self.grid.setSpacing(6)
        v.addWidget(self.grid_host)
        v.addStretch(1)
        self.pages.addWidget(page)

    def _build_make_page(self):
        page = QWidget()
        page.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(8)
        top = QHBoxLayout()
        t = QLabel("НОВЫЙ СТИКЕР")
        t.setFont(f_mono(7.6, True, spacing=1.4))
        t.setStyleSheet("color:#cfe2f6; background:transparent;")
        top.addWidget(t)
        top.addStretch(1)
        back = GlowButton("← НАЗАД", "ghost", 30)
        back.setFixedWidth(100)
        back.clicked.connect(lambda: self.pages.setCurrentIndex(0))
        top.addWidget(back)
        v.addLayout(top)
        body = QHBoxLayout()
        body.setSpacing(12)
        self.preview_tile = QWidget()
        self.preview_tile.setFixedSize(118, 118)
        self.preview_tile.paintEvent = self._paint_preview
        body.addWidget(self.preview_tile)
        form = QVBoxLayout()
        form.setSpacing(6)
        self.mk_glyph = QLineEdit("⛄")
        self.mk_glyph.setObjectName("rowedit")
        self.mk_glyph.setMaxLength(4)
        self.mk_glyph.setFixedSize(120, 30)
        self.mk_glyph.setPlaceholderText("Символ")
        self.mk_glyph.textChanged.connect(lambda _t: self.preview_tile.update())
        self.mk_label = QLineEdit("Мой стикер")
        self.mk_label.setObjectName("rowedit")
        self.mk_label.setMaxLength(16)
        self.mk_label.setFixedSize(190, 30)
        self.mk_label.textChanged.connect(lambda _t: self.preview_tile.update())
        form.addWidget(self.mk_glyph)
        form.addWidget(self.mk_label)
        self.mk_colors = ColorDots(STICKER_COLORS, self._bg_color)
        self.mk_colors.changed.connect(self._set_mk_color)
        form.addWidget(self.mk_colors)
        body.addLayout(form)
        v.addLayout(body)
        v.addStretch(1)
        row = QHBoxLayout()
        row.addStretch(1)
        self.btn_save = GlowButton("СОХРАНИТЬ СТИКЕР", "primary", 38)
        self.btn_save.setFixedWidth(220)
        self.btn_save.clicked.connect(self._save_custom)
        row.addWidget(self.btn_save)
        v.addLayout(row)
        self.pages.addWidget(page)

    def _set_mk_color(self, c):
        self._bg_color = c
        self.preview_tile.update()

    def _draft(self):
        return {"glyph": (self.mk_glyph.text() or "❄")[:4], "label": self.mk_label.text().strip()[:16],
                "bg": self._bg_color, "fg": "#fff6e4", "kind": "custom"}

    def _paint_preview(self, e):
        p = QPainter(self.preview_tile)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        draw_sticker(p, QRectF(8, 8, 102, 102), self._draft())

    def _save_custom(self):
        st = self.store.add_sticker(self._draft())
        self.reload()
        self.pages.setCurrentIndex(0)
        self.created.emit(st)
        self.picked.emit(st)

    def reload(self):
        while self.grid.count():
            it = self.grid.takeAt(0)
            w = it.widget()
            if w is not None:
                w.deleteLater()
        stickers = self.store.stickers()
        cols = 4
        for i, st in enumerate(stickers[:8]):
            tile = StickerTile(st, 74)
            tile.clicked.connect(lambda s=st: self._pick(s))
            self.grid.addWidget(tile, i // cols, i % cols)
        r = len(stickers[:8]) // cols
        add = StickerTile(None, 74)
        add._hover = 0.0
        add.paintEvent = lambda e, w=add: self._paint_add(w, e)
        add.clicked.connect(lambda: self.pages.setCurrentIndex(1))
        self.grid.addWidget(add, r, len(stickers[:8]) % cols)

    def _paint_add(self, w, e):
        p = QPainter(w)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        r = QRectF(5, 5, w.width() - 10, w.height() - 10)
        pen = QPen(qc(theme.accent, 0.55), 1.4, Qt.PenStyle.DashLine)
        p.setPen(pen)
        p.setBrush(qc(theme.accent, 0.06))
        p.drawRoundedRect(r, 14, 14)
        p.setFont(f_ui(14.0, QFont.Weight.Bold))
        p.setPen(qc(theme.accent, 0.9))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, "+")

    def _pick(self, st):
        self.picked.emit(dict(st))
        self.hide()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        r = QRectF(0.5, 0.5, self.width() - 1, self.height() - 1)
        g = QLinearGradient(0, 0, 0, self.height())
        g.setColorAt(0.0, QColor(20, 39, 60, 252))
        g.setColorAt(1.0, QColor(11, 23, 39, 252))
        fill_rrect(p, r, 16, QBrush(g), qc("#8fc4e6", 0.34), 1.0)
        if theme.winter:
            draw_snowcap(p, r, 16, 4.0, 0.75, seed=31)


class AvatarBadge(QWidget):
    def __init__(self, name="K1", size=44, hue="#3f74b0", online=False, glyph=None, parent=None):
        super().__init__(parent)
        self._name = name
        self._hue = hue
        self._online = online
        self._glyph = glyph
        self._size = size
        self.setFixedSize(size, size)

    def set_peer(self, name, hue="#3f74b0", online=False, glyph=None):
        self._name, self._hue, self._online, self._glyph = name, hue, online, glyph
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        s = float(self._size)
        p.setPen(QPen(qc("#ffffff", 0.28), 1.4))
        p.setBrush(QBrush(avatar_gradient(self._hue)))
        p.drawEllipse(QRectF(2, 2, s - 4, s - 4))
        if self._glyph:
            p.setFont(f_ui(s * 0.36, QFont.Weight.Bold))
            p.setPen(QColor("#ffffff"))
            p.drawText(QRectF(2, 2, s - 4, s - 4), Qt.AlignmentFlag.AlignCenter, self._glyph)
        else:
            p.setFont(f_ui(s * 0.30, QFont.Weight.Bold))
            p.setPen(QColor("#ffffff"))
            p.drawText(QRectF(2, 2, s - 4, s - 4), Qt.AlignmentFlag.AlignCenter, initials_of(self._name))
        if self._online is not None:
            p.setPen(QPen(QColor("#0b1626"), 2.0))
            p.setBrush(qc("#3ddc8a" if self._online else "#5b6f86", 0.98))
            p.drawEllipse(QPointF(s - 10, s - 10), 5.5, 5.5)


class SupportHeader(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(52)
        self._online = None
        self._hours = "11:00–00:00"
        self._discord = "off"

    def set_info(self, info):
        if "support_online" in info:
            self._online = bool(info.get("support_online"))
        if "support_hours" in info and info.get("support_hours"):
            self._hours = str(info.get("support_hours"))
        if "discord" in info:
            self._discord = str(info.get("discord") or "off")
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        # аватар поддержки
        av = QRectF(4, 4, 44, 44)
        g = QRadialGradient(av.left() + 14, av.top() + 12, 56)
        g.setColorAt(0.0, QColor("#ff8090"))
        g.setColorAt(0.55, QColor("#d23c55"))
        g.setColorAt(1.0, QColor("#8f1f37"))
        p.setPen(QPen(qc("#ffffff", 0.35), 1.4))
        p.setBrush(QBrush(g))
        p.drawEllipse(av)
        draw_snowflake(p, av.center().x(), av.center().y(), 11, "#fff4f6", 0.95, rot=0.26, width=1.5)
        p.setFont(f_ui(11.2, QFont.Weight.Bold))
        p.setPen(QColor("#f4f9ff"))
        p.drawText(QRectF(60, 5, w - 70, 20), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                   "Поддержка KIN1")
        online = self._online
        if online is None:
            st_txt, col = "Подключение к серверу…", "#8ea6c0"
        elif online:
            st_txt, col = "Онлайн · отвечаем в Discord", "#5fe0a0"
        else:
            st_txt, col = "Вне графика · сообщение придёт оператору", "#ffb86b"
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(col))
        p.drawEllipse(QPointF(65.5, 36.5), 3.4, 3.4)
        p.setFont(f_ui(8.4))
        p.setPen(QColor(col))
        p.drawText(QRectF(74, 28, w - 190, 18), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, st_txt)
        # график справа
        p.setFont(f_mono(7.0, True, spacing=0.8))
        p.setPen(QColor("#9fb6cd"))
        p.drawText(QRectF(w - 118, 4, 114, 18), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                   "ГРАФИК ВЛД")
        p.setFont(f_mono(8.4, True))
        p.setPen(QColor("#e6f1fb"))
        p.drawText(QRectF(w - 118, 22, 114, 20), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                   self._hours)


class CallOverlay(QWidget):
    """Всплывающий экран голосового звонка: исходящий, входящий, разговор."""

    accepted = pyqtSignal()
    declined = pyqtSignal()
    ended = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._state = "idle"
        self._peer = ""
        self._call_id = ""
        self._since = 0.0
        self._t0 = time.perf_counter()
        self._last_beep = 0.0
        self._online = False
        self.b_accept = GlowButton("ПРИНЯТЬ", "primary", 42, self)
        self.b_accept.setFixedWidth(160)
        self.b_accept.clicked.connect(self.accepted.emit)
        self.b_decline = GlowButton("ОТКЛОНИТЬ", "danger", 42, self)
        self.b_decline.setFixedWidth(160)
        self.b_decline.clicked.connect(self._on_decline)
        self._timer = QTimer(self)
        self._timer.setInterval(33)
        self._timer.timeout.connect(self._tick)
        self.hide()

    def _on_decline(self):
        if self._state == "incoming":
            self.declined.emit()
        else:
            self.ended.emit()

    def start(self, state, peer, call_id):
        self._state = state
        self._peer = peer
        self._call_id = call_id
        now = time.perf_counter()
        self._since = now
        self._t0 = now
        self._last_beep = now
        self._layout_buttons()
        if self.parentWidget() is not None:
            self.setGeometry(self.parentWidget().rect())
        self.raise_()
        self.show()
        self._timer.start()
        self.update()

    def finish(self):
        self._state = "idle"
        self._timer.stop()
        self.hide()

    def _layout_buttons(self):
        w, h = float(self.width()), float(self.height())
        cy = h / 2
        by = int(cy + 92)
        if self._state == "incoming":
            self.b_accept.show()
            self.b_decline.setText("ОТКЛОНИТЬ")
            self.b_accept.move(int(w / 2 - 170), by)
            self.b_decline.move(int(w / 2 + 10), by)
            self.b_decline.setFixedWidth(160)
        else:
            self.b_accept.hide()
            self.b_decline.setText("ЗАВЕРШИТЬ" if self._state == "active" else "ОТМЕНИТЬ")
            self.b_decline.setFixedWidth(190)
            self.b_decline.move(int(w / 2 - 95), by)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._layout_buttons()

    def mousePressEvent(self, e):
        e.accept()

    def wheelEvent(self, e):
        e.accept()

    def _tick(self):
        now = time.perf_counter()
        if self._state in ("outgoing", "incoming") and now - self._last_beep > 1.8:
            self._last_beep = now
            try:
                QApplication.beep()
            except Exception:
                pass
        self.update()

    def paintEvent(self, e):
        if self._state == "idle":
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        p.fillRect(QRectF(0, 0, w, h), QColor(3, 8, 15, 165))
        cx, cy = w / 2, h / 2
        cw, ch = 420.0, 330.0
        card = QRectF(cx - cw / 2, cy - ch / 2, cw, ch)
        g = QLinearGradient(card.topLeft(), card.bottomRight())
        g.setColorAt(0.0, QColor("#17314d"))
        g.setColorAt(0.55, QColor("#0f2239"))
        g.setColorAt(1.0, QColor("#0a1729"))
        path = rrect(card, 24)
        p.fillPath(path, QBrush(g))
        p.setPen(QPen(qc("#8fc4e6", 0.40), 1.4))
        p.drawPath(path)
        if theme.winter:
            draw_snowcap(p, card, 24, 5.0, 0.85, seed=53)
        # пульсирующие кольца вокруг аватара
        t = time.perf_counter() - self._t0
        ay = card.top() + 104
        ringing = self._state in ("outgoing", "incoming")
        if ringing:
            for k in range(3):
                ph = (t * 0.9 + k / 3.0) % 1.0
                rad = 44 + ph * 54
                p.setPen(QPen(qc(theme.accent if self._state == "outgoing" else "#5fe0a0", 0.45 * (1.0 - ph)), 2.0))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(QPointF(cx, ay), rad, rad)
        else:
            for k in range(2):
                rad = 50 + 5 * math.sin(t * 2.4 + k * 1.2) + k * 8
                p.setPen(QPen(qc("#5fe0a0", 0.20 - k * 0.07), 1.5))
                p.drawEllipse(QPointF(cx, ay), rad, rad)
        # аватар
        avr = 40.0
        p.setPen(QPen(qc("#ffffff", 0.35), 2.0))
        p.setBrush(QBrush(avatar_gradient("#3f74b0" if self._state != "incoming" else "#2f7a63")))
        p.drawEllipse(QPointF(cx, ay), avr, avr)
        p.setFont(f_ui(19.0, QFont.Weight.Bold))
        p.setPen(QColor("#ffffff"))
        p.drawText(QRectF(cx - avr, ay - avr, avr * 2, avr * 2), Qt.AlignmentFlag.AlignCenter,
                   initials_of(self._peer if self._state == "incoming" else self._peer))
        # имя
        p.setFont(f_ui(15.0, QFont.Weight.Bold))
        p.setPen(QColor("#f4f9ff"))
        p.drawText(QRectF(card.left() + 20, ay + 64, cw - 40, 28), Qt.AlignmentFlag.AlignCenter, self._peer)
        if self._state == "active":
            el = max(0, int(t - (self._since - self._t0)))
            status = f"Голосовой звонок · {el // 60:02d}:{el % 60:02d}"
            col = "#5fe0a0"
        elif self._state == "incoming":
            status = "Входящий звонок…"
            col = "#ffd58a"
        else:
            status = "Вызов…"
            col = "#bfe3ff"
        p.setFont(f_ui(9.2, QFont.Weight.DemiBold, spacing=0.5))
        p.setPen(QColor(col))
        p.drawText(QRectF(card.left() + 20, ay + 94, cw - 40, 20), Qt.AlignmentFlag.AlignCenter, status)
        if theme.winter:
            draw_snowflake(p, card.left() + 34, card.top() + 40, 15, "#dff2ff", 0.24, rot=t * 0.25, width=1.1)
            draw_snowflake(p, card.right() - 32, card.top() + 54, 10, "#dff2ff", 0.20, rot=-t * 0.3, width=1.0)


class ConversationPanel(QFrame):
    """Правая панель мессенджера: шапка с ником, лента, ввод, стикеры."""

    sendRequested = pyqtSignal(str)
    stickerRequested = pyqtSignal(dict)
    callRequested = pyqtSignal()
    peerChanged = pyqtSignal(str)

    def __init__(self, store, parent=None):
        super().__init__(parent)
        self.store = store
        self.peer = ""
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        v = QVBoxLayout(self)
        v.setContentsMargins(18, 14, 18, 12)
        v.setSpacing(8)

        self._hdr = QWidget()
        self._hdr.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._hdr.setFixedHeight(48)
        hh = QHBoxLayout(self._hdr)
        hh.setContentsMargins(0, 0, 0, 0)
        hh.setSpacing(10)
        self.avatar = AvatarBadge("?", 44, "#3f4f66")
        hh.addWidget(self.avatar)
        tv = QVBoxLayout()
        tv.setSpacing(0)
        tv.setContentsMargins(0, 3, 0, 0)
        self.lbl_nick = QLabel("Мессенджер")
        self.lbl_nick.setFont(f_ui(12.0, QFont.Weight.Bold))
        self.lbl_nick.setStyleSheet("color:#f4f9ff; background:transparent;")
        self.lbl_sub = QLabel("Выбери диалог слева или начни новый по нику")
        self.lbl_sub.setFont(f_ui(8.3))
        self.lbl_sub.setStyleSheet("color:#8ea6c0; background:transparent;")
        tv.addWidget(self.lbl_nick)
        tv.addWidget(self.lbl_sub)
        hh.addLayout(tv, 1)
        self.btn_call = GlowButton("ПОЗВОНИТЬ", "ghost", 36)
        self.btn_call.setFixedWidth(150)
        self.btn_call.setToolTip("Голосовой звонок")
        self.btn_call.clicked.connect(self.callRequested.emit)
        hh.addWidget(self.btn_call)
        self.btn_clear = GlowButton("ОЧИСТИТЬ", "ghost", 36)
        self.btn_clear.setFixedWidth(112)
        self.btn_clear.setToolTip("Очистить историю диалога")
        self.btn_clear.clicked.connect(self._clear)
        hh.addWidget(self.btn_clear)
        v.addWidget(self._hdr)

        self.chat = ChatView("dm")
        self.chat.empty_title = "Выбери собеседника"
        self.chat.empty_sub = "Введи ник слева и нажми «Написать по нику» — можно писать и звонить."
        v.addWidget(self.chat, 1)

        self.input = ChatInput("Сообщение…", with_sticker=True)
        self.input.submitted.connect(self.sendRequested.emit)
        self.input.stickerToggled.connect(self.toggle_stickers)
        v.addWidget(self.input)

        self.stickers = StickerPanel(store, self)
        self.stickers.picked.connect(self._on_sticker)
        self.stickers.hide()
        self._set_peer_ui("", False)

    def _clear(self):
        if self.peer:
            self.store.clear_dm(self.peer)
            self.chat.set_messages([])
            self.peerChanged.emit(self.peer)

    def _on_sticker(self, st):
        if self.peer:
            self.stickerRequested.emit(st)

    def toggle_stickers(self):
        if not self.peer:
            return
        if self.stickers.isVisible():
            self.stickers.hide()
        else:
            self.stickers.reload()
            self._place_stickers()
            self.stickers.show()
            self.stickers.raise_()

    def _place_stickers(self):
        fh = self.input.height()
        self.stickers.move(16, max(56, self.height() - fh - self.stickers.height() - 8))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._place_stickers()

    def _set_peer_ui(self, nick, online):
        self.peer = nick or ""
        if self.peer:
            palf = ["#3f74b0", "#8f3b52", "#2f6b5b", "#6b4b9a", "#9a6a2f", "#336b86"]
            hue = palf[sum(ord(c) for c in self.peer) % len(palf)]
            self.avatar.set_peer(self.peer, hue, online)
            self.lbl_nick.setText(self.peer)
            self.lbl_sub.setText("в сети · голосовой звонок доступен" if online else "не в сети · сообщение доставится, когда появится")
            self.btn_call.show()
            self.btn_clear.show()
            self.input.set_enabled_input(True)
            self.input.set_placeholder("Сообщение для " + self.peer + "…")
        else:
            self.avatar.set_peer("", "#3f4f66", None, glyph="✉")
            self.lbl_nick.setText("Мессенджер")
            self.lbl_sub.setText("Выбери диалог слева или начни новый по нику")
            self.btn_call.hide()
            self.btn_clear.hide()
            self.input.set_enabled_input(False)
            self.input.set_placeholder("Сначала выбери собеседника…")
            self.stickers.hide()

    def set_peer(self, nick, online=False):
        if (nick or "") == self.peer:
            self._set_peer_ui(nick, online)
            return
        self._set_peer_ui(nick, online)
        if nick:
            self.chat.peer = nick
            self.chat.set_messages(self.store.dm(nick))
            if not self.store.dm(nick):
                self.chat.empty_title = f"Начни переписку с {nick}"
                self.chat.empty_sub = "Напиши первое сообщение или отправь новогодний стикер."
            self.chat.update()
        else:
            self.chat.peer = ""
            self.chat.set_messages([])

    def set_presence(self, nick, online):
        if (nick or "").lower() == (self.peer or "").lower():
            self._set_peer_ui(self.peer, online)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        r = QRectF(0.5, 0.5, w - 1, h - 1)
        path = rrect(r, 16)
        g = QLinearGradient(0, 0, w * 0.35, h)
        if theme.winter:
            g.setColorAt(0.0, QColor("#11263d"))
            g.setColorAt(0.45, QColor("#0c1c31"))
            g.setColorAt(1.0, QColor("#081524"))
        else:
            g.setColorAt(0.0, QColor("#111b28"))
            g.setColorAt(1.0, QColor("#090f16"))
        p.fillPath(path, QBrush(g))
        p.setPen(QPen(qc("#6fb6e0", 0.38), 1.0))
        p.drawPath(path)
        if theme.winter:
            draw_snowcap(p, r, 16.0, 4.6, 0.80, seed=23)
            draw_snowflake(p, w - 22, h - 18, 6.0, "#dff2ff", 0.14, rot=0.3, width=1.0)


# ===================== MAIN SHELL =====================
APP_VERSION = "0.8.4"
APP_EDITION = "Зимнее издание · Мессенджер и Поддержка"

HOTKEYS = [
    ("F2", "Снежная песочница", "лепить снег, снежки и снеговиков"),
    ("F5", "Фильтр команд", "все → T → CT"),
    ("F6", "Никнеймы", "вкл / выкл"),
    ("F7", "Снаплайны", "вкл / выкл"),
    ("F8", "ESP мастер", "вкл / выкл"),
    ("F9", "Выход", "закрыть приложение"),
]

TEAM_LABELS = {0: "ВСЕ", 2: "T", 3: "CT"}


def left_round_path(w, h, r):
    path = QPainterPath()
    path.moveTo(w, 0)
    path.lineTo(r, 0)
    path.quadTo(0, 0, 0, r)
    path.lineTo(0, h - r)
    path.quadTo(0, h, r, h)
    path.lineTo(w, h)
    path.closeSubpath()
    return path


def reveal_page(page, base_delay=20, step=55, duration=300):
    """Каскадное появление карточек страницы (opacity 0 -> 1)."""
    targets = [w for w in page.findChildren(QWidget) if w.property("reveal")]
    if not targets:
        return
    old = getattr(page, "_reveal_anims", None)
    if old:
        for a in old:
            try:
                a.stop()
            except Exception:
                pass
    page._reveal_gen = gen = getattr(page, "_reveal_gen", 0) + 1
    anims = []
    for i, w in enumerate(targets):
        eff = QGraphicsOpacityEffect(w)
        eff.setOpacity(0.0)
        w.setGraphicsEffect(eff)
        an = QPropertyAnimation(eff, b"opacity", w)
        an.setDuration(int(duration))
        an.setStartValue(0.0)
        an.setEndValue(1.0)
        an.setEasingCurve(QEasingCurve.Type.OutCubic)

        def _start(a=an, g=gen):
            if getattr(page, "_reveal_gen", 0) != g:
                return
            try:
                a.start()
            except Exception:
                pass

        def _done(ww=w, ee=eff, g=gen):
            if getattr(page, "_reveal_gen", 0) != g:
                return
            try:
                if ww.graphicsEffect() is ee:
                    ww.setGraphicsEffect(None)
            except Exception:
                pass

        QTimer.singleShot(int(base_delay + i * step), _start)
        an.finished.connect(_done)
        anims.append(an)
    page._reveal_anims = anims


class NavRail(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedWidth(78)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._t0 = time.perf_counter()
        v = QVBoxLayout(self)
        v.setContentsMargins(4, 86, 4, 16)
        v.setSpacing(6)
        self._v = v
        self._timer = QTimer(self)
        self._timer.setInterval(50)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self.update)

    def add_nav(self, btn):
        self._v.addWidget(btn)

    def add_power(self, btn):
        self._v.addStretch(1)
        self._v.addWidget(btn, 0, Qt.AlignmentFlag.AlignHCenter)

    def showEvent(self, e):
        super().showEvent(e)
        self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        p.setClipPath(left_round_path(w, h, 18))
        g = QLinearGradient(0, 0, 0, h)
        g.setColorAt(0.0, QColor(10, 16, 24, 196))
        g.setColorAt(1.0, QColor(6, 10, 15, 220))
        p.fillRect(QRectF(0, 0, w, h), QBrush(g))
        t = time.perf_counter() - self._t0
        draw_logo(p, w / 2, 40, 26, glow=True, angle=math.sin(t * 0.9) * 5.0)
        p.setFont(f_mono(6.4, True, spacing=2.2))
        p.setPen(QColor(theme.muted))
        p.drawText(QRectF(0, 62, w, 12), Qt.AlignmentFlag.AlignCenter, "KIN1")
        if theme.winter and h > 560:
            fy = h - 216.0
            draw_snowflake(p, w / 2, fy, 18, "#e6f5ff", 0.30, rot=t * 0.22, width=1.2, glow=True)
            draw_snowflake(p, w / 2 - 15, fy + 32, 6.5, theme.accent, 0.55, rot=-t * 0.4, width=1.0)
            draw_snowflake(p, w / 2 + 16, fy + 40, 4.8, "#ffd166", 0.6, rot=t * 0.5, width=1.0)
            p.setFont(f_mono(6.2, True, spacing=1.8))
            p.setPen(QColor(theme.muted))
            p.drawText(QRectF(0, fy + 52, w, 12), Qt.AlignmentFlag.AlignCenter, str(WINTER_YEAR))
        p.setPen(QPen(qc("#ffffff", 0.06), 1.0))
        p.drawLine(QPointF(16, 82), QPointF(w - 16, 82))
        lg = QLinearGradient(0, 30, 0, h - 30)
        lg.setColorAt(0.0, qc(theme.accent, 0.0))
        lg.setColorAt(0.5, qc(theme.accent, 0.16))
        lg.setColorAt(1.0, qc(theme.accent, 0.0))
        p.setPen(QPen(QBrush(lg), 1.0))
        p.drawLine(QPointF(w - 0.5, 0), QPointF(w - 0.5, h))


class TitleBar(QWidget):
    def __init__(self, shell):
        super().__init__(shell)
        self._shell = shell
        self._drag = None
        self.setFixedHeight(46)
        h = QHBoxLayout(self)
        h.setContentsMargins(26, 0, 12, 0)
        h.setSpacing(8)

        self.crumb = QLabel("KIN1  ›  ОБЗОР")
        self.crumb.setFont(f_mono(8.2, True, spacing=1.4))
        self.crumb.setStyleSheet(f"color:{theme.dim}; background:transparent;")
        h.addWidget(self.crumb)

        h.addSpacing(8)
        self.pill = StatusPill()
        h.addWidget(self.pill)
        h.addStretch(1)

        self.btn_cmd = TitleButton("text", text="Ctrl K", width=68, height=28, parent=self)
        self.btn_cmd.setToolTip("Командная палитра (Ctrl+K)")
        self.btn_cmd.clicked.connect(self._shell.paletteRequested.emit)
        h.addWidget(self.btn_cmd)

        self.chip = UserChip()
        h.addWidget(self.chip)
        h.addSpacing(6)

        self.btn_min = TitleButton("min", parent=self)
        self.btn_min.setToolTip("Свернуть")
        self.btn_min.clicked.connect(lambda: self.window().showMinimized())
        h.addWidget(self.btn_min)

        self.btn_close = TitleButton("close", parent=self)
        self.btn_close.setToolTip("Закрыть")
        self.btn_close.clicked.connect(self._shell.closeRequested.emit)
        h.addWidget(self.btn_close)

        self._t0 = time.perf_counter()
        self._timer = QTimer(self)
        self._timer.setInterval(33)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self.update)

    def showEvent(self, e):
        super().showEvent(e)
        self._timer.start()

    def hideEvent(self, e):
        super().hideEvent(e)
        self._timer.stop()

    def paintEvent(self, e):
        if not theme.winter:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w = float(self.width())
        t = time.perf_counter() - self._t0
        draw_garland(p, 16.0, w - 118.0, 0.0, 9.0, t, count=30, alpha=0.92, bulb_r=2.8)

    def set_crumb(self, label):
        self.crumb.setText(f"KIN1  ›  {label.upper()}")

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._drag = e.globalPosition().toPoint() - self.window().frameGeometry().topLeft()

    def mouseMoveEvent(self, e):
        if self._drag is not None and (e.buttons() & Qt.MouseButton.LeftButton):
            self.window().move(e.globalPosition().toPoint() - self._drag)

    def mouseReleaseEvent(self, e):
        self._drag = None


class Shell(QWidget):
    logoutRequested = pyqtSignal()
    closeRequested = pyqtSignal()
    accentChanged = pyqtSignal(str)
    paletteRequested = pyqtSignal()

    NAV = [
        ("home", "01", "Обзор"),
        ("esp", "02", "Визуалы"),
        ("render", "03", "Оверлей"),
        ("keys", "04", "Клавиши"),
        ("snow", "05", "Снег"),
        ("messenger", "06", "Мессенджер"),
        ("support", "07", "Поддержка"),
        ("preset", "08", "Пресеты"),
        ("about", "09", "Инфо"),
    ]

    def __init__(self, cfg, reader, overlay, store, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.reader = reader
        self.overlay = overlay
        self.store = store
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.switches = {}
        self.sliders = {}
        self.team_rows = []
        self.status_rows = {}
        self.home_rows = {}
        self.snow_rows = {}
        self.pickers = []
        self.previews = []
        self.page_index = {}
        self.nav_buttons = {}
        self._st = {"state": "OFFLINE"}
        self._drawn = 0
        self._user = ""
        self._cur_page = ""
        self._titles = {k: l for k, _, l in self.NAV}

        # связь: мессенджер, звонки, поддержка
        self.chat_store = ChatStore(app_base_dir())
        self.net = RelayClient(self.chat_store, self)
        self._net_state = "off"
        self._net_error = ""
        self._net_info = {"support_online": None, "support_hours": "11:00–00:00", "discord": "off"}
        self._online = set()
        self._peer = ""
        self._call = None            # {"id", "peer", "state", "since"}
        self._support_unread = 0
        self.net.stateChanged.connect(self._on_net_state)
        self.net.supportInfo.connect(self._on_net_info)
        self.net.presenceChanged.connect(self._on_presence)
        self.net.dmReceived.connect(self._on_dm)
        self.net.callEvent.connect(self._on_call_event)
        self.net.supportReceived.connect(self._on_support_reply)
        self.net.supportAck.connect(self._on_support_ack)
        self.net.sendResult.connect(self._on_send_result)

        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.aurora = Aurora(self)
        self.rail = NavRail(self)
        root.addWidget(self.rail)

        right = QWidget()
        right.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        root.addWidget(right, 1)
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)

        self.titlebar = TitleBar(self)
        rl.addWidget(self.titlebar)

        self.stack = QStackedWidget()
        self.stack.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        rl.addWidget(self.stack, 1)

        self._build_pages()

        for key, code, label in self.NAV:
            btn = NavButton(key, code, label)
            btn.clicked.connect(self.show_page)
            self.nav_buttons[key] = btn
            self.rail.add_nav(btn)
        self.btn_power = TitleButton("power", width=38, height=36)
        self.btn_power.setToolTip("Закрыть приложение")
        self.btn_power.clicked.connect(self.closeRequested.emit)
        self.rail.add_power(self.btn_power)

        self._toast = Toast(self)
        self._bg_cache = None
        self._bg_key = None

        # экран звонка поверх всего содержимого оболочки
        self.call_overlay = CallOverlay(self)
        self.call_overlay.accepted.connect(self._call_accept)
        self.call_overlay.declined.connect(self._call_decline)
        self.call_overlay.ended.connect(self._call_end)
        self._nav_badge = {"messenger": 0, "support": 0}

    # ---------- helpers ----------
    def _cfg_int(self, key, default, lo, hi):
        try:
            v = int(self.cfg.get(key, default))
        except Exception:
            v = default
        return max(lo, min(hi, v))

    def _team_label(self):
        try:
            tf = int(self.cfg.get("team_filter", 0) or 0)
        except Exception:
            tf = 0
        return TEAM_LABELS.get(tf, "ВСЕ")

    def _accent_label(self):
        for name, a, _ in ACCENTS:
            if a.lower() == theme.accent.lower():
                return f"{name} · {theme.accent.upper()}"
        return theme.accent.upper()

    def toast(self, msg, kind="info"):
        self._toast.show_message(msg, kind)

    def _toggle(self, key):
        sw = ToggleSwitch(bool(self.cfg.get(key, False)))
        sw.toggled.connect(lambda v, k=key: self._on_toggle(k, v))
        self.switches.setdefault(key, []).append(sw)
        return sw

    def _on_toggle(self, key, v):
        self.cfg[key] = bool(v)
        for sw in self.switches.get(key, []):
            if sw.value() != bool(v):
                sw.set_value(v, emit=False)
        if key == "winter":
            self._apply_winter(bool(v))
            self.toast("Зимний режим · включён" if v else "Зимний режим · выключен",
                       "ok" if v else "info")
        self.hero.update()

    def _apply_winter(self, on):
        theme.set_winter(bool(on))
        win = self.window()
        if win is not None and win is not self and hasattr(win, "apply_winter"):
            win.apply_winter(bool(on))
        else:
            repaint_tree(self)
            self.overlay.update()

    def _slider(self, key, lo, hi):
        w = QWidget()
        w.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(8)
        s = QSlider(Qt.Orientation.Horizontal)
        s.setRange(lo, hi)
        s.setValue(self._cfg_int(key, lo, lo, hi))
        s.setFixedWidth(112)
        s.setFixedHeight(26)
        s.setCursor(Qt.CursorShape.PointingHandCursor)
        val = QLabel(str(s.value()))
        val.setFixedWidth(30)
        val.setFont(f_mono(8.6))
        val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        val.setStyleSheet(f"color:{theme.text}; background:transparent;")

        def on_change(v, k=key, lbl=val):
            self.cfg[k] = int(v)
            lbl.setText(str(v))
            self.hero.update()

        s.valueChanged.connect(on_change)
        h.addWidget(s)
        h.addWidget(val)
        self.sliders[key] = (s, val)
        return w

    # ---------- pages ----------
    def _page(self, key, title, subtitle, with_grid=True):
        w = QWidget()
        w.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        v = QVBoxLayout(w)
        v.setContentsMargins(24, 4, 22, 18)
        v.setSpacing(0)
        t = QLabel(title)
        t.setFont(f_ui(19.0, QFont.Weight.Bold, spacing=0.1))
        t.setStyleSheet(f"color:{theme.text}; background:transparent;")
        v.addWidget(t)
        v.addSpacing(2)
        s = QLabel(subtitle)
        s.setFont(f_ui(9.2))
        s.setStyleSheet(f"color:{theme.dim}; background:transparent;")
        v.addWidget(s)
        v.addSpacing(12)
        grid = None
        if with_grid:
            grid = QGridLayout()
            grid.setContentsMargins(0, 0, 0, 0)
            grid.setSpacing(14)
            grid.setColumnStretch(0, 1)
            grid.setColumnStretch(1, 1)
            grid.setRowStretch(0, 1)
            grid.setRowStretch(1, 1)
            v.addLayout(grid, 1)
        self.stack.addWidget(w)
        self.page_index[key] = self.stack.count() - 1
        w._vbox = v
        return w, grid

    def _card(self, title, tag=None, glyph="◆"):
        c = Card(title, tag=tag, glyph=glyph)
        c.setProperty("reveal", True)
        return c

    def _build_pages(self):
        self._build_home()
        self._build_esp()
        self._build_render()
        self._build_keys()
        self._build_snow()
        self._build_messenger()
        self._build_support()
        self._build_preset()
        self._build_about()

    # ---------- МЕССЕНДЖЕР ----------
    def _build_messenger(self):
        page, _ = self._page("messenger", "Мессенджер",
                             "Личные сообщения, стикеры и голосовые звонки по нику", with_grid=False)
        page._vbox.addSpacing(10)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(14)
        page._vbox.addLayout(row, 1)

        # --- левая колонка: поиск по нику и список диалогов ---
        left = Card("Диалоги", "online", "✉")
        left.setProperty("reveal", True)
        left.setFixedWidth(300)
        self._mm_left = left
        r = left.add_row("Ты в сети как", value=self._user or "—")
        self.mm_me_row = r
        left._v.addSpacing(6)
        self.mm_search = QLineEdit()
        self.mm_search.setObjectName("rowedit")
        self.mm_search.setPlaceholderText("Ник собеседника (3–16 символов)…")
        self.mm_search.setMaxLength(16)
        self.mm_search.setFixedHeight(34)
        self.mm_search.returnPressed.connect(self._mm_start_from_search)
        self.mm_search.textChanged.connect(self._mm_on_search_text)
        left.add_widget(self.mm_search, spacing=0)
        left._v.addSpacing(8)
        self.mm_start_btn = GlowButton("НАПИСАТЬ ПО НИКУ", "primary", 40)
        self.mm_start_btn.clicked.connect(self._mm_start_from_search)
        left.add_widget(self.mm_start_btn, spacing=0)
        left._v.addSpacing(8)
        self.mm_list = ChatList()
        self.mm_list.selected.connect(self._mm_open)
        left._v.addWidget(self.mm_list, 1)
        self.mm_hint = left.add_note("Введи ник и нажми «Написать по нику» — откроется диалог. "
                                     "Ник — это имя аккаунта собеседника в kin1 visuals.", top=8, bottom=0)
        row.addWidget(left)

        # --- правая колонка: переписка ---
        self.mm_panel = ConversationPanel(self.chat_store)
        self.mm_panel.setProperty("reveal", True)
        self.mm_panel.sendRequested.connect(self._mm_send_text)
        self.mm_panel.stickerRequested.connect(self._mm_send_sticker)
        self.mm_panel.callRequested.connect(self._mm_call)
        self.mm_panel.peerChanged.connect(lambda _n: self._mm_refresh_list())
        row.addWidget(self.mm_panel, 1)

    def _mm_on_search_text(self, _t):
        pass

    def _mm_validate_nick(self, nick):
        nick = (nick or "").strip()
        if not USERNAME_RE.match(nick):
            self.toast("Ник: 3–16 букв, цифр или «_»", "warn")
            return ""
        if self._user and nick.lower() == self._user.lower():
            self.toast("Нельзя написать самому себе", "warn")
            return ""
        return nick

    def _mm_start_from_search(self):
        nick = self._mm_validate_nick(self.mm_search.text())
        if not nick:
            return
        # приводим к нику из существующего диалога, если он уже есть (без учёта регистра)
        for n in self.chat_store.dialogs():
            if n.lower() == nick.lower():
                nick = n
                break
        self.mm_search.clear()
        self._mm_open(nick)

    def _mm_open(self, nick):
        if not nick:
            return
        self._peer = nick
        self.chat_store.set_unread(nick, 0)
        self.mm_list.set_selected(nick)
        self.mm_panel.set_peer(nick, nick in self._online)
        self._mm_refresh_list()
        self._mm_update_badges()
        if self._cur_page == "messenger":
            self.mm_list.setFocus()

    def _mm_refresh_list(self):
        rows = []
        online = self._online
        for nick in self.chat_store.dialogs():
            msgs = self.chat_store.data["dms"].get(nick, [])
            last = msgs[-1] if msgs else {}
            if isinstance(last.get("sticker"), dict):
                prev = "Стикер · " + str(last["sticker"].get("label") or last["sticker"].get("glyph") or "")
            else:
                prev = str(last.get("text", ""))
                if last.get("role") == "me":
                    prev = "Ты: " + prev
            rows.append({"nick": nick, "preview": prev, "ts": float(last.get("ts", 0) or 0),
                         "unread": self.chat_store.unread(nick), "online": nick in online})
        self.mm_list.set_rows(rows)
        self.mm_list.set_selected(self._peer)

    def _mm_update_badges(self):
        total = sum(self.chat_store.unread(n) for n in self.chat_store.dialogs()
                    if n.lower() != (self._peer or "").lower() or self._cur_page != "messenger")
        total = sum(self.chat_store.unread(n) for n in self.chat_store.dialogs())
        if self._cur_page == "messenger" and self._peer:
            total -= self.chat_store.unread(self._peer)
        total = max(0, total)
        b = self.nav_buttons.get("messenger")
        if b is not None:
            b.set_badge(total)
        s = self.nav_buttons.get("support")
        if s is not None:
            s.set_badge(0 if self._cur_page == "support" else self._support_unread)

    def _mm_send_text(self, text):
        peer = self._peer
        if not peer or not text.strip():
            return
        msg = make_msg("me", text.strip(), status="pending")
        msg["id"] = self.net.send_dm(peer, msg["text"])
        self.chat_store.add_dm(peer, msg)
        if self.mm_panel.peer.lower() == peer.lower():
            self.mm_panel.chat.add_message(msg)
        self._mm_refresh_list()

    def _mm_send_sticker(self, sticker):
        peer = self._peer
        if not peer:
            return
        msg = make_msg("me", "", status="pending", sticker=dict(sticker))
        msg["id"] = self.net.send_dm(peer, "", sticker=msg["sticker"])
        self.chat_store.add_dm(peer, msg)
        if self.mm_panel.peer.lower() == peer.lower():
            self.mm_panel.chat.add_message(msg)
        self._mm_refresh_list()

    def _mm_call(self):
        peer = self._peer
        if not peer:
            self.toast("Сначала выбери собеседника", "warn")
            return
        if self._call is not None:
            self.toast("Ты уже в звонке", "warn")
            return
        if self._net_state != "online":
            self.toast("Нет связи с сервером — звонок недоступен", "danger")
            return
        cid = f"c{int(time.time() * 1000)}_{secrets.token_hex(2)}"
        self._call = {"id": cid, "peer": peer, "state": "outgoing", "since": time.time()}
        self.net.send_call(peer, cid, "invite")
        self.call_overlay.start("outgoing", peer, cid)

    def _call_accept(self):
        c = self._call
        if not c or c["state"] != "incoming":
            return
        c["state"] = "active"
        c["since"] = time.time()
        self.net.send_call(c["peer"], c["id"], "accept")
        self.call_overlay._state = "active"
        self.call_overlay._since = time.perf_counter()
        self.call_overlay._layout_buttons()
        self.call_overlay.update()

    def _call_decline(self):
        c = self._call
        if not c:
            return
        self.net.send_call(c["peer"], c["id"], "decline")
        self._call_finish(f"Звонок от {c['peer']} отклонён")

    def _call_end(self):
        c = self._call
        if not c:
            return
        self.net.send_call(c["peer"], c["id"], "end")
        self._call_finish("Звонок завершён")

    def _call_finish(self, note=""):
        c = self._call
        self._call = None
        self.call_overlay.finish()
        if c and note and c["state"] == "active" and c["peer"]:
            dur = int(max(0, time.time() - c.get("since", time.time())))
            note = f"{note} · {dur // 60:02d}:{dur % 60:02d}"
        if note:
            self.toast(note, "info")

    def _on_call_event(self, ev):
        action = str(ev.get("action", ""))
        cid = str(ev.get("call_id", ""))
        peer = str(ev.get("from", "") or "")
        c = self._call
        if action == "invite":
            if c is not None:
                self.net.send_call(peer, cid, "busy")
                return
            self._call = {"id": cid, "peer": peer, "state": "incoming", "since": time.time()}
            self.call_overlay.start("incoming", peer, cid)
            self.toast(f"Входящий звонок от {peer}", "info")
            if self._cur_page != "messenger":
                self.overlay.notify(f"ВХОДЯЩИЙ ЗВОНОК · {peer.upper()}")
            return
        if c is None or cid != c["id"] or peer.lower() != c["peer"].lower():
            return
        if action == "accept" and c["state"] == "outgoing":
            c["state"] = "active"
            c["since"] = time.time()
            self.call_overlay._state = "active"
            self.call_overlay._since = time.perf_counter()
            self.call_overlay._layout_buttons()
            self.call_overlay.update()
        elif action == "decline" and c["state"] == "outgoing":
            self._call_finish(f"{peer} отклонил звонок")
        elif action == "busy":
            self._call_finish(f"{peer} сейчас в другом звонке")
        elif action == "end" and c["state"] in ("active", "outgoing"):
            self._call_finish("Звонок завершён")
        elif action == "end" and c["state"] == "incoming":
            self._call_finish("Звонок отменён")

    # ---------- ПОДДЕРЖКА ----------
    def _build_support(self):
        page, _ = self._page("support", "Поддержка",
                             "Напиши нам — сообщение придёт в Discord, ответ появится здесь", with_grid=False)
        page._vbox.addSpacing(10)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(14)
        page._vbox.addLayout(row, 1)

        # --- чат поддержки ---
        left = Card("Диалог с поддержкой", "discord", "☎")
        left.setProperty("reveal", True)
        self._sup_card = left
        self.sp_header = SupportHeader()
        left.add_widget(self.sp_header, spacing=0)
        left._v.addSpacing(6)
        self.sp_chat = ChatView("support")
        self.sp_chat.empty_title = "Напиши в поддержку"
        self.sp_chat.empty_sub = ("Опиши проблему или идею — сообщение уйдёт в Discord, "
                                  "а ответ придёт сюда. График: 11:00–00:00 по Владивостоку.")
        left._v.addWidget(self.sp_chat, 1)
        left._v.addSpacing(8)
        self.sp_input = ChatInput("Опиши проблему или вопрос…")
        self.sp_input.submitted.connect(self._support_send)
        self.sp_input.set_enabled_input(False)
        left._v.addWidget(self.sp_input)
        left._v.addSpacing(2)
        row.addWidget(left, 1)

        # --- правая колонка ---
        side = QVBoxLayout()
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(14)
        row.addLayout(side)

        c2 = self._card("Статус поддержки", "bridge", "◎")
        c2.setFixedWidth(318)
        c2.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Maximum)
        self.sp_rows = {}
        self.sp_rows["online"] = c2.add_row("Поддержка", value="—")
        self.sp_rows["hours"] = c2.add_row("График", value="11:00–00:00 ВЛД")
        self.sp_rows["vlat"] = c2.add_row("Сейчас во Влад.", value="—")
        self.sp_rows["discord"] = c2.add_row("Discord-бот", value="—")
        self.sp_rows["server"] = c2.add_row("Сервер", value="—")
        self.sp_rows["me"] = c2.add_row("Твой аккаунт", value="—")
        side.addWidget(c2)

        c3 = self._card("Сервер связи", "net", "◇")
        c3.setFixedWidth(318)
        c3.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Maximum)
        self.net_url_edit = QLineEdit(str(self.cfg.get("net_relay_url", DEFAULT_RELAY_URL)))
        self.net_url_edit.setObjectName("rowedit")
        self.net_url_edit.setFixedHeight(30)
        self.net_url_edit.setPlaceholderText(DEFAULT_RELAY_URL)
        self.net_url_edit.returnPressed.connect(self._net_apply_url)
        c3.add_widget(self.net_url_edit, spacing=0)
        c3._v.addSpacing(8)
        self.net_apply_btn = GlowButton("ПОДКЛЮЧИТЬСЯ", "primary", 36)
        self.net_apply_btn.clicked.connect(self._net_apply_url)
        c3.add_widget(self.net_apply_btn, spacing=0)
        c3.add_note("Адрес релея kin1_relay.py, который держит ПК администратора. "
                    "Мессенджер и поддержка работают через него; Discord-бот живёт на сервере.", top=8)
        side.addWidget(c3)

        c4 = self._card("Как это работает", "help", "●")
        c4.setFixedWidth(318)
        c4.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Maximum)
        c4.add_note("Сообщение из этого чата уходит на сервер и публикуется в Discord-ветке "
                    "поддержки. Ответ разработчика из Discord возвращается сюда.", top=2)
        c4.add_note("Поддержка онлайн с 11:00 до 00:00 по Владивостоку (UTC+10). "
                    "Ночью сообщение сохранится и оператор увидит его утром.", top=8)
        c4.add_note("Мессенджер: раздел «Мессенджер» — переписка и звонки по нику.", top=8)
        side.addWidget(c4)
        side.addStretch(1)

    def _support_send(self, text):
        text = text.strip()
        if not text:
            return
        if self._net_state != "online":
            self.toast("Нет связи с сервером — сообщение не отправлено", "danger")
            return
        msg = make_msg("me", text, status="pending")
        msg["id"] = self.net.send_support(text)
        self.chat_store.add_support(msg)
        self.sp_chat.add_message(msg)

    def _on_support_ack(self, ev):
        mid = str(ev.get("id", ""))
        for m in self.chat_store.support():
            if m.get("id") == mid and m.get("status") == "pending":
                m["status"] = "sent"
                self.sp_chat.replace_message(mid, status="sent")
                break

    def _on_support_reply(self, ev):
        text = str(ev.get("text", "") or "").strip()
        if not text:
            return
        msg = make_msg("them", text, ts=float(ev.get("ts") or now_ts()), id=str(ev.get("id", "")))
        self.chat_store.add_support(msg)
        self.sp_chat.add_message(msg)
        if self._cur_page != "support":
            self._support_unread += 1
            self._mm_update_badges()
            self.toast("Ответ поддержки", "ok")
            self.overlay.notify("ПОДДЕРЖКА ОТВЕТИЛА · ОТКРОЙ РАЗДЕЛ «ПОДДЕРЖКА»")
        else:
            self.toast("Поддержка ответила", "ok")

    def _real_name(self, nick):
        for n in self.chat_store.dialogs():
            if n.lower() == str(nick).lower():
                return n
        return nick

    def _on_dm(self, ev):
        fr = self._real_name(str(ev.get("from", "") or ""))
        if not fr:
            return
        st = ev.get("sticker") if isinstance(ev.get("sticker"), dict) else None
        if not str(ev.get("text", "") or "").strip() and not st:
            return
        msg = make_msg("them", str(ev.get("text", "") or ""), ts=float(ev.get("ts") or now_ts()),
                       id=str(ev.get("id", "")), **({"sticker": st} if st else {}))
        msg["from"] = fr
        self.chat_store.add_dm(fr, msg)
        viewing = (self._cur_page == "messenger" and self._peer.lower() == fr.lower())
        if viewing:
            self.mm_panel.chat.add_message(msg)
            self.chat_store.set_unread(fr, 0)
        else:
            self.chat_store.set_unread(fr, self.chat_store.unread(fr) + 1)
            self.toast(f"Новое сообщение от {fr}", "info")
            if self._cur_page != "messenger":
                self.mm_ok_notify_overlay(f"СООБЩЕНИЕ ОТ {fr.upper()}")
        self._mm_refresh_list()
        self._mm_update_badges()

    def mm_ok_notify_overlay(self, text):
        try:
            self.overlay.notify(text)
        except Exception:
            pass

    def _on_send_result(self, kind, mid, ok, err):
        if kind == "dm":
            for nick, msgs in self.chat_store.data["dms"].items():
                for m in msgs:
                    if m.get("id") == mid and m.get("status") == "pending":
                        m["status"] = "sent" if ok else "failed"
                        if self.mm_panel.peer.lower() == nick.lower():
                            self.mm_panel.chat.replace_message(mid, status=m["status"])
                        if not ok:
                            self.toast("Сообщение не отправлено · сервер недоступен", "danger")
                if any(m.get("id") == mid for m in msgs):
                    break
            self.chat_store.save()
        elif kind == "support":
            for m in self.chat_store.support():
                if m.get("id") == mid and m.get("status") == "pending":
                    m["status"] = "sent" if ok else "failed"
                    self.sp_chat.replace_message(mid, status=m["status"])
                    if not ok:
                        self.toast("Не удалось отправить в поддержку · сервер недоступен", "danger")
                    break
            self.chat_store.save()
        _ = err

    # ---------- СЕТЬ ----------
    def _relay_url(self):
        u = os.environ.get("KIN1_RELAY_URL") or self.cfg.get("net_relay_url") or DEFAULT_RELAY_URL
        return str(u).strip()

    def _net_apply_url(self):
        url = self.net_url_edit.text().strip() or DEFAULT_RELAY_URL
        if not re.match(r"^https?://", url):
            url = "http://" + url
        self.cfg["net_relay_url"] = url
        self.net_url_edit.setText(url)
        self._persist_cfg()
        self.net.configure(url, self._user)
        self.toast("Адрес сервера сохранён · подключаемся…", "info")
        if self._net_state == "error":
            self._on_net_state("connecting", "Переподключение…")

    def _persist_cfg(self):
        try:
            path = cfg_path()
            data = {}
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f) if True else {}
                if not isinstance(data, dict):
                    data = {}
            for k in DEFAULTS:
                if k in self.cfg:
                    data[k] = self.cfg[k]
            data["_name"] = data.get("_name", "kin1_profile")
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        except Exception:
            pass

    def _on_net_state(self, state, detail):
        self._net_state = state
        self._net_error = detail or ""
        col = {"online": "#5fe0a0", "connecting": theme.accent, "error": "#ff8a9a", "off": theme.dim}.get(state, theme.dim)
        txt = {"online": "на связи", "connecting": "подключение…", "error": "нет связи", "off": "выключен"}.get(state, state)
        row = getattr(self, "sp_rows", {}).get("server")
        if row is not None:
            row.set_value_text(txt)
            row.set_value_color(col)
        if state == "error" and detail:
            r = getattr(self, "sp_rows", {}).get("server")
            if r is not None:
                r.set_value_text("нет связи")
        if hasattr(self, "sp_input"):
            self.sp_input.set_enabled_input(state == "online")
            if state != "online":
                self.sp_input.set_placeholder("Сервер недоступен · проверь адрес в «Сервер связи»")
            else:
                self.sp_input.set_placeholder("Опиши проблему или вопрос…")

    def _on_net_info(self, info):
        self._net_info.update({k: v for k, v in info.items() if v is not None})
        self.sp_header.set_info(self._net_info)
        online = self._net_info.get("support_online")
        hours = self._net_info.get("support_hours") or "11:00–00:00"
        rows = getattr(self, "sp_rows", {})
        if "online" in rows:
            if online is None:
                rows["online"].set_value_text("—")
            else:
                rows["online"].set_value_text("онлайн" if online else "вне графика")
                rows["online"].set_value_color("#5fe0a0" if online else "#ffb86b")
        if "hours" in rows:
            rows["hours"].set_value_text(f"{hours} ВЛД")
        if "vlat" in rows and self._net_info.get("vlat_time"):
            rows["vlat"].set_value_text(self._net_info["vlat_time"])
        if "discord" in rows:
            ds = self._net_info.get("discord") or "off"
            dtxt = {"online": "подключён", "connecting": "запуск…", "off": "не настроен", "error": "ошибка"}.get(ds, ds)
            rows["discord"].set_value_text(dtxt)
            rows["discord"].set_value_color("#5fe0a0" if ds == "online" else ("#ffb86b" if ds != "off" else theme.dim))

    def _on_presence(self, online):
        self._online = set(online or [])
        if self._cur_page == "messenger":
            self._mm_refresh_list()
            if self._peer:
                self.mm_panel.set_presence(self._peer, self._peer in self._online)

    def start_net(self):
        url = self._relay_url()
        if hasattr(self, "net_url_edit"):
            self.net_url_edit.setText(url)
        if not self.net.isRunning():
            self.net.start()
        self.net.configure(url, self._user)
        if self._user and "me" in getattr(self, "sp_rows", {}):
            self.sp_rows["me"].set_value_text(self._user)

    def shutdown_net(self):
        try:
            self._call_finish("")
        except Exception:
            pass
        try:
            self.net.stop()
            self.net.wait(1500)
        except Exception:
            pass

    def _build_home(self):
        page, _ = self._page("home", "Обзор", "Состояние подключения и быстрый доступ к разделам",
                             with_grid=False)
        page._vbox.addSpacing(12)
        self.hero = HeroPanel(self.cfg)
        self.hero.setProperty("reveal", True)
        self.hero.reattach.connect(self._reattach)
        self.hero.open_esp.connect(lambda: self.show_page("esp"))
        page._vbox.addWidget(self.hero)
        page._vbox.addSpacing(14)
        hg = QGridLayout()
        hg.setContentsMargins(0, 0, 0, 0)
        hg.setSpacing(14)
        for i in range(3):
            hg.setColumnStretch(i, 1)
        hg.setRowStretch(0, 1)
        page._vbox.addLayout(hg, 1)

        c1 = self._card("Канал связи", "link", "◎")
        for key, label in (("proc", "Процесс"), ("client", "client.dll"),
                           ("entity", "Entity list"), ("state", "Состояние"),
                           ("drawn", "В кадре")):
            self.home_rows[key] = c1.add_row(label, value="—")
        c1.add_row("Переподключиться", value="RUN", on_click=self._reattach)
        c1.add_note("Статус обновляется автоматически. «Переподключиться» запускает "
                    "повторный поиск cs2.exe немедленно.", top=8)
        c1.set_footer("read-only rpm · cs2.exe · client.dll")
        hg.addWidget(c1, 0, 0)

        c2 = self._card("Модули", "core", "▲")
        c2.add_row("Визуалы · ESP", value="АКТИВЕН", on_click=lambda: self.show_page("esp"))
        c2.add_row("Оверлей · HUD", value="АКТИВЕН", on_click=lambda: self.show_page("render"))
        c2.add_row("Мессенджер · чат и звонки", value="ОТКРЫТЬ", on_click=lambda: self.show_page("messenger"))
        c2.add_row("Поддержка · Discord", value="НАПИСАТЬ", on_click=lambda: self.show_page("support"))
        c2.add_row("Пресеты · JSON", value="ГОТОВО", on_click=lambda: self.show_page("preset"))
        c2.add_row("Информация", value="О ПРИЛОЖЕНИИ", on_click=lambda: self.show_page("about"))
        self.home_user_row = c2.add_row("Аккаунт", value="—")
        c2.add_note("Разделы открываются по клику. Горячие клавиши F2–F9 работают "
                    "в любом окне, пока приложение запущено.", top=8)
        c2.set_footer("core · render · input")
        hg.addWidget(c2, 0, 1)

        c3 = self._card("Акцент", "theme", "◆")
        c3.add_row("Палитра", value="6 тем · Мороз")
        picker = AccentPicker(self.cfg.get("accent", DEFAULT_ACCENT))
        picker.changed.connect(self._pick_accent)
        self.pickers.append(picker)
        c3.add_widget(picker, spacing=8, align=Qt.AlignmentFlag.AlignHCenter)
        prev = AccentPreview()
        prev.setMinimumHeight(76)
        prev.setMaximumHeight(120)
        self.previews.append(prev)
        c3.add_widget(prev, spacing=10)
        c3.add_note("Акцент применяется мгновенно ко всем экранам и сохраняется в конфиге.")
        hg.addWidget(c3, 0, 2)

    def _build_esp(self):
        page, g = self._page("esp", "Визуалы", "Маркеры, трасса и параметры отрисовки целей")

        c1 = self._card("Маркеры", "draw", "◆")
        for key, label in (
            ("esp_enabled", "Мастер-переключатель"),
            ("esp_box", "Рамка цели"),
            ("esp_corners", "Уголки"),
            ("esp_head", "Метка головы"),
            ("esp_hp_bar", "Полоса HP"),
            ("esp_hp_text", "Число HP"),
            ("esp_name", "Никнейм"),
        ):
            c1.add_row(label, self._toggle(key))
        c1.set_footer("bounding box · marker pipeline")
        g.addWidget(c1, 0, 0)

        c2 = self._card("Трасса", "trace", "◎")
        c2.add_row("Дистанция", self._toggle("esp_dist"))
        c2.add_row("Снаплайны", self._toggle("esp_snaplines"))
        c2.add_row("Флаги / пинг", self._toggle("esp_flags"))
        tr = c2.add_row("Фильтр команд", value=self._team_label(), on_click=self.cycle_team)
        self.team_rows.append(tr)
        c2.add_row("Показывать союзников", self._toggle("show_teammates"))
        c2.add_row("Водяной знак", self._toggle("watermark"))
        c2.add_row("Кольцо FOV", self._toggle("fov_circle"))
        c2.add_row("Плавность ESP", self._slider("esp_smooth", 0, 100))
        c2.set_footer("f5 — быстрый фильтр команд")
        g.addWidget(c2, 0, 1)

        c3 = self._card("Состояние связи", "runtime", "●")
        for key, label in (("proc", "Процесс"), ("client", "client.dll"),
                           ("entity", "Entity list"), ("drawn", "В кадре"),
                           ("state", "Состояние")):
            self.status_rows[key] = c3.add_row(label, value="—")
        c3.add_row("Переподключиться", value="RUN", on_click=self._reattach)
        c3.set_footer("read-only rpm · cs2.exe · client.dll")
        g.addWidget(c3, 1, 0)

        c4 = self._card("Горячие клавиши", "hotkeys", "▲")
        for code, title, desc in HOTKEYS:
            r = c4.add_row(title, KeyCap(code), value=desc)
            r.val.setFont(f_mono(7.8))
        c4.add_note("Клавиши опрашиваются в фоне и работают, даже когда окно свёрнуто. "
                    "F9 закрывает приложение.")
        c4.set_footer("f5–f9 · global polling")
        g.addWidget(c4, 1, 1)

    def _build_render(self):
        page, g = self._page("render", "Оверлей", "Слои HUD, прозрачность и оформление поверх игры")

        c1 = self._card("Слои HUD", "layers", "◆")
        c1.add_row("Полоса здоровья", self._toggle("esp_hp_bar"))
        c1.add_row("Число HP", self._toggle("esp_hp_text"))
        c1.add_row("Никнеймы", self._toggle("esp_name"))
        c1.add_row("Дистанция", self._toggle("esp_dist"))
        c1.add_row("Флаги / пинг", self._toggle("esp_flags"))
        c1.add_row("Метка головы", self._toggle("esp_head"))
        c1.set_footer("hud layers · click-through overlay")
        g.addWidget(c1, 0, 0)

        c2 = self._card("Статус-строка", "hud", "◎")
        c2.add_row("Статус-строка", self._toggle("alerts"))
        c2.add_row("Водяной знак", self._toggle("watermark"))
        self.wm_edit = QLineEdit(str(self.cfg.get("watermark_text", "kin1 // external")))
        self.wm_edit.setObjectName("rowedit")
        self.wm_edit.setFixedSize(168, 28)
        self.wm_edit.setMaxLength(32)
        self.wm_edit.textChanged.connect(self._on_wm_text)
        c2.add_row("Текст водяного знака", self.wm_edit)
        c2.add_row("Позиция", value="снизу справа")
        c2.add_row("Стрелка статуса", value="сверху слева")
        c2.add_row("Уведомления", value="сверху по центру")
        c2.set_footer("alerts · watermark · accent")
        g.addWidget(c2, 0, 1)

        c3 = self._card("Прозрачность и FOV", "alpha", "◇")
        c3.add_row("Прозрачность HUD", self._slider("hud_alpha", 30, 100))
        c3.add_row("Кольцо FOV", self._toggle("fov_circle"))
        c3.add_row("Радиус кольца", self._slider("fov_radius", 40, 400))
        c3.add_row("Зимний режим · снег", self._toggle("winter"))
        c3.add_row("Снежная песочница", value="F2")
        c3.add_row("Подложки под ник", value="включены")
        c3.set_footer("hud alpha · fov radius · winter")
        g.addWidget(c3, 1, 0)

        c4 = self._card("Акцент", "theme", "◆")
        picker = AccentPicker(self.cfg.get("accent", DEFAULT_ACCENT))
        picker.changed.connect(self._pick_accent)
        self.pickers.append(picker)
        c4.add_widget(picker, spacing=10, align=Qt.AlignmentFlag.AlignHCenter)
        prev = AccentPreview()
        prev.setMinimumHeight(70)
        self.previews.append(prev)
        c4.add_widget(prev, spacing=12)
        c4.add_row("Применение", value="мгновенно")
        c4.add_row("Сохранение", value="kin1_config.json")
        c4.add_row("Палитры", value="Лайм · Циан · Фиалка · Закат · Роза · Мороз")
        c4.set_footer("accent · 6 палитр")
        g.addWidget(c4, 1, 1)

    def _build_keys(self):
        page, g = self._page("keys", "Клавиши", "Горячие клавиши и параметры взаимодействия")

        c1 = self._card("Горячие клавиши", "binds", "▲")
        for code, title, desc in HOTKEYS:
            r = c1.add_row(title, KeyCap(code), value=desc)
            r.val.setFont(f_mono(7.8))
        c1.add_note("F9 завершает приложение. Остальные клавиши переключают функции "
                    "и сразу показывают уведомление в оверлее.")
        c1.add_note("F2 включает снежную песочницу: ЛКМ — двигать снег, ПКМ по сугробу — "
                    "слепить снежок, ЛКМ в воздухе — бросок, C — слепить снеговика, Esc — выход.",
                    top=8)
        c1.set_footer("f5–f9 · после входа")
        g.addWidget(c1, 0, 0)

        c2 = self._card("Фильтр команд", "filter", "◎")
        tr = c2.add_row("Текущий фильтр", value=self._team_label(), on_click=self.cycle_team)
        self.team_rows.append(tr)
        c2.add_row("Варианты", value="ВСЕ · T · CT")
        c2.add_row("Режим чтения", value="только чтение")
        c2.add_row("Процесс", value="cs2.exe")
        c2.add_row("Модуль", value="client.dll")
        c2.add_row("Поток", value="фоновый")
        c2.set_footer("f5 · cycle team filter")
        g.addWidget(c2, 0, 1)

        c3 = self._card("Окно оверлея", "window", "◇")
        c3.add_row("Слой", value="topmost")
        c3.add_row("Ввод", value="клик-сквозь")
        c3.add_row("Фокус", value="не забирает")
        c3.add_row("DPI", value="per-monitor aware")
        c3.add_row("Режим игры", value="полный экран без рамки")
        c3.add_row("Платформа", value="Windows · Win32 API")
        c3.set_footer("overlay window flags")
        g.addWidget(c3, 1, 0)

        c4 = self._card("Подсказки", "notes", "●")
        c4.add_note("Игра должна работать в полноэкранном режиме без рамки, иначе оверлей "
                    "может не отображаться поверх окна игры.", top=2)
        c4.add_note("Статус «Нет доступа к процессу» — запусти приложение от имени администратора.",
                    top=10)
        c4.add_note("F2–F9 опрашиваются в фоне и срабатывают, даже когда окно свёрнуто.", top=10)
        c4.add_note("Ctrl+K — командная палитра: мгновенный поиск по страницам, тумблерам, "
                    "темам и действиям.", top=10)
        c4.add_note("Аккаунт, сессия и настройки хранятся локально рядом с приложением.", top=10)
        c4.set_footer("tips · overlay · hotkeys")
        g.addWidget(c4, 1, 1)

    def _build_snow(self):
        page, g = self._page("snow", "Снег", "Снежная песочница: сугроб, снежки и снеговики")

        c1 = self._card("Песочница", "play", "◆")
        self.snow_play_row = c1.add_row("Режим песочницы", value="F2 — включить",
                                        on_click=self._toggle_snow_play)
        c1.add_row("Слепить снежок", value="+1", on_click=self._snow_make_ball)
        c1.add_row("Слепить снеговика", value="C", on_click=self._snow_make_man)
        c1.add_row("Насыпать сугроб", value="+80", on_click=self._snow_add_snow)
        c1.add_row("Сбросить снег", value="ОЧИСТИТЬ", on_click=self._snow_clear)
        c1.add_row("Точка фокуса", value="центр экрана")
        c1.add_note("Кнопки работают и без включённой песочницы: снежок и снеговик "
                    "появятся в центре экрана. Управление мышью доступно в самой песочнице (F2).")
        c1.set_footer("f2 · mouse · c · esc")
        g.addWidget(c1, 0, 0)

        c2 = self._card("Погода", "weather", "◎")
        c2.add_row("Зимний режим · снег", self._toggle("winter"))
        c2.add_row("Интенсивность снегопада", self._slider("snow_intensity", 20, 220))
        c2.add_row("Наметение сугроба", self._slider("snow_settle", 0, 220))
        c2.add_row("Ветер от курсора", value="включён")
        self.snow_preview = SnowPreview(self.cfg)
        c2.add_widget(self.snow_preview, spacing=8)
        c2.add_note("Слайдеры действуют сразу: на превью, на снег в меню и на снегопад "
                    "поверх игры. Значения сохраняются в конфиге.")
        c2.set_footer("snowfall · settle · winter")
        g.addWidget(c2, 0, 1)

        c3 = self._card("Снег сейчас", "stats", "▲")
        for key, label in (("play", "Песочница"), ("mass", "Масса сугроба"),
                           ("height", "Высота сугроба"), ("balls", "Снежков в руках"),
                           ("snowmen", "Снеговиков"), ("falling", "Снежинок в слое")):
            self.snow_rows[key] = c3.add_row(label, value="—")
        c3.add_note("Статистика обновляется автоматически. Сугроб копится, даже когда "
                    "песочница выключена.")
        c3.set_footer("real-time snow telemetry")
        g.addWidget(c3, 1, 0)

        c4 = self._card("Как играть", "help", "●")
        c4.add_note("F2 — включить / выключить снежную песочницу. Внутри неё окно "
                    "перехватывает мышь, поэтому кнопки интерфейса недоступны до выхода.", top=2)
        c4.add_note("ЛКМ по сугробу и перетаскивание — двигать, сгребать и копать снег.", top=8)
        c4.add_note("ПКМ по сугробу — слепить снежок (до 8 штук). ЛКМ в воздухе — бросок "
                    "по дуге. Если есть снеговик, снежки летят из его рук.", top=8)
        c4.add_note("C — слепить снеговика из снега рядом с курсором (нужно не меньше "
                    "120 единиц снега). Esc — выйти из песочницы.", top=8)
        c4.add_note("F2–F9 работают глобально, в том числе пока активна песочница.", top=8)
        c4.set_footer("snow sandbox · controls")
        g.addWidget(c4, 1, 1)

    def _snow_layer(self):
        return getattr(self.window(), "snow", None)

    def _toggle_snow_play(self):
        win = self.window()
        fn = getattr(win, "_set_snow_play", None)
        if callable(fn):
            fn(not bool(getattr(win, "_snow_play", False)))

    def _snow_make_ball(self):
        s = self._snow_layer()
        if s is None:
            return
        s._gather_snowball(QPointF(s.width() * 0.5, s.height() - 6.0))
        s.update()

    def _snow_make_man(self):
        s = self._snow_layer()
        if s is None:
            return
        s._build_snowman_at(QPointF(s.width() * 0.5, s.height() - 40.0))

    def _snow_add_snow(self):
        s = self._snow_layer()
        if s is None:
            return
        s._deposit_at(s.width() * 0.5, 80.0, spread=22)
        s._say("Снег насыпан посередине экрана")

    def _snow_clear(self):
        s = self._snow_layer()
        if s is None:
            return
        s.clear_snow()

    def set_snow_stats(self, snow):
        if snow is None or not self.snow_rows:
            return
        drift = getattr(snow, "_drift", []) or [0.0]
        vals = {
            "play": "ВКЛЮЧЕНА" if getattr(snow, "_interactive", False) else
                    ("F2 — включить" if getattr(snow, "_enabled", False) else "выключено"),
            "mass": f"{sum(drift):.0f}",
            "height": f"{max(drift):.0f} px",
            "balls": str(getattr(snow, "_snowballs", 0)),
            "snowmen": str(len(getattr(snow, "_snowmen", []))),
            "falling": str(snow.active_flake_count() if hasattr(snow, "active_flake_count")
                           else len(getattr(snow, "_flakes", []))),
        }
        for k, txt in vals.items():
            row = self.snow_rows.get(k)
            if row is not None:
                row.set_value_text(txt)
        row = self.snow_rows.get("play")
        if row is not None:
            row.set_value_color(theme.accent if getattr(snow, "_interactive", False) else theme.dim)

    def _build_preset(self):
        page, g = self._page("preset", "Пресеты", "Сохранение, загрузка и перенос конфигурации")

        c1 = self._card("Сохранить", "write", "◆")
        self.cfg_name = QLineEdit(str(self.cfg.get("_name", "kin1_profile")))
        self.cfg_name.setObjectName("rowedit")
        self.cfg_name.setFixedSize(170, 28)
        self.cfg_name.setMaxLength(32)
        c1.add_row("Имя профиля", self.cfg_name)
        c1.add_row("Записать в файл", value="СОХРАНИТЬ", on_click=self.save_config)
        c1.add_row("Файл", value="kin1_config.json")
        c1.add_row("Расположение", value="рядом с приложением")
        c1.add_row("Кодировка", value="UTF-8")
        c1.set_footer("json · атомарная запись")
        g.addWidget(c1, 0, 0)

        c2 = self._card("Загрузить", "read", "◎")
        c2.add_row("Загрузить из файла", value="ЗАГРУЗИТЬ", on_click=self.load_config)
        c2.add_row("Сбросить настройки", value="СБРОС", on_click=self.reset_config)
        self.accounts_row = c2.add_row("Аккаунты", value=f"{self.store.count()} шт.")
        c2.add_row("Сессия", value="локальная")
        c2.add_row("Формат", value="JSON")
        c2.add_row("Сброс аккаунтов", value="не затрагивает")
        c2.set_footer("load · reset · accounts safe")
        g.addWidget(c2, 0, 1)

        c3 = self._card("Перенос", "transfer", "▲")
        c3.add_row("Экспорт в файл…", value="ЭКСПОРТ", on_click=self.export_config)
        c3.add_row("Импорт из файла…", value="ИМПОРТ", on_click=self.import_config)
        c3.add_row("Совместимость", value="kin1 0.4+")
        c3.add_row("Параметров", value=f"{len(DEFAULTS)}")
        c3.add_row("Аккаунты", value="не переносятся")
        c3.add_row("Акцент", value="переносится")
        c3.set_footer("transfer между пк · только json")
        g.addWidget(c3, 1, 0)

        c4 = self._card("Профиль", "meta", "●")
        c4.add_row("Автор", value="kin1")
        c4.add_row("Тег", value="@erafox")
        self.acc_row = c4.add_row("Аккаунт", value="—")
        c4.add_row("Сборка", value=APP_VERSION)
        self.meta_accent_row = c4.add_row("Акцент", value=self._accent_label())
        c4.add_row("Тема", value="тёмная")
        c4.set_footer("kin1 visuals · external")
        g.addWidget(c4, 1, 1)

    def _build_about(self):
        page, g = self._page("about", "Информация", "О приложении, стеке и системе")

        c1 = self._card("Проект", "info", "◆")
        c1.add_row("Название", value="kin1 visuals")
        c1.add_row("Версия", value=APP_VERSION)
        c1.add_row("Автор", value="kin1")
        c1.add_row("Канал", value="external rpm")
        c1.add_row("Издание", value=APP_EDITION)
        c1.add_row("Язык", value="русский")
        c1.set_footer(f"cs2 external visuals · build {APP_VERSION}")
        g.addWidget(c1, 0, 0)

        c2 = self._card("Стек", "tech", "◎")
        c2.add_row("Интерфейс", value="PyQt6 · Qt 6")
        c2.add_row("Память", value="ctypes · ReadProcessMemory")
        c2.add_row("Оверлей", value="transparent · topmost")
        c2.add_row("Аккаунты", value="PBKDF2-SHA256 · 150K")
        c2.add_row("Платформа", value="Windows 10 / 11")
        c2.add_row("Python", value=f"{sys.version_info.major}.{sys.version_info.minor}")
        c2.set_footer("python · pyqt6 · win32 api")
        g.addWidget(c2, 0, 1)

        c3 = self._card("Система", "actions", "▲")
        c3.add_row("Переподключиться", value="RUN", on_click=self._reattach)
        c3.add_row("Выйти из аккаунта", value="LOGOUT", on_click=self._logout_clicked)
        c3.add_row("Закрыть приложение", value="EXIT", on_click=self.closeRequested.emit)
        self.about_user_row = c3.add_row("Аккаунт", value="—")
        self.about_state_row = c3.add_row("Состояние", value="—")
        c3.set_footer("сессия завершится при выходе")
        g.addWidget(c3, 1, 0)

        c4 = self._card("Назначение", "note", "●")
        c4.add_note("kin1 visuals — внешний оверлей для CS2: читает память процесса и рисует "
                    "маркеры целей поверх игры, не вмешиваясь в процесс.", top=4)
        c4.add_note("Аккаунт нужен только для входа в приложение и хранится локально: пароль "
                    "не покидает компьютер и сохраняется в виде PBKDF2-хэша.", top=10)
        c4.add_note("Используй только на свой страх и риск: внешние визуалы могут нарушать "
                    "правила игры.", top=10)
        c4.add_note("Мессенджер 0.8.4: переписка по нику, новогодние и свои стикеры, "
                    "голосовые звонки (сигнализация вызова, таймер и гудки).", top=10)
        c4.add_note("Поддержка 0.8.4: чат в приложении ↔ Discord-ветка поддержки. "
                    "График: 11:00–00:00 по Владивостоку (UTC+10).", top=10)
        c4.add_note("Горячие клавиши: F2 — снежная песочница (сугроб, снежки, снеговики), "
                    "F5 — фильтр, F6 — никнеймы, F7 — снаплайны, F8 — ESP, F9 — выход.", top=10)
        c4.set_footer("© 2026 kin1")
        g.addWidget(c4, 1, 1)

    # ---------- navigation ----------
    def show_page(self, key):
        if key not in self.page_index:
            return
        idx = self.page_index[key]
        self.stack.setCurrentIndex(idx)
        self._cur_page = key
        for k, b in self.nav_buttons.items():
            b.set_active(k == key)
        self.titlebar.set_crumb(self._titles.get(key, key))
        page = self.stack.widget(idx)
        if key == "support":
            self._support_unread = 0
            self._mm_update_badges()
        elif key == "messenger":
            if self._peer:
                self.chat_store.set_unread(self._peer, 0)
                self.mm_panel.chat.scroll_to_bottom()
            self._mm_update_badges()
            self._mm_refresh_list()
        if key in ("messenger", "support"):
            self.start_net()
        QTimer.singleShot(30, lambda p=page: reveal_page(p))

    def prepare(self, user):
        self._user = user or ""
        self.chat_store.scope(self._user)
        self.titlebar.chip.set_user(self._user)
        for row in (self.home_user_row, self.acc_row, self.about_user_row):
            if row is not None:
                row.set_value_text(self._user or "—")
        if self.accounts_row is not None:
            self.accounts_row.set_value_text(f"{self.store.count()} шт.")
        if hasattr(self, "mm_me_row"):
            self.mm_me_row.set_value_text(self._user or "—")
        if "me" in getattr(self, "sp_rows", {}):
            self.sp_rows["me"].set_value_text(self._user or "—")
        self.sp_chat.set_messages(self.chat_store.support())
        self._mm_refresh_list()
        self._mm_update_badges()
        self._peer = ""
        self.mm_panel.set_peer("", False)
        self._support_unread = 0
        self.start_net()
        self.show_page("home")

    def on_logout(self):
        self._call_finish("")
        self._peer = ""
        self._online = set()
        self.net.configure(self._relay_url(), "")

    def hide_toast(self):
        self._toast.hide()

    # ---------- accent ----------
    def _pick_accent(self, hexv):
        hexv = (hexv or "").lower()
        self.cfg["accent"] = hexv
        for p in self.pickers:
            if p._cur.lower() != hexv:
                p.set_current(hexv)
        self.accentChanged.emit(hexv)

    def sync_accent(self, hexv):
        self.cfg["accent"] = hexv
        for p in self.pickers:
            p.set_current(hexv)
        for pv in self.previews:
            pv.update()
        if self.meta_accent_row is not None:
            self.meta_accent_row.set_value_text(self._accent_label())
        self.hero.update()
        self.update()

    # ---------- status ----------
    def set_status(self, st):
        self._st = dict(st)
        self.hero.set_status(st)
        state = str(st.get("state", "OFFLINE"))
        self.titlebar.pill.set_state(state)
        pid = int(st.get("pid", 0) or 0)
        client = int(st.get("client", 0) or 0)
        ent = int(st.get("entity", 0) or 0)
        texts = {
            "proc": f"cs2.exe [{pid}]" if pid else "не найден",
            "client": f"0x{client:X}" if client else "0x0",
            "entity": f"0x{ent:X}" if ent else "0x0",
            "state": state_short(state),
        }
        col = state_color(state)
        for k, txt in texts.items():
            for rows in (self.home_rows, self.status_rows):
                r = rows.get(k)
                if r is not None:
                    r.set_value_text(txt)
        for r in (self.home_rows.get("state"), self.status_rows.get("state")):
            if r is not None:
                r.set_value_color(col)
        if self.about_state_row is not None:
            self.about_state_row.set_value_text(state_short(state))
            self.about_state_row.set_value_color(col)

    def set_drawn(self, n):
        n = int(n)
        if n == self._drawn:
            return
        self._drawn = n
        self.hero.set_drawn(n)
        for r in (self.home_rows.get("drawn"), self.status_rows.get("drawn")):
            if r is not None:
                r.set_value_text(str(n))

    # ---------- actions ----------
    def _reattach(self):
        self.reader.request_attach()
        self.overlay.notify("ПЕРЕПОДКЛЮЧЕНИЕ…")
        self.toast("Переподключение к cs2.exe…", "info")

    def _logout_clicked(self):
        self.overlay.notify("ВЫХОД ИЗ АККАУНТА")
        self.logoutRequested.emit()

    def _on_wm_text(self, t):
        self.cfg["watermark_text"] = t
        self.overlay.update()

    def cycle_team(self):
        cur = 0
        try:
            cur = int(self.cfg.get("team_filter", 0) or 0)
        except Exception:
            cur = 0
        self.cfg["team_filter"] = {0: 2, 2: 3, 3: 0}.get(cur, 0)
        label = self._team_label()
        for r in self.team_rows:
            r.set_value_text(label)
        self.overlay.notify(f"ФИЛЬТР КОМАНД · {label}")
        self.toast(f"Фильтр команд: {label}", "info")

    def hk_toggle(self, key, label):
        v = not bool(self.cfg.get(key, False))
        self.cfg[key] = v
        for sw in self.switches.get(key, []):
            sw.set_value(v)
        self.overlay.notify(f"{label} · {'ВКЛ' if v else 'ВЫКЛ'}")
        self.toast(f"{label.capitalize()} · {'включено' if v else 'выключено'}",
                   "ok" if v else "info")

    # ---------- config IO ----------
    def _collect_cfg(self):
        data = {k: v for k, v in self.cfg.items() if not k.startswith("_")}
        name = "kin1_profile"
        if hasattr(self, "cfg_name"):
            name = self.cfg_name.text().strip() or "kin1_profile"
        data["_name"] = name
        return data

    def _apply_data(self, data):
        if not isinstance(data, dict):
            raise ValueError("bad config")
        for k in DEFAULTS:
            if k in data:
                self.cfg[k] = data[k]
        if hasattr(self, "cfg_name") and "_name" in data:
            self.cfg_name.blockSignals(True)
            self.cfg_name.setText(str(data["_name"]))
            self.cfg_name.blockSignals(False)
        acc = str(self.cfg.get("accent", DEFAULT_ACCENT) or DEFAULT_ACCENT).lower()
        if acc != theme.accent.lower():
            self._apply_accent_from_cfg(acc)
        else:
            self.cfg["accent"] = theme.accent
            self.refresh_all()

    def _apply_accent_from_cfg(self, acc):
        if not re.match(r"^#[0-9a-f]{6}$", acc or ""):
            acc = DEFAULT_ACCENT
        self.cfg["accent"] = acc
        self.accentChanged.emit(acc)

    def refresh_all(self):
        for k, lst in self.switches.items():
            v = bool(self.cfg.get(k, False))
            for sw in lst:
                sw.set_value(v)
        for k, (s, lbl) in self.sliders.items():
            v = self._cfg_int(k, s.value(), s.minimum(), s.maximum())
            s.blockSignals(True)
            s.setValue(v)
            s.blockSignals(False)
            lbl.setText(str(v))
        self.cfg["team_filter"] = {0: 0, 2: 2, 3: 3}.get(
            self._cfg_int("team_filter", 0, 0, 3), 0)
        for r in self.team_rows:
            r.set_value_text(self._team_label())
        if hasattr(self, "wm_edit"):
            self.wm_edit.blockSignals(True)
            self.wm_edit.setText(str(self.cfg.get("watermark_text", "kin1 // external")))
            self.wm_edit.blockSignals(False)
        self._apply_winter(bool(self.cfg.get("winter", True)))
        self.sync_accent(theme.accent)

    def _save_path(self):
        base = os.path.dirname(os.path.abspath(__file__))
        if getattr(sys, "frozen", False):
            base = os.path.dirname(sys.executable)
        return os.path.join(base, "kin1_config.json")

    def save_config(self):
        try:
            path = self._save_path()
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._collect_cfg(), f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
            self.overlay.notify("ПРЕСЕТ СОХРАНЁН")
            self.toast("Пресет сохранён в kin1_config.json", "ok")
        except Exception:
            traceback.print_exc()
            self.overlay.notify("ОШИБКА СОХРАНЕНИЯ")
            self.toast("Не удалось сохранить пресет", "danger")

    def load_config(self):
        path = self._save_path()
        if not os.path.exists(path):
            self.overlay.notify("НЕТ ПРЕСЕТА")
            self.toast("Файл kin1_config.json не найден", "warn")
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._apply_data(data)
            self.overlay.notify("ПРЕСЕТ ЗАГРУЖЕН")
            self.toast("Пресет загружен", "ok")
        except Exception:
            traceback.print_exc()
            self.overlay.notify("ОШИБКА ЗАГРУЗКИ")
            self.toast("Не удалось прочитать пресет", "danger")

    def reset_config(self):
        d = default_cfg()
        for k, v in d.items():
            self.cfg[k] = v
        acc = self.cfg.get("accent", DEFAULT_ACCENT)
        if str(acc).lower() != theme.accent.lower():
            self._apply_accent_from_cfg(acc)
        else:
            self.refresh_all()
        self.overlay.notify("НАСТРОЙКИ СБРОШЕНЫ")
        self.toast("Настройки сброшены к значениям по умолчанию", "warn")

    def export_config(self):
        path, _ = QFileDialog.getSaveFileName(self.window(), "Экспорт пресета",
                                              "kin1_preset.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._collect_cfg(), f, ensure_ascii=False, indent=2)
            self.overlay.notify("ПРЕСЕТ ЭКСПОРТИРОВАН")
            self.toast("Пресет экспортирован", "ok")
        except Exception:
            traceback.print_exc()
            self.overlay.notify("ОШИБКА ЭКСПОРТА")
            self.toast("Не удалось экспортировать пресет", "danger")

    def import_config(self):
        path, _ = QFileDialog.getOpenFileName(self.window(), "Импорт пресета", "",
                                              "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._apply_data(data)
            self.overlay.notify("ПРЕСЕТ ИМПОРТИРОВАН")
            self.toast("Пресет импортирован", "ok")
        except Exception:
            traceback.print_exc()
            self.overlay.notify("ОШИБКА ИМПОРТА")
            self.toast("Не удалось импортировать пресет", "danger")

    # ---------- events ----------
    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.aurora.setGeometry(self.rect())
        self.aurora.lower()
        if hasattr(self, "call_overlay") and self.call_overlay.isVisible():
            self.call_overlay.setGeometry(self.rect())
            self.call_overlay.raise_()

    def _base_pixmap(self, w, h):
        key = (int(w), int(h), round(float(self.devicePixelRatioF()), 2),
               theme.accent, bool(theme.winter))
        if self._bg_cache is not None and self._bg_key == key:
            return self._bg_cache
        if w < 20 or h < 20:
            return None
        dpr = max(1.0, float(self.devicePixelRatioF()))
        pm = QPixmap(max(1, int(round(w * dpr))), max(1, int(round(h * dpr))))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)
        bp = QPainter(pm)
        bp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        bp.setClipPath(rrect(QRectF(0, 0, w, h), 18))
        g = QLinearGradient(0, 0, w * 0.7, h)
        g.setColorAt(0.0, QColor("#080c12"))
        g.setColorAt(0.5, QColor("#060a0f"))
        g.setColorAt(1.0, QColor("#04070a"))
        bp.fillRect(QRectF(0, 0, w, h), QBrush(g))
        draw_dot_grid(bp, QRectF(0, 0, w, h), 36, 0.055)
        draw_blob(bp, w * 0.5, h + 90, 430, theme.accent, 0.05)
        if theme.winter:
            draw_frost(bp, w, h, 1.0, flakes=False)
        bp.end()
        self._bg_cache = pm
        self._bg_key = key
        return pm

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        base = self._base_pixmap(w, h)
        if base is not None:
            p.drawPixmap(0, 0, base)
        if theme.winter:
            tt = time.perf_counter() - self.aurora._t0
            p.setClipPath(rrect(QRectF(0, 0, w, h), 18))
            draw_snowflake(p, w - 50, h - 46, 30, "#e6f5ff", 0.22, rot=tt * 0.10 + 0.3, width=1.3, glow=True)
            draw_snowflake(p, 110, h - 40, 18, "#e6f5ff", 0.18, rot=-tt * 0.12, width=1.1)
        p.setClipping(False)
        p.setPen(QPen(qc("#ffffff", 0.09), 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(0.5, 0.5, w - 1, h - 1), 18, 18)


class CommandPalette(QWidget):
    """Командная палитра (Ctrl+K): быстрый доступ ко всем страницам, тумблерам и действиям."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self._cmds = []
        self._filtered = []
        self._build_ui()
        self.hide()

    def _build_ui(self):
        self.card = QFrame(self)
        self.card.setObjectName("cmdCard")
        self.card.setFixedWidth(680)
        v = QVBoxLayout(self.card)
        v.setContentsMargins(22, 18, 22, 16)
        v.setSpacing(10)
        top = QHBoxLayout()
        t = QLabel("КОМАНДНАЯ ПАЛИТРА")
        t.setFont(f_ui(10.5, QFont.Weight.Bold, spacing=1.2))
        t.setStyleSheet("color:#eef3f9; background:transparent;")
        top.addWidget(t)
        top.addStretch(1)
        k = QLabel("Ctrl K")
        k.setFont(f_mono(8.2, True))
        k.setStyleSheet("color:#9fb0c7; background:rgba(255,255,255,0.04); "
                        "border:1px solid rgba(255,255,255,0.08); border-radius:7px; padding:3px 8px;")
        top.addWidget(k)
        v.addLayout(top)
        self.search = QLineEdit()
        self.search.setObjectName("cmdSearch")
        self.search.setPlaceholderText("Поиск команд: страницы, тумблеры, снежная песочница…")
        self.search.setFont(f_ui(11.0))
        self.search.setFixedHeight(42)
        self.search.textChanged.connect(self._on_filter)
        self.search.installEventFilter(self)
        v.addWidget(self.search)
        self.list = QListWidget()
        self.list.setObjectName("cmdList")
        self.list.setFrameShape(QFrame.Shape.NoFrame)
        self.list.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.list.setMinimumHeight(320)
        self.list.itemClicked.connect(self._run_item)
        self.list.itemActivated.connect(self._run_item)
        v.addWidget(self.list, 1)
        self.empty = QLabel("Ничего не найдено — попробуй другой запрос")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setFont(f_ui(9.2))
        self.empty.setStyleSheet("color:#77859b; background:transparent;")
        self.empty.hide()
        v.addWidget(self.empty)
        foot = QLabel("↑ ↓ — выбор    ·    Enter — выполнить    ·    Esc — закрыть")
        foot.setFont(f_mono(7.6))
        foot.setStyleSheet("color:#77859b; background:transparent;")
        foot.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v.addWidget(foot)

    def set_commands(self, cmds):
        self._cmds = list(cmds)

    def _style(self):
        a = theme.accent
        self.card.setStyleSheet(f"""
            QFrame#cmdCard {{
                background: rgba(8, 14, 24, 248);
                border: 1px solid {rgba(a, 0.45)};
                border-radius: 20px;
            }}
            QLineEdit#cmdSearch {{
                background: rgba(255, 255, 255, 0.045);
                border: 1px solid rgba(255, 255, 255, 0.08);
                border-radius: 12px;
                color: #eef3f9;
                padding: 0 14px;
                selection-background-color: {rgba(a, 0.45)};
            }}
            QLineEdit#cmdSearch:focus {{
                border: 1px solid {rgba(a, 0.75)};
                background: rgba(255, 255, 255, 0.06);
            }}
            QListWidget#cmdList {{
                background: transparent;
                border: none;
                outline: 0;
                color: #c7d3e3;
                font-family: 'Segoe UI';
                font-size: 9.6pt;
            }}
            QListWidget#cmdList::item {{
                padding: 9px 12px;
                border-radius: 9px;
                margin: 2px 2px;
                color: #c7d3e3;
            }}
            QListWidget#cmdList::item:hover {{
                background: rgba(255, 255, 255, 0.05);
                color: #ffffff;
            }}
            QListWidget#cmdList::item:selected {{
                background: {rgba(a, 0.16)};
                color: #ffffff;
                border: 1px solid {rgba(a, 0.35)};
            }}
            QListWidget#cmdList QScrollBar:vertical {{
                background: transparent;
                width: 8px;
                margin: 2px;
            }}
            QListWidget#cmdList QScrollBar::handle:vertical {{
                background: rgba(255, 255, 255, 0.18);
                border-radius: 4px;
                min-height: 30px;
            }}
            QListWidget#cmdList QScrollBar::add-line:vertical,
            QListWidget#cmdList QScrollBar::sub-line:vertical {{
                height: 0px;
            }}
            QListWidget#cmdList QScrollBar::add-page:vertical,
            QListWidget#cmdList QScrollBar::sub-page:vertical {{
                background: transparent;
            }}
        """)

    def open_palette(self):
        self._style()
        par = self.parent()
        if par is not None:
            self.setGeometry(par.rect())
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self._on_filter("")
        self.show()
        self.raise_()
        self.search.setFocus(Qt.FocusReason.ShortcutFocusReason)

    def close_palette(self):
        self.hide()
        par = self.parent()
        if par is not None:
            try:
                par.activateWindow()
            except Exception:
                pass

    def _on_filter(self, text):
        q = (text or "").strip().lower()
        self._filtered = [
            c for c in self._cmds
            if not q or q in (c["title"] + " " + c["subtitle"] + " " + c["category"]).lower()
        ]
        self.list.clear()
        for c in self._filtered:
            it = QListWidgetItem(
                f"  {c['category'].upper():<10}   {c['title']}   —   {c['subtitle']}")
            it.setData(Qt.ItemDataRole.UserRole, c)
            self.list.addItem(it)
        if self._filtered:
            self.list.setCurrentRow(0)
        self.empty.setVisible(not self._filtered)
        self.list.setVisible(bool(self._filtered))

    def _run_item(self, it):
        if it is None:
            return
        c = it.data(Qt.ItemDataRole.UserRole)
        if not isinstance(c, dict):
            return
        self.close_palette()
        fn = c.get("action")
        if callable(fn):
            try:
                fn()
            except Exception:
                traceback.print_exc()

    def _move(self, delta):
        n = self.list.count()
        if n <= 0:
            return
        row = (self.list.currentRow() + delta) % n
        self.list.setCurrentRow(row)
        self.list.scrollToItem(self.list.item(row))

    def eventFilter(self, obj, ev):
        if obj is self.search and ev.type() == QEvent.Type.KeyPress:
            k = ev.key()
            if k == Qt.Key.Key_Down:
                self._move(1)
                return True
            if k == Qt.Key.Key_Up:
                self._move(-1)
                return True
            if k in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._run_item(self.list.currentItem())
                return True
            if k == Qt.Key.Key_Escape:
                self.close_palette()
                return True
        return super().eventFilter(obj, ev)

    def mousePressEvent(self, e):
        if not self.card.geometry().contains(e.position().toPoint()):
            self.close_palette()
        super().mousePressEvent(e)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.card.adjustSize()
        self.card.move(max(0, (self.width() - self.card.width()) // 2),
                       max(30, (self.height() - self.card.height()) // 2 - 10))

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.fillRect(QRectF(0, 0, self.width(), self.height()), QColor(2, 6, 12, 170))
        draw_blob(p, self.width() * 0.5, self.height() * 0.22, 460, theme.accent, 0.07)


# ===================== WINDOW CONTROLLER =====================
class Kin1Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("kin1 visuals")
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedSize(1200, 790)

        self.cfg = default_cfg()
        load_saved_cfg(self.cfg)
        self._relay_process = None
        self._shutdown_done = False
        try:
            self._relay_process = start_embedded_relay(
                os.environ.get("KIN1_RELAY_URL") or self.cfg.get("net_relay_url", DEFAULT_RELAY_URL))
        except Exception:
            self._relay_process = None
        theme.set_accent(self.cfg.get("accent", DEFAULT_ACCENT))
        self.cfg["accent"] = theme.accent
        theme.set_winter(bool(self.cfg.get("winter", True)))
        apply_qss()

        self.store = AccountStore(app_base_dir())
        self.reader = EspReader()
        self.overlay = Overlay(self.cfg)

        self._current_user = ""
        self._last_status = {"state": self.reader.state, "pid": 0, "client": 0,
                             "entity": self.reader.dw_entity}
        self._overlay_shown = False
        self._snow_play = False
        self._fade_anim = None
        self._fade_eff = None
        self._fade_widget = None

        root = QWidget()
        root.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        self.stack = QStackedWidget()
        self.stack.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        lay.addWidget(self.stack)

        self.auth = AuthScreen(self.store)
        self.inject = InjectScreen()
        self.shell = Shell(self.cfg, self.reader, self.overlay, self.store)
        self.stack.addWidget(self.auth)
        self.stack.addWidget(self.inject)
        self.stack.addWidget(self.shell)

        # снегопад поверх всего окна (зимний режим) — отдельное окно-спутник
        self.snow = SnowLayer(self, top_level=True, cfg=self.cfg)
        self._sync_snow()
        self.snow.set_enabled(theme.winter)
        self.snow.playClosed.connect(self._on_snow_play_closed)

        self.auth.authed.connect(self._on_authed)
        self.auth.closeRequested.connect(self.close_app)
        self.inject.finished.connect(self._on_inject_finished)
        self.inject.closeRequested.connect(self.close_app)
        self.shell.logoutRequested.connect(self._logout)
        self.shell.closeRequested.connect(self.close_app)
        self.shell.accentChanged.connect(self._on_accent)
        self.shell.paletteRequested.connect(self._toggle_palette)

        # командная палитра (Ctrl+K)
        self.palette_overlay = CommandPalette(self)
        self._setup_palette_commands()
        self._palette_shortcut = QShortcut(QKeySequence("Ctrl+K"), self)
        self._palette_shortcut.setContext(Qt.ShortcutContext.ApplicationShortcut)
        self._palette_shortcut.activated.connect(self._toggle_palette)

        self.reader.snapshot_ready.connect(self._on_snapshot)
        self.reader.status_ready.connect(self._on_status)
        self.reader.start()

        self._key_timer = QTimer(self)
        self._key_timer.setInterval(50)
        self._key_timer.timeout.connect(self._poll_keys)
        self._key_timer.start()

        self._ui_timer = QTimer(self)
        self._ui_timer.setInterval(200)
        self._ui_timer.timeout.connect(self._tick_ui)
        self._ui_timer.start()

        sess = self.store.load_session()
        if sess:
            self._current_user = sess
            self._start_inject(sess, created=False)
        else:
            self._show_auth("login")

    def apply_winter(self, enabled):
        enabled = bool(enabled)
        theme.set_winter(enabled)
        self.cfg["winter"] = enabled
        if hasattr(self, "snow"):
            self.snow.set_enabled(enabled)
            if enabled and self.isVisible() and not self.isMinimized():
                self._sync_snow()
                self.snow.show()
                self.snow.raise_()
            if not enabled:
                self._snow_play = False
                self.snow.hide()
        repaint_tree(self)
        self.overlay.update()

    def _on_snow_play_closed(self):
        self._set_snow_play(False)

    def _set_snow_play(self, on, silent=False):
        """F2: включает снежную песочницу (ввод в окно-спутник со снегом)."""
        on = bool(on)
        if on:
            if not bool(self.cfg.get("winter", True)):
                if not silent:
                    self.overlay.notify("СНЕЖНАЯ ПЕСОЧНИЦА — ТОЛЬКО В ЗИМНЕМ РЕЖИМЕ")
                    if self.stack.currentWidget() is self.shell:
                        self.shell.toast("Включи зимний режим для снежной песочницы", "warn")
                return
            if self.stack.currentWidget() is not self.shell or self.isMinimized():
                return
        if on == self._snow_play and self.snow._interactive == on:
            return
        was = self.snow._interactive
        self._snow_play = on
        if on:
            pal = getattr(self, "palette_overlay", None)
            if pal is not None and pal.isVisible():
                pal.close_palette()
            self._sync_snow()
            self.snow.show()
            self.snow.raise_()
            self.snow.set_interactive(True)
            if not silent:
                self.overlay.notify("СНЕЖНАЯ ПЕСОЧНИЦА · ЛКМ — снег · ПКМ — снежок · C — снеговик · Esc — выход")
                self.shell.toast("Снежная песочница включена · Esc — выход", "ok")
        else:
            self.snow.set_interactive(False)
            if was and not silent and self.stack.currentWidget() is self.shell:
                self.shell.toast("Снежная песочница выключена", "info")

    def _setup_palette_commands(self):
        cmds = []
        for key, _code, label in Shell.NAV:
            cmds.append({"title": f"Открыть: {label}", "subtitle": "перейти на страницу",
                         "category": "Страница",
                         "action": (lambda k=key: self.shell.show_page(k))})
        toggles = (
            ("esp_enabled", "ESP мастер", "включить / выключить все визуалы"),
            ("esp_box", "Рамка цели", "bounding box вокруг цели"),
            ("esp_corners", "Уголки", "акцентные уголки рамки"),
            ("esp_head", "Метка головы", "кружок на голове"),
            ("esp_hp_bar", "Полоса HP", "полоса здоровья"),
            ("esp_hp_text", "Число HP", "цифры здоровья"),
            ("esp_name", "Никнеймы", "имена игроков"),
            ("esp_dist", "Дистанция", "метры до цели"),
            ("esp_snaplines", "Снаплайны", "линии к целям"),
            ("esp_flags", "Флаги / пинг", "шлем, дефузер, пинг"),
            ("show_teammates", "Показывать союзников", "подсветка тиммейтов"),
            ("watermark", "Водяной знак", "подпись поверх игры"),
            ("fov_circle", "Кольцо FOV", "радиус обзора"),
            ("alerts", "Статус-строка", "строка состояния поверх игры"),
        )
        for key, label, sub in toggles:
            cmds.append({"title": f"Переключить: {label}", "subtitle": sub,
                         "category": "Тумблер",
                         "action": (lambda k=key, l=label: self.shell.hk_toggle(k, l))})
        cmds.append({"title": "Переключить: Зимний режим",
                     "subtitle": "снег, сугробы и снежинки",
                     "category": "Тумблер",
                     "action": (lambda: self.shell._on_toggle(
                         "winter", not bool(self.cfg.get("winter", True))))})
        for name, accent, _ in ACCENTS:
            cmds.append({"title": f"Акцент: {name}", "subtitle": f"палитра {accent}",
                         "category": "Тема",
                         "action": (lambda a=accent: self.shell._pick_accent(a))})
        cmds += [
            {"title": "Переподключиться к cs2.exe", "subtitle": "повторный поиск процесса",
             "category": "Действие", "action": self.shell._reattach},
            {"title": "Сохранить пресет", "subtitle": "записать kin1_config.json",
             "category": "Действие", "action": self.shell.save_config},
            {"title": "Загрузить пресет", "subtitle": "прочитать kin1_config.json",
             "category": "Действие", "action": self.shell.load_config},
            {"title": "Сбросить настройки", "subtitle": "вернуть значения по умолчанию",
             "category": "Действие", "action": self.shell.reset_config},
            {"title": "Снежная песочница", "subtitle": "лепить снег, снежки и снеговиков (F2)",
             "category": "Игра", "action": (lambda: self._set_snow_play(not self._snow_play))},
            {"title": "Выйти из аккаунта", "subtitle": "вернуться к экрану входа",
             "category": "Аккаунт", "action": self._logout},
            {"title": "Закрыть приложение", "subtitle": "полный выход (F9)",
             "category": "Приложение", "action": self.close_app},
        ]
        self.palette_overlay.set_commands(cmds)

    def _toggle_palette(self):
        pal = getattr(self, "palette_overlay", None)
        if pal is None:
            return
        if pal.isVisible():
            pal.close_palette()
            return
        if self.stack.currentWidget() is not self.shell or not self.shell.isVisible():
            return
        if self._snow_play:
            self._set_snow_play(False, silent=True)
        self._sync_snow()
        pal.open_palette()

    def _sync_snow(self):
        """Держит окно-спутник со снегом ровно поверх главного окна."""
        if not hasattr(self, "snow"):
            return
        geo = self.geometry()
        if self.snow.geometry() != geo:
            self.snow.setGeometry(geo)

    def showEvent(self, e):
        super().showEvent(e)
        if hasattr(self, "snow"):
            self._sync_snow()
            if self.snow._enabled and not self.isMinimized():
                self.snow.show()
                self.snow.raise_()

    def hideEvent(self, e):
        if hasattr(self, "snow"):
            self.snow.hide()
        super().hideEvent(e)

    def moveEvent(self, e):
        super().moveEvent(e)
        self._sync_snow()

    def changeEvent(self, e):
        super().changeEvent(e)
        if e.type() == QEvent.Type.WindowStateChange and hasattr(self, "snow"):
            if self.isMinimized() or not self.isVisible():
                self.snow.hide()
            elif self.snow._enabled:
                self._sync_snow()
                self.snow.show()
                self.snow.raise_()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if hasattr(self, "snow"):
            self._sync_snow()
            self.snow.raise_()

    # ---------- transitions ----------
    def _fade_in(self, widget, dur=280):
        if self._fade_anim is not None:
            try:
                self._fade_anim.stop()
            except Exception:
                pass
            try:
                if self._fade_widget is not None and self._fade_widget.graphicsEffect() is self._fade_eff:
                    self._fade_widget.setGraphicsEffect(None)
            except Exception:
                pass
            self._fade_anim = None
        eff = QGraphicsOpacityEffect(widget)
        eff.setOpacity(0.0)
        widget.setGraphicsEffect(eff)
        anim = QPropertyAnimation(eff, b"opacity", self)
        anim.setDuration(int(dur))
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        def _done(ww=widget, ee=eff):
            try:
                if ww.graphicsEffect() is ee:
                    ww.setGraphicsEffect(None)
            except Exception:
                pass

        anim.finished.connect(_done)
        self._fade_anim = anim
        self._fade_eff = eff
        self._fade_widget = widget
        anim.start()

    def _show_auth(self, mode="login"):
        self.stack.setCurrentWidget(self.auth)
        self.auth.reset(mode)
        self._fade_in(self.auth, 280)

    def _start_inject(self, user, created=False):
        self.stack.setCurrentWidget(self.inject)
        self.inject.start(user, self.cfg, created, initial_status=self._last_status)
        self._fade_in(self.inject, 300)

    # ---------- auth flow ----------
    def _on_authed(self, name, remember, created):
        self._current_user = name
        self._start_inject(name, created)

    def _on_inject_finished(self):
        if not self._current_user:
            return
        self.shell.prepare(self._current_user)
        self.stack.setCurrentWidget(self.shell)
        self._fade_in(self.shell, 320)
        if not self._overlay_shown:
            self.overlay.show()
            self._overlay_shown = True
        if theme.winter:
            self.overlay.notify(f"С НОВЫМ {WINTER_YEAR} ГОДОМ · {self._current_user}")
        else:
            self.overlay.notify(f"ИНЖЕКТ ЗАВЕРШЁН · {self._current_user}")

    def _logout(self):
        name = self._current_user
        self._set_snow_play(False, silent=True)
        try:
            self.palette_overlay.close_palette()
        except Exception:
            pass
        self.store.clear_session(keep_last=True)
        self._current_user = ""
        self.inject.stop()
        if self._overlay_shown:
            self.overlay.hide()
            self._overlay_shown = False
        self.overlay.reset_state()
        self.shell.hide_toast()
        try:
            self.shell.on_logout()
            self.shell.shutdown_net()
        except Exception:
            pass
        self._show_auth("login")
        _ = name

    # ---------- reader ----------
    def _on_status(self, st):
        self._last_status = dict(st)
        self.inject.on_status(st)
        self.shell.set_status(st)
        self.overlay.set_status(st)

    def _on_snapshot(self, snap):
        self.overlay.set_snapshot(snap)

    def _tick_ui(self):
        if self.stack.currentWidget() is self.shell:
            self.shell.set_drawn(self.overlay.drawn)
            if self.shell._cur_page == "snow":
                self.shell.set_snow_stats(self.snow)

    # ---------- accent ----------
    def _on_accent(self, hexv):
        theme.set_accent(hexv)
        self.cfg["accent"] = theme.accent
        theme.set_winter(bool(self.cfg.get("winter", True)))
        if hasattr(self, "snow"):
            self.snow.set_enabled(theme.winter)
        apply_qss()
        repaint_tree(self)
        self.overlay.update()
        self.shell.sync_accent(theme.accent)

    # ---------- hotkeys ----------
    def _poll_keys(self):
        if self.stack.currentWidget() is not self.shell or not self.shell.isVisible():
            return

        def hit(vk):
            return bool(user32.GetAsyncKeyState(vk) & 1)

        if hit(VK_F2):
            self._set_snow_play(not self._snow_play)
        if hit(VK_F8):
            self.shell.hk_toggle("esp_enabled", "ESP")
        if hit(VK_F7):
            self.shell.hk_toggle("esp_snaplines", "СНАПЛАЙНЫ")
        if hit(VK_F6):
            self.shell.hk_toggle("esp_name", "НИКНЕЙМЫ")
        if hit(VK_F5):
            self.shell.cycle_team()
        if hit(VK_F9):
            self.close_app()

    # ---------- close ----------
    def _shutdown(self):
        if self._shutdown_done:
            return
        self._shutdown_done = True
        relay_proc = self._relay_process
        self._relay_process = None
        stop_embedded_relay(relay_proc)
        try:
            self.palette_overlay.close_palette()
        except Exception:
            pass
        for t in (getattr(self, "_key_timer", None), getattr(self, "_ui_timer", None)):
            try:
                if t is not None:
                    t.stop()
            except Exception:
                pass
        try:
            self.shell.shutdown_net()
        except Exception:
            pass
        try:
            self.inject.stop()
            self.auth._timer.stop()
        except Exception:
            pass
        try:
            self.snow.set_interactive(False)
            self.snow.hide()
        except Exception:
            pass
        try:
            self.reader.running = False
            self.reader.wait(900)
        except Exception:
            pass
        try:
            self.overlay.close()
        except Exception:
            pass

    def close_app(self):
        self._shutdown()
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, e):
        self._shutdown()
        super().closeEvent(e)


# ===================== ENTRY =====================
def main():
    app = QApplication(sys.argv)
    app.setFont(f_ui(9))
    apply_qss(app)

    win = Kin1Window()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
