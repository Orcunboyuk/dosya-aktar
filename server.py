import base64
import hashlib
import hmac
import io
import json
import mimetypes
import os

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
import re
import secrets
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from antigravity_bridge import AntigravityBridge
from security import SecurityManager

# --- Temel Sabitler ---
BASE_DIR = (
    os.path.dirname(sys.executable)
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
HOSTNAME = "koprupc.local"
ALIAS_HOSTNAMES = ()
PREFERRED_PORTS = (80, 8000, 8080, 8888)
CHUNK_SIZE = 2 * 1024 * 1024  # 2 MB stream buffer

DEFAULT_CONFIG = {
    "share_dir": os.path.join(BASE_DIR, "paylasilanlar"),
    "upload_dir": os.path.join(BASE_DIR, "yuklenenler"),
    "port": 80,
    "pin": "",
    "require_pin_local": False,
    "allow_remote_pin": False,
    "paired_only": True,
    "allow_camera": True,
    "allow_screen": True,
    "allow_control": True,
    "allow_terminal": True,
    "auto_start_server": True,
    "auto_start_tunnel": True,
}


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                cfg.update(data)
        except Exception:
            pass
    os.makedirs(cfg["share_dir"], exist_ok=True)
    os.makedirs(cfg["upload_dir"], exist_ok=True)
    return cfg


def save_config(cfg: dict):
    os.makedirs(cfg["share_dir"], exist_ok=True)
    os.makedirs(cfg["upload_dir"], exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


# --- Ag & IP Tespiti (Internetsiz de calisir) ---
def get_local_ips():
    ips = []
    for target in (("10.255.255.255", 1), ("192.168.1.1", 1), ("8.8.8.8", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(target)
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and ip not in ips:
                    ips.append(ip)
        except OSError:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips or ["127.0.0.1"]


def get_ip_for_peer(peer_ip: str) -> str:
    ips = get_local_ips()
    peer_prefix = ".".join(peer_ip.split(".")[:2]) + "."
    for ip in ips:
        if ip.startswith(peer_prefix):
            return ip
    return get_primary_ip()


def get_primary_ip():
    ips = get_local_ips()
    for ip in ips:
        if ip.startswith("192.168.137."):
            return ip
    for ip in ips:
        if ip.startswith(("192.168.", "10.")):
            return ip
    return ips[0]


# --- Saf Python mDNS Yanitlayici (dosyaaktar.local -> PC IP) ---
class MiniMDNSResponder(threading.Thread):
    MCAST_GRP = "224.0.0.251"
    MCAST_PORT = 5353

    def __init__(self, hostname: str, aliases=()):
        super().__init__(daemon=True)
        self.hostname = hostname.lower().rstrip(".")
        self.hostnames = {self.hostname} | {a.lower().rstrip(".") for a in aliases if a}
        self.running = True
        self.active = False
        self._sock = None

    @staticmethod
    def _encode_name(name: str) -> bytes:
        out = bytearray()
        for label in name.strip(".").split("."):
            b = label.encode("utf-8")
            out.append(len(b))
            out.extend(b)
        out.append(0)
        return bytes(out)

    @staticmethod
    def _decode_name(data: bytes, offset: int):
        labels = []
        jumped = False
        orig_offset = offset
        for _ in range(64):
            if offset >= len(data):
                return "", orig_offset
            length = data[offset]
            if length == 0:
                offset += 1
                break
            if (length & 0xC0) == 0xC0:
                if offset + 1 >= len(data):
                    return "", orig_offset
                ptr = ((length & 0x3F) << 8) | data[offset + 1]
                if not jumped:
                    orig_offset = offset + 2
                    jumped = True
                offset = ptr
            else:
                offset += 1
                labels.append(data[offset : offset + length].decode("utf-8", errors="ignore"))
                offset += length
        return ".".join(labels), (orig_offset if jumped else offset)

    def _build_a_response(self, ip: str, ttl: int = 120, name: str = "") -> bytes:
        header = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        qname = self._encode_name(name or self.hostname)
        rdata = socket.inet_aton(ip)
        answer = qname + struct.pack("!HHIH", 1, 0x8001, ttl, len(rdata)) + rdata
        return header + answer

    def stop(self):
        self.running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def run(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            self._sock = sock
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("", self.MCAST_PORT))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)

            joined = False
            for ip in get_local_ips():
                try:
                    mreq = socket.inet_aton(self.MCAST_GRP) + socket.inet_aton(ip)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                    joined = True
                except OSError:
                    pass
            if not joined:
                mreq = struct.pack("4s4s", socket.inet_aton(self.MCAST_GRP), socket.inet_aton("0.0.0.0"))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)

            self.active = True
            try:
                sock.sendto(self._build_a_response(get_primary_ip()), (self.MCAST_GRP, self.MCAST_PORT))
            except OSError:
                pass

            sock.settimeout(1.5)
            while self.running:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break

                if len(data) < 12:
                    continue
                _, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", data[:12])
                if flags & 0x8000:
                    continue

                offset = 12
                for _ in range(qdcount):
                    qname, offset = self._decode_name(data, offset)
                    if offset + 4 > len(data):
                        break
                    qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
                    offset += 4
                    if qname.lower() in self.hostnames and qtype in (1, 255):
                        pkt = self._build_a_response(get_ip_for_peer(addr[0]), name=qname.lower())
                        dest = addr if (qclass & 0x8000) else (self.MCAST_GRP, self.MCAST_PORT)
                        try:
                            sock.sendto(pkt, dest)
                        except OSError:
                            pass
        except OSError:
            self.active = False


# --- PC Webcam Canli Yayin (Sadece Istek Gelince Acilir) ---
class CameraManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.running = False
        self.viewers = 0
        self.quality = 75
        self.frame_bytes = None
        self.frame_id = 0
        self.error = None

    def _capture_loop(self):
        os.environ.setdefault("OPENCV_LOG_LEVEL", "ERROR")
        com_init = False
        if sys.platform == "win32":
            try:
                import ctypes
                ctypes.windll.ole32.CoInitializeEx(None, 0)
                com_init = True
            except Exception:
                pass
        try:
            import cv2
        except ImportError:
            with self.lock:
                self.error = "OpenCV (cv2) yuklu degil."
                self.running = False
                self.cond.notify_all()
            return

        cap = cv2.VideoCapture(0, cv2.CAP_MSMF)
        if not cap.isOpened():
            cap.release()
            cap = cv2.VideoCapture(0)
        if not cap.isOpened():
            with self.lock:
                self.error = "PC web kamerasi acilamadi."
                self.running = False
                self.cond.notify_all()
            return

        cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
        idle_since = None
        try:
            while True:
                with self.lock:
                    if not self.running:
                        break
                    if self.viewers <= 0:
                        if idle_since is None:
                            idle_since = time.monotonic()
                        elif time.monotonic() - idle_since > 3.0:
                            self.running = False
                            break
                    else:
                        idle_since = None
                    quality = self.quality

                ok, frame = cap.read()
                if not ok:
                    time.sleep(0.03)
                    continue

                ok, buf = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), quality])
                if not ok:
                    continue

                with self.lock:
                    self.frame_bytes = buf.tobytes()
                    self.frame_id += 1
                    self.cond.notify_all()
        finally:
            cap.release()
            if com_init:
                try:
                    import ctypes
                    ctypes.windll.ole32.CoUninitialize()
                except Exception:
                    pass
            with self.lock:
                self.running = False
                self.cond.notify_all()

    def ensure_started(self, quality: int = 75):
        with self.lock:
            self.quality = max(25, min(95, quality))
            if not self.running:
                self.error = None
                self.frame_bytes = None
                self.frame_id = 0
                self.running = True
                threading.Thread(target=self._capture_loop, daemon=True).start()

    def stop(self):
        with self.lock:
            self.running = False
            self.cond.notify_all()

    def get_snapshot(self, quality: int = 85):
        self.ensure_started(quality)
        with self.lock:
            self.viewers += 1
            try:
                deadline = time.monotonic() + 6.0
                while self.frame_bytes is None and self.running and time.monotonic() < deadline:
                    self.cond.wait(timeout=0.2)
                return self.frame_bytes, self.error
            finally:
                self.viewers -= 1


# --- PC Ekran Canli Yayin (Sadece Istek Gelince Acilir, mss + OpenCV/Pillow, Coklu Monitor) ---
class ScreenManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.running = False
        self.viewers = 0
        self.quality = 60
        self.max_width = 1152
        self.monitor_index = 1
        self.monitor_rect = (0, 0, 1920, 1080)
        self.frame_bytes = None
        self.frame_id = 0
        self.error = None

    def _capture_loop(self):
        if sys.platform == "win32":
            try:
                import ctypes
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
        try:
            import mss
            from PIL import Image, ImageDraw
        except ImportError:
            with self.lock:
                self.error = "Ekran yayini icin mss ve Pillow gerekli."
                self.running = False
                self.cond.notify_all()
            return

        pt_cls = None
        u32 = None
        if sys.platform == "win32":
            try:
                import ctypes
                from ctypes import wintypes
                pt_cls = wintypes.POINT
                u32 = ctypes.windll.user32
            except Exception:
                pass

        idle_since = None
        try:
            with mss.mss() as sct:
                while True:
                    with self.lock:
                        if not self.running:
                            break
                        if self.viewers <= 0:
                            if idle_since is None:
                                idle_since = time.monotonic()
                            elif time.monotonic() - idle_since > 3.0:
                                self.running = False
                                break
                        else:
                            idle_since = None
                        quality = self.quality
                        max_w = self.max_width
                        req_mon = self.monitor_index

                    mon_idx = req_mon if 0 <= req_mon < len(sct.monitors) else (1 if len(sct.monitors) > 1 else 0)
                    monitor = sct.monitors[mon_idx]
                    mon_left, mon_top = monitor["left"], monitor["top"]
                    self.monitor_rect = (mon_left, mon_top, monitor["width"], monitor["height"])

                    t0 = time.perf_counter()
                    raw = sct.grab(monitor)

                    cur_xy = None
                    if u32 is not None and pt_cls is not None:
                        pt = pt_cls()
                        if u32.GetCursorPos(ctypes.byref(pt)):
                            rx = pt.x - mon_left
                            ry = pt.y - mon_top
                            if 0 <= rx < raw.width and 0 <= ry < raw.height:
                                cur_xy = (rx, ry)

                    img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
                    scale = 1.0
                    if img.width > max_w:
                        scale = max_w / img.width
                        img = img.resize((max_w, int(img.height * scale)), Image.BILINEAR)
                    if cur_xy is not None:
                        cx, cy = int(cur_xy[0] * scale), int(cur_xy[1] * scale)
                        d = ImageDraw.Draw(img)
                        d.polygon(
                            [(cx, cy), (cx, cy + 18), (cx + 5, cy + 14), (cx + 9, cy + 21),
                             (cx + 12, cy + 19), (cx + 8, cy + 12), (cx + 14, cy + 12)],
                            fill=(255, 255, 255), outline=(0, 0, 0),
                        )
                    buf = io.BytesIO()
                    img.save(buf, format="JPEG", quality=quality, optimize=False)
                    jpg = buf.getvalue()

                    with self.lock:
                        self.frame_bytes = jpg
                        self.frame_id += 1
                        self.cond.notify_all()

                    elapsed = time.perf_counter() - t0
                    sleep_t = 0.055 - elapsed
                    if sleep_t > 0:
                        time.sleep(sleep_t)
        except Exception as e:
            with self.lock:
                self.error = f"Ekran yakalama hatasi: {e}"
        finally:
            with self.lock:
                self.running = False
                self.cond.notify_all()

    def ensure_started(self, quality: int = 60, monitor_index: int = 1):
        with self.lock:
            self.quality = max(30, min(90, quality))
            self.max_width = 854 if quality <= 50 else (1152 if quality <= 70 else 1600)
            self.monitor_index = max(0, min(4, monitor_index))
            if not self.running:
                self.error = None
                self.frame_bytes = None
                self.frame_id = 0
                self.running = True
                threading.Thread(target=self._capture_loop, daemon=True).start()

    def stop(self):
        with self.lock:
            self.running = False
            self.cond.notify_all()

    def get_snapshot(self, quality: int = 85):
        self.ensure_started(quality)
        with self.lock:
            self.viewers += 1
            try:
                deadline = time.monotonic() + 5.0
                while self.frame_bytes is None and self.running and time.monotonic() < deadline:
                    self.cond.wait(timeout=0.15)
                return self.frame_bytes, self.error
            finally:
                self.viewers -= 1


# --- Uzaktan Fare & Klavye Kontrolu (Saf Windows user32.dll, 0 ek paket) ---
class InputController:
    VK_MAP = {
        "enter": 0x0D, "backspace": 0x08, "tab": 0x09, "esc": 0x1B, "space": 0x20,
        "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28, "delete": 0x2E,
        "win": 0x5B, "ctrl": 0x11, "alt": 0x12, "shift": 0x10,
        "f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73, "f5": 0x74, "f6": 0x75,
        "f7": 0x76, "f8": 0x77, "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
        "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
        "vol_up": 0xAF, "vol_down": 0xAE, "vol_mute": 0xAD, "play_pause": 0xB3,
        "media_next": 0xB0, "media_prev": 0xB1,
        **{chr(c): c - 32 for c in range(ord("a"), ord("z") + 1)},
        **{str(d): 0x30 + d for d in range(10)},
    }

    def __init__(self):
        self._dpi_done = False

    def _u32(self):
        import ctypes
        u32 = ctypes.windll.user32
        if not self._dpi_done:
            try:
                u32.SetProcessDPIAware()
            except Exception:
                pass
            self._dpi_done = True
        return u32

    def _screen_size(self):
        u32 = self._u32()
        return u32.GetSystemMetrics(0), u32.GetSystemMetrics(1)

    def _to_abs(self, nx: float, ny: float):
        w, h = self._screen_size()
        x = max(0, min(w - 1, int(round(nx * w))))
        y = max(0, min(h - 1, int(round(ny * h))))
        return x, y

    def move_rel(self, dx: int, dy: int):
        import ctypes
        from ctypes import wintypes
        u32 = self._u32()
        pt = wintypes.POINT()
        if u32.GetCursorPos(ctypes.byref(pt)):
            u32.SetCursorPos(pt.x + int(dx), pt.y + int(dy))

    def click_here(self, button: str = "left", double: bool = False):
        u32 = self._u32()
        down, up = (0x0008, 0x0010) if button == "right" else (0x0002, 0x0004)
        for _ in range(2 if double else 1):
            u32.mouse_event(down, 0, 0, 0, 0)
            u32.mouse_event(up, 0, 0, 0, 0)

    def move(self, nx: float, ny: float):
        x, y = self._to_abs(nx, ny)
        self._u32().SetCursorPos(x, y)

    def click(self, nx: float, ny: float, button: str = "left", double: bool = False):
        u32 = self._u32()
        x, y = self._to_abs(nx, ny)
        u32.SetCursorPos(x, y)
        down, up = (0x0008, 0x0010) if button == "right" else (0x0002, 0x0004)
        for _ in range(2 if double else 1):
            u32.mouse_event(down, 0, 0, 0, 0)
            u32.mouse_event(up, 0, 0, 0, 0)

    def mouse_down(self, nx: float, ny: float, button: str = "left"):
        u32 = self._u32()
        x, y = self._to_abs(nx, ny)
        u32.SetCursorPos(x, y)
        u32.mouse_event(0x0008 if button == "right" else 0x0002, 0, 0, 0, 0)

    def mouse_up(self, nx: float, ny: float, button: str = "left"):
        u32 = self._u32()
        x, y = self._to_abs(nx, ny)
        u32.SetCursorPos(x, y)
        u32.mouse_event(0x0010 if button == "right" else 0x0004, 0, 0, 0, 0)

    def scroll(self, delta: int):
        self._u32().mouse_event(0x0800, 0, 0, int(delta), 0)

    def key_combo(self, keys: list):
        u32 = self._u32()
        vks = [self.VK_MAP[k.lower()] for k in keys if k.lower() in self.VK_MAP]
        if not vks:
            return
        for vk in vks:
            scan = u32.MapVirtualKeyW(vk, 0)
            u32.keybd_event(vk, scan, 0, 0)
            time.sleep(0.025)
        time.sleep(0.05)
        for vk in reversed(vks):
            scan = u32.MapVirtualKeyW(vk, 0)
            u32.keybd_event(vk, scan, 2, 0)
            time.sleep(0.025)

    def open_osk(self):
        import subprocess
        try:
            subprocess.Popen(["cmd", "/c", "start", "", "osk.exe"], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception:
            pass

    def type_text(self, text: str, shift_enter_for_newline: bool = False):
        import ctypes
        from ctypes import wintypes

        class KEYBDINPUT(ctypes.Structure):
            _fields_ = [
                ("wVk", wintypes.WORD),
                ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.c_size_t),
            ]

        class _INPUTunion(ctypes.Union):
            _fields_ = [("ki", KEYBDINPUT), ("_pad", ctypes.c_byte * 32)]

        class INPUT(ctypes.Structure):
            _fields_ = [("type", wintypes.DWORD), ("union", _INPUTunion)]

        u32 = self._u32()
        KEYEVENTF_UNICODE = 0x0004
        KEYEVENTF_KEYUP = 0x0002
        sz = ctypes.sizeof(INPUT)
        sent = 0
        normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
        for ch in normalized:
            if ch == "\n":
                self.key_combo(["shift", "enter"] if shift_enter_for_newline else ["enter"])
                time.sleep(0.015)
                continue
            raw_u16 = ch.encode("utf-16-le")
            for i in range(0, len(raw_u16), 2):
                code = int.from_bytes(raw_u16[i:i + 2], "little")
                inp_down = INPUT(type=1)
                inp_down.union.ki = KEYBDINPUT(0, code, KEYEVENTF_UNICODE, 0, 0)
                inp_up = INPUT(type=1)
                inp_up.union.ki = KEYBDINPUT(0, code, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, 0, 0)
                arr = (INPUT * 2)(inp_down, inp_up)
                u32.SendInput(2, ctypes.byref(arr), sz)
                sent += 1
                if sent % 24 == 0:
                    time.sleep(0.004)


# --- Sistem Telemetri, Pano Senkronizasyonu ve Guc Kontrolu (Saf Windows API) ---
class SystemManager:
    def __init__(self):
        self._last_cpu = None

    def get_stats(self) -> dict:
        import ctypes
        import shutil
        from ctypes import wintypes

        # 1) RAM (GlobalMemoryStatusEx)
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", wintypes.DWORD),
                ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]

        mem = MEMORYSTATUSEX(dwLength=ctypes.sizeof(MEMORYSTATUSEX))
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
        ram_total_gb = mem.ullTotalPhys / (1024 ** 3)
        ram_used_gb = (mem.ullTotalPhys - mem.ullAvailPhys) / (1024 ** 3)

        # 2) CPU % (GetSystemTimes delta)
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        def ft_int(ft):
            return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

        idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
        ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
        cur = (ft_int(idle), ft_int(kernel), ft_int(user))
        cpu_pct = 0.0
        if self._last_cpu is not None:
            di = cur[0] - self._last_cpu[0]
            dk = cur[1] - self._last_cpu[1]
            du = cur[2] - self._last_cpu[2]
            total = dk + du
            if total > 0:
                cpu_pct = max(0.0, min(100.0, (1.0 - di / total) * 100.0))
        self._last_cpu = cur

        # 3) Pil (GetSystemPowerStatus)
        class SYSTEM_POWER_STATUS(ctypes.Structure):
            _fields_ = [
                ("ACLineStatus", ctypes.c_byte),
                ("BatteryFlag", ctypes.c_byte),
                ("BatteryLifePercent", ctypes.c_byte),
                ("SystemStatusFlag", ctypes.c_byte),
                ("BatteryLifeTime", wintypes.DWORD),
                ("BatteryFullLifeTime", wintypes.DWORD),
            ]

        ps = SYSTEM_POWER_STATUS()
        ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(ps))
        bat_pct = ps.BatteryLifePercent if 0 <= ps.BatteryLifePercent <= 100 else -1
        charging = ps.ACLineStatus == 1

        # 4) Disk C:
        du_c = shutil.disk_usage(os.path.splitdrive(BASE_DIR)[0] + "\\")
        disk_total_gb = du_c.total / (1024 ** 3)
        disk_free_gb = du_c.free / (1024 ** 3)
        disk_pct = round(((du_c.total - du_c.free) / max(1, du_c.total)) * 100, 1)

        # 5) Uptime
        uptime_ms = ctypes.windll.kernel32.GetTickCount64()
        up_min = int(uptime_ms // 60000)
        up_str = f"{up_min // 60} sa {up_min % 60} dk"

        return {
            "cpu_pct": round(cpu_pct, 1),
            "ram_pct": int(mem.dwMemoryLoad),
            "ram_used_gb": round(ram_used_gb, 1),
            "ram_total_gb": round(ram_total_gb, 1),
            "disk_free_gb": round(disk_free_gb, 1),
            "disk_total_gb": round(disk_total_gb, 0),
            "disk_pct": disk_pct,
            "battery_pct": bat_pct,
            "charging": charging,
            "uptime": up_str,
            "is_admin": self.is_admin(),
            "ips": get_local_ips(),
        }

    def is_admin(self) -> bool:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    APP_PRESETS = {
        "antigravity": os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Antigravity", "Antigravity.exe"),
        "chrome": "chrome.exe",
        "edge": "msedge.exe",
        "code": "code",
        "explorer": "explorer.exe",
        "taskmgr": "taskmgr.exe",
        "powershell": "powershell.exe",
        "cmd": "cmd.exe",
        "notepad": "notepad.exe",
        "calc": "calc.exe",
        "settings": "ms-settings:",
    }

    def list_apps(self) -> list:
        import subprocess
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        ps = (
            "Get-Process | Where-Object { $_.MainWindowTitle -and $_.MainWindowTitle.Trim().Length -gt 0 } | "
            "Sort-Object WorkingSet64 -Descending | Select-Object -First 30 "
            "@{n='pid';e={$_.Id}},@{n='name';e={$_.ProcessName}},@{n='title';e={$_.MainWindowTitle}},"
            "@{n='ram_mb';e={[math]::Round($_.WorkingSet64/1MB,1)}} | ConvertTo-Json -Compress"
        )
        try:
            out = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                text=True, encoding="utf-8", errors="replace", creationflags=flags, timeout=8,
            ).strip()
            if not out:
                return []
            data = json.loads(out)
            return data if isinstance(data, list) else [data]
        except Exception:
            return []

    def kill_app(self, pid: int) -> tuple:
        import subprocess
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return False, "Gecersiz PID"
        if pid <= 4 or pid == os.getpid():
            return False, "Bu surec kapatilamaz"
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            pname = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).ProcessName"],
                text=True, encoding="utf-8", errors="replace", creationflags=flags, timeout=5,
            ).strip().lower()
            if pname in ("csrss", "winlogon", "lsass", "services", "smss", "system"):
                return False, f"Korunan surec kapatilamaz: {pname}"
            subprocess.check_call(
                ["taskkill", "/PID", str(pid), "/F"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags, timeout=6,
            )
            return True, f"Kapatildi: {pname or pid} ({pid})"
        except Exception as e:
            return False, str(e)

    def launch_app(self, target: str, as_admin: bool = False) -> tuple:
        import ctypes
        t = (target or "").strip()
        if not t:
            return False, "Uygulama adi bos"
        exe = self.APP_PRESETS.get(t.lower(), t)
        verb = "runas" if as_admin else "open"
        try:
            ret = ctypes.windll.shell32.ShellExecuteW(None, verb, exe, None, None, 1)
            if ret > 32:
                return True, f"Acildi{' (UAC)' if as_admin else ''}: {t}"
            return False, f"Baslatilamadi (kod {ret})"
        except Exception as e:
            return False, str(e)

    def run_terminal(self, command: str, as_admin: bool = False, timeout_sec: int = 20) -> dict:
        import ctypes
        import subprocess
        cmd = (command or "").strip()
        if not cmd:
            return {"ok": False, "error": "Komut bos"}
        if as_admin:
            if self.is_admin():
                as_admin = False  # Already elevated — run directly & capture output
            else:
                try:
                    encoded = base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")
                    ps_args = f"-NoProfile -NoExit -ExecutionPolicy Bypass -EncodedCommand {encoded}"
                    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", ps_args, None, 1)
                    if ret > 32:
                        return {
                            "ok": True,
                            "rc": 0,
                            "output": "Komut yonetici (UAC) penceresinde baslatildi. PC ekraninda UAC onayini ver.",
                            "is_admin": False,
                            "uac_launched": True,
                        }
                    return {"ok": False, "error": f"UAC iptal edildi veya basarisiz (kod {ret})"}
                except Exception as e:
                    return {"ok": False, "error": str(e)}
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        clean_cmd = "$ProgressPreference='SilentlyContinue'; " + cmd
        encoded = base64.b64encode(clean_cmd.encode("utf-16-le")).decode("ascii")
        try:
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=max(3, min(60, int(timeout_sec))), creationflags=flags,
            )
            out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
            truncated = False
            if len(out) > 32000:
                out = out[:32000] + "\n...[cikti kisaltildi]"
                truncated = True
            return {"ok": True, "rc": proc.returncode, "output": out.strip() or "(cikti yok)", "truncated": truncated, "is_admin": self.is_admin()}
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"Zaman asimi ({timeout_sec} sn)"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def _clipboard_apis(self):
        import ctypes
        from ctypes import wintypes

        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        u32.OpenClipboard.argtypes = [wintypes.HWND]
        u32.OpenClipboard.restype = wintypes.BOOL
        u32.CloseClipboard.argtypes = []
        u32.CloseClipboard.restype = wintypes.BOOL
        u32.EmptyClipboard.argtypes = []
        u32.EmptyClipboard.restype = wintypes.BOOL
        u32.GetClipboardData.argtypes = [wintypes.UINT]
        u32.GetClipboardData.restype = ctypes.c_void_p
        u32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
        u32.SetClipboardData.restype = ctypes.c_void_p
        k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        k32.GlobalAlloc.restype = ctypes.c_void_p
        k32.GlobalLock.argtypes = [ctypes.c_void_p]
        k32.GlobalLock.restype = ctypes.c_void_p
        k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        k32.GlobalUnlock.restype = wintypes.BOOL
        k32.GlobalFree.argtypes = [ctypes.c_void_p]
        k32.GlobalFree.restype = ctypes.c_void_p
        return ctypes, u32, k32

    def get_clipboard(self) -> str:
        ctypes, u32, k32 = self._clipboard_apis()
        CF_UNICODETEXT = 13
        opened = False
        for _ in range(5):
            if u32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.04)
        if not opened:
            return ""
        try:
            h = u32.GetClipboardData(CF_UNICODETEXT)
            if not h:
                return ""
            ptr = k32.GlobalLock(h)
            if not ptr:
                return ""
            try:
                return ctypes.wstring_at(ptr)
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()

    def set_clipboard(self, text: str) -> bool:
        ctypes, u32, k32 = self._clipboard_apis()
        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002
        data = str(text or "").encode("utf-16-le") + b"\x00\x00"
        opened = False
        for _ in range(5):
            if u32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.04)
        if not opened:
            return False
        try:
            u32.EmptyClipboard()
            h = k32.GlobalAlloc(GMEM_MOVEABLE, len(data))
            if not h:
                return False
            ptr = k32.GlobalLock(h)
            if not ptr:
                k32.GlobalFree(h)
                return False
            try:
                ctypes.memmove(ptr, data, len(data))
            finally:
                k32.GlobalUnlock(h)
            if not u32.SetClipboardData(CF_UNICODETEXT, h):
                k32.GlobalFree(h)
                return False
            return True
        finally:
            u32.CloseClipboard()

    def run_power_action(self, action: str, minutes: int = 0) -> str:
        import ctypes
        import subprocess
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if action == "lock":
            ctypes.windll.user32.LockWorkStation()
            return "PC kilitlendi"
        if action == "screen_off":
            ctypes.windll.user32.SendMessageW(0xFFFF, 0x0112, 0xF170, 2)
            return "Ekran kapatildi"
        if action == "sleep":
            subprocess.Popen(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"], creationflags=flags)
            return "Uyku moduna geciliyor"
        if action == "shutdown_timer" and minutes > 0:
            subprocess.run(["shutdown", "/s", "/t", str(minutes * 60)], creationflags=flags)
            return f"PC {minutes} dk sonra kapanacak"
        if action == "shutdown_cancel":
            subprocess.run(["shutdown", "/a"], creationflags=flags)
            return "Zamanli kapatma iptal edildi"
        return "Bilinmeyen komut"

    def open_url(self, url: str) -> bool:
        url = (url or "").strip()
        if not url or any(ch in url for ch in ("\r", "\n", "\x00")):
            return False
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        try:
            os.startfile(url)
            return True
        except Exception:
            return False


# --- Yardimci Fonksiyonlar ---
def format_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    for unit in ("KB", "MB", "GB", "TB"):
        size_bytes /= 1024.0
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}" if unit == "KB" else f"{size_bytes:.2f} {unit}"
    return f"{size_bytes:.2f} PB"


def safe_resolve(root_dir: str, rel_path: str):
    if "\x00" in rel_path:
        return None
    rel_path = rel_path.replace("\\", "/").lstrip("/")
    full = os.path.realpath(os.path.join(root_dir, rel_path))
    root_real = os.path.realpath(root_dir)
    if full == root_real or full.startswith(root_real + os.sep):
        return full
    return None


def list_directory(root_dir: str, rel_path: str = ""):
    target = safe_resolve(root_dir, rel_path)
    if not target or not os.path.isdir(target):
        return None
    items = []
    try:
        entries = list(os.scandir(target))
    except OSError:
        return []
    for entry in entries:
        try:
            st = entry.stat()
            is_dir = entry.is_dir()
            items.append(
                {
                    "name": entry.name,
                    "is_dir": is_dir,
                    "size": 0 if is_dir else st.st_size,
                    "size_str": "Klasör" if is_dir else format_size(st.st_size),
                    "mtime": st.st_mtime,
                    "date": datetime.fromtimestamp(st.st_mtime).strftime("%d.%m.%Y %H:%M"),
                    "rel": (rel_path.rstrip("/") + "/" + entry.name).lstrip("/"),
                }
            )
        except OSError:
            continue
    items.sort(key=lambda x: (not x["is_dir"], -x["mtime"]))
    return items


ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">'
    '<rect width="128" height="128" rx="28" fill="#0ea5e9"/>'
    '<rect x="9" y="9" width="110" height="110" rx="22" fill="#0b1120"/>'
    '<rect x="30" y="28" width="68" height="6" rx="3" fill="#38bdf8"/>'
    '<circle cx="96" cy="31" r="5" fill="#22c55e"/>'
    '<text x="64" y="81" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-weight="800" font-size="38" fill="#f1f5f9">KPC</text>'
    '<rect x="40" y="97" width="48" height="4" rx="2" fill="#263554"/>'
    '</svg>'
)

MANIFEST_JSON = json.dumps(
    {
        "name": "KopruPC",
        "short_name": "KopruPC",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0b1120",
        "theme_color": "#0b1120",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
            {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
        ],
    },
    ensure_ascii=False,
)

SW_JS = (
    "self.addEventListener('install', () => self.skipWaiting());\n"
    "self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));\n"
    "self.addEventListener('fetch', e => {\n"
    "  if (e.request.method !== 'GET' || e.request.mode === 'navigate') return;\n"
    "  const u = new URL(e.request.url);\n"
    "  if (u.origin !== self.location.origin || u.pathname.startsWith('/api/')) return;\n"
    "});\n"
)

REMOTE_LOCKED_PAGE = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#0b1120">
<title>Erişim Kısıtlı</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { background: #0b1120; color: #f1f5f9; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
  .box { background: #131c31; border: 1px solid #263554; border-radius: 18px; padding: 28px 22px; width: 100%; max-width: 360px; text-align: center; }
  .logo { font-size: 32px; margin-bottom: 10px; }
  h2 { font-size: 18px; margin-bottom: 8px; }
  p { color: #94a3b8; font-size: 13px; line-height: 1.5; }
</style>
</head>
<body>
<div class="box">
  <div class="logo">🔒</div>
  <h2>Erişim Kısıtlı</h2>
  <p>Bu uç noktada PIN ile uzaktan giriş kapalıdır.<br>Yalnız eşleşmiş cihazlar veya kalıcı portal üzerinden erişilebilir.</p>
</div>
</body>
</html>
"""

# --- PIN Giris Sayfasi ---
LOGIN_PAGE = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0">
<meta name="theme-color" content="#0b1120">
<meta name="apple-mobile-web-app-capable" content="yes">
<link rel="manifest" href="/manifest.json">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>KopruPC - Giriş</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { background: #0b1120; color: #f1f5f9; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
  .box { background: #131c31; border: 1px solid #263554; border-radius: 18px; padding: 28px 22px; width: 100%; max-width: 360px; text-align: center; }
  .logo { width: 48px; height: 48px; border-radius: 14px; background: linear-gradient(135deg,#0284c7,#38bdf8); color: #0b1120; font-weight: 800; font-size: 22px; display: grid; place-items: center; margin: 0 auto 14px; }
  h2 { font-size: 19px; margin-bottom: 6px; }
  p { color: #94a3b8; font-size: 13px; margin-bottom: 18px; }
  input { width: 100%; background: #0b1120; border: 1px solid #263554; color: #f1f5f9; padding: 13px; border-radius: 12px; font-size: 18px; text-align: center; letter-spacing: 4px; outline: none; margin-bottom: 12px; }
  input:focus { border-color: #38bdf8; }
  button { width: 100%; background: #38bdf8; color: #0b1120; border: none; padding: 12px; border-radius: 12px; font-weight: 700; font-size: 15px; cursor: pointer; }
  .err { color: #f87171; font-size: 13px; margin-top: 10px; min-height: 18px; }
</style>
</head>
<body>
<div class="box">
  <div class="logo">🔒</div>
  <h2>KopruPC</h2>
  <p>Devam etmek için PC uygulamasındaki PIN kodunu gir.</p>
  <form onsubmit="doLogin(event)">
    <input id="pin" type="password" inputmode="numeric" placeholder="PIN" autofocus required>
    <button type="submit">Giriş Yap</button>
  </form>
  <div class="err" id="err"></div>
</div>
<script>
async function doLogin(e) {
  e.preventDefault();
  const pin = document.getElementById('pin').value.trim();
  const res = await fetch('/api/auth', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ pin })
  });
  if (res.ok) location.reload();
  else document.getElementById('err').textContent = 'PIN hatalı!';
}
</script>
</body>
</html>
"""


# --- Ana Web Arayuzu (Offline, Mobil-Oncelikli) ---
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0">
<meta name="theme-color" content="#0b1120">
<meta name="apple-mobile-web-app-capable" content="yes">
<link rel="manifest" href="/manifest.json">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>KopruPC</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #131c31;
    --card2: #1a2642;
    --border: #263554;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-hover: #7dd3fc;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; -webkit-tap-highlight-color: transparent; }
  body { background: var(--bg); color: var(--text); min-height: 100vh; padding: 14px; display: flex; justify-content: center; }
  .app { width: 100%; max-width: 760px; }

  .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; gap: 10px; }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo { width: 38px; height: 38px; border-radius: 11px; background: linear-gradient(135deg, #0284c7, #38bdf8); display: grid; place-items: center; font-weight: 800; color: #0b1120; font-size: 18px; }
  .brand h1 { font-size: 18px; font-weight: 700; line-height: 1.1; }
  .brand small { color: var(--muted); font-size: 12px; }
  .badge { background: rgba(34,197,94,0.14); color: #4ade80; border: 1px solid rgba(34,197,94,0.3); padding: 5px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }

  .tabs { display: grid; grid-template-columns: repeat(6, 1fr); gap: 4px; background: var(--card); padding: 5px; border-radius: 14px; border: 1px solid var(--border); margin-bottom: 14px; }
  .tab { border: none; background: transparent; color: var(--muted); padding: 10px 2px; border-radius: 10px; font-weight: 600; font-size: 11px; cursor: pointer; transition: 0.15s; white-space: nowrap; }
  .tab.active { background: var(--accent); color: #0b1120; }
  .stat-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 12px; }
  .stat-card { background: var(--card2); border: 1px solid var(--border); border-radius: 12px; padding: 12px; }
  .stat-lbl { font-size: 11px; color: var(--muted); margin-bottom: 4px; }
  .stat-val { font-size: 19px; font-weight: 800; color: var(--text); }
  .stat-sub { font-size: 11px; color: var(--muted); margin-top: 3px; }
  .sys-sec { background: var(--card2); border: 1px solid var(--border); border-radius: 12px; padding: 12px; margin-bottom: 10px; }
  .sys-sec h4 { font-size: 13px; color: var(--accent); margin-bottom: 8px; }
  .btn-grid { display: flex; flex-wrap: wrap; gap: 6px; }

  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 16px; display: none; }
  .panel.active { display: block; }

  .toolbar { display: flex; gap: 8px; margin-bottom: 12px; align-items: center; flex-wrap: wrap; }
  .search { flex: 1; min-width: 150px; background: var(--bg); border: 1px solid var(--border); color: var(--text); padding: 9px 12px; border-radius: 10px; font-size: 14px; outline: none; }
  .search:focus { border-color: var(--accent); }
  .icon-btn { background: var(--card2); border: 1px solid var(--border); color: var(--text); padding: 9px 12px; border-radius: 10px; font-size: 13px; font-weight: 600; cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; gap: 5px; }
  .icon-btn:hover { border-color: var(--accent); color: var(--accent); }

  .breadcrumb { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 10px; font-size: 13px; color: var(--muted); }
  .crumb { color: var(--accent); cursor: pointer; font-weight: 600; }

  .drop-zone { border: 2px dashed var(--accent); border-radius: 14px; padding: 24px 14px; text-align: center; background: rgba(56,189,248,0.06); margin-bottom: 14px; }
  .drop-zone.dragover { background: rgba(56,189,248,0.18); }
  .drop-zone h3 { font-size: 16px; margin-bottom: 6px; }
  .drop-zone p { color: var(--muted); font-size: 13px; margin-bottom: 12px; }
  .btn-primary { display: inline-block; background: var(--accent); color: #0b1120; padding: 10px 18px; border-radius: 10px; font-weight: 700; font-size: 13px; border: none; cursor: pointer; }
  .btn-primary:hover { background: var(--accent-hover); }
  input[type="file"] { display: none; }

  .progress-box { display: none; background: var(--card2); border: 1px solid var(--border); border-radius: 12px; padding: 12px; margin-bottom: 14px; }
  .progress-meta { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 6px; gap: 8px; }
  .progress-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 600; }
  .bar-bg { height: 8px; background: var(--bg); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; width: 0%; background: linear-gradient(90deg, #0284c7, #38bdf8); transition: width 0.08s linear; }
  .progress-sub { display: flex; justify-content: space-between; font-size: 11px; color: var(--muted); margin-top: 6px; }

  .list { list-style: none; display: flex; flex-direction: column; gap: 8px; }
  .item { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 11px 12px; background: var(--card2); border: 1px solid var(--border); border-radius: 12px; }
  .item-left { display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1; cursor: pointer; }
  .item-icon { width: 34px; height: 34px; border-radius: 9px; background: rgba(56,189,248,0.12); color: var(--accent); display: grid; place-items: center; font-size: 15px; flex-shrink: 0; }
  .item-icon.dir { background: rgba(245,158,11,0.15); color: var(--amber); }
  .item-info { min-width: 0; }
  .item-name { font-size: 14px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .item-meta { font-size: 11px; color: var(--muted); margin-top: 2px; }

  .actions { display: flex; gap: 6px; flex-shrink: 0; }
  .btn-sm { padding: 7px 11px; border-radius: 8px; font-size: 12px; font-weight: 700; border: none; cursor: pointer; text-decoration: none; display: inline-flex; align-items: center; }
  .btn-dl { background: var(--green); color: #052e16; }
  .btn-open { background: var(--card); color: var(--accent); border: 1px solid var(--border); }
  .btn-del { background: rgba(239,68,68,0.15); color: #fca5a5; }
  .btn-del:hover { background: var(--red); color: #fff; }

  .stream-wrap { position: relative; background: #000; border: 1px solid var(--border); border-radius: 14px; overflow: hidden; min-height: 240px; display: flex; align-items: center; justify-content: center; margin-bottom: 12px; }
  .stream-wrap img { width: 100%; height: auto; display: none; object-fit: contain; user-select: none; -webkit-user-select: none; }
  .stream-wrap.controlling { border-color: var(--green); box-shadow: 0 0 0 2px rgba(34,197,94,0.25); }
  .stream-wrap.controlling img { touch-action: none; cursor: crosshair; }
  .stream-ph { color: var(--muted); font-size: 13px; text-align: center; padding: 30px 16px; }
  .stream-wrap:fullscreen { width: 100vw; height: 100vh; border: none; border-radius: 0; margin: 0; }
  .stream-wrap:fullscreen img { max-height: 100vh; max-width: 100vw; width: 100%; height: 100%; object-fit: contain; }
  .live-kbd-input { position: fixed; left: -9999px; top: 0; width: 1px; height: 1px; opacity: 0; }
  /* Tam ekran seffaf yuzer araclar (HUD) */
  .fs-hud { position: absolute; z-index: 20; display: none; gap: 6px; pointer-events: auto; }
  .stream-wrap:fullscreen .fs-hud { display: flex; }
  .fs-hud-left { left: 8px; top: 50%; transform: translateY(-50%); flex-direction: column; }
  .fs-hud-right { right: 8px; top: 50%; transform: translateY(-50%); flex-direction: column; }
  .fs-pill { background: rgba(11,17,32,0.58); color: #f1f5f9; border: 1px solid rgba(148,163,184,0.35); border-radius: 10px; width: 38px; height: 38px; display: grid; place-items: center; font-size: 15px; cursor: pointer; backdrop-filter: blur(5px); -webkit-backdrop-filter: blur(5px); }
  .fs-pill.on { background: rgba(34,197,94,0.65); border-color: #4ade80; color: #052e16; }
  .fs-drawer { position: absolute; right: 54px; top: 50%; transform: translateY(-50%); z-index: 25; background: rgba(15,23,42,0.88); border: 1px solid rgba(148,163,184,0.35); border-radius: 12px; padding: 8px; display: none; flex-wrap: wrap; gap: 5px; max-width: 220px; backdrop-filter: blur(8px); }
  .fs-drawer.open { display: flex; }
  /* Gercek PC Klavyesi Overlay */
  .pc-kbd { position: absolute; left: 50%; bottom: 6px; transform: translateX(-50%); z-index: 30; width: min(98%, 680px); background: rgba(11,17,32,0.84); border: 1px solid rgba(148,163,184,0.35); border-radius: 12px; padding: 6px; display: none; flex-direction: column; gap: 4px; backdrop-filter: blur(8px); user-select: none; }
  .pc-kbd.open { display: flex; }
  .pk-row { display: flex; gap: 3px; justify-content: center; }
  .pk { flex: 1; min-width: 0; background: rgba(30,41,59,0.92); color: #f1f5f9; border: 1px solid rgba(148,163,184,0.28); border-radius: 6px; padding: 7px 2px; font-size: 11px; font-weight: 600; text-align: center; cursor: pointer; touch-action: manipulation; }
  .pk:active { background: var(--accent); color: #0b1120; }
  .pk.wide { flex: 1.6; }
  .pk.xwide { flex: 3.4; }
  .pk.mod.active { background: var(--amber); color: #0b1120; border-color: var(--amber); }
  .stream-controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .ctrl-bar { display: none; margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--border); }
  .ctrl-bar.open { display: block; }
  .ctrl-row { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px; align-items: center; }
  .ctrl-key { background: var(--card2); border: 1px solid var(--border); color: var(--text); padding: 7px 10px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer; }
  .ctrl-key:active { background: var(--accent); color: #0b1120; }
  select.sel { background: var(--bg); border: 1px solid var(--border); color: var(--text); padding: 9px 10px; border-radius: 10px; font-size: 13px; outline: none; }

  .empty { text-align: center; color: var(--muted); padding: 28px 10px; font-size: 13px; border: 1px dashed var(--border); border-radius: 12px; }
  .toast { position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); background: #0f172a; border: 1px solid var(--accent); color: var(--text); padding: 10px 16px; border-radius: 10px; font-size: 13px; font-weight: 600; display: none; z-index: 99; box-shadow: 0 8px 24px rgba(0,0,0,0.5); }

  textarea { width: 100%; min-height: 140px; background: var(--bg); border: 1px solid var(--border); border-radius: 12px; color: var(--text); padding: 12px; font-size: 14px; resize: vertical; outline: none; margin-bottom: 10px; }
  textarea:focus { border-color: var(--accent); }
  .note-actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .ai-conv-item { display:flex; flex-direction:column; gap:4px; padding:12px 13px; background:var(--card); border:1px solid var(--border); border-radius:12px; cursor:pointer; margin-bottom:8px; }
  .ai-conv-item:active { background:var(--card2); }
  .ai-conv-top { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .ai-conv-title { font-size:14px; font-weight:700; color:var(--text); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; flex:1; }
  .ai-conv-prev { font-size:12px; color:var(--muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .ai-conv-time { font-size:11px; color:var(--muted); white-space:nowrap; display:flex; align-items:center; gap:5px; }
  .ai-dot { width:8px; height:8px; border-radius:50%; display:inline-block; background:#64748b; }
  .ai-dot.on { background:#22c55e; }
  .ai-dot.busy { background:#f59e0b; }
  .ai-msgs { display:flex; flex-direction:column; gap:10px; max-height:52vh; overflow-y:auto; padding:10px; background:var(--bg); border:1px solid var(--border); border-radius:14px; margin-bottom:10px; }
  .ai-msg { max-width:92%; padding:10px 12px; border-radius:14px; font-size:13.5px; line-height:1.45; word-break:break-word; }
  .ai-msg.user { align-self:flex-end; background:#0284c7; color:#f8fafc; border-bottom-right-radius:4px; }
  .ai-msg.assistant { align-self:flex-start; background:var(--card2); color:var(--text); border:1px solid var(--border); border-bottom-left-radius:4px; }
  .ai-msg pre { background:rgba(0,0,0,0.35); padding:8px; border-radius:8px; overflow-x:auto; font-size:12px; margin:6px 0; }
  .ai-msg code { font-family:Consolas,monospace; font-size:12px; background:rgba(0,0,0,0.28); padding:1px 4px; border-radius:4px; }
  .ai-msg pre code { background:none; padding:0; }
  .ai-msg-meta { font-size:10px; opacity:0.75; margin-top:4px; text-align:right; }
</style>
</head>
<body>
<div class="app">
  <div class="header">
    <div class="brand">
      <div class="logo" style="font-size:12px;letter-spacing:-0.5px;">KPC</div>
      <div>
        <h1>KopruPC</h1>
        <small id="hostInfo">Yerel Ağ</small>
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:6px;">
      <button class="icon-btn" id="switchNetBtn" style="display:none;padding:5px 9px;font-size:11px;" onclick="switchNetMode()"></button>
      <span class="badge" id="connBadge">● Bağlı</span>
    </div>
  </div>

  <div class="tabs">
    <button class="tab active" data-tab="share" onclick="switchTab('share')">PC→Tel</button>
    <button class="tab" data-tab="upload" onclick="switchTab('upload')">Tel→PC</button>
    <button class="tab" data-tab="screen" onclick="switchTab('screen')">Ekran</button>
    <button class="tab" data-tab="camera" onclick="switchTab('camera')">Kamera</button>
    <button class="tab" data-tab="system" onclick="switchTab('system')">Sistem</button>
    <button class="tab" data-tab="ai" onclick="switchTab('ai')">AI</button>
    <button class="tab" data-tab="note" onclick="switchTab('note')">Not</button>
  </div>

  <!-- PC -> TEL -->
  <div id="panel-share" class="panel active">
    <div class="toolbar">
      <input class="search" id="searchShare" placeholder="Paylaşılanlarda ara..." oninput="renderList('share')">
      <a class="icon-btn" id="zipBtn" href="/zip?path=">ZIP</a>
      <button class="icon-btn" onclick="loadList('share')">↻</button>
    </div>
    <div class="breadcrumb" id="breadcrumb"></div>
    <ul class="list" id="list-share"></ul>
  </div>

  <!-- TEL -> PC -->
  <div id="panel-upload" class="panel">
    <div class="drop-zone" id="dropZone">
      <h3>Telefondan PC'ye Gönder</h3>
      <p>Dosyalar doğrudan PC'deki <b>yuklenenler</b> klasörüne düşer</p>
      <div style="display:flex; gap:8px; justify-content:center; flex-wrap:wrap;">
        <label class="btn-primary" for="mediaInput">Galeri / Fotoğraf</label>
        <label class="icon-btn" for="fileInput" style="padding:10px 14px;">Tüm Dosyalar</label>
        <label class="icon-btn" for="camPhotoInput" style="padding:10px 14px; border-color:var(--green); color:#4ade80;">📷 Çek</label>
        <label class="icon-btn" for="camVideoInput" style="padding:10px 14px; border-color:var(--amber); color:#fbbf24;">🎥 Video</label>
      </div>
      <input type="file" id="mediaInput" accept="image/*,video/*" multiple>
      <input type="file" id="fileInput" multiple>
      <input type="file" id="camPhotoInput" accept="image/*" capture="environment">
      <input type="file" id="camVideoInput" accept="video/*" capture="environment">
    </div>

    <div class="progress-box" id="progressBox">
      <div class="progress-meta">
        <span class="progress-name" id="pName">Yükleniyor...</span>
        <span id="pPct">0%</span>
      </div>
      <div class="bar-bg"><div class="bar-fill" id="pBar"></div></div>
      <div class="progress-sub">
        <span id="pSpeed">0 MB/s</span>
        <span id="pCount">1 / 1</span>
      </div>
    </div>

    <div class="toolbar">
      <input class="search" id="searchUpload" placeholder="Yüklenenlerde ara..." oninput="renderList('upload')">
      <button class="icon-btn" onclick="loadList('upload')">↻</button>
    </div>
    <ul class="list" id="list-upload"></ul>
  </div>

  <!-- PC EKRAN -->
  <div id="panel-screen" class="panel">
    <div class="stream-wrap" id="scrWrap">
      <div class="stream-ph" id="scrPh">PC ekranını canlı izlemek ve kontrol etmek için <b>Ekranı Başlat</b>'a bas.</div>
      <img id="scrImg" alt="PC Ekran" draggable="false">

      <!-- Tam ekran sol seffaf HUD -->
      <div class="fs-hud fs-hud-left">
        <button class="fs-pill" id="fsTrackBtn" onclick="toggleTrackpadMode()" title="Dokun / Trackpad Modu">✋</button>
        <button class="fs-pill" id="fsRclickBtn" onclick="toggleRightClickMode()" title="Sağ Tık">🖱</button>
        <button class="fs-pill" onclick="sendCtrl({action:'scroll',delta:360})" title="Yukarı Kaydır">⬆</button>
        <button class="fs-pill" onclick="sendCtrl({action:'scroll',delta:-360})" title="Aşağı Kaydır">⬇</button>
      </div>

      <!-- Tam ekran sag seffaf HUD -->
      <div class="fs-hud fs-hud-right">
        <button class="fs-pill" id="fsPcKbdBtn" onclick="togglePcKeyboard()" title="Gerçek PC Klavyesi">⌨</button>
        <button class="fs-pill" onclick="openMobileKeyboard()" title="Telefon Klavyesi">📱</button>
        <button class="fs-pill" onclick="toggleFsDrawer()" title="Ekstra Kısayollar">⚙</button>
        <button class="fs-pill" onclick="fullscreenEl('scrWrap')" title="Tam Ekrandan Çık">✕</button>
      </div>

      <!-- Ekstra ozellikler cekmecesi -->
      <div class="fs-drawer" id="fsDrawer">
        <button class="ctrl-key" onclick="sendKey(['win'])">⊞ Win</button>
        <button class="ctrl-key" onclick="sendKey(['alt','tab'])">Alt+Tab</button>
        <button class="ctrl-key" onclick="sendKey(['alt','f4'])">Alt+F4</button>
        <button class="ctrl-key" onclick="sendKey(['ctrl','c'])">Ctrl+C</button>
        <button class="ctrl-key" onclick="sendKey(['ctrl','v'])">Ctrl+V</button>
        <button class="ctrl-key" onclick="sendKey(['ctrl','z'])">Ctrl+Z</button>
        <button class="ctrl-key" onclick="sendKey(['vol_down'])">🔉-</button>
        <button class="ctrl-key" onclick="sendKey(['vol_up'])">🔊+</button>
        <button class="ctrl-key" onclick="sendKey(['vol_mute'])">🔇</button>
        <button class="ctrl-key" onclick="sendKey(['play_pause'])">⏯</button>
        <button class="ctrl-key" onclick="sendCtrl({action:'osk'})">Windows OSK</button>
      </div>

      <!-- Gercek PC Klavyesi (seffaf overlay) -->
      <div class="pc-kbd" id="pcKbd"></div>
    </div>
    <div class="stream-controls">
      <button class="btn-primary" id="scrToggleBtn" onclick="toggleScreen()">▶ Ekranı Başlat</button>
      <button class="icon-btn" id="ctrlToggleBtn" onclick="toggleControl()">🖱 Kontrol: Kapalı</button>
      <button class="icon-btn" onclick="togglePcKeyboard()" title="Ekranda gerçek PC klavyesi aç">⌨ PC Klavyesi</button>
      <button class="icon-btn" onclick="openMobileKeyboard()" title="Telefon klavyesiyle yaz">📱 Tel Klavye</button>
      <a class="icon-btn" id="scrSnapBtn" href="/screen/snapshot" download>📸</a>
      <button class="icon-btn" onclick="enterScreenFullscreen()">⛶ Tam Ekran</button>
      <select class="sel" id="scrMon" onchange="if(scrActive) startScreen()">
        <option value="1" selected>Monitör 1</option>
        <option value="2">Monitör 2</option>
        <option value="0">Tümü</option>
      </select>
      <select class="sel" id="scrQual" onchange="if(scrActive) startScreen()">
        <option value="45" selected>Düşük Gecikme (45%)</option>
        <option value="65">Normal (65%)</option>
        <option value="85">Yüksek (85%)</option>
      </select>
    </div>
    <input id="liveKbd" class="live-kbd-input" type="text" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">

    <div class="ctrl-bar" id="ctrlBar">
      <div class="ctrl-row">
        <input class="search" id="remoteText" placeholder="PC'ye yazılacak metin..." onkeydown="if(event.key==='Enter') sendRemoteText()">
        <button class="btn-primary" onclick="sendRemoteText()">Gönder</button>
      </div>
      <div class="ctrl-row">
        <button class="ctrl-key" id="rclickModeBtn" onclick="toggleRightClickMode()">Sağ Tık: Kapalı</button>
        <button class="ctrl-key" onclick="sendCtrl({action:'scroll',delta:360})">⬆ Kaydır</button>
        <button class="ctrl-key" onclick="sendCtrl({action:'scroll',delta:-360})">⬇ Kaydır</button>
        <button class="ctrl-key" onclick="sendKey(['enter'])">Enter ↵</button>
        <button class="ctrl-key" onclick="sendKey(['backspace'])">⌫ Sil</button>
        <button class="ctrl-key" onclick="sendKey(['esc'])">Esc</button>
        <button class="ctrl-key" onclick="sendKey(['win'])">⊞ Win</button>
        <button class="ctrl-key" onclick="sendKey(['alt','tab'])">Alt+Tab</button>
        <button class="ctrl-key" onclick="sendKey(['ctrl','c'])">Ctrl+C</button>
        <button class="ctrl-key" onclick="sendKey(['ctrl','v'])">Ctrl+V</button>
        <button class="ctrl-key" onclick="sendKey(['ctrl','z'])">Ctrl+Z</button>
        <button class="ctrl-key" onclick="sendKey(['alt','f4'])">Alt+F4</button>
      </div>
      <div class="ctrl-row">
        <button class="ctrl-key" onclick="sendKey(['left'])">←</button>
        <button class="ctrl-key" onclick="sendKey(['up'])">↑</button>
        <button class="ctrl-key" onclick="sendKey(['down'])">↓</button>
        <button class="ctrl-key" onclick="sendKey(['right'])">→</button>
        <button class="ctrl-key" onclick="sendKey(['vol_down'])">🔉-</button>
        <button class="ctrl-key" onclick="sendKey(['vol_up'])">🔊+</button>
        <button class="ctrl-key" onclick="sendKey(['vol_mute'])">🔇</button>
        <button class="ctrl-key" onclick="sendKey(['play_pause'])">⏯</button>
      </div>
    </div>
  </div>

  <!-- PC KAMERA -->
  <div id="panel-camera" class="panel">
    <div class="stream-wrap" id="camWrap">
      <div class="stream-ph" id="camPh">PC kamerasını canlı izlemek için <b>Kamerayı Başlat</b>'a bas.</div>
      <img id="camImg" alt="PC Kamera">
    </div>
    <div class="stream-controls">
      <button class="btn-primary" id="camToggleBtn" onclick="toggleCamera()">▶ Kamerayı Başlat</button>
      <a class="icon-btn" id="camSnapBtn" href="/camera/snapshot" download>📸 Kare İndir</a>
      <button class="icon-btn" onclick="fullscreenEl('camWrap')">⛶ Tam Ekran</button>
      <select class="sel" id="camQual" onchange="if(camActive) startCamera()">
        <option value="60">Hızlı (60%)</option>
        <option value="75" selected>Normal (75%)</option>
        <option value="90">Yüksek (90%)</option>
      </select>
    </div>
  </div>

  <!-- SISTEM & KONTROL MERKEZI -->
  <div id="panel-system" class="panel">
    <div class="stat-grid">
      <div class="stat-card"><div class="stat-lbl">CPU</div><div class="stat-val" id="stCpu">-</div><div class="stat-sub" id="stUp">Çalışma: -</div></div>
      <div class="stat-card"><div class="stat-lbl">RAM</div><div class="stat-val" id="stRam">-</div><div class="stat-sub" id="stRamSub">-</div></div>
      <div class="stat-card"><div class="stat-lbl">Disk (C:)</div><div class="stat-val" id="stDisk">-</div><div class="stat-sub" id="stDiskSub">-</div></div>
      <div class="stat-card"><div class="stat-lbl">Pil / Güç</div><div class="stat-val" id="stBat">-</div><div class="stat-sub" id="stBatSub">-</div></div>
    </div>

    <div class="sys-sec">
      <h4>📋 Canlı PC Panosu (Clipboard) & Link Aç</h4>
      <div class="ctrl-row">
        <input class="search" id="clipInput" placeholder="PC panosuna gönder veya link aç...">
      </div>
      <div class="btn-grid">
        <button class="btn-primary" onclick="pullClipboard()">📋 PC Panosunu Çek</button>
        <button class="icon-btn" onclick="pushClipboard()">📤 PC Panosuna Yaz</button>
        <button class="icon-btn" onclick="openUrlOnPc()">🌐 PC'de Link Aç</button>
      </div>
    </div>

    <div class="sys-sec">
      <h4>🎵 Medya & Ses Kumandası</h4>
      <div class="btn-grid">
        <button class="ctrl-key" onclick="sendKey(['media_prev'])">⏮ Önceki</button>
        <button class="ctrl-key" onclick="sendKey(['play_pause'])">⏯ Oynat / Duraklat</button>
        <button class="ctrl-key" onclick="sendKey(['media_next'])">⏭ Sonraki</button>
        <button class="ctrl-key" onclick="sendKey(['vol_down'])">🔉 Ses -</button>
        <button class="ctrl-key" onclick="sendKey(['vol_up'])">🔊 Ses +</button>
        <button class="ctrl-key" onclick="sendKey(['vol_mute'])">🔇 Sessiz</button>
      </div>
    </div>

    <div class="sys-sec">
      <h4>⚡ PC Güç & Zamanlı Kapatma</h4>
      <div class="btn-grid">
        <button class="ctrl-key" onclick="powerAction('lock')">🔒 Kilitle</button>
        <button class="ctrl-key" onclick="powerAction('screen_off')">📺 Ekranı Kapat</button>
        <button class="ctrl-key" onclick="powerAction('sleep', true)">😴 Uyku</button>
        <button class="ctrl-key" onclick="powerAction('shutdown_timer', true, 30)">⏱ 30 dk Kapat</button>
        <button class="ctrl-key" onclick="powerAction('shutdown_timer', true, 60)">⏱ 60 dk Kapat</button>
        <button class="ctrl-key" style="border-color:var(--green);color:#4ade80;" onclick="powerAction('shutdown_cancel')">✕ Kapatmayı İptal Et</button>
      </div>
    </div>

    <div class="sys-sec">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h4 style="margin:0;">🧩 Uygulamalar & Süreçler</h4>
        <button class="icon-btn" style="padding:4px 8px;font-size:11px;" onclick="loadApps()">↻</button>
      </div>
      <div class="btn-grid" style="margin-bottom:8px;">
        <button class="ctrl-key" onclick="launchApp('antigravity')">🤖 Antigravity</button>
        <button class="ctrl-key" onclick="launchApp('chrome')">🌐 Chrome</button>
        <button class="ctrl-key" onclick="launchApp('edge')">Edge</button>
        <button class="ctrl-key" onclick="launchApp('code')">VS Code</button>
        <button class="ctrl-key" onclick="launchApp('explorer')">📁 Dosyalar</button>
        <button class="ctrl-key" onclick="launchApp('taskmgr')">📊 Görev Yön.</button>
        <button class="ctrl-key" onclick="launchApp('powershell')">PS</button>
        <button class="ctrl-key" onclick="launchApp('settings')">⚙ Ayarlar</button>
      </div>
      <div style="display:flex;gap:6px;margin-bottom:8px;">
        <input class="search" id="customAppInput" placeholder="Özel uygulama / yol (ör. notepad)" style="flex:1;">
        <button class="icon-btn" onclick="launchApp(document.getElementById('customAppInput').value)">Aç</button>
      </div>
      <ul class="list" id="appsList" style="max-height:220px;overflow-y:auto;"></ul>
    </div>

    <div class="sys-sec">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h4 style="margin:0;">💻 Terminal (PowerShell)</h4>
        <span id="adminBadge" style="font-size:11px;color:var(--muted);">○ Standart</span>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;">
        <button class="ctrl-key" style="padding:4px 8px;font-size:11px;" onclick="runTermPreset('ipconfig')">IP</button>
        <button class="ctrl-key" style="padding:4px 8px;font-size:11px;" onclick="runTermPreset('Get-PSDrive -PSProvider FileSystem | Select-Object Name,@{n=\\'BosGB\\';e={[math]::Round($_.Free/1GB,1)}}')">Disk</button>
        <button class="ctrl-key" style="padding:4px 8px;font-size:11px;" onclick="runTermPreset('Get-Process | Sort-Object WorkingSet64 -Desc | Select-Object -First 10 ProcessName,Id,@{n=\\'MB\\';e={[math]::Round($_.WorkingSet64/1MB,1)}}')">RAM Top10</button>
        <button class="ctrl-key" style="padding:4px 8px;font-size:11px;" onclick="runTermPreset('whoami /priv | Select-Object -First 15')">Yetki</button>
      </div>
      <textarea id="termCmd" placeholder="PowerShell komutu yaz..." rows="2" style="width:100%;min-height:54px;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:9px 11px;font-family:Consolas,monospace;font-size:12.5px;outline:none;margin-bottom:8px;"></textarea>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
        <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);">
          <input type="checkbox" id="termAdmin"> Yönetici (UAC)
        </label>
        <button class="btn-primary" style="padding:8px 14px;" onclick="runTerminal()">▶ Çalıştır</button>
      </div>
      <pre id="termOut" style="background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:10px;font-family:Consolas,monospace;font-size:11.5px;color:#cbd5e1;max-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-word;margin:0;">Çıktı burada görünecek.</pre>
    </div>
  </div>

  <!-- ANTIGRAVITY -->
  <div id="panel-ai" class="panel">
    <!-- Liste Gorunumu -->
    <div id="aiListView">
      <div class="sys-sec" style="margin-bottom:10px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">
          <h4 style="margin:0;">🤖 Antigravity Sohbetleri</h4>
          <div style="display:flex;gap:6px;">
            <button class="icon-btn" style="padding:5px 9px;font-size:12px;" onclick="switchTab('screen')">🖥 Ekran</button>
            <button class="icon-btn" style="padding:5px 9px;" onclick="refreshAiAll()">↻</button>
          </div>
        </div>
        <div id="aiStatusLine" style="font-size:12px;color:var(--muted);margin-bottom:10px;">Durum kontrol ediliyor...</div>
        <div class="btn-grid">
          <button class="btn-primary" onclick="showAiNewView()">➕ Yeni Sohbet</button>
          <button class="ctrl-key" onclick="launchAntigravity()">🚀 PC'de Aç / Öne Getir</button>
        </div>
      </div>

      <input class="search" id="aiSearch" placeholder="Sohbetlerde ara..." style="width:100%;margin-bottom:10px;" oninput="renderAiConvList()">
      <div id="aiConvList"><div style="font-size:13px;color:var(--muted);text-align:center;padding:24px;">Yükleniyor...</div></div>

      <div class="sys-sec" style="margin-top:12px;border-color:rgba(245,158,11,0.45);">
        <h4 style="color:#fbbf24;margin-bottom:6px;">⚡ Acil Durum — Açık Sohbete Doğrudan Yaz</h4>
        <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">Ctrl+K ve doğrulamayı atlar; PC'de o an açık olan sohbete direkt yazar.</div>
        <div style="display:flex;gap:6px;align-items:flex-end;">
          <textarea id="aiDirectMsg" placeholder="Açık sohbete direkt yaz..." rows="2" style="flex:1;min-height:46px;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:9px 11px;font-size:13.5px;outline:none;"></textarea>
          <button class="btn-primary" style="background:#f59e0b;color:#0b1120;padding:11px 12px;white-space:nowrap;" onclick="sendDirectActive('aiDirectMsg','aiDirectFb')">⚡ Gönder</button>
        </div>
        <div id="aiDirectFb" style="font-size:11px;color:var(--muted);margin-top:6px;"></div>
      </div>
    </div>

    <!-- Yeni Sohbet Gorunumu -->
    <div id="aiNewView" style="display:none;">
      <div class="sys-sec">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px;">
          <button class="icon-btn" style="padding:5px 10px;" onclick="showAiListView()">←</button>
          <h4 style="margin:0;">➕ Yeni Sohbet Başlat</h4>
        </div>
        <div id="aiNewImgs" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;"></div>
        <textarea id="aiNewPrompt" placeholder="Yeni sohbete gönderilecek ilk mesaj..." style="min-height:110px;width:100%;background:var(--bg);border:1px solid var(--border);border-radius:12px;color:var(--text);padding:12px;font-size:14px;outline:none;resize:vertical;margin-bottom:8px;"></textarea>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
          <button class="icon-btn" style="padding:7px 10px;font-size:12px;" onclick="document.getElementById('aiNewGallery').click()">🖼 Galeri</button>
          <button class="icon-btn" style="padding:7px 10px;font-size:12px;" onclick="document.getElementById('aiNewCamera').click()">📷 Kamera</button>
          <input type="file" id="aiNewGallery" accept="image/*" multiple style="display:none;" onchange="handleAiFiles(this, 'new')">
          <input type="file" id="aiNewCamera" accept="image/*" capture="environment" style="display:none;" onchange="handleAiFiles(this, 'new')">
          <select id="aiModel" style="background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:7px 10px;font-size:12px;flex:1;min-width:130px;">
            <option value="Gemini Helium (High)">Gemini Helium (High)</option>
            <option value="Gemini Neon (High)">Gemini Neon (High)</option>
            <option value="Gemini Carbon (High)">Gemini Carbon (High)</option>
            <option value="Gemini Hydrogen (High)">Gemini Hydrogen (High)</option>
            <option value="Orchestrator">Orchestrator</option>
            <option value="Gemini Neon (Extra)">Gemini Neon (Extra)</option>
            <option value="Gemini Helium (Extra)">Gemini Helium (Extra)</option>
            <option value="Gemini Hydrogen (Extra)">Gemini Hydrogen (Extra)</option>
            <option value="Gemini Neon (Medium)">Gemini Neon (Medium)</option>
            <option value="Gemini Helium (Medium)">Gemini Helium (Medium)</option>
            <option value="Gemini Carbon (Medium)">Gemini Carbon (Medium)</option>
            <option value="Gemini Hydrogen (Medium)">Gemini Hydrogen (Medium)</option>
            <option value="Gemini Neon (Low)">Gemini Neon (Low)</option>
            <option value="Gemini Helium (Low)">Gemini Helium (Low)</option>
            <option value="Gemini Carbon (Low)">Gemini Carbon (Low)</option>
            <option value="Gemini Hydrogen (Low)">Gemini Hydrogen (Low)</option>
          </select>
        </div>
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          <label style="display:flex;align-items:center;gap:6px;font-size:13px;color:var(--muted);">
            <input type="checkbox" id="aiEnter" checked> Enter ile gönder
          </label>
        </div>
        <button class="btn-primary" style="width:100%;" onclick="sendNewChat()">🚀 Oluştur ve Gönder</button>
        <div id="aiNewFeedback" style="font-size:12px;color:var(--muted);margin-top:8px;"></div>
      </div>
    </div>

    <!-- Canli Sohbet Ekrani -->
    <div id="aiChatView" style="display:none;">
      <div class="sys-sec" style="padding:10px 12px;margin-bottom:8px;">
        <div style="display:flex;align-items:center;gap:8px;">
          <button class="icon-btn" style="padding:5px 10px;" onclick="showAiListView()">←</button>
          <div style="flex:1;min-width:0;">
            <div id="aiChatTitle" style="font-size:14px;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">Sohbet</div>
            <div id="aiChatState" style="font-size:11px;color:var(--muted);">● Hazır</div>
          </div>
          <button class="icon-btn" style="padding:5px 9px;font-size:11px;" onclick="openActiveChatOnPc()">PC'de Aç</button>
        </div>
      </div>
      <div class="ai-msgs" id="aiMsgs"></div>
      <div id="aiChatImgs" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px;"></div>
      <div style="display:flex;gap:6px;align-items:flex-end;">
        <button class="icon-btn" style="padding:10px 10px;font-size:16px;" onclick="document.getElementById('aiChatGallery').click()" title="Galeriden görsel ekle">🖼</button>
        <button class="icon-btn" style="padding:10px 10px;font-size:16px;" onclick="document.getElementById('aiChatCamera').click()" title="Kamerayla fotoğraf çek">📷</button>
        <input type="file" id="aiChatGallery" accept="image/*" multiple style="display:none;" onchange="handleAiFiles(this, 'chat')">
        <input type="file" id="aiChatCamera" accept="image/*" capture="environment" style="display:none;" onchange="handleAiFiles(this, 'chat')">
        <textarea id="aiReply" placeholder="Bu sohbete yaz..." rows="2" style="flex:1;min-height:46px;max-height:130px;background:var(--card);border:1px solid var(--border);border-radius:12px;color:var(--text);padding:10px 12px;font-size:14px;outline:none;resize:vertical;"></textarea>
        <div style="display:flex;flex-direction:column;gap:4px;">
          <button class="btn-primary" style="padding:9px 12px;white-space:nowrap;" onclick="sendChatReply(false)">Gönder</button>
          <button class="ctrl-key" style="padding:4px 8px;font-size:10.5px;border-color:#f59e0b;color:#fbbf24;white-space:nowrap;" onclick="sendChatReply(true)" title="Ctrl+K atlayıp direkt açık sohbete yaz">⚡ Direkt</button>
        </div>
      </div>
      <div id="aiChatFeedback" style="font-size:11px;color:var(--muted);margin-top:6px;"></div>
    </div>
  </div>

  <!-- NOT -->
  <div id="panel-note" class="panel">
    <textarea id="noteBox" placeholder="PC ve telefon arasında hızlı metin veya link paylaş..."></textarea>
    <div class="note-actions">
      <button class="btn-primary" onclick="saveNote()">Kaydet</button>
      <button class="icon-btn" onclick="copyNote()">Kopyala</button>
      <button class="icon-btn" onclick="loadNote()">Yenile ↻</button>
    </div>
    <p id="noteMeta" style="margin-top:10px;font-size:12px;color:var(--muted);"></p>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let currentPath = '';
let dataCache = { share: [], upload: [] };
let camActive = false;
let scrActive = false;

document.getElementById('hostInfo').textContent = location.host;
if ('serviceWorker' in navigator && (location.hostname.indexOf('.local') !== -1 || location.hostname === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(location.hostname))) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
}
let _netInfo = { remote: false, lan_url: '', hub_url: '' };
async function initConnBadge() {
  try {
    const r = await fetch('/api/link-mode');
    if (!r.ok) return;
    _netInfo = await r.json();
    const b = document.getElementById('connBadge');
    const sw = document.getElementById('switchNetBtn');
    if (_netInfo.remote) {
      b.textContent = '● Uzaktan';
      b.style.color = '#38bdf8';
      b.style.borderColor = 'rgba(56,189,248,0.35)';
      b.style.background = 'rgba(56,189,248,0.14)';
      if (_netInfo.lan_url) { sw.textContent = '⚡ Yerel'; sw.style.display = 'inline-block'; }
    } else {
      b.textContent = '● Yerel Ağ';
      b.style.color = '#4ade80';
      if (_netInfo.hub_url) { sw.textContent = '🌐 Uzaktan'; sw.style.display = 'inline-block'; }
    }
  } catch (e) {}
}
function switchNetMode() {
  if (_netInfo.remote && _netInfo.lan_url) location.href = _netInfo.lan_url;
  else if (!_netInfo.remote && _netInfo.hub_url) location.href = _netInfo.hub_url;
}
initConnBadge();
(function(){
  const saved = localStorage.getItem('da_ai_target');
  const el = document.getElementById('aiTarget');
  if (el && saved !== null) el.value = saved;
})();

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.display = 'block';
  clearTimeout(window._tTimer);
  window._tTimer = setTimeout(() => t.style.display = 'none', 2600);
}

function switchTab(name) {
  if (name !== 'camera' && camActive) stopCamera();
  if (name !== 'screen' && scrActive) stopScreen();
  if (name !== 'system' && sysTimer) { clearInterval(sysTimer); sysTimer = null; }
  if (name !== 'ai' && aiPollTimer) { clearInterval(aiPollTimer); aiPollTimer = null; }
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + name));
  if (name === 'share') loadList('share');
  if (name === 'upload') loadList('upload');
  if (name === 'system') startSystemPoll();
  if (name === 'ai') startAiTab();
  if (name === 'note') loadNote();
}

async function loadList(area) {
  const q = area === 'share' ? '?area=share&path=' + encodeURIComponent(currentPath) : '?area=upload';
  try {
    const res = await fetch('/api/list' + q);
    if (res.status === 401) { location.reload(); return; }
    const data = await res.json();
    dataCache[area] = data.items || [];
    if (area === 'share') {
      renderBreadcrumb();
      document.getElementById('zipBtn').href = '/zip?path=' + encodeURIComponent(currentPath);
    }
    renderList(area);
  } catch (e) { showToast('Liste alınamadı'); }
}

function renderBreadcrumb() {
  const el = document.getElementById('breadcrumb');
  const parts = currentPath ? currentPath.split('/').filter(Boolean) : [];
  let html = `<span class="crumb" onclick="openFolder('')">paylasilanlar</span>`;
  let acc = '';
  for (const p of parts) {
    acc = acc ? acc + '/' + p : p;
    const target = acc;
    html += ` <span>/</span> <span class="crumb" onclick="openFolder('${escapeAttr(target)}')">${escapeHtml(p)}</span>`;
  }
  el.innerHTML = html;
}
function openFolder(p) { currentPath = p; loadList('share'); }
function escapeHtml(s) { return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function escapeAttr(s) { return escapeHtml(s).replace(/\\/g, '\\\\').replace(/'/g, "\\'"); }

function iconFor(item) {
  if (item.is_dir) return '📁';
  const ext = (item.name.split('.').pop() || '').toLowerCase();
  if (['jpg','jpeg','png','gif','webp','heic'].includes(ext)) return '🖼';
  if (['mp4','mkv','mov','webm','avi'].includes(ext)) return '🎬';
  if (['mp3','wav','flac','m4a','ogg'].includes(ext)) return '🎵';
  if (['pdf'].includes(ext)) return '📄';
  if (['zip','rar','7z','tar','gz'].includes(ext)) return '🗜';
  if (['apk','exe','msi'].includes(ext)) return '📦';
  return '📃';
}

function renderList(area) {
  const ul = document.getElementById('list-' + area);
  const query = document.getElementById(area === 'share' ? 'searchShare' : 'searchUpload').value.trim().toLowerCase();
  const items = dataCache[area].filter(i => !query || i.name.toLowerCase().includes(query));
  if (!items.length) {
    ul.innerHTML = `<li class="empty">${area === 'share' ? "PC'deki paylaşılan klasöre dosya koyduğunda burada görünür." : "Henüz telefondan yüklenen dosya yok."}</li>`;
    return;
  }
  ul.innerHTML = items.map(item => {
    const enc = encodeURIComponent(item.rel);
    if (item.is_dir) {
      return `<li class="item"><div class="item-left" onclick="openFolder('${escapeAttr(item.rel)}')"><div class="item-icon dir">${iconFor(item)}</div><div class="item-info"><div class="item-name">${escapeHtml(item.name)}</div><div class="item-meta">Klasör • ${item.date}</div></div></div><div class="actions"><a class="btn-sm btn-open" href="/zip?path=${enc}">ZIP</a></div></li>`;
    }
    const dlUrl = `/file?area=${area}&path=${enc}&dl=1`;
    const viewUrl = `/file?area=${area}&path=${enc}`;
    const delBtn = area === 'upload' ? `<button class="btn-sm btn-del" onclick="deleteFile('${area}','${escapeAttr(item.rel)}')">Sil</button>` : '';
    return `<li class="item"><div class="item-left" onclick="window.open('${viewUrl}','_blank')"><div class="item-icon">${iconFor(item)}</div><div class="item-info"><div class="item-name">${escapeHtml(item.name)}</div><div class="item-meta">${item.size_str} • ${item.date}</div></div></div><div class="actions"><a class="btn-sm btn-dl" href="${dlUrl}">İndir</a>${delBtn}</div></li>`;
  }).join('');
}

async function deleteFile(area, rel) {
  if (!confirm('Bu dosya silinsin mi?')) return;
  const res = await fetch('/api/delete?area=' + area + '&path=' + encodeURIComponent(rel), { method: 'DELETE' });
  if (res.ok) { showToast('Dosya silindi'); loadList(area); }
}

// --- Yukleme ---
const dropZone = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const mediaInput = document.getElementById('mediaInput');
const camPhotoInput = document.getElementById('camPhotoInput');
const camVideoInput = document.getElementById('camVideoInput');
['dragenter','dragover'].forEach(ev => dropZone.addEventListener(ev, e => { e.preventDefault(); dropZone.classList.add('dragover'); }));
['dragleave','drop'].forEach(ev => dropZone.addEventListener(ev, e => { e.preventDefault(); dropZone.classList.remove('dragover'); }));
dropZone.addEventListener('drop', e => { const l = Array.from(e.dataTransfer.files || []); if (l.length) uploadBatch(l); });
[fileInput, mediaInput].forEach(inp => inp.addEventListener('change', () => {
  const l = Array.from(inp.files || []); inp.value = ''; if (l.length) uploadBatch(l);
}));
[camPhotoInput, camVideoInput].forEach(inp => inp.addEventListener('change', () => {
  const l = Array.from(inp.files || []); inp.value = ''; if (!l.length) return;
  const ts = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
  uploadBatch(l.map((f, i) => {
    const ext = (f.name && f.name.includes('.')) ? f.name.slice(f.name.lastIndexOf('.')) : (inp === camPhotoInput ? '.jpg' : '.mp4');
    return { file: f, name: `kamera_${ts}${l.length > 1 ? '_' + (i+1) : ''}${ext}` };
  }));
}));

async function uploadBatch(files) {
  const box = document.getElementById('progressBox');
  box.style.display = 'block';
  const totalBytes = files.reduce((a, f) => a + ((f.file || f).size || 0), 0);
  const doneMap = new Array(files.length).fill(0);
  const tStart = performance.now();
  let okCount = 0;
  let failErr = '';
  let nextIdx = 0;

  function updateGlobalProgress(curName) {
    const loaded = doneMap.reduce((a, b) => a + b, 0);
    const pct = totalBytes > 0 ? Math.min(100, Math.round((loaded / totalBytes) * 100)) : 100;
    const secs = Math.max((performance.now() - tStart) / 1000, 0.05);
    const mbps = (loaded / (1024 * 1024)) / secs;
    document.getElementById('pName').textContent = curName;
    document.getElementById('pPct').textContent = pct + '%';
    document.getElementById('pBar').style.width = pct + '%';
    document.getElementById('pSpeed').textContent = mbps.toFixed(1) + ' MB/s';
    document.getElementById('pCount').textContent = `${okCount} / ${files.length}`;
  }

  async function worker() {
    while (nextIdx < files.length) {
      const idx = nextIdx++;
      const item = files[idx];
      const file = item.file || item;
      const name = item.name || file.name || 'dosya';
      updateGlobalProgress(name);
      const res = await uploadSmart(file, name, loaded => {
        doneMap[idx] = loaded;
        updateGlobalProgress(name);
      });
      if (res.ok) {
        doneMap[idx] = file.size;
        okCount++;
        updateGlobalProgress(name);
      } else {
        failErr = res.err || 'Yükleme hatası';
      }
    }
  }

  // Kucuk dosyalarda 3 paralel isci, buyuk dosyalarda parcali (8MB chunk) hizli akis
  const hasLarge = files.some(f => ((f.file || f).size || 0) > 8 * 1024 * 1024);
  const conc = hasLarge ? 1 : Math.min(3, files.length);
  await Promise.all(Array.from({ length: conc }, () => worker()));

  if (okCount === files.length) {
    showToast(`✓ ${okCount} dosya yüklendi`);
  } else {
    showToast(`⚠ ${okCount}/${files.length} yüklendi (${failErr})`);
  }
  setTimeout(() => { box.style.display = 'none'; loadList('upload'); }, 900);
}

function sendXhr(url, blob, onProg) {
  return new Promise(resolve => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    xhr.withCredentials = true;
    xhr.timeout = 120000;
    xhr.upload.onprogress = e => { if (e.lengthComputable && onProg) onProg(e.loaded); };
    xhr.onload = () => {
      if (xhr.status === 200) resolve({ ok: true });
      else if (xhr.status === 401) resolve({ ok: false, err: 'Yetkisiz (401) - Sayfayı yenile' });
      else resolve({ ok: false, err: 'HTTP ' + xhr.status + ' ' + (xhr.responseText || '') });
    };
    xhr.onerror = () => resolve({ ok: false, err: 'Ağ bağlantısı koptu' });
    xhr.ontimeout = () => resolve({ ok: false, err: 'Zaman aşımı' });
    xhr.send(blob);
  });
}

async function uploadSmart(file, name, onProg) {
  const CHUNK = 8 * 1024 * 1024; // 8 MB parcalar (yuksek hizli ve kesintiye dayanikli)
  if (file.size <= CHUNK) {
    for (let a = 0; a < 2; a++) {
      const r = await sendXhr('/upload?name=' + encodeURIComponent(name), file, onProg);
      if (r.ok || (r.err && r.err.includes('401'))) return r;
    }
    return { ok: false, err: 'Gönderilemedi' };
  }
  const uid = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  let offset = 0;
  while (offset < file.size) {
    const end = Math.min(offset + CHUNK, file.size);
    const slice = file.slice(offset, end);
    const done = end >= file.size ? 1 : 0;
    const url = `/upload/chunk?id=${uid}&name=${encodeURIComponent(name)}&offset=${offset}&total=${file.size}&done=${done}`;
    let ok = false, lastErr = '';
    for (let retry = 0; retry < 3; retry++) {
      const r = await sendXhr(url, slice, loaded => onProg(offset + loaded));
      if (r.ok) { ok = true; break; }
      lastErr = r.err;
      if (lastErr && lastErr.includes('401')) return r;
      await new Promise(rs => setTimeout(rs, 600));
    }
    if (!ok) return { ok: false, err: lastErr };
    offset = end;
    onProg(offset);
  }
  return { ok: true };
}

// --- PC Ekran + Uzaktan Kontrol (Dokun / Trackpad + 2 Parmak Kaydir) ---
let ctrlActive = false;
let rclickMode = false;
let trackpadMode = false;
let fnRowOpen = false;
let lastTapTime = 0;
let lastMoveSent = 0;
let dragStart = null;
let dragging = false;
let twoFingerY = null;

function toggleScreen() { scrActive ? stopScreen() : startScreen(); }
function startScreen() {
  const q = document.getElementById('scrQual').value;
  const mon = document.getElementById('scrMon').value;
  const img = document.getElementById('scrImg');
  document.getElementById('scrPh').style.display = 'none';
  img.style.display = 'block';
  img.src = `/screen/stream?q=${q}&mon=${mon}&t=${Date.now()}`;
  scrActive = true;
  const btn = document.getElementById('scrToggleBtn');
  btn.textContent = '⏹ Durdur'; btn.style.background = 'var(--red)'; btn.style.color = '#fff';
}
function toggleTrackpadMode() {
  trackpadMode = !trackpadMode;
  const b = document.getElementById('fsTrackBtn');
  if (b) b.classList.toggle('on', trackpadMode);
  showToast(trackpadMode ? 'Trackpad Modu: Parmağını sürükleyerek fareyi oynat' : 'Doğrudan Dokun Modu');
}
function stopScreen() {
  if (ctrlActive) toggleControl();
  const img = document.getElementById('scrImg');
  img.src = ''; img.style.display = 'none';
  document.getElementById('scrPh').style.display = 'block';
  scrActive = false;
  const btn = document.getElementById('scrToggleBtn');
  btn.textContent = '▶ Ekranı Başlat'; btn.style.background = ''; btn.style.color = '';
  fetch('/api/screen/stop', { method: 'POST' }).catch(() => {});
}

function toggleControl() {
  if (!scrActive && !ctrlActive) startScreen();
  ctrlActive = !ctrlActive;
  const btn = document.getElementById('ctrlToggleBtn');
  const wrap = document.getElementById('scrWrap');
  const bar = document.getElementById('ctrlBar');
  btn.textContent = ctrlActive ? '🖱 Kontrol: Açık' : '🖱 Kontrol: Kapalı';
  btn.style.borderColor = ctrlActive ? 'var(--green)' : '';
  btn.style.color = ctrlActive ? '#4ade80' : '';
  wrap.classList.toggle('controlling', ctrlActive);
  bar.classList.toggle('open', ctrlActive);
}

function toggleRightClickMode() {
  rclickMode = !rclickMode;
  const b = document.getElementById('rclickModeBtn');
  if (b) {
    b.textContent = rclickMode ? 'Sağ Tık: AÇIK' : 'Sağ Tık: Kapalı';
    b.style.borderColor = rclickMode ? 'var(--amber)' : '';
    b.style.color = rclickMode ? '#fbbf24' : '';
  }
  const fb = document.getElementById('fsRclickBtn');
  if (fb) fb.classList.toggle('on', rclickMode);
}

function enterScreenFullscreen() {
  if (!scrActive) startScreen();
  if (!ctrlActive) toggleControl();
  fullscreenEl('scrWrap');
}

function toggleFsDrawer() {
  document.getElementById('fsDrawer').classList.toggle('open');
}

// --- Gercek PC Klavyesi (QWERTY + Modifiers + Oklar + F-tuslari) ---
const pcMods = { ctrl: false, alt: false, shift: false, win: false };
let pcKbdBuilt = false;
function buildPcKeyboard() {
  if (pcKbdBuilt) return;
  pcKbdBuilt = true;
  const rows = [
    ...(fnRowOpen ? [[{l:'F1',k:'f1'},{l:'F2',k:'f2'},{l:'F3',k:'f3'},{l:'F4',k:'f4'},{l:'F5',k:'f5'},{l:'F6',k:'f6'},{l:'F7',k:'f7'},{l:'F8',k:'f8'},{l:'F9',k:'f9'},{l:'F10',k:'f10'},{l:'F11',k:'f11'},{l:'F12',k:'f12'}]] : []),
    [{l:'Esc',k:'esc'},{l:'1',t:'1'},{l:'2',t:'2'},{l:'3',t:'3'},{l:'4',t:'4'},{l:'5',t:'5'},{l:'6',t:'6'},{l:'7',t:'7'},{l:'8',t:'8'},{l:'9',t:'9'},{l:'0',t:'0'},{l:'⌫',k:'backspace',c:'wide'}],
    [{l:'Tab',k:'tab'},{l:'Q',t:'q'},{l:'W',t:'w'},{l:'E',t:'e'},{l:'R',t:'r'},{l:'T',t:'t'},{l:'Y',t:'y'},{l:'U',t:'u'},{l:'I',t:'i'},{l:'O',t:'o'},{l:'P',t:'p'},{l:'Ğ',t:'ğ'},{l:'Ü',t:'ü'}],
    [{l:'A',t:'a'},{l:'S',t:'s'},{l:'D',t:'d'},{l:'F',t:'f'},{l:'G',t:'g'},{l:'H',t:'h'},{l:'J',t:'j'},{l:'K',t:'k'},{l:'L',t:'l'},{l:'Ş',t:'ş'},{l:'İ',t:'i'},{l:'↵',k:'enter',c:'wide'}],
    [{l:'⇧',m:'shift',c:'wide'},{l:'Z',t:'z'},{l:'X',t:'x'},{l:'C',t:'c'},{l:'V',t:'v'},{l:'B',t:'b'},{l:'N',t:'n'},{l:'M',t:'m'},{l:'Ö',t:'ö'},{l:'Ç',t:'ç'},{l:'.',t:'.'},{l:'↑',k:'up'}],
    [{l:'Fn',fn:true},{l:'Ctrl',m:'ctrl'},{l:'⊞',m:'win'},{l:'Alt',m:'alt'},{l:'Boşluk',k:'space',c:'xwide'},{l:'Del',k:'delete'},{l:'←',k:'left'},{l:'↓',k:'down'},{l:'→',k:'right'},{l:'✕',close:true}]
  ];
  const root = document.getElementById('pcKbd');
  root.innerHTML = '';
  rows.forEach(r => {
    const rowEl = document.createElement('div');
    rowEl.className = 'pk-row';
    r.forEach(item => {
      const b = document.createElement('button');
      b.className = 'pk' + (item.c ? ' ' + item.c : '') + (item.m ? ' mod' : '') + (item.fn && fnRowOpen ? ' mod active' : '');
      b.textContent = item.l;
      b.addEventListener('pointerdown', ev => {
        ev.preventDefault();
        ev.stopPropagation();
        if (item.close) { togglePcKeyboard(); return; }
        if (item.fn) { fnRowOpen = !fnRowOpen; pcKbdBuilt = false; buildPcKeyboard(); return; }
        if (item.m) {
          pcMods[item.m] = !pcMods[item.m];
          b.classList.toggle('active', pcMods[item.m]);
          return;
        }
        const activeMods = Object.keys(pcMods).filter(m => pcMods[m]);
        if (item.k) {
          sendKey(activeMods.concat([item.k]));
        } else if (item.t) {
          if (activeMods.some(m => m !== 'shift')) {
            sendKey(activeMods.concat([item.t]));
          } else {
            const ch = pcMods.shift ? item.t.toLocaleUpperCase('tr-TR') : item.t;
            sendCtrl({ action: 'text', text: ch });
          }
        }
        // Tek basimlik modifierlari sifirla
        Object.keys(pcMods).forEach(m => { pcMods[m] = false; });
        root.querySelectorAll('.pk.mod.active').forEach(el => el.classList.remove('active'));
      });
      rowEl.appendChild(b);
    });
    root.appendChild(rowEl);
  });
}

function togglePcKeyboard() {
  buildPcKeyboard();
  if (!ctrlActive) toggleControl();
  const el = document.getElementById('pcKbd');
  const open = el.classList.toggle('open');
  const fb = document.getElementById('fsPcKbdBtn');
  if (fb) fb.classList.toggle('on', open);
}

function sendCtrl(payload) {
  fetch('/api/control', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  }).then(r => { if (r.status === 403) showToast('PC ayarlarından kontrol kapalı'); }).catch(() => {});
}
function sendKey(keys) { sendCtrl({ action: 'key', keys }); }
function sendRemoteText() {
  const inp = document.getElementById('remoteText');
  const txt = inp.value;
  if (!txt) return;
  sendCtrl({ action: 'text', text: txt });
  inp.value = '';
}

// --- Canli Klavye (Telefon dokunmatik klavye + bagli fiziksel klavye direkt PC'ye yazar) ---
const liveKbd = document.getElementById('liveKbd');
function openMobileKeyboard() {
  if (!ctrlActive) toggleControl();
  liveKbd.value = '';
  liveKbd.focus();
  showToast('Klavye aktif: yazdıkların anında PC\'ye gider');
}
liveKbd.addEventListener('input', () => {
  const val = liveKbd.value;
  liveKbd.value = '';
  if (val) sendCtrl({ action: 'text', text: val });
});
liveKbd.addEventListener('keydown', e => {
  if (e.key === 'Backspace') { e.preventDefault(); sendKey(['backspace']); }
  else if (e.key === 'Enter') { e.preventDefault(); sendKey(['enter']); }
  else if (e.key === 'Tab') { e.preventDefault(); sendKey(['tab']); }
  else if (e.key === 'Escape') { e.preventDefault(); sendKey(['esc']); }
});

const SPECIAL_KEY_MAP = {
  Enter: 'enter', Backspace: 'backspace', Tab: 'tab', Escape: 'esc', Delete: 'delete',
  ArrowLeft: 'left', ArrowUp: 'up', ArrowRight: 'right', ArrowDown: 'down',
  Home: 'home', End: 'end', PageUp: 'pageup', PageDown: 'pagedown',
  Meta: 'win', ' ': 'space'
};
window.addEventListener('keydown', e => {
  if (!ctrlActive) return;
  const tag = (document.activeElement && document.activeElement.tagName) || '';
  if ((tag === 'INPUT' || tag === 'TEXTAREA') && document.activeElement !== liveKbd) return;
  if (document.activeElement === liveKbd && !e.ctrlKey && !e.altKey && e.key.length === 1) return;

  const mods = [];
  if (e.ctrlKey) mods.push('ctrl');
  if (e.altKey) mods.push('alt');
  if (e.shiftKey && (mods.length > 0 || SPECIAL_KEY_MAP[e.key])) mods.push('shift');

  if (SPECIAL_KEY_MAP[e.key]) {
    e.preventDefault();
    sendKey(mods.concat([SPECIAL_KEY_MAP[e.key]]));
  } else if (/^F([1-9]|1[0-2])$/.test(e.key)) {
    e.preventDefault();
    sendKey(mods.concat([e.key.toLowerCase()]));
  } else if (mods.length > 0 && e.key.length === 1) {
    e.preventDefault();
    sendKey(mods.concat([e.key.toLowerCase()]));
  } else if (e.key.length === 1 && document.activeElement !== liveKbd) {
    e.preventDefault();
    sendCtrl({ action: 'text', text: e.key });
  }
});

function normCoords(e) {
  const img = document.getElementById('scrImg');
  const r = img.getBoundingClientRect();
  const cx = e.clientX !== undefined ? e.clientX : (e.touches && e.touches[0] ? e.touches[0].clientX : 0);
  const cy = e.clientY !== undefined ? e.clientY : (e.touches && e.touches[0] ? e.touches[0].clientY : 0);
  // object-fit: contain siyah kenar bosluklarini cikarip gercek goruntu alanina oranla
  let dispW = r.width, dispH = r.height, offX = 0, offY = 0;
  if (img.naturalWidth > 0 && img.naturalHeight > 0 && r.width > 0 && r.height > 0) {
    const natRatio = img.naturalWidth / img.naturalHeight;
    const boxRatio = r.width / r.height;
    if (boxRatio > natRatio) {
      dispH = r.height;
      dispW = dispH * natRatio;
      offX = (r.width - dispW) / 2;
    } else {
      dispW = r.width;
      dispH = dispW / natRatio;
      offY = (r.height - dispH) / 2;
    }
  }
  return {
    x: Math.max(0, Math.min(1, (cx - r.left - offX) / Math.max(1, dispW))),
    y: Math.max(0, Math.min(1, (cy - r.top - offY) / Math.max(1, dispH)))
  };
}

const scrImgEl = document.getElementById('scrImg');
// 2 parmakla kaydirma (scroll)
scrImgEl.addEventListener('touchstart', e => {
  if (!ctrlActive) return;
  if (e.touches.length === 2) {
    twoFingerY = (e.touches[0].clientY + e.touches[1].clientY) / 2;
    dragStart = null;
  }
}, { passive: true });
scrImgEl.addEventListener('touchmove', e => {
  if (!ctrlActive || e.touches.length !== 2 || twoFingerY === null) return;
  const curY = (e.touches[0].clientY + e.touches[1].clientY) / 2;
  const dy = curY - twoFingerY;
  if (Math.abs(dy) > 16) {
    twoFingerY = curY;
    sendCtrl({ action: 'scroll', delta: dy > 0 ? 180 : -180 });
  }
}, { passive: true });
scrImgEl.addEventListener('touchend', e => { if (e.touches.length < 2) twoFingerY = null; }, { passive: true });

scrImgEl.addEventListener('pointerdown', e => {
  if (!ctrlActive || twoFingerY !== null) return;
  e.preventDefault();
  scrImgEl.setPointerCapture(e.pointerId);
  const p = normCoords(e);
  dragStart = { x: p.x, y: p.y, cx: e.clientX, cy: e.clientY, lx: e.clientX, ly: e.clientY, t: performance.now(), btn: (e.button === 2 || rclickMode) ? 'right' : 'left' };
  dragging = false;
});
scrImgEl.addEventListener('pointermove', e => {
  if (!ctrlActive || !dragStart || twoFingerY !== null) return;
  e.preventDefault();
  const dist = Math.hypot(e.clientX - dragStart.cx, e.clientY - dragStart.cy);
  if (trackpadMode) {
    if (dist > 4) dragging = true;
    const dx = Math.round((e.clientX - dragStart.lx) * 2.2);
    const dy = Math.round((e.clientY - dragStart.ly) * 2.2);
    if ((Math.abs(dx) >= 2 || Math.abs(dy) >= 2) && performance.now() - lastMoveSent > 28) {
      dragStart.lx = e.clientX;
      dragStart.ly = e.clientY;
      lastMoveSent = performance.now();
      sendCtrl({ action: 'move_rel', dx, dy });
    }
    return;
  }
  const p = normCoords(e);
  if (!dragging && dist > 10) {
    dragging = true;
    sendCtrl({ action: 'down', x: dragStart.x, y: dragStart.y, button: dragStart.btn });
  }
  if (dragging && performance.now() - lastMoveSent > 40) {
    lastMoveSent = performance.now();
    sendCtrl({ action: 'move', x: p.x, y: p.y });
  }
});
scrImgEl.addEventListener('pointerup', e => {
  if (!ctrlActive || !dragStart) return;
  e.preventDefault();
  const p = normCoords(e);
  const heldMs = performance.now() - dragStart.t;
  if (trackpadMode) {
    if (!dragging) {
      const isRight = dragStart.btn === 'right' || heldMs > 550;
      const now = performance.now();
      const isDouble = !isRight && (now - lastTapTime < 320);
      lastTapTime = isDouble ? 0 : now;
      sendCtrl({ action: 'click_here', button: isRight ? 'right' : 'left', double: isDouble });
      if (rclickMode) toggleRightClickMode();
    }
  } else if (dragging) {
    sendCtrl({ action: 'up', x: p.x, y: p.y, button: dragStart.btn });
  } else {
    const isRight = dragStart.btn === 'right' || heldMs > 550;
    const now = performance.now();
    const isDouble = !isRight && (now - lastTapTime < 320);
    lastTapTime = isDouble ? 0 : now;
    sendCtrl({ action: 'click', x: p.x, y: p.y, button: isRight ? 'right' : 'left', double: isDouble });
    if (rclickMode) toggleRightClickMode();
  }
  dragStart = null;
  dragging = false;
});
scrImgEl.addEventListener('contextmenu', e => { if (ctrlActive) e.preventDefault(); });

// --- Sistem Paneli & Pano ---
let sysTimer = null;
function startSystemPoll() {
  loadSystemStats();
  loadApps();
  if (sysTimer) clearInterval(sysTimer);
  sysTimer = setInterval(loadSystemStats, 3000);
}
async function loadSystemStats() {
  try {
    const r = await fetch('/api/system/stats');
    if (!r.ok) return;
    const d = await r.json();
    document.getElementById('stCpu').textContent = d.cpu_pct + '%';
    document.getElementById('stUp').textContent = 'Açık: ' + d.uptime;
    document.getElementById('stRam').textContent = d.ram_pct + '%';
    document.getElementById('stRamSub').textContent = `${d.ram_used_gb} / ${d.ram_total_gb} GB`;
    document.getElementById('stDisk').textContent = d.disk_free_gb + ' GB';
    document.getElementById('stDiskSub').textContent = `Boş (%${d.disk_pct} dolu)`;
    document.getElementById('stBat').textContent = d.battery_pct >= 0 ? (d.battery_pct + '%') : 'Masaüstü';
    document.getElementById('stBatSub').textContent = d.battery_pct >= 0 ? (d.charging ? '⚡ Şarjda' : '🔋 Pil') : 'AC Güç';
    const ab = document.getElementById('adminBadge');
    if (ab) {
      ab.textContent = d.is_admin ? '🟢 Yönetici' : '○ Standart kullanıcı';
      ab.style.color = d.is_admin ? '#4ade80' : '#94a3b8';
    }
  } catch (e) {}
}
async function loadApps() {
  const ul = document.getElementById('appsList');
  if (!ul) return;
  try {
    const r = await fetch('/api/apps/list');
    const d = await r.json();
    if (!d.ok || !d.apps || !d.apps.length) { ul.innerHTML = '<li class="item"><div class="meta">Pencereli uygulama bulunamadı</div></li>'; return; }
    ul.innerHTML = d.apps.map(a =>
      `<li class="item" style="justify-content:space-between;gap:8px;">
        <div class="info" style="min-width:0;flex:1;">
          <div class="name">${escapeHtml(a.name || '')} <span style="font-size:11px;color:var(--muted);">(${a.ram_mb} MB)</span></div>
          <div class="meta" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(a.title || '')}</div>
        </div>
        <button class="icon-btn" style="padding:5px 8px;font-size:11px;color:#f87171;" onclick="killApp(${a.pid}, '${escapeAttr(a.name || '')}')">✕</button>
      </li>`
    ).join('');
  } catch (e) {}
}
async function launchApp(target) {
  target = (target || '').trim();
  if (!target) return showToast('Uygulama adı yaz');
  const asAdmin = document.getElementById('termAdmin')?.checked || false;
  const r = await fetch('/api/apps/launch', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ target, as_admin: asAdmin }) });
  const d = await r.json();
  showToast((r.ok && d.ok) ? d.msg : ('Hata: ' + (d.error || 'Açılamadı')));
  setTimeout(loadApps, 1200);
}
async function killApp(pid, name) {
  if (!confirm(`${name} (PID ${pid}) kapatılsın mı?`)) return;
  const r = await fetch('/api/apps/kill', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ pid }) });
  const d = await r.json();
  showToast((r.ok && d.ok) ? d.msg : ('Hata: ' + (d.error || 'Kapatılamadı')));
  setTimeout(loadApps, 700);
}
function runTermPreset(cmd) {
  document.getElementById('termCmd').value = cmd;
  runTerminal();
}
async function runTerminal() {
  const cmd = document.getElementById('termCmd').value.trim();
  const asAdmin = document.getElementById('termAdmin').checked;
  const out = document.getElementById('termOut');
  if (!cmd) return showToast('Komut yaz');
  out.textContent = 'Çalıştırılıyor...';
  try {
    const r = await fetch('/api/terminal/run', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ command: cmd, as_admin: asAdmin }) });
    const d = await r.json();
    if (r.ok && d.ok) {
      out.textContent = `[exit ${d.rc}]\n${d.output || '(cikti yok)'}`;
    } else {
      out.textContent = 'Hata: ' + (d.error || 'Çalıştırılamadı');
    }
  } catch (e) {
    out.textContent = 'Bağlantı hatası';
  }
}
async function pullClipboard() {
  try {
    const r = await fetch('/api/clipboard');
    const d = await r.json();
    document.getElementById('clipInput').value = d.text || '';
    if (d.text) {
      try { await navigator.clipboard.writeText(d.text); } catch (e) {}
      showToast('PC panosu çekildi ve kopyalandı');
    } else showToast('PC panosu boş');
  } catch (e) { showToast('Pano alınamadı'); }
}
async function pushClipboard() {
  const txt = document.getElementById('clipInput').value;
  if (!txt) return showToast('Metin yaz');
  const r = await fetch('/api/clipboard', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({text:txt}) });
  if (r.ok) showToast('PC panosuna kopyalandı (PC\'de Ctrl+V yap)');
}
async function openUrlOnPc() {
  const url = document.getElementById('clipInput').value.trim();
  if (!url) return showToast('Link yaz');
  const r = await fetch('/api/system/open_url', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({url}) });
  if (r.ok) showToast('PC tarayıcısında açıldı');
}
async function powerAction(action, ask=false, minutes=0) {
  if (ask && !confirm('Bu güç komutu PC\'de çalıştırılsın mı?')) return;
  const r = await fetch('/api/system/power', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action, minutes}) });
  if (r.ok) { const d = await r.json(); showToast(d.msg || 'Tamam'); }
}

// --- PC Kamera ---
function toggleCamera() { camActive ? stopCamera() : startCamera(); }
function startCamera() {
  const q = document.getElementById('camQual').value;
  const img = document.getElementById('camImg');
  document.getElementById('camPh').style.display = 'none';
  img.style.display = 'block';
  img.src = `/camera/stream?q=${q}&t=${Date.now()}`;
  camActive = true;
  const btn = document.getElementById('camToggleBtn');
  btn.textContent = '⏹ Durdur'; btn.style.background = 'var(--red)'; btn.style.color = '#fff';
}
function stopCamera() {
  const img = document.getElementById('camImg');
  img.src = ''; img.style.display = 'none';
  document.getElementById('camPh').style.display = 'block';
  camActive = false;
  const btn = document.getElementById('camToggleBtn');
  btn.textContent = '▶ Kamerayı Başlat'; btn.style.background = ''; btn.style.color = '';
  fetch('/api/camera/stop', { method: 'POST' }).catch(() => {});
}

function fullscreenEl(id) {
  const el = document.getElementById(id);
  if (document.fullscreenElement) document.exitFullscreen();
  else if (el.requestFullscreen) el.requestFullscreen();
}
window.addEventListener('beforeunload', () => {
  if (camActive) navigator.sendBeacon('/api/camera/stop');
  if (scrActive) navigator.sendBeacon('/api/screen/stop');
});

// --- Antigravity ---
let aiConvs = [];
let aiCurrentConv = null;
let aiPollTimer = null;
let aiLastSig = '';

function formatAiText(raw) {
  let s = escapeHtml(String(raw || ''));
  s = s.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, _l, code) => `<pre><code>${code}</code></pre>`);
  s = s.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  s = s.replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>');
  s = s.replace(/\n/g, '<br>');
  return s;
}
function startAiTab() {
  refreshAiAll();
  if (aiPollTimer) clearInterval(aiPollTimer);
  aiPollTimer = setInterval(() => {
    if (aiCurrentConv) loadAiConversation(aiCurrentConv.id, true);
    else loadAiConversations();
  }, 2500);
}
async function refreshAiAll() {
  await Promise.all([loadAiStatus(), loadAiConversations()]);
}
async function loadAiStatus() {
  const el = document.getElementById('aiStatusLine');
  if (!el) return;
  try {
    const r = await fetch('/api/antigravity/status');
    const d = await r.json();
    const state = d.running ? '🟢 Çalışıyor' : (d.installed ? '⚪ Kapalı' : '🔴 Kurulu değil');
    const api = d.api_configured ? ' • API bağlı' : ' • Canlı okuma + Masaüstü kontrol';
    el.textContent = state + api;
  } catch (e) {
    el.textContent = 'Durum alınamadı';
  }
}
async function loadAiConversations() {
  try {
    const r = await fetch('/api/antigravity/conversations');
    const d = await r.json();
    if (!d.ok) return;
    aiConvs = d.conversations || [];
    renderAiConvList();
  } catch (e) {}
}
function renderAiConvList() {
  const el = document.getElementById('aiConvList');
  if (!el) return;
  const q = (document.getElementById('aiSearch')?.value || '').trim().toLowerCase();
  const rows = q ? aiConvs.filter(c => (c.title + ' ' + c.last_preview).toLowerCase().includes(q)) : aiConvs;
  if (!rows.length) {
    el.innerHTML = '<div style="font-size:13px;color:var(--muted);text-align:center;padding:24px;">Sohbet bulunamadı.</div>';
    return;
  }
  el.innerHTML = rows.map(c => {
    const dotCls = c.busy ? 'busy' : (c.active ? 'on' : '');
    const stTxt = c.busy ? 'Yazıyor' : (c.active ? 'Aktif' : c.updateTime);
    return `<div class="ai-conv-item" onclick="openAiConv('${escapeAttr(c.id)}')">
      <div class="ai-conv-top">
        <div class="ai-conv-title">${escapeHtml(c.title)}</div>
        <div class="ai-conv-time"><span class="ai-dot ${dotCls}"></span>${escapeHtml(stTxt || '')}</div>
      </div>
      <div class="ai-conv-prev">${c.last_role === 'user' ? 'Sen: ' : ''}${escapeHtml(c.last_preview || '')}</div>
    </div>`;
  }).join('');
}
function showAiListView() {
  aiCurrentConv = null;
  aiLastSig = '';
  document.getElementById('aiListView').style.display = 'block';
  document.getElementById('aiNewView').style.display = 'none';
  document.getElementById('aiChatView').style.display = 'none';
  refreshAiAll();
}
function showAiNewView() {
  aiCurrentConv = null;
  document.getElementById('aiListView').style.display = 'none';
  document.getElementById('aiNewView').style.display = 'block';
  document.getElementById('aiChatView').style.display = 'none';
  document.getElementById('aiNewFeedback').textContent = '';
}
async function openAiConv(id) {
  aiCurrentConv = aiConvs.find(x => x.id === id) || { id, title: 'Sohbet', search_query: '' };
  aiLastSig = '';
  document.getElementById('aiListView').style.display = 'none';
  document.getElementById('aiNewView').style.display = 'none';
  document.getElementById('aiChatView').style.display = 'block';
  document.getElementById('aiChatTitle').textContent = aiCurrentConv.title || 'Sohbet';
  document.getElementById('aiMsgs').innerHTML = '<div style="font-size:12px;color:var(--muted);text-align:center;padding:20px;">Yükleniyor...</div>';
  await loadAiConversation(id, false);
}
async function loadAiConversation(id, isPoll) {
  try {
    const r = await fetch('/api/antigravity/conversation?id=' + encodeURIComponent(id));
    const d = await r.json();
    if (!d.ok) return;
    if (!aiCurrentConv || aiCurrentConv.id !== id) return;
    aiCurrentConv.title = d.title;
    aiCurrentConv.search_query = d.search_query;
    document.getElementById('aiChatTitle').textContent = d.title || 'Sohbet';
    const stEl = document.getElementById('aiChatState');
    stEl.textContent = d.busy ? '🟠 Yanıt hazırlanıyor...' : '🟢 Hazır • Canlı takip açık';
    stEl.style.color = d.busy ? '#fbbf24' : '#4ade80';

    const msgs = d.messages || [];
    const sig = msgs.length + ':' + (msgs.length ? msgs[msgs.length - 1].text.length : 0) + ':' + (d.busy ? '1' : '0');
    if (sig === aiLastSig && isPoll) return;
    aiLastSig = sig;

    const box = document.getElementById('aiMsgs');
    const nearBottom = !isPoll || (box.scrollHeight - box.scrollTop - box.clientHeight < 90);
    if (!msgs.length) {
      box.innerHTML = '<div style="font-size:12px;color:var(--muted);text-align:center;padding:20px;">Henüz mesaj yok.</div>';
    } else {
      box.innerHTML = msgs.map(m =>
        `<div class="ai-msg ${m.role === 'user' ? 'user' : 'assistant'}">${formatAiText(m.text)}<div class="ai-msg-meta">${escapeHtml(m.ts || '')}${m.model ? ' · ' + escapeHtml(m.model) : ''}</div></div>`
      ).join('') + (d.busy ? '<div class="ai-msg assistant" style="opacity:.7;">…</div>' : '');
    }
    if (nearBottom) box.scrollTop = box.scrollHeight;
  } catch (e) {}
}
async function launchAntigravity() {
  showToast('Antigravity açılıyor...');
  const r = await fetch('/api/antigravity/launch', { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
  const d = await r.json();
  showToast((r.ok && d.ok) ? (d.launched ? 'Antigravity başlatıldı' : 'Antigravity öne getirildi') : ('Hata: ' + (d.error || 'Açılamadı')));
  setTimeout(loadAiStatus, 1000);
}
async function openActiveChatOnPc() {
  if (!aiCurrentConv) return;
  const r = await fetch('/api/antigravity/open_chat', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ conversation_id: aiCurrentConv.id, target_chat: aiCurrentConv.search_query || '' })
  });
  const d = await r.json();
  showToast((r.ok && d.ok) ? 'PC ekranında açıldı' : ('Hata: ' + (d.error || 'Açılamadı')));
}
let aiAttachments = { chat: [], new: [] };
function renderAiAttachments(mode) {
  const box = document.getElementById(mode === 'new' ? 'aiNewImgs' : 'aiChatImgs');
  if (!box) return;
  const list = aiAttachments[mode] || [];
  box.innerHTML = list.map((a, idx) =>
    `<div style="display:flex;align-items:center;gap:5px;background:var(--card2);border:1px solid var(--border);border-radius:10px;padding:4px 8px;font-size:11.5px;">
      <img src="/file?area=upload&path=${encodeURIComponent(a.name)}" style="width:28px;height:28px;object-fit:cover;border-radius:6px;">
      <span style="max-width:110px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(a.name)}</span>
      <button onclick="removeAiAttachment('${mode}', ${idx})" style="background:none;border:none;color:#f87171;font-weight:700;cursor:pointer;">×</button>
    </div>`
  ).join('');
}
function removeAiAttachment(mode, idx) {
  aiAttachments[mode].splice(idx, 1);
  renderAiAttachments(mode);
}
async function handleAiFiles(input, mode) {
  const files = Array.from(input.files || []);
  input.value = '';
  if (!files.length) return;
  const fb = document.getElementById(mode === 'new' ? 'aiNewFeedback' : 'aiChatFeedback');
  for (const f of files) {
    fb.textContent = 'Görsel yükleniyor: ' + f.name + '...';
    try {
      const r = await fetch('/api/antigravity/upload_image?name=' + encodeURIComponent(f.name || 'foto.jpg'), {
        method: 'POST',
        body: f
      });
      const d = await r.json();
      if (r.ok && d.ok) {
        aiAttachments[mode].push({ name: d.name, path: d.path });
        renderAiAttachments(mode);
        fb.textContent = 'Görsel eklendi (' + d.name + ')';
      } else {
        fb.textContent = 'Yükleme hatası: ' + (d.error || 'Bilinmeyen');
        showToast(fb.textContent);
      }
    } catch (e) {
      fb.textContent = 'Görsel yüklenemedi.';
      showToast(fb.textContent);
    }
  }
}
function buildAiPromptWithAttachments(rawText, mode) {
  const imgs = aiAttachments[mode] || [];
  let text = (rawText || '').trim();
  if (!imgs.length) return text;
  const lines = imgs.map(a => `Görsel eki: ${a.path}`).join('\n');
  return text ? `${lines}\n\n${text}` : `${lines}\n\nBu görseli incele.`;
}
async function sendDirectActive(inputId, fbId) {
  const input = document.getElementById(inputId);
  const fb = document.getElementById(fbId);
  const text = (input?.value || '').trim();
  if (!text) { showToast('Mesaj yaz'); return; }
  fb.textContent = 'Doğrudan açık sohbete gönderiliyor...';
  const r = await fetch('/api/antigravity/send', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ text, direct: true, send_enter: true })
  });
  const d = await r.json();
  if (r.ok && d.ok) {
    input.value = '';
    fb.textContent = 'Gönderildi (açık sohbet: ' + (d.window_title || '-') + ')';
    showToast('Direkt gönderildi');
  } else {
    fb.textContent = 'Hata: ' + (d.error || 'Gönderilemedi');
  }
}
async function sendChatReply(forceDirect) {
  if (!aiCurrentConv) return;
  const input = document.getElementById('aiReply');
  const fb = document.getElementById('aiChatFeedback');
  const text = buildAiPromptWithAttachments(input.value, 'chat');
  if (!text) { showToast('Mesaj veya görsel ekle'); return; }
  fb.textContent = forceDirect ? 'Doğrudan açık sohbete gönderiliyor...' : 'Gönderiliyor...';
  const r = await fetch('/api/antigravity/send', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({
      text,
      direct: Boolean(forceDirect),
      new_chat: false,
      conversation_id: aiCurrentConv.id,
      target_chat: aiCurrentConv.search_query || '',
      send_enter: true
    })
  });
  const d = await r.json();
  if (r.ok && d.ok) {
    input.value = '';
    aiAttachments.chat = [];
    renderAiAttachments('chat');
    fb.textContent = forceDirect ? 'Direkt gönderildi!' : 'Gönderildi — yanıt bekleniyor...';
    setTimeout(() => loadAiConversation(aiCurrentConv.id, false), 900);
  } else {
    fb.textContent = 'Hata: ' + (d.error || 'Gönderilemedi');
  }
}
async function sendNewChat() {
  const input = document.getElementById('aiNewPrompt');
  const fb = document.getElementById('aiNewFeedback');
  const text = buildAiPromptWithAttachments(input.value, 'new');
  const model = document.getElementById('aiModel').value;
  const sendEnter = document.getElementById('aiEnter').checked;
  if (!text) { showToast('Mesaj veya görsel ekle'); return; }
  fb.textContent = 'Yeni sohbet oluşturulup gönderiliyor...';
  const r = await fetch('/api/antigravity/send', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ text, new_chat: true, model, send_enter: sendEnter })
  });
  const d = await r.json();
  if (r.ok && d.ok) {
    input.value = '';
    aiAttachments.new = [];
    renderAiAttachments('new');
    showToast('Yeni sohbet başlatıldı!');
    if (d.conversation_id) {
      openAiConv(d.conversation_id);
    } else {
      showAiListView();
    }
  } else {
    fb.textContent = 'Hata: ' + (d.error || 'Başlatılamadı');
  }
}

// --- Not ---
async function loadNote() {
  try {
    const res = await fetch('/api/note');
    const d = await res.json();
    document.getElementById('noteBox').value = d.text || '';
    document.getElementById('noteMeta').textContent = d.updated ? 'Son güncelleme: ' + d.updated : '';
  } catch (e) {}
}
async function saveNote() {
  const text = document.getElementById('noteBox').value;
  const res = await fetch('/api/note', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ text }) });
  if (res.ok) { showToast('Not kaydedildi'); loadNote(); }
}
async function copyNote() {
  const txt = document.getElementById('noteBox').value;
  try { await navigator.clipboard.writeText(txt); showToast('Kopyalandı'); }
  catch (e) { document.getElementById('noteBox').select(); document.execCommand('copy'); showToast('Kopyalandı'); }
}

loadList('share');
</script>
</body>
</html>
"""


class FastServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class DosyaAktarServer:
    def __init__(self, config: dict = None, on_log=None, on_devices_changed=None, state_dir: str = None):
        self.config = config if config is not None else load_config()
        self.on_log = on_log
        self.on_devices_changed = on_devices_changed
        self.security = SecurityManager(base_dir=state_dir)
        self.cam = CameraManager()
        self.screen = ScreenManager()
        self.ctrl = InputController()
        self.sysmgr = SystemManager()
        self.agy = AntigravityBridge(self.config, self.ctrl, self.sysmgr)
        self.note = {"text": "", "updated": ""}
        self.note_lock = threading.Lock()
        self.quick_shares = {}
        self.quick_lock = threading.Lock()
        self.tunnel_url = ""
        saved_pin = (self.config.get("pin") or "").strip()
        if not saved_pin:
            saved_pin = f"{secrets.randbelow(900000) + 100000}"
            self.config["pin"] = saved_pin
            if state_dir is None:
                try:
                    save_config(self.config)
                except Exception:
                    pass
        self.session_pin = saved_pin
        self.auth_token = self.security.identity["auth_token"]
        self._pin_lock = threading.Lock()
        self._pin_failures = {}  # {client_ip: [monotonic_ts, ...]}
        self.httpd = None
        self.mdns = None
        self.port = None
        self.running = False
        self._thread = None

    def is_pin_rate_limited(self, client_ip: str, limit: int = 5, window_sec: float = 900.0) -> bool:
        now = time.monotonic()
        with self._pin_lock:
            recent = [ts for ts in self._pin_failures.get(client_ip, []) if now - ts < window_sec]
            self._pin_failures[client_ip] = recent
            global_recent = sum(len(v) for v in self._pin_failures.values())
            return len(recent) >= limit or global_recent >= 15

    def record_pin_failure(self, client_ip: str, window_sec: float = 900.0):
        now = time.monotonic()
        with self._pin_lock:
            recent = [ts for ts in self._pin_failures.get(client_ip, []) if now - ts < window_sec]
            recent.append(now)
            self._pin_failures[client_ip] = recent

    def clear_pin_failures(self, client_ip: str):
        with self._pin_lock:
            self._pin_failures.pop(client_ip, None)

    def _cleanup_quick_shares_locked(self):
        now = time.time()
        expired = [k for k, v in self.quick_shares.items() if now > v.get("expires", 0)]
        for k in expired:
            self.quick_shares.pop(k, None)

    def _unique_dest(self, dest_dir: str, name: str) -> str:
        clean = os.path.basename(name.replace("\\", "/")) or "dosya"
        target = os.path.join(dest_dir, clean)
        stem, ext = os.path.splitext(clean)
        idx = 1
        while os.path.exists(target):
            target = os.path.join(dest_dir, f"{stem}_{idx}{ext}")
            idx += 1
        return target

    def copy_paths_to_share(self, paths: list) -> list:
        share_dir = os.path.realpath(self.config["share_dir"])
        os.makedirs(share_dir, exist_ok=True)
        copied = []
        for raw in paths:
            src = os.path.realpath(str(raw).strip().strip('"'))
            if not src or not os.path.exists(src):
                continue
            if src == share_dir:
                continue
            if src.startswith(share_dir + os.sep):
                copied.append(src)
                continue
            base_name = os.path.basename(src) or "dosya"
            if os.path.isfile(src):
                dst = self._unique_dest(share_dir, base_name)
                shutil.copy2(src, dst)
                copied.append(dst)
            elif os.path.isdir(src):
                dst = self._unique_dest(share_dir, base_name)
                shutil.copytree(src, dst)
                copied.append(dst)
        return copied

    def _calc_paths_size(self, paths: list) -> int:
        total = 0
        for p in paths:
            if os.path.isfile(p):
                try:
                    total += os.path.getsize(p)
                except OSError:
                    pass
            elif os.path.isdir(p):
                for r, _, fns in os.walk(p):
                    for fn in fns:
                        try:
                            total += os.path.getsize(os.path.join(r, fn))
                        except OSError:
                            pass
        return total

    def create_quick_share(self, paths: list, ttl_sec: int = 600, max_downloads: int = 6) -> dict:
        selected = []
        for raw in paths:
            src = os.path.realpath(str(raw).strip().strip('"'))
            if src and os.path.exists(src) and src not in selected:
                selected.append(src)
        if not selected:
            return {"ok": False, "error": "Gecerli dosya veya klasor bulunamadi."}
        token = secrets.token_urlsafe(16)
        size = self._calc_paths_size(selected)
        is_single_file = len(selected) == 1 and os.path.isfile(selected[0])
        display_name = os.path.basename(selected[0]) if len(selected) == 1 else f"KopruPC_{len(selected)}_dosya"
        expires = time.time() + ttl_sec
        with self.quick_lock:
            self._cleanup_quick_shares_locked()
            self.quick_shares[token] = {
                "paths": selected,
                "name": display_name,
                "size": size,
                "is_single_file": is_single_file,
                "expires": expires,
                "downloads": 0,
                "max_downloads": max_downloads,
            }
        ips = get_local_ips()
        ips.sort(key=lambda ip: (0 if ip.startswith("192.168.137.") else 1, ip))
        best_ip = ips[0] if ips else "127.0.0.1"
        url = f"http://{best_ip}{self.port_suffix}/q/{token}"
        remote_url = f"{self.tunnel_url.rstrip('/')}/q/{token}" if self.tunnel_url else ""
        hub_url = self.security.get_hub_url() if hasattr(self.security, "get_hub_url") else ""
        self.log(f"Hizli gonderim hazir (kopyalamadan): {display_name} ({format_size(size)})")
        return {
            "ok": True,
            "token": token,
            "name": display_name,
            "count": len(selected),
            "size": size,
            "is_zip": not is_single_file,
            "ttl_sec": ttl_sec,
            "url": url,
            "hotspot_url": f"http://192.168.137.1{self.port_suffix}/q/{token}",
            "remote_url": remote_url,
            "hub_url": hub_url,
            "local_ips": ips,
            "port": self.port or 80,
        }

    def get_quick_share(self, token: str, consume: bool = False):
        with self.quick_lock:
            self._cleanup_quick_shares_locked()
            item = self.quick_shares.get(token)
            if not item or item["downloads"] >= item["max_downloads"]:
                return None
            if consume:
                item["downloads"] += 1
            return dict(item)

    def delete_quick_share(self, token: str) -> bool:
        with self.quick_lock:
            return self.quick_shares.pop(token, None) is not None

    def log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        if self.on_log:
            try:
                self.on_log(line)
            except Exception:
                pass
        else:
            print(line)

    def refresh_pin(self):
        custom = (self.config.get("pin") or "").strip()
        self.session_pin = custom if custom else f"{secrets.randbelow(900000) + 100000}"
        self.config["pin"] = self.session_pin
        try:
            save_config(self.config)
        except Exception:
            pass

    def get_active_pin(self) -> str:
        custom = (self.config.get("pin") or "").strip()
        return custom if custom else self.session_pin

    def start(self):
        if self.running:
            return True
        os.makedirs(self.config["share_dir"], exist_ok=True)
        os.makedirs(self.config["upload_dir"], exist_ok=True)

        self.mdns = MiniMDNSResponder(HOSTNAME, aliases=ALIAS_HOSTNAMES)
        self.mdns.start()

        pref_port = int(self.config.get("port") or 80)
        ports = [pref_port] + [p for p in PREFERRED_PORTS if p != pref_port]
        ctx = self

        class Handler(TransferHandler):
            controller = ctx

        for p in ports:
            try:
                self.httpd = FastServer(("0.0.0.0", p), Handler)
                self.port = p
                break
            except OSError:
                continue

        if not self.httpd:
            self.log("HATA: Uygun port acilamadi.")
            return False

        self.running = True
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        self.log(f"Sunucu baslatildi: {self.local_url}")
        return True

    def stop(self):
        if not self.running:
            return
        self.running = False
        self.cam.stop()
        self.screen.stop()
        if self.mdns:
            self.mdns.stop()
            self.mdns = None
        if self.httpd:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except Exception:
                pass
            self.httpd = None
        self.log("Sunucu durduruldu.")

    @property
    def port_suffix(self) -> str:
        return "" if self.port == 80 else f":{self.port}"

    @property
    def local_url(self) -> str:
        return f"http://{get_primary_ip()}{self.port_suffix}"

    @property
    def mdns_url(self) -> str:
        return f"http://{HOSTNAME}{self.port_suffix}"


class TransferHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    controller: DosyaAktarServer = None

    def setup(self):
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, CHUNK_SIZE)
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, CHUNK_SIZE)
        except OSError:
            pass

    def log_message(self, fmt, *args):
        pass

    def _is_remote_request(self) -> bool:
        if self.headers.get("CF-Connecting-IP") or self.headers.get("CF-Ray"):
            return True
        host = (self.headers.get("Host") or "").lower()
        if not host:
            return False
        local_hosts = {"localhost", "127.0.0.1", "::1", HOSTNAME}
        if host in local_hosts:
            return False
        if host.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.")):
            return False
        return True

    def _extract_device_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        hdr = self.headers.get("X-Device-Token", "")
        if hdr:
            return hdr.strip()
        raw_cookie = self.headers.get("Cookie", "")
        if raw_cookie:
            c = SimpleCookie()
            try:
                c.load(raw_cookie)
                if "da_device" in c:
                    return c["da_device"].value.strip()
            except Exception:
                pass
        return ""

    def _is_authorized(self) -> bool:
        # 1) Eslesmis cihaz tokeni varsa her zaman yetkili
        dev_tok = self._extract_device_token()
        if dev_tok and self.controller.security.verify_device_token(dev_tok):
            return True

        # 2) Web tarayicidan PIN ile giris yapilmissa (da_auth cookie) yetkili
        raw_cookie = self.headers.get("Cookie", "")
        if raw_cookie:
            c = SimpleCookie()
            try:
                c.load(raw_cookie)
                morsel = c.get("da_auth")
                if morsel and secrets.compare_digest(morsel.value, self.controller.auth_token):
                    return True
            except Exception:
                pass

        # 3) "Sadece eslesmis cihazlar" aktifse ve en az 1 cihaz eslesmisse diger herkesi engelle
        if self.controller.config.get("paired_only", True) and self.controller.security.has_paired_devices():
            return False

        # 4) Yerel agda PIN gerekmiyorsa izin ver
        need_pin = self._is_remote_request() or bool(self.controller.config.get("require_pin_local"))
        return not need_pin

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, status=200):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _root_for(self, area: str):
        return self.controller.config["share_dir"] if area == "share" else self.controller.config["upload_dir"]

    def _auth_cookie_header(self) -> str:
        sec = "; Secure" if self._is_remote_request() else ""
        return f"da_auth={self.controller.auth_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000{sec}"

    def _client_ip(self) -> str:
        return (self.headers.get("CF-Connecting-IP") or self.client_address[0] or "").strip()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/icon.svg":
            body = ICON_SVG.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Cache-Control", "public, max-age=86400")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path in ("/icon-192.png", "/icon-512.png"):
            ipath = os.path.join(BASE_DIR, parsed.path.lstrip("/"))
            if os.path.isfile(ipath):
                with open(ipath, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

        if parsed.path == "/sw.js":
            body = SW_JS.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/manifest.json":
            body = MANIFEST_JSON.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        # Opsiyonel hub'dan gelen tek kullanimlik HMAC imzali gecis -> 1 yillik oturum cookie'si
        handoff = params.get("da_handoff", [""])[0]
        if parsed.path == "/" and handoff:
            if self.controller.security.verify_handoff_token(handoff):
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", self._auth_cookie_header())
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.controller.log("Kalici web portalindan otomatik giris yapildi.")
                return

        if parsed.path == "/robots.txt":
            self._send_text("User-agent: *\nDisallow: /\n", 200)
            return

        if parsed.path == "/api/quick_share/ping":
            if self._client_ip() not in ("127.0.0.1", "::1") or self._is_remote_request():
                self._send_text("Yetkisiz", 403)
                return
            self._send_json({"ok": True, "app": "KopruPC", "port": self.controller.port, "tunnel_url": self.controller.tunnel_url})
            return

        if parsed.path.startswith("/q/"):
            tok = parsed.path[3:].strip("/")
            if not tok or not all(ch.isalnum() or ch in "-_" for ch in tok):
                self._send_text("Gecersiz link", 404)
                return
            item = self.controller.get_quick_share(tok, consume=(self.command != "HEAD"))
            if not item:
                self._send_text("Bu indirme linkinin suresi dolmus veya iptal edilmis.", 404)
                return
            paths = [p for p in item["paths"] if os.path.exists(p)]
            if not paths:
                self._send_text("Dosya bulunamadi.", 404)
                return
            if item["is_single_file"] and os.path.isfile(paths[0]):
                self.controller.log(f"Hizli indirme: {os.path.basename(paths[0])}")
                self._serve_file(paths[0], True)
            else:
                self.controller.log(f"Hizli ZIP indirme: {item['name']}.zip")
                self._serve_quick_zip(paths, item["name"])
            return

        if not self._is_authorized():
            if parsed.path == "/":
                is_rem = self._is_remote_request() and not bool(self.controller.config.get("allow_remote_pin", False))
                body = (REMOTE_LOCKED_PAGE if is_rem else LOGIN_PAGE).encode("utf-8")
                self.send_response(403 if is_rem else 200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Robots-Tag", "noindex, nofollow")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_text("Yetkisiz", 401)
            return

        if parsed.path == "/":
            page = HTML_PAGE
            if self._is_remote_request():
                page = page.replace('<link rel="manifest" href="/manifest.json">', "")
            body = page.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/app/version":
            ver_path = os.path.join(BASE_DIR, "apk_version.json")
            apk_path = os.path.join(BASE_DIR, "KopruPC.apk")
            info = {"versionCode": 1, "versionName": "1.0"}
            if os.path.isfile(ver_path):
                try:
                    with open(ver_path, "r", encoding="utf-8") as f:
                        info.update(json.load(f))
                except Exception:
                    pass
            info["apk_available"] = os.path.isfile(apk_path)
            info["size"] = os.path.getsize(apk_path) if info["apk_available"] else 0
            self._send_json(info)
            return

        if parsed.path == "/api/app/apk":
            apk_path = os.path.join(BASE_DIR, "KopruPC.apk")
            if not os.path.isfile(apk_path):
                self._send_text("APK bulunamadi", 404)
                return
            self._serve_file(apk_path, True)
            return

        if parsed.path == "/api/ping":
            self._send_json(
                {
                    "ok": True,
                    "pc_id": self.controller.security.identity["pc_id"],
                    "pc_name": self.controller.security.identity["pc_name"],
                    "ips": get_local_ips(),
                    "port": self.controller.port,
                    "remote": self._is_remote_request(),
                    "allow_camera": bool(self.controller.config.get("allow_camera", True)),
                    "allow_screen": bool(self.controller.config.get("allow_screen", True)),
                    "allow_control": bool(self.controller.config.get("allow_control", True)),
                }
            )
            return

        if parsed.path == "/api/list":
            area = params.get("area", ["share"])[0]
            rel = params.get("path", [""])[0]
            items = list_directory(self._root_for(area), rel)
            if items is None:
                self._send_json({"error": "Bulunamadi"}, 404)
            else:
                self._send_json({"items": items})
            return

        if parsed.path == "/api/system/stats":
            self._send_json(self.controller.sysmgr.get_stats())
            return

        if parsed.path == "/api/apps/list":
            if not self.controller.config.get("allow_terminal", True):
                self._send_json({"ok": False, "error": "Uygulama yoneticisi kapali"}, 403)
                return
            self._send_json({"ok": True, "apps": self.controller.sysmgr.list_apps()})
            return

        if parsed.path == "/api/clipboard":
            self._send_json({"text": self.controller.sysmgr.get_clipboard()})
            return

        if parsed.path == "/api/link-mode":
            ips = get_local_ips()
            best_ip = next((x for x in ips if x.startswith("192.168.137.")), ips[0] if ips else "")
            lan_url = ""
            if best_ip and best_ip != "127.0.0.1":
                ts = str(int(time.time()))
                secret = self.controller.security.identity.get("hub_secret") or ""
                sig = hmac.new(secret.encode("utf-8"), f"da_handoff_v1:{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
                lan_url = f"http://{best_ip}{self.controller.port_suffix}/?da_handoff={ts}.{sig}"
            self._send_json({
                "remote": self._is_remote_request(),
                "ips": ips,
                "port": self.controller.port,
                "lan_url": lan_url,
                "hub_url": (self.controller.security.get_hub_url() + "/?manual=1") if self.controller.security.get_hub_url() else "",
            })
            return

        if parsed.path == "/api/antigravity/status":
            self._send_json(self.controller.agy.status())
            return

        if parsed.path == "/api/antigravity/conversations":
            self._send_json(self.controller.agy.list_conversations())
            return

        if parsed.path == "/api/antigravity/conversation":
            cid = params.get("id", [""])[0].strip()
            res = self.controller.agy.read_conversation(cid)
            self._send_json(res, 200 if res.get("ok") else 404)
            return

        if parsed.path == "/api/note":
            with self.controller.note_lock:
                self._send_json(self.controller.note)
            return

        if parsed.path == "/file":
            area = params.get("area", ["share"])[0]
            rel = params.get("path", [""])[0]
            force_dl = params.get("dl", ["0"])[0] == "1"
            filepath = safe_resolve(self._root_for(area), rel)
            if not filepath or not os.path.isfile(filepath):
                self._send_text("Dosya bulunamadi", 404)
                return
            self._serve_file(filepath, force_dl)
            return

        if parsed.path == "/zip":
            rel = params.get("path", [""])[0]
            folder = safe_resolve(self.controller.config["share_dir"], rel)
            if not folder or not os.path.isdir(folder):
                self._send_text("Klasor bulunamadi", 404)
                return
            self._serve_zip(folder, os.path.basename(folder) or "paylasilanlar")
            return

        if parsed.path == "/camera/stream":
            if not self.controller.config.get("allow_camera", True):
                self._send_text("Kamera kapali", 403)
                return
            q = int(params.get("q", ["75"])[0])
            self._serve_mjpeg(self.controller.cam, q)
            return

        if parsed.path == "/camera/snapshot":
            if not self.controller.config.get("allow_camera", True):
                self._send_text("Kamera kapali", 403)
                return
            frame, err = self.controller.cam.get_snapshot(88)
            if not frame:
                self._send_text(err or "Kamera goruntusu alinamadi", 503)
                return
            self._send_jpeg(frame, f"pc_kamera_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jpg")
            return

        if parsed.path == "/screen/stream":
            if not self.controller.config.get("allow_screen", True):
                self._send_text("Ekran yayini kapali", 403)
                return
            q = int(params.get("q", ["60"])[0])
            mon = int(params.get("mon", ["1"])[0])
            self.controller.screen.ensure_started(q, mon)
            self._serve_mjpeg(self.controller.screen, q, already_started=True)
            return

        if parsed.path == "/screen/snapshot":
            if not self.controller.config.get("allow_screen", True):
                self._send_text("Ekran yayini kapali", 403)
                return
            frame, err = self.controller.screen.get_snapshot(85)
            if not frame:
                self._send_text(err or "Ekran goruntusu alinamadi", 503)
                return
            self._send_jpeg(frame, f"pc_ekran_{datetime.now().strftime('%Y%m%d_%H%M%S')}.jpg")
            return

        self._send_text("Bulunamadi", 404)

    def _send_jpeg(self, frame: bytes, filename: str):
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(frame)))
        self.end_headers()
        self.wfile.write(frame)

    def _serve_mjpeg(self, manager, quality: int, already_started: bool = False):
        # Canli yayinda kucuk TCP gonderim tamponu -> eski kareler birikmez, sifir gecikme
        try:
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32 * 1024)
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if not already_started:
            manager.ensure_started(quality)
        with manager.lock:
            manager.viewers += 1
        try:
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
            self.send_header("Pragma", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()

            last_id = 0
            while True:
                with manager.lock:
                    if not manager.running:
                        break
                    if manager.frame_id == last_id:
                        manager.cond.wait(timeout=1.0)
                    if not manager.running:
                        break
                    frame = manager.frame_bytes
                    fid = manager.frame_id

                if frame and fid != last_id:
                    last_id = fid
                    part = (
                        b"--frame\r\n"
                        b"Content-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(frame)}\r\n\r\n".encode("ascii")
                        + frame
                        + b"\r\n"
                    )
                    self.wfile.write(part)
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            with manager.lock:
                manager.viewers = max(0, manager.viewers - 1)

    def _serve_file(self, filepath: str, force_dl: bool, download_name: str = ""):
        file_size = os.path.getsize(filepath)
        filename = download_name or os.path.basename(filepath)
        ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        disp = "attachment" if force_dl else "inline"
        encoded_name = urllib.parse.quote(filename)

        range_header = self.headers.get("Range")
        start, end = 0, file_size - 1
        status = 200
        if range_header and range_header.startswith("bytes="):
            try:
                spec = range_header[6:].split(",")[0].strip()
                s_str, e_str = spec.split("-")
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else file_size - 1
                else:
                    start = max(0, file_size - int(e_str))
                if start >= file_size or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{file_size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                end = min(end, file_size - 1)
                status = 206
            except ValueError:
                start, end, status = 0, file_size - 1, 200

        length = (end - start + 1) if file_size > 0 else 0
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header(
            "Content-Disposition",
            f"{disp}; filename=\"{filename.encode('ascii', 'ignore').decode() or 'dosya'}\"; filename*=UTF-8''{encoded_name}",
        )
        self.send_header("Accept-Ranges", "bytes")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
        self.send_header("Content-Length", str(length))
        self.end_headers()

        if length == 0:
            return
        try:
            with open(filepath, "rb") as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = f.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def _serve_quick_zip(self, paths: list, name: str):
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix="kpc_qs_", suffix=".zip")
            os.close(fd)
            with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_STORED) as zf:
                for p in paths:
                    if os.path.isfile(p):
                        try:
                            zf.write(p, os.path.basename(p))
                        except OSError:
                            pass
                    elif os.path.isdir(p):
                        base = os.path.basename(p)
                        for root, _, files in os.walk(p):
                            for fn in files:
                                full = os.path.join(root, fn)
                                arc = os.path.join(base, os.path.relpath(full, p))
                                try:
                                    zf.write(full, arc)
                                except OSError:
                                    pass
            self._serve_file(tmp_path, True, download_name=f"{name}.zip")
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def _serve_zip(self, folder: str, name: str):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            for root, _, files in os.walk(folder):
                for fn in files:
                    full = os.path.join(root, fn)
                    arc = os.path.relpath(full, folder)
                    try:
                        zf.write(full, arc)
                    except OSError:
                        pass
        data = buf.getvalue()
        encoded_name = urllib.parse.quote(f"{name}.zip")
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{encoded_name}")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/api/pair":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 8192))
            try:
                data = json.loads(raw.decode("utf-8"))
                code = str(data.get("pair_code", ""))
                dev_name = str(data.get("device_name", "Android"))
            except Exception:
                self._send_json({"error": "Gecersiz veri"}, 400)
                return
            result, err = self.controller.security.complete_pairing(code, dev_name)
            if err:
                self._send_json({"error": err}, 403)
                return
            self.controller.log(f"Yeni cihaz eslesti: {dev_name}")
            if self.controller.on_devices_changed:
                try:
                    self.controller.on_devices_changed()
                except Exception:
                    pass
            self._send_json(result, 200)
            return

        if parsed.path == "/api/auth":
            if self._is_remote_request() and not bool(self.controller.config.get("allow_remote_pin", False)):
                try:
                    cl = int(self.headers.get("Content-Length", 0))
                    if 0 < cl <= 4096:
                        self.rfile.read(cl)
                except Exception:
                    pass
                self.close_connection = True
                self._send_json({"error": "Uzaktan PIN girisi kapali. Kalici portal veya eslesmis cihaz kullanin."}, 403)
                return
            client_ip = self._client_ip()
            if self.controller.is_pin_rate_limited(client_ip):
                self._send_json({"error": "Cok fazla hatali deneme. 15 dakika bekle."}, 429)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 4096))
            try:
                pin = str(json.loads(raw.decode("utf-8")).get("pin", "")).strip()
            except Exception:
                pin = ""
            if secrets.compare_digest(pin, self.controller.get_active_pin()):
                self.controller.clear_pin_failures(client_ip)
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", self._auth_cookie_header())
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.controller.log("Yeni cihaz PIN ile giris yapti (1 yil kalici oturum).")
            else:
                self.controller.record_pin_failure(client_ip)
                self._send_json({"error": "Hatali PIN"}, 401)
            return

        if parsed.path == "/api/quick_share":
            is_loopback = self._client_ip() in ("127.0.0.1", "::1") and not self._is_remote_request()
            if not is_loopback and not self._is_authorized():
                self.close_connection = True
                self._send_text("Yetkisiz", 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 262144))
            try:
                data = json.loads(raw.decode("utf-8"))
                paths = data.get("paths") or []
                if not isinstance(paths, list):
                    raise ValueError("paths must be list")
            except Exception:
                self._send_json({"ok": False, "error": "Gecersiz veri"}, 400)
                return
            res = self.controller.create_quick_share(paths)
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if not self._is_authorized():
            try:
                cl = int(self.headers.get("Content-Length", 0))
                if 0 < cl <= 65536:
                    self.rfile.read(cl)
            except Exception:
                pass
            self.close_connection = True
            self._send_text("Yetkisiz", 401)
            return

        if parsed.path == "/api/antigravity/upload_image":
            raw_name = params.get("name", ["gorsel.jpg"])[0]
            base_name = os.path.basename(raw_name.replace("\\", "/")) or "gorsel.jpg"
            stem, ext = os.path.splitext(base_name)
            ext = ext.lower()
            if ext not in (".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic", ".heif"):
                self._send_json({"ok": False, "error": "Desteklenmeyen gorsel turu"}, 400)
                return
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0 or content_length > 25 * 1024 * 1024:
                self._send_json({"ok": False, "error": "Gorsel boyutu 1B - 25MB olmali"}, 400)
                return
            safe_stem = "".join(ch for ch in stem if ch.isalnum() or ch in ("-", "_"))[:40] or "gorsel"
            upload_dir = self.controller.config["upload_dir"]
            os.makedirs(upload_dir, exist_ok=True)
            saved_name = f"ai_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{safe_stem}{ext}"
            filepath = os.path.join(upload_dir, saved_name)
            counter = 1
            while os.path.exists(filepath):
                saved_name = f"ai_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{safe_stem}_{counter}{ext}"
                filepath = os.path.join(upload_dir, saved_name)
                counter += 1
            remaining = content_length
            try:
                with open(filepath, "wb") as f:
                    while remaining > 0:
                        chunk = self.rfile.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        f.write(chunk)
                        remaining -= len(chunk)
            except Exception as e:
                try:
                    os.remove(filepath)
                except OSError:
                    pass
                self._send_json({"ok": False, "error": str(e)}, 500)
                return
            self.controller.log(f"AI gorsel yuklendi: {saved_name} ({format_size(content_length)})")
            self._send_json({"ok": True, "name": saved_name, "path": filepath, "size": content_length})
            return

        if parsed.path == "/upload":
            raw_name = params.get("name", ["dosya"])[0]
            filename = os.path.basename(raw_name.replace("\\", "/")) or "dosya"
            content_length = int(self.headers.get("Content-Length", 0))
            upload_dir = self.controller.config["upload_dir"]
            os.makedirs(upload_dir, exist_ok=True)

            filepath = os.path.join(upload_dir, filename)
            base, ext = os.path.splitext(filename)
            counter = 1
            while os.path.exists(filepath):
                filepath = os.path.join(upload_dir, f"{base}_{counter}{ext}")
                counter += 1

            t0 = time.perf_counter()
            remaining = content_length
            try:
                with open(filepath, "wb") as f:
                    while remaining > 0:
                        chunk = self.rfile.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        f.write(chunk)
                        remaining -= len(chunk)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                try:
                    os.remove(filepath)
                except OSError:
                    pass
                return

            dt = max(time.perf_counter() - t0, 0.001)
            speed = (content_length / (1024 * 1024)) / dt
            self.controller.log(f"Yuklendi: {os.path.basename(filepath)} ({format_size(content_length)}, {speed:.1f} MB/s)")
            self._send_text("OK", 200)
            return

        if parsed.path == "/upload/chunk":
            uid = "".join(ch for ch in params.get("id", ["x"])[0] if ch.isalnum())[:24] or "x"
            raw_name = params.get("name", ["dosya"])[0]
            filename = os.path.basename(raw_name.replace("\\", "/")) or "dosya"
            offset = int(params.get("offset", ["0"])[0])
            done = params.get("done", ["0"])[0] == "1"
            content_length = int(self.headers.get("Content-Length", 0))

            upload_dir = self.controller.config["upload_dir"]
            os.makedirs(upload_dir, exist_ok=True)
            part_path = os.path.join(upload_dir, f".part_{uid}.tmp")

            mode = "r+b" if (offset > 0 and os.path.exists(part_path)) else "wb"
            remaining = content_length
            try:
                with open(part_path, mode) as f:
                    if offset > 0:
                        f.seek(offset)
                    while remaining > 0:
                        chunk = self.rfile.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            break
                        f.write(chunk)
                        remaining -= len(chunk)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                return

            if done:
                filepath = os.path.join(upload_dir, filename)
                base, ext = os.path.splitext(filename)
                counter = 1
                while os.path.exists(filepath):
                    filepath = os.path.join(upload_dir, f"{base}_{counter}{ext}")
                    counter += 1
                os.replace(part_path, filepath)
                fsize = os.path.getsize(filepath)
                self.controller.log(f"Yuklendi (parcali): {os.path.basename(filepath)} ({format_size(fsize)})")

            self._send_text("OK", 200)
            return

        if parsed.path == "/api/note":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 512 * 1024))
            try:
                data = json.loads(raw.decode("utf-8"))
                with self.controller.note_lock:
                    self.controller.note["text"] = str(data.get("text", ""))
                    self.controller.note["updated"] = datetime.now().strftime("%H:%M:%S")
                self._send_json({"ok": True})
            except Exception:
                self._send_json({"error": "Gecersiz veri"}, 400)
            return

        if parsed.path == "/api/camera/stop":
            self.controller.cam.stop()
            self._send_json({"ok": True})
            return

        if parsed.path == "/api/screen/stop":
            self.controller.screen.stop()
            self._send_json({"ok": True})
            return

        if parsed.path == "/api/control":
            if not self.controller.config.get("allow_control", True):
                self._send_text("Uzaktan kontrol kapali", 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 16384))
            try:
                d = json.loads(raw.decode("utf-8"))
                act = d.get("action", "")
                c = self.controller.ctrl
                if act == "click":
                    c.click(float(d["x"]), float(d["y"]), d.get("button", "left"), bool(d.get("double", False)))
                elif act == "click_here":
                    c.click_here(d.get("button", "left"), bool(d.get("double", False)))
                elif act == "move":
                    c.move(float(d["x"]), float(d["y"]))
                elif act == "move_rel":
                    c.move_rel(int(d["dx"]), int(d["dy"]))
                elif act == "down":
                    c.mouse_down(float(d["x"]), float(d["y"]), d.get("button", "left"))
                elif act == "up":
                    c.mouse_up(float(d["x"]), float(d["y"]), d.get("button", "left"))
                elif act == "scroll":
                    c.scroll(int(d.get("delta", -240)))
                elif act == "key":
                    c.key_combo(d.get("keys", []))
                elif act == "text":
                    c.type_text(str(d.get("text", "")))
                elif act == "osk":
                    c.open_osk()
                self._send_json({"ok": True})
            except Exception as e:
                self._send_json({"error": str(e)}, 400)
            return

        if parsed.path == "/api/clipboard":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 256 * 1024))
            try:
                txt = str(json.loads(raw.decode("utf-8")).get("text", ""))
                ok = self.controller.sysmgr.set_clipboard(txt)
                self._send_json({"ok": ok})
            except Exception:
                self._send_json({"error": "Gecersiz veri"}, 400)
            return

        if parsed.path == "/api/system/open_url":
            if not self.controller.config.get("allow_control", True):
                self._send_text("Kontrol kapali", 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 8192))
            try:
                u = str(json.loads(raw.decode("utf-8")).get("url", "")).strip()
                self._send_json({"ok": self.controller.sysmgr.open_url(u)})
            except Exception:
                self._send_json({"error": "Gecersiz veri"}, 400)
            return

        if parsed.path == "/api/antigravity/launch":
            if not self.controller.config.get("allow_control", True):
                self._send_json({"error": "Uzaktan kontrol kapali"}, 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 4096)) if length else b"{}"
            try:
                d = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                d = {}
            res = self.controller.agy.launch(str(d.get("workspace", "")))
            if res.get("ok"):
                self.controller.log("Antigravity acildi / one getirildi.")
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/antigravity/open_chat":
            if not self.controller.config.get("allow_control", True):
                self._send_json({"error": "Uzaktan kontrol kapali"}, 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 8192))
            try:
                d = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json({"error": "Gecersiz JSON"}, 400)
                return
            target = str(d.get("target_chat", "")).strip()
            cid = str(d.get("conversation_id", "")).strip()
            if not target and cid:
                target = self.controller.agy.get_search_query_for_id(cid)
            res = self.controller.agy.open_chat_ui(target, conversation_id=cid)
            if res.get("ok"):
                self.controller.log(f"Antigravity: sohbet acildi ({res.get('target_chat')}).")
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/antigravity/send":
            if not self.controller.config.get("allow_control", True):
                self._send_json({"error": "Uzaktan kontrol kapali"}, 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 65536))
            try:
                d = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json({"error": "Gecersiz JSON"}, 400)
                return
            text = str(d.get("text", "")).strip()
            new_chat = bool(d.get("new_chat", False))
            target_chat = str(d.get("target_chat", "")).strip()
            cid = str(d.get("conversation_id", "")).strip()
            title = str(d.get("title", "")).strip()
            model = str(d.get("model", "Gemini Helium (High)")).strip()
            send_enter = bool(d.get("send_enter", True))
            direct = bool(d.get("direct", False))
            mode = str(d.get("mode", "auto")).strip().lower()
            st = self.controller.agy.status()
            if direct or mode == "direct":
                res = self.controller.agy.send_direct_active(text, send_enter=send_enter)
            elif mode == "api" or (mode == "auto" and new_chat and st.get("api_configured")):
                res = self.controller.agy.create_conversation_api(text, title=title, model=model)
            else:
                res = self.controller.agy.send_via_ui(
                    text,
                    new_chat=new_chat,
                    target_chat=target_chat,
                    conversation_id=cid,
                    focus_input=True,
                    send_enter=send_enter,
                )
            if res.get("ok"):
                self.controller.log(f"Antigravity: {'yeni sohbet acildi' if new_chat else 'mesaj gonderildi'} ({res.get('mode')}).")
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/apps/launch":
            if not self.controller.config.get("allow_terminal", True):
                self._send_json({"ok": False, "error": "Uygulama yoneticisi kapali"}, 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 4096))
            try:
                d = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json({"ok": False, "error": "Gecersiz JSON"}, 400)
                return
            ok, msg = self.controller.sysmgr.launch_app(str(d.get("target", "")), bool(d.get("as_admin", False)))
            if ok:
                self.controller.log(msg)
            self._send_json({"ok": ok, "msg": msg, "error": "" if ok else msg}, 200 if ok else 400)
            return

        if parsed.path == "/api/apps/kill":
            if not self.controller.config.get("allow_terminal", True):
                self._send_json({"ok": False, "error": "Uygulama yoneticisi kapali"}, 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 4096))
            try:
                d = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json({"ok": False, "error": "Gecersiz JSON"}, 400)
                return
            ok, msg = self.controller.sysmgr.kill_app(d.get("pid", 0))
            if ok:
                self.controller.log(msg)
            self._send_json({"ok": ok, "msg": msg, "error": "" if ok else msg}, 200 if ok else 400)
            return

        if parsed.path == "/api/terminal/run":
            if not self.controller.config.get("allow_terminal", True):
                self._send_json({"ok": False, "error": "Uzaktan terminal kapali"}, 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 32768))
            try:
                d = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json({"ok": False, "error": "Gecersiz JSON"}, 400)
                return
            cmd = str(d.get("command", "")).strip()
            res = self.controller.sysmgr.run_terminal(cmd, bool(d.get("as_admin", False)))
            self.controller.log(f"Terminal komutu calistirildi ({'UAC' if d.get('as_admin') else 'rc=' + str(res.get('rc', '-'))}).")
            self._send_json(res, 200 if res.get("ok") else 400)
            return

        if parsed.path == "/api/system/power":
            if not self.controller.config.get("allow_control", True):
                self._send_text("Kontrol kapali", 403)
                return
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(min(length, 4096))
            try:
                d = json.loads(raw.decode("utf-8"))
                msg = self.controller.sysmgr.run_power_action(str(d.get("action", "")), int(d.get("minutes", 0)))
                self.controller.log(f"Guc komutu: {msg}")
                self._send_json({"ok": True, "msg": msg})
            except Exception as e:
                self._send_json({"error": str(e)}, 400)
            return

        self._send_text("Bulunamadi", 404)

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        if parsed.path.startswith("/api/quick_share/"):
            is_loopback = self._client_ip() in ("127.0.0.1", "::1") and not self._is_remote_request()
            if not is_loopback and not self._is_authorized():
                self.close_connection = True
                self._send_text("Yetkisiz", 403)
                return
            tok = parsed.path[len("/api/quick_share/"):].strip("/")
            ok = self.controller.delete_quick_share(tok)
            self._send_json({"ok": ok}, 200 if ok else 404)
            return
        if not self._is_authorized():
            self.close_connection = True
            self._send_text("Yetkisiz", 401)
            return
        if parsed.path == "/api/delete":
            area = params.get("area", ["upload"])[0]
            if area != "upload":
                self._send_text("Sadece yuklenenler silinebilir", 403)
                return
            rel = params.get("path", [""])[0]
            filepath = safe_resolve(self.controller.config["upload_dir"], rel)
            if filepath and os.path.isfile(filepath):
                os.remove(filepath)
                self._send_json({"ok": True})
            else:
                self._send_text("Bulunamadi", 404)
            return
        self._send_text("Bulunamadi", 404)


if __name__ == "__main__":
    srv = DosyaAktarServer()
    if srv.start():
        print(f"Sabit Adres : {srv.mdns_url}")
        print(f"IP Adresi   : {srv.local_url}")
        print(f"PIN         : {srv.get_active_pin()}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            srv.stop()


KopruPCServer = DosyaAktarServer
