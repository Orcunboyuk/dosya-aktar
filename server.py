import io
import json
import mimetypes
import os
import secrets
import socket
import struct
import sys
import threading
import time
import urllib.parse
import zipfile
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from security import SecurityManager

# --- Temel Sabitler ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
HOSTNAME = "dosyaaktar.local"
PREFERRED_PORTS = (80, 8000, 8080, 8888)
CHUNK_SIZE = 2 * 1024 * 1024  # 2 MB stream buffer

DEFAULT_CONFIG = {
    "share_dir": os.path.join(BASE_DIR, "paylasilanlar"),
    "upload_dir": os.path.join(BASE_DIR, "yuklenenler"),
    "port": 80,
    "pin": "",
    "require_pin_local": False,
    "paired_only": True,
    "allow_camera": True,
    "allow_screen": True,
    "allow_control": True,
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

    def __init__(self, hostname: str):
        super().__init__(daemon=True)
        self.hostname = hostname.lower().rstrip(".")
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

    def _build_a_response(self, ip: str, ttl: int = 120) -> bytes:
        header = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        qname = self._encode_name(self.hostname)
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
                    if qname.lower() == self.hostname and qtype in (1, 255):
                        pkt = self._build_a_response(get_ip_for_peer(addr[0]))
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
            import numpy as np
        except ImportError:
            with self.lock:
                self.error = "Ekran yayini icin mss ve numpy gerekli."
                self.running = False
                self.cond.notify_all()
            return

        cv2 = None
        try:
            os.environ.setdefault("OPENCV_LOG_LEVEL", "ERROR")
            import cv2 as _cv2
            cv2 = _cv2
        except ImportError:
            pass
        from PIL import Image, ImageDraw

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

                    if cv2 is not None:
                        arr = np.asarray(raw)[:, :, :3]
                        h, w = arr.shape[:2]
                        scale = 1.0
                        if w > max_w:
                            scale = max_w / w
                            arr = cv2.resize(arr, (max_w, int(h * scale)), interpolation=cv2.INTER_LINEAR)
                        else:
                            arr = arr.copy()
                        if cur_xy is not None:
                            cx, cy = int(cur_xy[0] * scale), int(cur_xy[1] * scale)
                            arrow = np.array(
                                [[cx, cy], [cx, cy + 18], [cx + 5, cy + 14], [cx + 9, cy + 21],
                                 [cx + 12, cy + 19], [cx + 8, cy + 12], [cx + 14, cy + 12]],
                                dtype=np.int32,
                            )
                            cv2.fillPoly(arr, [arrow], (255, 255, 255))
                            cv2.polylines(arr, [arrow], True, (0, 0, 0), 1, cv2.LINE_AA)
                        ok, encoded = cv2.imencode(".jpg", arr, [int(cv2.IMWRITE_JPEG_QUALITY), quality])
                        if not ok:
                            continue
                        jpg = encoded.tobytes()
                    else:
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
            u32.keybd_event(vk, 0, 0, 0)
        for vk in reversed(vks):
            u32.keybd_event(vk, 0, 2, 0)

    def open_osk(self):
        import subprocess
        try:
            subprocess.Popen(["cmd", "/c", "start", "", "osk.exe"], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception:
            pass

    def type_text(self, text: str):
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
        for ch in text:
            if ch == "\n":
                self.key_combo(["enter"])
                continue
            code = ord(ch)
            inp_down = INPUT(type=1)
            inp_down.union.ki = KEYBDINPUT(0, code, KEYEVENTF_UNICODE, 0, 0)
            inp_up = INPUT(type=1)
            inp_up.union.ki = KEYBDINPUT(0, code, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, 0, 0)
            arr = (INPUT * 2)(inp_down, inp_up)
            u32.SendInput(2, ctypes.byref(arr), ctypes.sizeof(INPUT))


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
            "ips": get_local_ips(),
        }

    def get_clipboard(self) -> str:
        import ctypes
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        CF_UNICODETEXT = 13
        if not u32.OpenClipboard(None):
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
        import ctypes
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002
        data = text.encode("utf-16-le") + b"\x00\x00"
        if not u32.OpenClipboard(None):
            return False
        try:
            u32.EmptyClipboard()
            h = k32.GlobalAlloc(GMEM_MOVEABLE, len(data))
            if not h:
                return False
            ptr = k32.GlobalLock(h)
            ctypes.memmove(ptr, data, len(data))
            k32.GlobalUnlock(h)
            u32.SetClipboardData(CF_UNICODETEXT, h)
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


# --- PIN Giris Sayfasi ---
LOGIN_PAGE = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0">
<title>Dosya Aktar - Giriş</title>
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
  <h2>Dosya Aktar</h2>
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
<title>Dosya Aktar</title>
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
</style>
</head>
<body>
<div class="app">
  <div class="header">
    <div class="brand">
      <div class="logo">⇄</div>
      <div>
        <h1>Dosya Aktar</h1>
        <small id="hostInfo">Yerel Ağ</small>
      </div>
    </div>
    <span class="badge" id="connBadge">● Bağlı</span>
  </div>

  <div class="tabs">
    <button class="tab active" data-tab="share" onclick="switchTab('share')">PC→Tel</button>
    <button class="tab" data-tab="upload" onclick="switchTab('upload')">Tel→PC</button>
    <button class="tab" data-tab="screen" onclick="switchTab('screen')">Ekran</button>
    <button class="tab" data-tab="camera" onclick="switchTab('camera')">Kamera</button>
    <button class="tab" data-tab="system" onclick="switchTab('system')">Sistem</button>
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
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + name));
  if (name === 'share') loadList('share');
  if (name === 'upload') loadList('upload');
  if (name === 'system') startSystemPoll();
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
  const CHUNK = 8 * 1024 * 1024; // 8 MB parcalar (Cloudflare 100MB limitini asar, cok hizli)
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
  } catch (e) {}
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
        self.note = {"text": "", "updated": ""}
        self.note_lock = threading.Lock()
        self.session_pin = self.config.get("pin") or f"{secrets.randbelow(900000) + 100000}"
        self.auth_token = secrets.token_hex(24)
        self._pin_lock = threading.Lock()
        self._pin_failures = {}  # {client_ip: [monotonic_ts, ...]}
        self.httpd = None
        self.mdns = None
        self.port = None
        self.running = False
        self._thread = None

    def is_pin_rate_limited(self, client_ip: str, limit: int = 5, window_sec: float = 60.0) -> bool:
        now = time.monotonic()
        with self._pin_lock:
            recent = [ts for ts in self._pin_failures.get(client_ip, []) if now - ts < window_sec]
            if recent:
                self._pin_failures[client_ip] = recent
            else:
                self._pin_failures.pop(client_ip, None)
            return len(recent) >= limit

    def record_pin_failure(self, client_ip: str, window_sec: float = 60.0):
        now = time.monotonic()
        with self._pin_lock:
            recent = [ts for ts in self._pin_failures.get(client_ip, []) if now - ts < window_sec]
            recent.append(now)
            self._pin_failures[client_ip] = recent

    def clear_pin_failures(self, client_ip: str):
        with self._pin_lock:
            self._pin_failures.pop(client_ip, None)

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
        self.auth_token = secrets.token_hex(24)

    def get_active_pin(self) -> str:
        custom = (self.config.get("pin") or "").strip()
        return custom if custom else self.session_pin

    def start(self):
        if self.running:
            return True
        os.makedirs(self.config["share_dir"], exist_ok=True)
        os.makedirs(self.config["upload_dir"], exist_ok=True)

        self.mdns = MiniMDNSResponder(HOSTNAME)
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
        return ".trycloudflare.com" in host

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

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if not self._is_authorized():
            if parsed.path == "/":
                body = LOGIN_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_text("Yetkisiz", 401)
            return

        if parsed.path == "/":
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/api/app/version":
            ver_path = os.path.join(BASE_DIR, "apk_version.json")
            apk_path = os.path.join(BASE_DIR, "DosyaAktar.apk")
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
            apk_path = os.path.join(BASE_DIR, "DosyaAktar.apk")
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

        if parsed.path == "/api/clipboard":
            self._send_json({"text": self.controller.sysmgr.get_clipboard()})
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
            try:
                q = int(params.get("q", ["75"])[0])
            except ValueError:
                q = 75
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
            try:
                q = int(params.get("q", ["60"])[0])
                mon = int(params.get("mon", ["1"])[0])
            except ValueError:
                q, mon = 60, 1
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

    def _serve_file(self, filepath: str, force_dl: bool):
        file_size = os.path.getsize(filepath)
        filename = os.path.basename(filepath)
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
            client_ip = (
                self.headers.get("CF-Connecting-IP")
                or (self.client_address[0] if self.client_address else "unknown")
            ).strip()
            if self.controller.is_pin_rate_limited(client_ip):
                self._send_json({"error": "Cok fazla hatali deneme. 1 dakika sonra tekrar deneyin."}, 429)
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
                self.send_header("Set-Cookie", f"da_auth={self.controller.auth_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.controller.log("Yeni cihaz PIN ile giris yapti.")
            else:
                self.controller.record_pin_failure(client_ip)
                self._send_json({"error": "Hatali PIN"}, 401)
            return

        if not self._is_authorized():
            self._send_text("Yetkisiz", 401)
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
            try:
                offset = int(params.get("offset", ["0"])[0])
                if offset < 0:
                    raise ValueError("negative offset")
            except ValueError:
                self._send_text("Gecersiz offset", 400)
                return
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
        if not self._is_authorized():
            self._send_text("Yetkisiz", 401)
            return
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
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
