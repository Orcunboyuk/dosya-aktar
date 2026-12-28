import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox
import winreg

from PIL import Image, ImageDraw, ImageTk
import qrcode

from server import BASE_DIR, KopruPCServer, get_local_ips, load_config, save_config
from quick_send import is_context_menu_enabled, register_context_menu, run_quick_send, unregister_context_menu

try:
    import pystray
except ImportError:
    pystray = None

TUNNEL_BIN = os.environ.get("KOPRUPC_TUNNEL_BIN", "").strip()
RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_REG_NAME = "KopruPC"
OLD_RUN_REG_NAME = "KopruPCApp"

# Renk Paleti
BG = "#0b1120"
CARD = "#131c31"
CARD2 = "#1a2642"
BORDER = "#263554"
TEXT = "#f1f5f9"
MUTED = "#94a3b8"
ACCENT = "#38bdf8"
GREEN = "#22c55e"
RED = "#ef4444"
AMBER = "#f59e0b"


def make_tray_icon(active: bool = True) -> Image.Image:
    icon_png = os.path.join(BASE_DIR, "icon-192.png")
    if active and os.path.isfile(icon_png):
        try:
            return Image.open(icon_png).convert("RGBA").resize((64, 64), Image.Resampling.LANCZOS)
        except Exception:
            pass
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    outer = (14, 165, 233, 255) if active else (71, 85, 105, 255)
    accent = (56, 189, 248, 255) if active else (148, 163, 184, 255)
    dot = (34, 197, 94, 255) if active else (100, 116, 139, 255)
    d.rounded_rectangle([2, 2, 62, 62], radius=14, fill=outer)
    d.rounded_rectangle([6, 6, 58, 58], radius=10, fill=(11, 17, 32, 255))
    d.rounded_rectangle([16, 14, 48, 18], radius=2, fill=accent)
    d.ellipse([44, 13, 50, 19], fill=dot)
    try:
        from PIL import ImageFont
        fp = r"C:\Windows\Fonts\segoeuib.ttf"
        if not os.path.isfile(fp):
            fp = r"C:\Windows\Fonts\arialbd.ttf"
        fnt = ImageFont.truetype(fp, 21)
        bb = d.textbbox((0, 0), "KPC", font=fnt)
        tw, th = bb[2] - bb[0], bb[3] - bb[1]
        d.text(((64 - tw) / 2 - bb[0], 36 - th / 2 - bb[1]), "KPC", font=fnt, fill=(241, 245, 249, 255))
    except Exception:
        d.text((14, 26), "KPC", fill=(241, 245, 249, 255))
    return img


def is_startup_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_READ) as k:
            winreg.QueryValueEx(k, RUN_REG_NAME)
            return True
    except OSError:
        return False


def _launch_cmd(tray: bool = False) -> tuple:
    if getattr(sys, "frozen", False):
        exe = sys.executable
        args = "--tray" if tray else ""
        return exe, args
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    exe = pythonw if os.path.isfile(pythonw) else sys.executable
    args = f'"{os.path.abspath(__file__)}"' + (" --tray" if tray else "")
    return exe, args


def set_startup_enabled(enable: bool):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as k:
            try:
                winreg.DeleteValue(k, OLD_RUN_REG_NAME)
            except FileNotFoundError:
                pass
            if enable:
                exe, args = _launch_cmd(tray=True)
                cmd = f'"{exe}" {args}'.strip()
                winreg.SetValueEx(k, RUN_REG_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(k, RUN_REG_NAME)
                except FileNotFoundError:
                    pass
    except OSError:
        pass


def resolve_tunnel_bin():
    if TUNNEL_BIN and os.path.isfile(TUNNEL_BIN):
        return TUNNEL_BIN
    return None


class TunnelManager:
    URL_RE = re.compile(r"https://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

    def __init__(self, on_url, on_log, on_stop):
        self.on_url = on_url
        self.on_log = on_log
        self.on_stop = on_stop
        self.proc = None
        self.url = None
        self.running = False
        self._stop_evt = threading.Event()
        self._exe = None

    def start(self, port: int):
        if self.running:
            return
        exe = resolve_tunnel_bin()
        if not exe:
            self.on_log("HATA: Opsiyonel uzak tünel aracı bulunamadi (yerel ag aktif).")
            return
        self._exe = exe
        self.running = True
        self.url = None
        self._stop_evt.clear()
        threading.Thread(target=self._run, args=(port,), daemon=True).start()

    def _run(self, port: int):
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        attempt = 0
        try:
            while self.running and not self._stop_evt.is_set():
                self.url = None
                if attempt == 0:
                    self.on_log("Opsiyonel uzak tunel aciliyor...")
                else:
                    self.on_log(f"Tunel yeniden baglaniyor (deneme {attempt + 1})...")
                try:
                    self.proc = subprocess.Popen(
                        [self._exe, "tunnel", "--no-autoupdate", "--protocol", "http2", "--url", f"http://127.0.0.1:{port}"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        creationflags=flags,
                    )
                    announced = False
                    for line in self.proc.stdout:
                        if not self.running or self._stop_evt.is_set():
                            break
                        m = self.URL_RE.search(line)
                        if m and not self.url:
                            self.url = m.group(0)
                            self.on_log(f"Tunel adresi alindi, baglanti kaydediliyor: {self.url}")
                        if self.url and not announced and "https://" in line:
                            announced = True
                            attempt = 0
                            self.on_log(f"Uzaktan adres hazir: {self.url}")
                            self.on_url(self.url)
                    if self.proc:
                        self.proc.wait(timeout=5)
                except Exception as e:
                    if self.running:
                        self.on_log(f"Tunel hatasi: {e}")
                finally:
                    self.proc = None
                    self.url = None
                if not self.running or self._stop_evt.is_set():
                    break
                delay = min(30, 5 * (2 ** min(attempt, 3)))
                attempt += 1
                self.on_log(f"Tunel koptu, {delay} sn sonra tekrar denenecek...")
                self._stop_evt.wait(delay)
        finally:
            self.running = False
            self.url = None
            self.proc = None
            self.on_stop()

    def stop(self):
        self.running = False
        self._stop_evt.set()
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None
        self.url = None


class KopruPCApp:
    def __init__(self, start_hidden: bool = False):
        self.config = load_config()
        self.server = KopruPCServer(
            self.config,
            on_log=self._log_threadsafe,
            on_devices_changed=lambda: self.root.after(0, self._refresh_devices_ui),
        )
        self.tunnel = TunnelManager(
            on_url=lambda u: self.root.after(0, self._on_tunnel_url, u),
            on_log=self._log_threadsafe,
            on_stop=lambda: self.root.after(0, self._on_tunnel_stopped),
        )
        self.qr_mode = "hub" if self.server.security.get_hub_url() else "local"
        self._pair_qr_data = None
        self.qr_photo = None
        self.tray = None
        self.exiting = False
        self._beacon_evt = threading.Event()
        self._last_beacon_state = None
        self._last_beacon_log = {"hub": None, "ntfy": None}

        self.root = tk.Tk()
        self.root.title("KopruPC")
        self.root.geometry("560x640")
        self.root.minsize(520, 600)
        self.root.configure(bg=BG)
        self.root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)

        # Pencere ikonu
        try:
            ico_img = ImageTk.PhotoImage(make_tray_icon(True))
            self.root.iconphoto(True, ico_img)
            self._win_icon = ico_img
        except Exception:
            pass

        self._build_ui()
        self._start_tray()

        if self.config.get("auto_start_server", True):
            self.toggle_server(force_start=True)
            if self.config.get("auto_start_tunnel", False) and resolve_tunnel_bin():
                self.root.after(500, self.toggle_tunnel)

        threading.Thread(target=self._heartbeat_loop, daemon=True).start()

        if start_hidden and pystray is not None:
            self.root.withdraw()
            self.root.after(2500, self._trim_memory)

    def _trim_memory(self):
        import gc
        import ctypes
        gc.collect()
        try:
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.SetProcessWorkingSetSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
            k32.SetProcessWorkingSetSize(k32.GetCurrentProcess(), ctypes.c_size_t(-1), ctypes.c_size_t(-1))
        except Exception:
            pass

    def _build_ui(self):
        # Ust Bar
        top = tk.Frame(self.root, bg=CARD, padx=16, pady=12)
        top.pack(fill="x", padx=12, pady=(12, 8))

        left = tk.Frame(top, bg=CARD)
        left.pack(side="left")
        tk.Label(left, text="KPC  KopruPC", font=("Segoe UI", 15, "bold"), fg=TEXT, bg=CARD).pack(anchor="w")
        self.status_lbl = tk.Label(left, text="○ Durduruldu", font=("Segoe UI", 10, "bold"), fg=MUTED, bg=CARD)
        self.status_lbl.pack(anchor="w")

        right = tk.Frame(top, bg=CARD)
        right.pack(side="right")
        self.srv_btn = tk.Button(
            right, text="▶ Başlat", command=self.toggle_server,
            bg=GREEN, fg="#052e16", activebackground="#4ade80",
            font=("Segoe UI", 10, "bold"), relief="flat", padx=14, pady=6, cursor="hand2"
        )
        self.srv_btn.pack(side="left", padx=(0, 6))

        self.tun_btn = tk.Button(
            right, text="🌐 Uzaktan: Kapalı", command=self.toggle_tunnel,
            bg=CARD2, fg=TEXT, activebackground=BORDER,
            font=("Segoe UI", 10, "bold"), relief="flat", padx=12, pady=6, cursor="hand2"
        )
        self.tun_btn.pack(side="left")

        # Sekme Cubugu
        nav = tk.Frame(self.root, bg=BG)
        nav.pack(fill="x", padx=12, pady=(0, 8))
        self.tab_btns = {}
        for key, label in (("main", "Ana Panel"), ("devices", "Cihazlar"), ("settings", "Ayarlar")):
            b = tk.Button(
                nav, text=label, command=lambda k=key: self.show_tab(k),
                bg=CARD, fg=MUTED, font=("Segoe UI", 10, "bold"), relief="flat", padx=12, pady=7, cursor="hand2"
            )
            b.pack(side="left", padx=(0, 5))
            self.tab_btns[key] = b

        tk.Button(
            nav, text="📱 Eşleştir", command=self.start_pairing_qr,
            bg=AMBER, fg=BG, font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=7, cursor="hand2"
        ).pack(side="right")
        tk.Button(
            nav, text="📁", command=lambda: os.startfile(self.config["share_dir"]),
            bg=CARD2, fg=ACCENT, font=("Segoe UI", 9, "bold"), relief="flat", padx=8, pady=7, cursor="hand2"
        ).pack(side="right", padx=(0, 4))
        tk.Button(
            nav, text="📥", command=lambda: os.startfile(self.config["upload_dir"]),
            bg=CARD2, fg=ACCENT, font=("Segoe UI", 9, "bold"), relief="flat", padx=8, pady=7, cursor="hand2"
        ).pack(side="right", padx=(0, 4))

        # Icerik Alani
        self.body = tk.Frame(self.root, bg=BG)
        self.body.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.main_frame = tk.Frame(self.body, bg=BG)
        self.devices_frame = tk.Frame(self.body, bg=CARD, padx=16, pady=14)
        self.settings_frame = tk.Frame(self.body, bg=CARD, padx=16, pady=14)
        self._build_main_tab()
        self._build_devices_tab()
        self._build_settings_tab()
        self.show_tab("main")

    def _build_main_tab(self):
        # QR + Adres Karti
        card = tk.Frame(self.main_frame, bg=CARD, padx=14, pady=14)
        card.pack(fill="x", pady=(0, 10))

        qr_col = tk.Frame(card, bg=CARD)
        qr_col.pack(side="left", padx=(0, 14))
        self.qr_lbl = tk.Label(qr_col, bg="#ffffff", width=165, height=165, text="Sunucu\nKapalı", fg="#334155", font=("Segoe UI", 10, "bold"))
        self.qr_lbl.pack()

        qr_sw = tk.Frame(qr_col, bg=CARD)
        qr_sw.pack(fill="x", pady=(6, 0))
        self.qr_hub_btn = tk.Button(
            qr_sw, text="Kalıcı Web", command=lambda: self._set_qr_mode("hub"),
            bg=ACCENT, fg=BG, font=("Segoe UI", 8, "bold"), relief="flat", padx=4, pady=3, cursor="hand2"
        )
        self.qr_hub_btn.pack(side="left", expand=True, fill="x", padx=(0, 2))
        self.qr_local_btn = tk.Button(
            qr_sw, text="Yerel", command=lambda: self._set_qr_mode("local"),
            bg=CARD2, fg=MUTED, font=("Segoe UI", 8, "bold"), relief="flat", padx=4, pady=3, cursor="hand2"
        )
        self.qr_local_btn.pack(side="left", expand=True, fill="x", padx=(0, 2))
        self.qr_tun_btn = tk.Button(
            qr_sw, text="Tünel", command=lambda: self._set_qr_mode("tunnel"),
            bg=CARD2, fg=MUTED, font=("Segoe UI", 8, "bold"), relief="flat", padx=4, pady=3, cursor="hand2"
        )
        self.qr_tun_btn.pack(side="left", expand=True, fill="x")

        info_col = tk.Frame(card, bg=CARD)
        info_col.pack(side="left", fill="both", expand=True)

        self.hub_var = tk.StringVar(value=self.server.security.get_hub_url() or "Ayarlanmadı (opsiyonel)")
        self.mdns_var = tk.StringVar(value="http://koprupc.local")
        self.ip_var = tk.StringVar(value="-")
        self.tun_var = tk.StringVar(value="Kapalı")
        self.pin_var = tk.StringVar(value=self.server.get_active_pin())

        if self.server.security.get_hub_url():
            self._add_copy_row(info_col, "Özel Web Portalı (Opsiyonel):", self.hub_var)
        self._add_copy_row(info_col, "Sabit Yerel Adres:", self.mdns_var)

        # Yerel IP secici (Wi-Fi / Hotspot birden fazla IP varsa secilebilir)
        ip_row = tk.Frame(info_col, bg=CARD)
        ip_row.pack(fill="x", pady=(0, 6))
        tk.Label(ip_row, text="Yerel IP Adresi (Hotspot / Wi-Fi):", font=("Segoe UI", 8), fg=MUTED, bg=CARD).pack(anchor="w")
        ip_box = tk.Frame(ip_row, bg=CARD2, padx=6, pady=3)
        ip_box.pack(fill="x", pady=(2, 0))
        self.ip_menu = tk.OptionMenu(ip_box, self.ip_var, "-")
        self.ip_menu.configure(bg=CARD2, fg=TEXT, activebackground=BORDER, activeforeground=TEXT, highlightthickness=0, relief="flat", font=("Consolas", 9, "bold"), anchor="w")
        self.ip_menu["menu"].configure(bg=CARD2, fg=TEXT)
        self.ip_menu.pack(side="left", fill="x", expand=True)
        tk.Button(
            ip_box, text="Kopyala", command=lambda: self._copy(self.ip_var.get()),
            bg=CARD, fg=ACCENT, font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2, cursor="hand2"
        ).pack(side="right")

        self._add_copy_row(info_col, "Uzaktan Tünel:", self.tun_var)

        # PIN Satiri
        pin_row = tk.Frame(info_col, bg=CARD)
        pin_row.pack(fill="x", pady=(6, 0))
        tk.Label(pin_row, text="Sabit PIN (yeniden başlatmada değişmez):", font=("Segoe UI", 8), fg=MUTED, bg=CARD).pack(anchor="w")
        pin_box = tk.Frame(pin_row, bg=CARD2, padx=8, pady=5)
        pin_box.pack(fill="x", pady=(2, 0))
        tk.Label(pin_box, textvariable=self.pin_var, font=("Consolas", 13, "bold"), fg=AMBER, bg=CARD2).pack(side="left")
        tk.Button(
            pin_box, text="Yenile", command=self._regen_pin,
            bg=CARD, fg=TEXT, font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2, cursor="hand2"
        ).pack(side="right")
        tk.Button(
            pin_box, text="Kopyala", command=lambda: self._copy(self.pin_var.get()),
            bg=CARD, fg=ACCENT, font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2, cursor="hand2"
        ).pack(side="right", padx=(0, 4))

        # Canli Log Karti
        log_card = tk.Frame(self.main_frame, bg=CARD, padx=12, pady=10)
        log_card.pack(fill="both", expand=True)
        hdr = tk.Frame(log_card, bg=CARD)
        hdr.pack(fill="x", pady=(0, 6))
        tk.Label(hdr, text="Etkinlik Günlüğü", font=("Segoe UI", 10, "bold"), fg=TEXT, bg=CARD).pack(side="left")
        tk.Label(hdr, text="Boşta 0% CPU • Pencereyi kapatınca tepsiye küçülür", font=("Segoe UI", 8), fg=MUTED, bg=CARD).pack(side="right")

        self.log_text = tk.Text(
            log_card, bg=BG, fg="#cbd5e1", font=("Consolas", 9),
            relief="flat", state="disabled", wrap="word", padx=8, pady=8
        )
        self.log_text.pack(fill="both", expand=True)

    def _add_copy_row(self, parent, title: str, var: tk.StringVar):
        row = tk.Frame(parent, bg=CARD)
        row.pack(fill="x", pady=(0, 6))
        tk.Label(row, text=title, font=("Segoe UI", 8), fg=MUTED, bg=CARD).pack(anchor="w")
        box = tk.Frame(row, bg=CARD2, padx=8, pady=4)
        box.pack(fill="x", pady=(2, 0))
        tk.Label(box, textvariable=var, font=("Consolas", 9, "bold"), fg=TEXT, bg=CARD2, anchor="w").pack(side="left", fill="x", expand=True)
        tk.Button(
            box, text="Kopyala", command=lambda: self._copy(var.get()),
            bg=CARD, fg=ACCENT, font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2, cursor="hand2"
        ).pack(side="right")

    def _build_devices_tab(self):
        hdr = tk.Frame(self.devices_frame, bg=CARD)
        hdr.pack(fill="x", pady=(0, 10))
        tk.Label(hdr, text="Eşleşmiş Cihazlar", font=("Segoe UI", 12, "bold"), fg=TEXT, bg=CARD).pack(side="left")
        tk.Button(
            hdr, text="+ Yeni Cihaz Eşleştir (QR)", command=self.start_pairing_qr,
            bg=AMBER, fg=BG, font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=5, cursor="hand2"
        ).pack(side="right")

        self.dev_list_frame = tk.Frame(self.devices_frame, bg=CARD)
        self.dev_list_frame.pack(fill="both", expand=True)
        self._refresh_devices_ui()

    def _refresh_devices_ui(self):
        if not hasattr(self, "dev_list_frame"):
            return
        for w in self.dev_list_frame.winfo_children():
            w.destroy()
        devs = self.server.security.list_devices()
        if not devs:
            tk.Label(
                self.dev_list_frame,
                text="Henüz eşleşmiş telefon yok.\nAndroid uygulamasını açıp '+ Yeni Cihaz Eşleştir (QR)' okut.",
                font=("Segoe UI", 10), fg=MUTED, bg=CARD, pady=30
            ).pack()
            return
        for d in devs:
            row = tk.Frame(self.dev_list_frame, bg=CARD2, padx=12, pady=10)
            row.pack(fill="x", pady=(0, 8))
            left = tk.Frame(row, bg=CARD2)
            left.pack(side="left", fill="x", expand=True)
            tk.Label(left, text=f"📱 {d['name']}", font=("Segoe UI", 10, "bold"), fg=TEXT, bg=CARD2, anchor="w").pack(fill="x")
            tk.Label(left, text=f"Eşleşme: {d['paired_at']}  •  Son görülme: {d['last_seen']}", font=("Segoe UI", 8), fg=MUTED, bg=CARD2, anchor="w").pack(fill="x")
            did = d["id"]
            tk.Button(
                row, text="Yetkiyi Kaldır", command=lambda i=did: self._revoke_device(i),
                bg=RED, fg="#fff", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=5, cursor="hand2"
            ).pack(side="right")

    def _revoke_device(self, device_id: str):
        if self.server.security.revoke_device(device_id):
            self._log_threadsafe("Cihaz yetkisi kaldirildi.")
            self._refresh_devices_ui()

    def start_pairing_qr(self):
        if not self.server.running:
            self.toggle_server(force_start=True)
        code = self.server.security.create_pairing_code(ttl_sec=90)
        payload = {
            "v": 1,
            "pc_id": self.server.security.identity["pc_id"],
            "pc_name": self.server.security.identity["pc_name"],
            "ips": get_local_ips(),
            "port": self.server.port,
            "tunnel": self.tunnel.url or "",
            "pair_code": code,
        }
        self._pair_qr_data = json.dumps(payload, separators=(",", ":"))
        self.qr_mode = "pair"
        self.show_tab("main")
        self._update_qr()
        self._log_threadsafe("Eslestirme QR kodu olusturuldu (90 sn gecerli). Android uygulamasiyla okut.")

    def _build_settings_tab(self):
        self.s_share = tk.StringVar(value=self.config["share_dir"])
        self.s_upload = tk.StringVar(value=self.config["upload_dir"])
        self.s_port = tk.StringVar(value=str(self.config.get("port", 80)))
        self.s_pin = tk.StringVar(value=self.config.get("pin", ""))
        self.s_pin_local = tk.BooleanVar(value=bool(self.config.get("require_pin_local", False)))
        self.s_paired_only = tk.BooleanVar(value=bool(self.config.get("paired_only", True)))
        self.s_cam = tk.BooleanVar(value=bool(self.config.get("allow_camera", True)))
        self.s_scr = tk.BooleanVar(value=bool(self.config.get("allow_screen", True)))
        self.s_ctrl = tk.BooleanVar(value=bool(self.config.get("allow_control", True)))
        self.s_term = tk.BooleanVar(value=bool(self.config.get("allow_terminal", True)))
        self.s_auto = tk.BooleanVar(value=bool(self.config.get("auto_start_server", True)))
        self.s_auto_tun = tk.BooleanVar(value=bool(self.config.get("auto_start_tunnel", True)))
        self.s_startup = tk.BooleanVar(value=is_startup_enabled())
        self.s_ctxmenu = tk.BooleanVar(value=is_context_menu_enabled())

        self._add_dir_setting("PC → Telefon Paylaşılan Klasör:", self.s_share)
        self._add_dir_setting("Telefon → PC Yüklenenler Klasörü:", self.s_upload)

        grid = tk.Frame(self.settings_frame, bg=CARD)
        grid.pack(fill="x", pady=(4, 10))
        c1 = tk.Frame(grid, bg=CARD)
        c1.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(c1, text="Port (varsayılan 80):", font=("Segoe UI", 9), fg=MUTED, bg=CARD).pack(anchor="w")
        tk.Entry(c1, textvariable=self.s_port, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", font=("Consolas", 10)).pack(fill="x", ipady=5, pady=(3, 0))

        c2 = tk.Frame(grid, bg=CARD)
        c2.pack(side="left", fill="x", expand=True)
        tk.Label(c2, text="Sabit PIN (boş = otomatik 6 hane):", font=("Segoe UI", 9), fg=MUTED, bg=CARD).pack(anchor="w")
        tk.Entry(c2, textvariable=self.s_pin, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", font=("Consolas", 10)).pack(fill="x", ipady=5, pady=(3, 0))

        for txt, var in (
            ("Sadece eşleşmiş cihazlara izin ver (Yüksek Güvenlik)", self.s_paired_only),
            ("Yerel ağda da PIN iste (eşleşmemiş tarayıcı için)", self.s_pin_local),
            ("PC Kamera yayınına izin ver", self.s_cam),
            ("PC Ekran yayınına izin ver", self.s_scr),
            ("Uzaktan ekran kontrolüne izin ver (fare/klavye)", self.s_ctrl),
            ("Uzaktan Terminal (PowerShell) ve Uygulama Yöneticisi", self.s_term),
            ("Uygulama açılınca sunucu + tüneli otomatik başlat", self.s_auto_tun),
            ("Windows açılışında arka planda başlat", self.s_startup),
            ("Sağ tık menüsüne 'KPC ile Gönder' ekle (Hotspot + QR)", self.s_ctxmenu),
        ):
            tk.Checkbutton(
                self.settings_frame, text=txt, variable=var,
                bg=CARD, fg=TEXT, selectcolor=BG, activebackground=CARD, activeforeground=TEXT,
                font=("Segoe UI", 10), anchor="w"
            ).pack(fill="x", pady=3)

        btn_row = tk.Frame(self.settings_frame, bg=CARD)
        btn_row.pack(fill="x", pady=(14, 0))
        tk.Button(
            btn_row, text="💾 Ayarları Kaydet", command=self.save_settings,
            bg=ACCENT, fg=BG, font=("Segoe UI", 10, "bold"), relief="flat", padx=16, pady=8, cursor="hand2"
        ).pack(side="left")
        tk.Button(
            btn_row, text="🛡 Güvenlik Duvarı İzni", command=self.allow_firewall,
            bg=CARD2, fg=AMBER, font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=8, cursor="hand2"
        ).pack(side="left", padx=(8, 0))
        tk.Button(
            btn_row, text="⚡ Yönetici Aç (UAC)", command=self.restart_as_admin,
            bg=CARD2, fg=ACCENT, font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=8, cursor="hand2"
        ).pack(side="left", padx=(6, 0))
        tk.Button(
            btn_row, text="Tamamen Çık", command=self.quit_app,
            bg=RED, fg="#fff", font=("Segoe UI", 10, "bold"), relief="flat", padx=14, pady=8, cursor="hand2"
        ).pack(side="right")

    def _add_dir_setting(self, label: str, var: tk.StringVar):
        tk.Label(self.settings_frame, text=label, font=("Segoe UI", 9), fg=MUTED, bg=CARD).pack(anchor="w")
        row = tk.Frame(self.settings_frame, bg=CARD)
        row.pack(fill="x", pady=(3, 10))
        tk.Entry(row, textvariable=var, bg=BG, fg=TEXT, insertbackground=TEXT, relief="flat", font=("Segoe UI", 9)).pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        tk.Button(
            row, text="Seç", command=lambda: self._pick_dir(var),
            bg=CARD2, fg=TEXT, font=("Segoe UI", 9, "bold"), relief="flat", padx=12, pady=4, cursor="hand2"
        ).pack(side="right")

    def _pick_dir(self, var: tk.StringVar):
        d = filedialog.askdirectory(initialdir=var.get() or BASE_DIR)
        if d:
            var.set(os.path.normpath(d))

    def show_tab(self, name: str):
        self.main_frame.pack_forget()
        self.devices_frame.pack_forget()
        self.settings_frame.pack_forget()
        if name == "main":
            self.main_frame.pack(fill="both", expand=True)
        elif name == "devices":
            self._refresh_devices_ui()
            self.devices_frame.pack(fill="both", expand=True)
        else:
            self.settings_frame.pack(fill="both", expand=True)
        for k, b in self.tab_btns.items():
            b.configure(bg=ACCENT if k == name else CARD, fg=BG if k == name else MUTED)

    def _copy(self, val: str):
        if not val or val in ("-", "Kapalı"):
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(val)
        self._log_threadsafe(f"Kopyalandi: {val}")

    def _regen_pin(self):
        self.config["pin"] = ""
        self.s_pin.set("")
        self.server.refresh_pin()
        self.pin_var.set(self.server.get_active_pin())
        self._log_threadsafe(f"Yeni PIN olusturuldu: {self.pin_var.get()}")

    def _set_qr_mode(self, mode: str):
        self.qr_mode = mode
        self._update_qr()

    def _refresh_ip_menu(self):
        menu = self.ip_menu["menu"]
        menu.delete(0, "end")
        if not self.server.running:
            self.ip_var.set("-")
            return
        sfx = self.server.port_suffix
        urls = [f"http://{ip}{sfx}" for ip in get_local_ips()]
        # Hotspot (192.168.137.x) varsa en basa al
        urls.sort(key=lambda u: (0 if "192.168.137." in u else 1, u))
        for u in urls:
            menu.add_command(label=u, command=lambda val=u: (self.ip_var.set(val), self._update_qr()))
        self.ip_var.set(urls[0])

    def allow_firewall(self):
        import ctypes
        exe, _ = _launch_cmd(tray=False)
        ps_file = os.path.join(BASE_DIR, "_fw_allow.ps1")
        script = (
            f"Remove-NetFirewallRule -DisplayName 'KopruPC*' -ErrorAction SilentlyContinue\n"
            f"New-NetFirewallRule -DisplayName 'KopruPC App' -Direction Inbound -Action Allow -Program '{exe}' -Profile Any | Out-Null\n"
            f"New-NetFirewallRule -DisplayName 'KopruPC TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80,8000,8080 -Profile Any | Out-Null\n"
            f"New-NetFirewallRule -DisplayName 'KopruPC mDNS' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5353 -Profile Any | Out-Null\n"
        )
        with open(ps_file, "w", encoding="utf-8") as f:
            f.write(script)
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", "powershell.exe", f'-NoProfile -ExecutionPolicy Bypass -File "{ps_file}"', None, 0
        )
        if ret > 32:
            self._log_threadsafe("Guvenlik duvari izni (Public+Private) eklendi.")
            messagebox.showinfo("Güvenlik Duvarı", "İzin eklendi! Şimdi telefondan http://192.168.137.1 veya http://koprupc.local ile bağlanabilirsin.")
        else:
            self._log_threadsafe("Guvenlik duvari izni iptal edildi.")

    def restart_as_admin(self):
        import ctypes
        if ctypes.windll.shell32.IsUserAnAdmin():
            messagebox.showinfo("Yönetici", "KopruPC zaten yönetici (UAC) yetkisiyle çalışıyor.")
            return
        exe, args = _launch_cmd(tray=False)
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args or None, BASE_DIR, 1)
        if ret > 32:
            self.quit_app()

    def _update_qr(self):
        self.qr_hub_btn.configure(bg=ACCENT if self.qr_mode == "hub" else CARD2, fg=BG if self.qr_mode == "hub" else MUTED)
        self.qr_local_btn.configure(bg=ACCENT if self.qr_mode == "local" else CARD2, fg=BG if self.qr_mode == "local" else MUTED)
        self.qr_tun_btn.configure(bg=ACCENT if self.qr_mode == "tunnel" else CARD2, fg=BG if self.qr_mode == "tunnel" else MUTED)

        url = None
        if self.qr_mode == "pair" and self._pair_qr_data:
            url = self._pair_qr_data
        elif self.qr_mode == "hub":
            url = self.server.security.get_portal_pair_url()
        elif self.qr_mode == "tunnel" and self.tunnel.url:
            url = self.tunnel.url
        elif self.server.running:
            cur = self.ip_var.get()
            url = cur if cur.startswith("http://") else self.server.local_url

        if not url:
            self.qr_lbl.configure(image="", text="Sunucu\nKapalı" if self.qr_mode == "local" else "Tünel\nKapalı", width=22, height=10)
            return

        qr = qrcode.QRCode(border=2, box_size=5)
        qr.add_data(url)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white").resize((165, 165), Image.NEAREST)
        self.qr_photo = ImageTk.PhotoImage(img)
        self.qr_lbl.configure(image=self.qr_photo, text="", width=165, height=165)

    def toggle_server(self, force_start: bool = False):
        if self.server.running and not force_start:
            if self.tunnel.running:
                self.tunnel.stop()
            self.server.stop()
            self.status_lbl.configure(text="○ Durduruldu", fg=MUTED)
            self.srv_btn.configure(text="▶ Başlat", bg=GREEN, fg="#052e16")
            self.ip_var.set("-")
            self.mdns_var.set("-")
            self._update_tray_icon(False)
            self._update_qr()
        elif not self.server.running:
            if self.server.start():
                self.status_lbl.configure(text=f"● Çalışıyor (Port {self.server.port})", fg=GREEN)
                self.srv_btn.configure(text="⏹ Durdur", bg=RED, fg="#fff")
                self.mdns_var.set(self.server.mdns_url)
                self._refresh_ip_menu()
                self._update_tray_icon(True)
                self._update_qr()

    def toggle_tunnel(self):
        if self.tunnel.running:
            self.tunnel.stop()
            self._on_tunnel_stopped()
        else:
            if not self.server.running:
                self.toggle_server(force_start=True)
            if not self.server.running:
                return
            self.tun_btn.configure(text="⏳ Bağlanıyor...", bg=AMBER, fg=BG)
            self.tun_var.set("Bağlanıyor...")
            self.tunnel.start(self.server.port)

    def _on_tunnel_url(self, url: str):
        self.server.tunnel_url = url
        self.tun_var.set(url)
        self.tun_btn.configure(text="🌐 Uzaktan: Açık", bg=GREEN, fg="#052e16")
        if self.qr_mode not in ("pair", "hub"):
            self.qr_mode = "tunnel"
        self._update_qr()
        self._beacon_evt.set()

    def _heartbeat_loop(self):
        while not self.exiting:
            self._beacon_evt.wait(timeout=180)
            self._beacon_evt.clear()
            if self.exiting:
                break
            if not self.server.running:
                continue
            url = self.tunnel.url or ""
            ips = get_local_ips()
            port = self.server.port or int(self.config.get("port") or 80)
            self._publish_beacon(url, ips, port)

    def _publish_beacon(self, url: str, ips: list, port: int):
        res = self.server.security.publish_all_beacons(url, ips, port, active=True)
        hub_status = (res["hub_ok"], res["hub_err"] if not res["hub_ok"] else "")
        if hub_status != self._last_beacon_log["hub"]:
            self._last_beacon_log["hub"] = hub_status
            if res["hub_ok"]:
                self._log_threadsafe("Opsiyonel hub senkronize edildi.")
            else:
                self._log_threadsafe(f"UYARI: Hub senkronizasyon hatasi: {res['hub_err']}")
        if url:
            ntfy_status = (res["ntfy_ok"], res["ntfy_err"] if not res["ntfy_ok"] else "")
            if ntfy_status != self._last_beacon_log["ntfy"]:
                self._last_beacon_log["ntfy"] = ntfy_status
                if res["ntfy_ok"]:
                    self._log_threadsafe("APK adresi senkronize edildi (AES-256 / ntfy).")
                else:
                    self._log_threadsafe(f"UYARI: ntfy senkronizasyon hatasi: {res['ntfy_err']}")

    def _on_tunnel_stopped(self):
        self.server.tunnel_url = ""
        self.tun_var.set("Kapalı")
        self.tun_btn.configure(text="🌐 Uzaktan: Kapalı", bg=CARD2, fg=TEXT)
        if self.qr_mode == "tunnel":
            self.qr_mode = "hub" if self.server.security.get_hub_url() else "local"
        self._update_qr()

    def save_settings(self):
        try:
            port = int(self.s_port.get().strip() or "80")
        except ValueError:
            messagebox.showerror("Hata", "Port geçerli bir sayı olmalı.")
            return

        old_port = self.config.get("port", 80)
        self.config["share_dir"] = self.s_share.get().strip() or self.config["share_dir"]
        self.config["upload_dir"] = self.s_upload.get().strip() or self.config["upload_dir"]
        self.config["port"] = port
        self.config["pin"] = self.s_pin.get().strip()
        self.config["require_pin_local"] = self.s_pin_local.get()
        self.config["paired_only"] = self.s_paired_only.get()
        self.config["allow_camera"] = self.s_cam.get()
        self.config["allow_screen"] = self.s_scr.get()
        self.config["allow_control"] = self.s_ctrl.get()
        self.config["allow_terminal"] = self.s_term.get()
        self.config["auto_start_server"] = self.s_auto_tun.get()
        self.config["auto_start_tunnel"] = self.s_auto_tun.get()
        save_config(self.config)
        set_startup_enabled(self.s_startup.get())
        try:
            if self.s_ctxmenu.get():
                register_context_menu()
            else:
                unregister_context_menu()
        except Exception as e:
            self._log_threadsafe(f"UYARI: Sag tik menusu guncellenemedi: {e}")

        self.server.refresh_pin()
        self.pin_var.set(self.server.get_active_pin())
        self._log_threadsafe("Ayarlar kaydedildi.")

        if self.server.running and port != old_port:
            self.toggle_server()
            self.toggle_server(force_start=True)
        self.show_tab("main")

    def _log_threadsafe(self, line: str):
        def _append():
            self.log_text.configure(state="normal")
            self.log_text.insert("end", line + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        try:
            self.root.after(0, _append)
        except Exception:
            pass

    def _start_tray(self):
        if pystray is None:
            return
        menu = pystray.Menu(
            pystray.MenuItem("Pencereyi Aç", lambda: self.root.after(0, self.show_window), default=True),
            pystray.MenuItem("Sunucuyu Başlat / Durdur", lambda: self.root.after(0, self.toggle_server)),
            pystray.MenuItem("Uzaktan Tünel Aç / Kapat", lambda: self.root.after(0, self.toggle_tunnel)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Paylaşılanları Aç", lambda: os.startfile(self.config["share_dir"])),
            pystray.MenuItem("Yüklenenleri Aç", lambda: os.startfile(self.config["upload_dir"])),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Çıkış", lambda: self.root.after(0, self.quit_app)),
        )
        self.tray = pystray.Icon("KopruPC", make_tray_icon(False), "KopruPC", menu)
        threading.Thread(target=self.tray.run, daemon=True).start()

    def _update_tray_icon(self, active: bool):
        if self.tray:
            try:
                self.tray.icon = make_tray_icon(active)
                self.tray.title = f"KopruPC ({'Aktif' if active else 'Kapalı'})"
            except Exception:
                pass

    def hide_to_tray(self):
        if pystray is not None and not self.exiting:
            self.root.withdraw()
        else:
            self.quit_app()

    def show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def quit_app(self):
        self.exiting = True
        self._beacon_evt.set()
        try:
            self.server.security.publish_hub_beacon("", get_local_ips(), self.server.port or 80, active=False, timeout=2)
        except Exception:
            pass
        self.tunnel.stop()
        self.server.stop()
        if self.tray:
            try:
                self.tray.stop()
            except Exception:
                pass
        self.root.destroy()

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    if "--send" in sys.argv:
        idx = sys.argv.index("--send")
        run_quick_send(sys.argv[idx + 1 :])
        sys.exit(0)
    import ctypes
    _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\KopruPCAppMutex")
    if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        sys.exit(0)
    start_hidden = "--tray" in sys.argv
    app = KopruPCApp(start_hidden=start_hidden)
    app.run()
