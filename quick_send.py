import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import messagebox
import urllib.error
import urllib.parse
import urllib.request
import winreg

from PIL import ImageTk
import qrcode

BASE_DIR = (
    os.path.dirname(sys.executable)
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
SENDTO_LNK_NAME = "KPC ile Gönder.lnk"
SHELL_KEY_FILE = r"Software\Classes\*\shell\KopruPC"
SHELL_KEY_DIR = r"Software\Classes\Directory\shell\KopruPC"
QUEUE_PATH = os.path.join(tempfile.gettempdir(), "koprupc_send_queue.json")
QUEUE_LOCK_NAME = "Local\\KopruPCQuickSendQueue"

BG = "#0b1120"
CARD = "#131c31"
CARD2 = "#1a2642"
BORDER = "#263554"
TEXT = "#f1f5f9"
MUTED = "#94a3b8"
ACCENT = "#38bdf8"
GREEN = "#22c55e"
AMBER = "#f59e0b"
RED = "#ef4444"

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _exe_and_args(extra: str = "") -> tuple:
    if getattr(sys, "frozen", False):
        return sys.executable, extra.strip()
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    exe = pythonw if os.path.isfile(pythonw) else sys.executable
    app_py = os.path.join(BASE_DIR, "app.py")
    return exe, (f'"{app_py}" ' + extra).strip()


def _sendto_lnk_path() -> str:
    return os.path.join(
        os.environ.get("APPDATA", ""),
        "Microsoft", "Windows", "SendTo", SENDTO_LNK_NAME,
    )


def is_context_menu_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, SHELL_KEY_FILE, 0, winreg.KEY_READ):
            return True
    except OSError:
        return False


def register_context_menu() -> tuple:
    exe, extra = _exe_and_args('--send "%1"')
    cmd = f'"{exe}" {extra}'.strip()
    ico_path = os.path.join(BASE_DIR, "app.ico")
    icon_val = f'"{ico_path}",0' if os.path.isfile(ico_path) else f'"{exe}",0'
    for sub in (SHELL_KEY_FILE, SHELL_KEY_DIR):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, sub) as k:
            winreg.SetValueEx(k, "MUIVerb", 0, winreg.REG_SZ, "KPC ile Gönder")
            winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_val)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, sub + r"\command") as ck:
            winreg.SetValueEx(ck, "", 0, winreg.REG_SZ, cmd)

    # SendTo kisayolu (coklu dosya secimini tek pencere olarak acar)
    lnk = _sendto_lnk_path()
    try:
        s_exe, s_args = _exe_and_args("--send")
        ps = (
            "$ws = New-Object -ComObject WScript.Shell; "
            f"$sc = $ws.CreateShortcut('{lnk.replace(chr(39), chr(39)*2)}'); "
            f"$sc.TargetPath = '{s_exe.replace(chr(39), chr(39)*2)}'; "
            f"$sc.Arguments = '{s_args.replace(chr(39), chr(39)*2)}'; "
            f"$sc.WorkingDirectory = '{BASE_DIR.replace(chr(39), chr(39)*2)}'; "
            f"$sc.IconLocation = '{(ico_path if os.path.isfile(ico_path) else s_exe).replace(chr(39), chr(39)*2)}'; "
            "$sc.Description = 'KPC ile Gönder'; $sc.Save()"
        )
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            creationflags=_NO_WINDOW,
            timeout=10,
            capture_output=True,
        )
    except Exception:
        pass
    return True, cmd


def unregister_context_menu():
    for sub in (SHELL_KEY_FILE, SHELL_KEY_DIR):
        for path in (sub + r"\command", sub):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except OSError:
                pass
    lnk = _sendto_lnk_path()
    if os.path.isfile(lnk):
        try:
            os.remove(lnk)
        except OSError:
            pass


def _format_size(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{n} B"


def make_wifi_qr_payload(ssid: str, passphrase: str, auth: str = "WPA") -> str:
    def esc(s: str) -> str:
        out = []
        for ch in s:
            if ch in "\\;,:\"":
                out.append("\\" + ch)
            else:
                out.append(ch)
        return "".join(out)

    if not passphrase:
        return f"WIFI:T:nopass;S:{esc(ssid)};;"
    return f"WIFI:T:{auth};S:{esc(ssid)};P:{esc(passphrase)};;"


_HOTSPOT_PS = r"""
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function AwaitOp($op, $t) {
    $m = $asTaskGeneric.MakeGenericMethod($t)
    $task = $m.Invoke($null, @($op))
    $task.Wait(-1) | Out-Null
    return $task.Result
}
[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime] | Out-Null
[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime] | Out-Null
$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
if (-not $profile) {
    @{ ok = $false; state = 'NoInternet'; ssid = ''; passphrase = ''; error = 'Aktif internet baglantisi bulunamadi.' } | ConvertTo-Json -Compress
    exit 0
}
$mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
$state = $mgr.TetheringOperationalState.ToString()
$err = ''
if ('__ACTION__' -eq 'start' -and $state -ne 'On') {
    try {
        $res = AwaitOp ($mgr.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        if ($res.Status.ToString() -ne 'Success') {
            $err = $res.Status.ToString() + ': ' + $res.AdditionalErrorMessage
        }
    } catch {
        $err = $_.Exception.Message
    }
    $state = $mgr.TetheringOperationalState.ToString()
}
$cfg = $mgr.GetCurrentAccessPointConfiguration()
@{
    ok = ($state -eq 'On')
    state = $state
    ssid = [string]$cfg.Ssid
    passphrase = [string]$cfg.Passphrase
    band = [string]$cfg.Band
    error = $err
} | ConvertTo-Json -Compress
"""


def _run_hotspot_ps(action: str, timeout: int = 20) -> dict:
    script = _HOTSPOT_PS.replace("__ACTION__", action)
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=_NO_WINDOW,
            timeout=timeout,
        )
        lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip().startswith("{")]
        if lines:
            return json.loads(lines[-1])
        return {"ok": False, "state": "Error", "ssid": "", "passphrase": "", "error": (r.stderr or "Cikti yok").strip()[:180]}
    except Exception as e:
        return {"ok": False, "state": "Error", "ssid": "", "passphrase": "", "error": str(e)[:180]}


def get_hotspot_info() -> dict:
    return _run_hotspot_ps("status", timeout=12)


def ensure_hotspot_on() -> dict:
    return _run_hotspot_ps("start", timeout=25)


def _candidate_ports() -> list:
    ports = []
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                p = int((json.load(f) or {}).get("port") or 80)
                if p > 0:
                    ports.append(p)
        except Exception:
            pass
    for p in (80, 8000, 8080, 8888):
        if p not in ports:
            ports.append(p)
    return ports


def _find_running_port(timeout: float = 0.8):
    for p in _candidate_ports():
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{p}/api/quick_share/ping", timeout=timeout) as r:
                if r.status == 200:
                    d = json.loads(r.read().decode("utf-8"))
                    if d.get("app") == "KopruPC":
                        return p
        except Exception:
            continue
    return None


def _ensure_server_running(wait_sec: float = 12.0):
    port = _find_running_port()
    if port:
        return port
    exe, args = _exe_and_args("--tray")
    try:
        cmd = [exe] + ([args] if args and getattr(sys, "frozen", False) else [os.path.join(BASE_DIR, "app.py"), "--tray"])
        subprocess.Popen(cmd, cwd=BASE_DIR, creationflags=_NO_WINDOW)
    except Exception:
        return None
    deadline = time.time() + wait_sec
    while time.time() < deadline:
        time.sleep(0.4)
        port = _find_running_port(timeout=0.6)
        if port:
            return port
    return None


def _request_quick_share(port: int, paths: list) -> dict:
    payload = json.dumps({"paths": paths}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/quick_share",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode("utf-8"))
        except Exception:
            return {"ok": False, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _cancel_quick_share(port: int, token: str):
    if not port or not token:
        return
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/quick_share/{token}", method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=4):
            pass
    except Exception:
        pass


def _collect_batched_paths(paths: list):
    """Klasik sag tik coklu secimde Windows'un ayri ayri actigi surecleri tek pencerede birlestir."""
    import ctypes
    k32 = ctypes.windll.kernel32
    mutex = k32.CreateMutexW(None, False, QUEUE_LOCK_NAME)
    is_owner = k32.GetLastError() != 183  # ERROR_ALREADY_EXISTS

    try:
        existing = []
        if os.path.isfile(QUEUE_PATH):
            try:
                with open(QUEUE_PATH, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and time.time() - d.get("ts", 0) < 3.0:
                    existing = list(d.get("paths") or [])
            except Exception:
                existing = []
        merged = list(dict.fromkeys(existing + paths))
        with open(QUEUE_PATH, "w", encoding="utf-8") as f:
            json.dump({"ts": time.time(), "paths": merged}, f, ensure_ascii=False)
    except Exception:
        merged = paths

    if not is_owner:
        k32.CloseHandle(mutex)
        return None

    # Diger secili dosyalarin kuyruga dusmesini bekle
    time.sleep(0.45)
    try:
        with open(QUEUE_PATH, "r", encoding="utf-8") as f:
            final = list((json.load(f) or {}).get("paths") or merged)
        os.remove(QUEUE_PATH)
    except Exception:
        final = merged
    k32.CloseHandle(mutex)
    return final


def _render_qr(data: str, size: int = 196) -> ImageTk.PhotoImage:
    qr = qrcode.QRCode(border=2, box_size=8, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0b1120", back_color="#ffffff").convert("RGB")
    img = img.resize((size, size))
    return ImageTk.PhotoImage(img)


def make_single_qr_url(share: dict, hotspot: dict) -> str:
    """Tek QR URL'i: SSID/sifre yalniz #fragment icinde kalir, sunucuya gitmez."""
    ssid = (hotspot or {}).get("ssid", "") if (hotspot or {}).get("ok") else ""
    pw = (hotspot or {}).get("passphrase", "") if (hotspot or {}).get("ok") else ""
    u = share.get("hotspot_url") if (hotspot or {}).get("ok") else share.get("url", "")
    r = share.get("remote_url", "")
    n = share.get("name", "Dosya") + (".zip" if share.get("is_zip") else "")
    payload = {"s": ssid, "p": pw, "u": u, "r": r, "n": n}
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    hub = (share.get("hub_url") or "").rstrip("/")
    if hub:
        return f"{hub}/s#{b64}"
    qs = urllib.parse.urlencode(payload)
    return f"koprupc://send?{qs}"


class QuickSendWindow:
    def __init__(self, paths: list):
        self.paths = paths
        self.port = None
        self.share = None
        self.hotspot = None
        self.use_remote = False
        self.single_mode = True
        self._wifi_photo = None
        self._dl_photo = None
        self._single_photo = None
        self._show_pw = False

        self.root = tk.Tk()
        self.root.title("KPC Hızlı Gönder")
        self.root.geometry("540x510")
        self.root.resizable(False, False)
        self.root.configure(bg=BG)
        ico = os.path.join(BASE_DIR, "app.ico")
        if os.path.isfile(ico):
            try:
                self.root.iconbitmap(ico)
            except Exception:
                pass

        self._build_ui()
        threading.Thread(target=self._prepare_all, daemon=True).start()

    def _build_ui(self):
        # Header
        hdr = tk.Frame(self.root, bg=CARD, padx=16, pady=12)
        hdr.pack(fill="x", padx=12, pady=(12, 8))
        top_row = tk.Frame(hdr, bg=CARD)
        top_row.pack(fill="x")
        tk.Label(top_row, text="KPC  Hızlı Gönder", font=("Segoe UI", 13, "bold"), fg=TEXT, bg=CARD).pack(side="left")
        self.view_btn = tk.Button(
            top_row, text="Klasik 2 QR", command=self._toggle_view_mode,
            bg=CARD2, fg=ACCENT, font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=3, cursor="hand2"
        )
        self.view_btn.pack(side="right")
        self.file_lbl = tk.Label(hdr, text="Dosya hazırlanıyor...", font=("Segoe UI", 9), fg=MUTED, bg=CARD, anchor="w")
        self.file_lbl.pack(fill="x", pady=(2, 0))
        self.hs_lbl = tk.Label(hdr, text="⏳ PC Hotspot kontrol ediliyor...", font=("Segoe UI", 9, "bold"), fg=AMBER, bg=CARD, anchor="w")
        self.hs_lbl.pack(fill="x", pady=(4, 0))

        # Single QR frame (default — KPC APK / Camera)
        self.single_frame = tk.Frame(self.root, bg=CARD, padx=16, pady=14)
        self.single_frame.pack(fill="both", expand=True, padx=12, pady=4)
        tk.Label(
            self.single_frame,
            text="Tek QR — Telefonu Bağla & Dosyayı İndir",
            font=("Segoe UI", 11, "bold"), fg=ACCENT, bg=CARD
        ).pack()
        tk.Label(
            self.single_frame,
            text="Kameradan veya KopruPC uygulamasından okut (APK hotspot'a bağlanıp indirir; yoksa mobil veri).",
            font=("Segoe UI", 8), fg=MUTED, bg=CARD
        ).pack(pady=(2, 8))
        self.single_qr_lbl = tk.Label(
            self.single_frame, text="Hazırlanıyor...", bg=CARD2, fg=MUTED, width=32, height=12, font=("Segoe UI", 9)
        )
        self.single_qr_lbl.pack(pady=4)
        self.single_meta_lbl = tk.Label(self.single_frame, text="-", font=("Consolas", 8), fg=MUTED, bg=CARD)
        self.single_meta_lbl.pack(pady=(6, 0))

        # Two QR cards side by side (fallback for iPhone / APK-free phones)
        self.mid = tk.Frame(self.root, bg=BG)

        # Left: Wi-Fi QR
        c_left = tk.Frame(self.mid, bg=CARD, padx=12, pady=12)
        c_left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(c_left, text="1. Wi-Fi'ye Bağlan", font=("Segoe UI", 10, "bold"), fg=ACCENT, bg=CARD).pack()
        self.wifi_qr_lbl = tk.Label(c_left, text="Hotspot\nhazırlanıyor...", bg=CARD2, fg=MUTED, width=24, height=11, font=("Segoe UI", 9))
        self.wifi_qr_lbl.pack(pady=8)
        self.ssid_lbl = tk.Label(c_left, text="SSID: -", font=("Consolas", 9, "bold"), fg=TEXT, bg=CARD)
        self.ssid_lbl.pack()
        self.pw_btn = tk.Button(
            c_left, text="Şifreyi Göster", command=self._toggle_pw,
            bg=CARD2, fg=MUTED, font=("Segoe UI", 8), relief="flat", padx=8, pady=3, cursor="hand2"
        )
        self.pw_btn.pack(pady=(4, 0))

        # Right: Download QR
        c_right = tk.Frame(self.mid, bg=CARD, padx=12, pady=12)
        c_right.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self.dl_title = tk.Label(c_right, text="2. Dosyayı İndir", font=("Segoe UI", 10, "bold"), fg=GREEN, bg=CARD)
        self.dl_title.pack()
        self.dl_qr_lbl = tk.Label(c_right, text="Hazırlanıyor...", bg=CARD2, fg=MUTED, width=24, height=11, font=("Segoe UI", 9))
        self.dl_qr_lbl.pack(pady=8)
        self.url_lbl = tk.Label(c_right, text="-", font=("Consolas", 8), fg=MUTED, bg=CARD, wraplength=210)
        self.url_lbl.pack()
        btns = tk.Frame(c_right, bg=CARD)
        btns.pack(pady=(4, 0))
        tk.Button(
            btns, text="Linki Kopyala", command=self._copy_url,
            bg=CARD2, fg=TEXT, font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=3, cursor="hand2"
        ).pack(side="left", padx=(0, 4))
        self.mode_btn = tk.Button(
            btns, text="Mobil Veri Linki", command=self._toggle_remote,
            bg=CARD2, fg=ACCENT, font=("Segoe UI", 8), relief="flat", padx=8, pady=3, cursor="hand2", state="disabled"
        )
        self.mode_btn.pack(side="left")

        # Footer
        ftr = tk.Frame(self.root, bg=BG, padx=12)
        ftr.pack(side="bottom", fill="x", pady=(6, 12))
        tk.Label(
            ftr, text="Kopyalanmadan paylaşılır (0 MB). Hotspot açık kalır.",
            font=("Segoe UI", 8), fg=MUTED, bg=BG
        ).pack(side="left")
        tk.Button(
            ftr, text="Linki İptal Et", command=self._cancel_and_close,
            bg=CARD2, fg=RED, font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=4, cursor="hand2"
        ).pack(side="right", padx=(6, 0))
        tk.Button(
            ftr, text="Kapat", command=self.root.destroy,
            bg=ACCENT, fg=BG, font=("Segoe UI", 8, "bold"), relief="flat", padx=14, pady=4, cursor="hand2"
        ).pack(side="right")

    def _toggle_view_mode(self):
        self.single_mode = not self.single_mode
        if self.single_mode:
            self.mid.pack_forget()
            self.single_frame.pack(fill="both", expand=True, padx=12, pady=4)
            self.view_btn.configure(text="Klasik 2 QR")
        else:
            self.single_frame.pack_forget()
            self.mid.pack(fill="both", expand=True, padx=12, pady=4)
            self.view_btn.configure(text="Tek QR (APK)")

    def _active_url(self) -> str:
        if not self.share:
            return ""
        if self.use_remote and self.share.get("remote_url"):
            return self.share["remote_url"]
        if self.hotspot and self.hotspot.get("ok"):
            return self.share.get("hotspot_url") or self.share.get("url", "")
        return self.share.get("url", "")

    def _prepare_all(self):
        hs_res = {}
        sh_res = {}
        port_holder = [None]

        def do_hs():
            hs_res.update(ensure_hotspot_on())
            self.root.after(0, lambda: self._apply_hotspot(hs_res))

        def do_share():
            port = _ensure_server_running()
            port_holder[0] = port
            if not port:
                sh_res.update({"ok": False, "error": "KopruPC sunucusu başlatılamadı."})
            else:
                sh_res.update(_request_quick_share(port, self.paths))
            self.root.after(0, lambda: self._apply_share(port, sh_res))

        t1 = threading.Thread(target=do_hs, daemon=True)
        t2 = threading.Thread(target=do_share, daemon=True)
        t1.start()
        t2.start()

    def _apply_hotspot(self, hs: dict):
        self.hotspot = hs
        if hs.get("ok") and hs.get("ssid"):
            self.hs_lbl.configure(text=f"● Hotspot Açık: {hs['ssid']} (telefonu 1. QR ile bağla)", fg=GREEN)
            wifi_data = make_wifi_qr_payload(hs["ssid"], hs.get("passphrase", ""))
            self._wifi_photo = _render_qr(wifi_data, 188)
            self.wifi_qr_lbl.configure(image=self._wifi_photo, text="", width=188, height=188)
            self.ssid_lbl.configure(text=f"SSID: {hs['ssid']}")
            self.pw_btn.configure(text="Şifreyi Göster" if hs.get("passphrase") else "Şifresiz Ağ")
        else:
            err = hs.get("error") or hs.get("state") or "Bilinmeyen hata"
            self.hs_lbl.configure(text=f"⚠ Hotspot açılamadı ({err}) — aynı Wi-Fi kullanılabilir", fg=AMBER)
            self.wifi_qr_lbl.configure(text="Hotspot kapalı\n\nAynı Wi-Fi veya\nMobil Veri Linki\nkullanabilirsin")
        if self.share:
            self._refresh_dl_qr()

    def _apply_share(self, port, res: dict):
        self.port = port
        if not res.get("ok"):
            err = res.get("error") or "Bilinmeyen hata"
            self.file_lbl.configure(text=f"Hata: {err}", fg=RED)
            self.dl_qr_lbl.configure(text=f"Hata:\n{err}")
            return
        self.share = res
        label = res["name"] + (".zip" if res.get("is_zip") else "")
        self.file_lbl.configure(
            text=f"Hazır (kopyalanmadan · 0 MB): {label}  ({_format_size(res.get('size', 0))})",
            fg=TEXT,
        )
        if res.get("remote_url"):
            self.mode_btn.configure(state="normal")
        self._refresh_dl_qr()

    def _refresh_dl_qr(self):
        url = self._active_url()
        if not url:
            return
        # Update single combined QR
        if self.share:
            s_url = make_single_qr_url(self.share, self.hotspot)
            self._single_photo = _render_qr(s_url, 232)
            self.single_qr_lbl.configure(image=self._single_photo, text="", width=232, height=232)
            hs_txt = f"Hotspot: {self.hotspot['ssid']}" if (self.hotspot and self.hotspot.get("ok")) else "Yerel / Mobil Veri"
            self.single_meta_lbl.configure(text=f"{hs_txt}  ·  10 dk geçerli  ·  Şifre sunucuya gitmez")
        self._dl_photo = _render_qr(url, 188)
        self.dl_qr_lbl.configure(image=self._dl_photo, text="", width=188, height=188)
        self.url_lbl.configure(text=url)
        if self.use_remote:
            self.dl_title.configure(text="2. İndir (Mobil Veri)", fg=ACCENT)
            self.mode_btn.configure(text="Hotspot Linki")
        else:
            self.dl_title.configure(text="2. Dosyayı İndir", fg=GREEN)
            self.mode_btn.configure(text="Mobil Veri Linki")

    def _toggle_pw(self):
        if not self.hotspot or not self.hotspot.get("passphrase"):
            return
        self._show_pw = not self._show_pw
        self.pw_btn.configure(text=self.hotspot["passphrase"] if self._show_pw else "Şifreyi Göster")

    def _toggle_remote(self):
        if not self.share or not self.share.get("remote_url"):
            return
        self.use_remote = not self.use_remote
        self._refresh_dl_qr()

    def _copy_url(self):
        url = self._active_url()
        if url:
            self.root.clipboard_clear()
            self.root.clipboard_append(url)
            self.url_lbl.configure(text="✓ Kopyalandı")
            self.root.after(1200, lambda: self.url_lbl.configure(text=url))

    def _cancel_and_close(self):
        if self.port and self.share:
            _cancel_quick_share(self.port, self.share.get("token", ""))
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def run_quick_send(raw_paths: list):
    paths = [os.path.abspath(p.strip('"')) for p in raw_paths if p and p.strip('"')]
    paths = [p for p in paths if os.path.exists(p)]
    if not paths:
        return
    batched = _collect_batched_paths(paths)
    if not batched:
        return
    try:
        QuickSendWindow(batched).run()
    except Exception as e:
        try:
            messagebox.showerror("KPC Hızlı Gönder", str(e))
        except Exception:
            pass
