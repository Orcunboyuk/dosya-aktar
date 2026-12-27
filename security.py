import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
import urllib.request
from datetime import datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

BASE_DIR = (
    os.path.dirname(sys.executable)
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)
IDENTITY_PATH = os.path.join(BASE_DIR, "identity.json")
DEVICES_PATH = os.path.join(BASE_DIR, "devices.json")
NTFY_BASE = "https://ntfy.sh"
DEFAULT_HUB_URL = os.environ.get("KOPRUPC_HUB_URL", "").strip()


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


class SecurityManager:
    def __init__(self, base_dir: str = None):
        self.base_dir = base_dir or BASE_DIR
        os.makedirs(self.base_dir, exist_ok=True)
        self.identity_path = os.path.join(self.base_dir, "identity.json")
        self.devices_path = os.path.join(self.base_dir, "devices.json")
        self.lock = threading.Lock()
        self.identity = self._load_or_create_identity()
        self.devices = self._load_devices()
        self._pending_pair = None  # {"code": str, "expires": float}
        self._last_seen_saved = {}  # {device_id: monotonic_ts}

    def _save_identity(self, ident: dict):
        with open(self.identity_path, "w", encoding="utf-8") as f:
            json.dump(ident, f, ensure_ascii=False, indent=2)

    def _load_or_create_identity(self) -> dict:
        ident = {}
        if os.path.isfile(self.identity_path):
            try:
                with open(self.identity_path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    ident = d
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Failed to read identity file %s: %s; regenerating.", self.identity_path, exc)
                ident = {}
        dirty = False
        defaults = {
            "pc_id": lambda: secrets.token_hex(16),
            "pc_name": lambda: socket.gethostname() or "Windows-PC",
            "sync_topic": lambda: "kpc_" + secrets.token_hex(20),
            "sync_key": lambda: base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "auth_token": lambda: secrets.token_hex(24),
            "hub_url": lambda: DEFAULT_HUB_URL,
            "hub_secret": lambda: "",
            "portal_token": lambda: "",
        }
        for k, gen in defaults.items():
            if not ident.get(k):
                ident[k] = gen()
                dirty = True
        if dirty:
            self._save_identity(ident)
        return ident

    def get_hub_url(self) -> str:
        return (self.identity.get("hub_url") or DEFAULT_HUB_URL).rstrip("/")

    def get_portal_pair_url(self) -> str:
        tok = self.identity.get("portal_token", "")
        return f"{self.get_hub_url()}/pair?k={tok}" if tok else self.get_hub_url()

    def verify_handoff_token(self, token: str, max_skew_sec: int = 90) -> bool:
        secret = self.identity.get("hub_secret") or ""
        if not secret or not token or "." not in token:
            return False
        parts = token.strip().split(".", 1)
        if len(parts) != 2:
            return False
        ts_str, got_sig = parts
        try:
            ts = int(ts_str)
        except ValueError:
            return False
        if abs(time.time() - ts) > max_skew_sec:
            return False
        msg = f"da_handoff_v1:{ts_str}".encode("utf-8")
        expected = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(got_sig.lower(), expected.lower())

    def _load_devices(self) -> list:
        if os.path.isfile(self.devices_path):
            try:
                with open(self.devices_path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, list):
                    return d
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Failed to read devices file %s: %s; resetting.", self.devices_path, exc)
        return []

    def _save_devices(self):
        with open(self.devices_path, "w", encoding="utf-8") as f:
            json.dump(self.devices, f, ensure_ascii=False, indent=2)

    # --- Tek Kullanimlik 90 Saniyelik Eslestirme Kodu ---
    def create_pairing_code(self, ttl_sec: int = 90) -> str:
        with self.lock:
            code = secrets.token_urlsafe(18)
            self._pending_pair = {"code": code, "expires": time.time() + ttl_sec}
            return code

    def complete_pairing(self, pair_code: str, device_name: str):
        with self.lock:
            p = self._pending_pair
            if not p or time.time() > p["expires"]:
                return None, "Eslestirme kodunun suresi dolmus."
            if not secrets.compare_digest(pair_code.strip(), p["code"]):
                return None, "Gecersiz eslestirme kodu."
            # Tek kullanimlik: kullanildiktan sonra sil
            self._pending_pair = None

            device_id = secrets.token_hex(8)
            device_token = secrets.token_urlsafe(32)
            now_str = datetime.now().strftime("%d.%m.%Y %H:%M")
            rec = {
                "id": device_id,
                "name": (device_name or "Android Cihaz").strip()[:48],
                "token_hash": _sha256_hex(device_token),
                "paired_at": now_str,
                "last_seen": now_str,
            }
            self.devices.append(rec)
            self._save_devices()
            return {
                "ok": True,
                "pc_id": self.identity["pc_id"],
                "pc_name": self.identity["pc_name"],
                "device_id": device_id,
                "device_token": device_token,
                "sync_topic": self.identity["sync_topic"],
                "sync_key": self.identity["sync_key"],
            }, None

    def verify_device_token(self, token: str):
        if not token:
            return None
        th = _sha256_hex(token.strip())
        now_mono = time.monotonic()
        with self.lock:
            for d in self.devices:
                if secrets.compare_digest(d.get("token_hash", ""), th):
                    d["last_seen"] = datetime.now().strftime("%d.%m.%Y %H:%M")
                    did = d.get("id", "")
                    if now_mono - self._last_seen_saved.get(did, 0.0) >= 60.0:
                        self._last_seen_saved[did] = now_mono
                        try:
                            self._save_devices()
                        except Exception:
                            pass
                    return d
        return None

    def list_devices(self) -> list:
        with self.lock:
            return [
                {"id": d["id"], "name": d["name"], "paired_at": d.get("paired_at", ""), "last_seen": d.get("last_seen", "")}
                for d in self.devices
            ]

    def revoke_device(self, device_id: str) -> bool:
        with self.lock:
            before = len(self.devices)
            self.devices = [d for d in self.devices if d["id"] != device_id]
            if len(self.devices) != before:
                self._save_devices()
                return True
            return False

    def has_paired_devices(self) -> bool:
        with self.lock:
            return len(self.devices) > 0

    # --- AES-256-GCM Sifreli Adres Yayini (ntfy.sh) ---
    def encrypt_payload(self, obj: dict) -> str:
        key = base64.b64decode(self.identity["sync_key"])
        nonce = secrets.token_bytes(12)
        pt = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, pt, None)
        return base64.b64encode(nonce + ct).decode("ascii")

    def decrypt_payload(self, b64_blob: str) -> dict:
        key = base64.b64decode(self.identity["sync_key"])
        raw = base64.b64decode(b64_blob)
        nonce, ct = raw[:12], raw[12:]
        pt = AESGCM(key).decrypt(nonce, ct, None)
        return json.loads(pt.decode("utf-8"))

    def publish_sync_beacon(self, tunnel_url: str, local_ips: list, port: int) -> tuple:
        blob = self.encrypt_payload(
            {
                "url": tunnel_url or "",
                "ips": local_ips,
                "port": port,
                "pc_name": self.identity["pc_name"],
                "ts": int(time.time()),
            }
        )
        topic_url = f"{NTFY_BASE}/{self.identity['sync_topic']}"
        req = urllib.request.Request(
            topic_url,
            data=blob.encode("ascii"),
            headers={"Title": "sync", "Cache": "yes"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return (200 <= r.status < 300), f"HTTP {r.status}"
        except Exception as e:
            return False, str(e)

    def publish_hub_beacon(self, tunnel_url: str, local_ips: list, port: int, active: bool = True, timeout: int = 8) -> tuple:
        hub_url = self.get_hub_url()
        secret = self.identity.get("hub_secret") or ""
        if not hub_url or not secret:
            return False, "disabled"
        payload = json.dumps(
            {
                "pc_id": self.identity["pc_id"],
                "pc_name": self.identity["pc_name"],
                "tunnel_url": tunnel_url or "",
                "ips": local_ips,
                "port": port,
                "active": bool(active),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{hub_url}/api/beacon",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {secret}",
                "User-Agent": "KopruPC/2.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return (200 <= r.status < 300), f"HTTP {r.status}"
        except Exception as e:
            return False, str(e)

    def publish_all_beacons(self, tunnel_url: str, local_ips: list, port: int, active: bool = True) -> dict:
        if self.get_hub_url() and self.identity.get("hub_secret"):
            hub_ok, hub_err = self.publish_hub_beacon(tunnel_url, local_ips, port, active=active)
        else:
            hub_ok, hub_err = True, "skipped"
        if active and tunnel_url:
            ntfy_ok, ntfy_err = self.publish_sync_beacon(tunnel_url, local_ips, port)
        else:
            ntfy_ok, ntfy_err = True, "skipped"
        return {
            "hub_ok": hub_ok,
            "hub_err": hub_err,
            "ntfy_ok": ntfy_ok,
            "ntfy_err": ntfy_err,
        }
