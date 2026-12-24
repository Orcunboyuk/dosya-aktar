import base64
import hashlib
import json
import logging
import os
import secrets
import socket
import threading
import time
import urllib.request
from datetime import datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
IDENTITY_PATH = os.path.join(BASE_DIR, "identity.json")
DEVICES_PATH = os.path.join(BASE_DIR, "devices.json")
NTFY_BASE = "https://ntfy.sh"


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


class SecurityManager:
    def __init__(self, base_dir: str = None):
        root = base_dir or BASE_DIR
        self.identity_path = os.path.join(root, "identity.json")
        self.devices_path = os.path.join(root, "devices.json")
        self.lock = threading.Lock()
        self.identity = self._load_or_create_identity()
        self.devices = self._load_devices()
        self._pending_pair = None  # {"code": str, "expires": float}

    def _load_or_create_identity(self) -> dict:
        if os.path.isfile(self.identity_path):
            try:
                with open(self.identity_path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and all(k in d for k in ("pc_id", "pc_name", "sync_topic", "sync_key")):
                    return d
                logger.warning("Identity file %s is missing required fields; regenerating.", self.identity_path)
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Failed to read identity file %s: %s; regenerating.", self.identity_path, exc)
        ident = {
            "pc_id": secrets.token_hex(16),
            "pc_name": socket.gethostname() or "Windows-PC",
            "sync_topic": "da_" + secrets.token_hex(20),
            "sync_key": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        }
        with open(self.identity_path, "w", encoding="utf-8") as f:
            json.dump(ident, f, ensure_ascii=False, indent=2)
        return ident

    def _load_devices(self) -> list:
        if os.path.isfile(self.devices_path):
            try:
                with open(self.devices_path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, list):
                    return d
                logger.warning("Devices file %s does not contain a JSON list; resetting.", self.devices_path)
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
        with self.lock:
            for d in self.devices:
                if secrets.compare_digest(d.get("token_hash", ""), th):
                    d["last_seen"] = datetime.now().strftime("%d.%m.%Y %H:%M")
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

    def publish_sync_beacon(self, tunnel_url: str, local_ips: list, port: int) -> bool:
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
                return 200 <= r.status < 300
        except Exception:
            return False
