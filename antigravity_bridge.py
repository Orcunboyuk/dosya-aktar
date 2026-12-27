import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.S)
BRAIN_DIR = os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "brain")


def _extract_user_text(raw: str) -> str:
    if not raw:
        return ""
    m = USER_REQ_RE.search(raw)
    if m:
        return m.group(1).strip()
    return raw.strip()


def _fmt_ts(iso_str: str, mtime: float = 0.0) -> str:
    if iso_str:
        try:
            dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00")).astimezone()
            now = datetime.now().astimezone()
            return dt.strftime("%H:%M") if dt.date() == now.date() else dt.strftime("%d.%m %H:%M")
        except Exception:
            pass
    if mtime:
        dt = datetime.fromtimestamp(mtime)
        return dt.strftime("%H:%M") if dt.date() == datetime.now().date() else dt.strftime("%d.%m %H:%M")
    return ""


def _read_full_line_content(full_path: str, target_idx: int) -> str:
    if not os.path.isfile(full_path):
        return ""
    try:
        with open(full_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if f'"step_index":{target_idx}' in line or f'"step_index": {target_idx}' in line:
                    o = json.loads(line)
                    if o.get("step_index") == target_idx:
                        return str(o.get("content") or "")
    except Exception:
        pass
    return ""


def _clean_preview(text: str, limit: int = 90) -> str:
    s = " ".join((text or "").split())
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _clean_search_query(text: str) -> str:
    raw = (text or "").strip()
    # If message starts with a Windows file path, use the basename instead of "C:\Users\..."
    m_path = re.match(r"^[A-Za-z]:\\(?:[^\\\s]+\\)*([^\\\s]+)", raw)
    if m_path:
        rest = raw[m_path.end():].strip()
        cand = m_path.group(1)
        cand = re.sub(r"[_]+", " ", os.path.splitext(cand)[0]).strip()
        if cand:
            return " ".join(cand.split()[:3])[:32].strip()
        raw = rest
    s = re.sub(r"[·•—–|:;,!?#*>`\[\]()\\]+", " ", raw)
    s = " ".join(s.split()).strip()
    if not s:
        return ""
    parts = s.split()
    if re.match(r"^\d+/\d+$", parts[0]):
        return parts[0]
    out = " ".join(parts[:3]).strip()
    return out[:32].strip()

DEFAULT_EXE_CANDIDATES = (
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Antigravity", "Antigravity.exe"),
    os.path.join(os.environ.get("PROGRAMFILES", ""), "Antigravity", "Antigravity.exe"),
)

DEFAULT_MODELS = (
    "Gemini Neon (High)",
    "Gemini Helium (High)",
    "Gemini Carbon (High)",
    "Gemini Hydrogen (High)",
    "Orchestrator",
    "Gemini Neon (Extra)",
    "Gemini Helium (Extra)",
    "Gemini Hydrogen (Extra)",
    "Gemini Neon (Medium)",
    "Gemini Helium (Medium)",
    "Gemini Carbon (Medium)",
    "Gemini Hydrogen (Medium)",
    "Gemini Neon (Low)",
    "Gemini Helium (Low)",
    "Gemini Carbon (Low)",
    "Gemini Hydrogen (Low)",
)


def find_antigravity_exe(configured_path: str = "") -> str:
    if configured_path and os.path.isfile(configured_path):
        return configured_path
    for p in DEFAULT_EXE_CANDIDATES:
        if p and os.path.isfile(p):
            return p
    found = shutil.which("Antigravity.exe") or shutil.which("antigravity")
    return found or ""


def is_process_running(image_name: str = "Antigravity.exe") -> bool:
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        out = subprocess.check_output(
            ["tasklist", "/FI", f"IMAGENAME eq {image_name}", "/NH"],
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=flags,
            timeout=5,
        )
        return image_name.lower() in out.lower()
    except Exception:
        return False


def _find_antigravity_hwnd():
    """Find main visible top-level Antigravity window handle on Windows."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    matches = []

    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _get_exe_basename(pid: int) -> str:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(512)
            size = wintypes.DWORD(512)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return os.path.basename(buf.value).lower()
            return ""
        finally:
            kernel32.CloseHandle(h)

    def _cb(hwnd, _lparam):
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        tbuf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, tbuf, length + 1)
        title = tbuf.value.strip()
        if not title:
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        exe_name = _get_exe_basename(pid.value)
        if exe_name == "antigravity.exe":
            matches.append((hwnd, title))
        return True

    user32.EnumWindows(EnumProc(_cb), 0)
    if not matches:
        return None, ""
    # Prefer a window whose title includes Antigravity
    for hwnd, title in matches:
        if "antigravity" in title.lower():
            return hwnd, title
    return matches[0]


def _grab_window_center_sample(hwnd):
    """Capture a tiny grayscale sample of Antigravity window center-top to verify Ctrl+K modal opened."""
    try:
        import ctypes
        from ctypes import wintypes
        import mss
        from PIL import Image

        rect = wintypes.RECT()
        if not ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            return None
        w = rect.right - rect.left
        h = rect.bottom - rect.top
        if w < 200 or h < 200:
            return None
        # Sample center-upper region where the Conversations search modal renders
        left = max(0, int(rect.left + w * 0.22))
        top = max(0, int(rect.top + h * 0.10))
        width = max(100, int(w * 0.56))
        height = max(100, int(h * 0.42))
        box = {"left": left, "top": top, "width": width, "height": height}
        with mss.mss() as sct:
            raw = sct.grab(box)
            img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX").convert("L").resize((64, 36))
            return list(img.getdata())
    except Exception:
        return None


def _sample_diff(a, b) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(abs(x - y) for x, y in zip(a, b)) / len(a)


def _is_hwnd_foreground(hwnd) -> bool:
    try:
        import ctypes
        return bool(hwnd) and ctypes.windll.user32.GetForegroundWindow() == hwnd
    except Exception:
        return False


def _release_modifiers():
    try:
        import ctypes
        u32 = ctypes.windll.user32
        for vk in (0x10, 0x11, 0x12):  # Shift, Ctrl, Alt
            u32.keybd_event(vk, u32.MapVirtualKeyW(vk, 0), 2, 0)
    except Exception:
        pass


def focus_antigravity_window() -> tuple:
    import ctypes

    hwnd, title = _find_antigravity_hwnd()
    if not hwnd:
        return False, ""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    SW_RESTORE = 9
    try:
        try:
            user32.SetProcessDPIAware()
        except Exception:
            pass
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, SW_RESTORE)
            time.sleep(0.25)
        fg_hwnd = user32.GetForegroundWindow()
        if fg_hwnd == hwnd:
            return True, title
        fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
        cur_tid = kernel32.GetCurrentThreadId()
        attached = False
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(fg_tid, cur_tid, True))
        try:
            # Standard Windows Alt-tap unlock so background pythonw can bring window forward
            user32.keybd_event(0x12, user32.MapVirtualKeyW(0x12, 0), 0, 0)
            user32.keybd_event(0x12, user32.MapVirtualKeyW(0x12, 0), 2, 0)
            user32.BringWindowToTop(hwnd)
            user32.SetForegroundWindow(hwnd)
        finally:
            if attached:
                user32.AttachThreadInput(fg_tid, cur_tid, False)
        time.sleep(0.15)
        return bool(user32.GetForegroundWindow() == hwnd), title
    except Exception:
        return False, title


class AntigravityBridge:
    def __init__(self, config: dict, input_ctrl, sysmgr):
        self.config = config
        self.ctrl = input_ctrl
        self.sysmgr = sysmgr
        self._lock = threading.Lock()
        self._last_conv_id = ""
        self._last_target = ""
        # Optional explicit ConversationService session info (never scraped from other processes)
        self._ls_address = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
        self._csrf_token = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
        self._project_id = os.environ.get("ANTIGRAVITY_PROJECT_ID", "").strip()

    def register_api_session(self, ls_address: str, csrf_token: str, project_id: str = ""):
        with self._lock:
            self._ls_address = (ls_address or "").strip()
            self._csrf_token = (csrf_token or "").strip()
            self._project_id = (project_id or "").strip()

    def _api_creds(self):
        with self._lock:
            addr = self._ls_address or os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
            tok = self._csrf_token or os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
            pid = self._project_id or os.environ.get("ANTIGRAVITY_PROJECT_ID", "").strip()
        return addr, tok, pid

    def status(self) -> dict:
        exe = find_antigravity_exe(self.config.get("antigravity_exe", ""))
        running = is_process_running("Antigravity.exe")
        hwnd, title = _find_antigravity_hwnd() if running else (None, "")
        addr, tok, pid = self._api_creds()
        agy = shutil.which("agy")
        return {
            "installed": bool(exe),
            "exe_path": exe,
            "running": running,
            "window_found": bool(hwnd),
            "window_title": title,
            "api_configured": bool(addr and tok),
            "project_id": pid,
            "agy_cli": bool(agy),
            "models": list(DEFAULT_MODELS),
        }

    def launch(self, workspace: str = "") -> dict:
        exe = find_antigravity_exe(self.config.get("antigravity_exe", ""))
        if not exe:
            return {"ok": False, "error": "Antigravity.exe bulunamadi."}

        ws = (workspace or "").strip()
        if ws and not os.path.isdir(ws):
            return {"ok": False, "error": "Gecersiz klasor yolu."}

        if not ws and is_process_running("Antigravity.exe"):
            focused, title = focus_antigravity_window()
            if focused:
                return {"ok": True, "launched": False, "focused": True, "window_title": title}

        args = [exe]
        if ws:
            args.append(ws)
        try:
            subprocess.Popen(args, close_fds=True)
        except Exception as e:
            return {"ok": False, "error": str(e)}

        # Wait briefly for window to appear and focus it
        for _ in range(20):
            time.sleep(0.5)
            focused, title = focus_antigravity_window()
            if focused:
                return {"ok": True, "launched": True, "focused": True, "window_title": title}
        return {"ok": True, "launched": True, "focused": False, "window_title": ""}

    def _rpc(self, method: str, payload: dict) -> dict:
        addr, tok, _ = self._api_creds()
        if not addr or not tok:
            raise RuntimeError("ConversationService API yapilandirilmamis.")
        url = f"http://{addr}/product.v1.ConversationService/{method}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
                "x-antigravity-csrf-token": tok,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            raise RuntimeError(f"ConversationService/{method} HTTP {e.code}: {detail}")

    def _brain_transcript_path(self, conv_id: str) -> str:
        if not UUID_RE.match(conv_id or ""):
            return ""
        return os.path.join(BRAIN_DIR, conv_id, ".system_generated", "logs", "transcript.jsonl")

    def _list_brain_ids(self) -> set:
        if not os.path.isdir(BRAIN_DIR):
            return set()
        out = set()
        try:
            for name in os.listdir(BRAIN_DIR):
                if UUID_RE.match(name) and os.path.isfile(os.path.join(BRAIN_DIR, name, ".system_generated", "logs", "transcript.jsonl")):
                    out.add(name)
        except Exception:
            pass
        return out

    def _summarize_transcript(self, conv_id: str, tp: str, mtime: float) -> dict:
        first_user = ""
        last_role = ""
        last_text = ""
        last_iso = ""
        last_type = ""
        last_has_text = False
        msg_count = 0
        try:
            with open(tp, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        o = json.loads(line)
                    except Exception:
                        continue
                    typ = o.get("type", "")
                    last_type = typ
                    last_has_text = False
                    if typ == "USER_INPUT":
                        txt = _extract_user_text(str(o.get("content") or ""))
                        if txt:
                            msg_count += 1
                            if not first_user:
                                first_user = txt
                            last_role = "user"
                            last_text = txt
                            last_iso = str(o.get("created_at") or "")
                            last_has_text = True
                    elif typ == "PLANNER_RESPONSE":
                        txt = str(o.get("content") or "").strip()
                        if txt:
                            msg_count += 1
                            last_role = "assistant"
                            last_text = txt
                            last_iso = str(o.get("created_at") or "")
                            last_has_text = True
        except Exception:
            return None
        if msg_count == 0 and not first_user:
            return None
        age = max(0.0, time.time() - mtime)
        busy = age <= 45.0 and not (last_type == "PLANNER_RESPONSE" and last_has_text)
        title = _clean_preview(first_user, 64) or f"Sohbet {conv_id[:8]}"
        search_q = _clean_search_query(first_user)
        return {
            "id": conv_id,
            "title": title,
            "search_query": search_q,
            "last_role": last_role,
            "last_preview": _clean_preview(last_text, 92),
            "msg_count": msg_count,
            "active": age <= 60.0 or busy,
            "busy": busy,
            "runState": "RUN_STATE_RUNNING" if busy else "RUN_STATE_IDLE",
            "updateTime": _fmt_ts(last_iso, mtime),
            "mtime": mtime,
            "source": "transcript",
        }

    def list_conversations(self, page_size: int = 25) -> dict:
        limit = max(1, min(50, int(page_size)))
        api_map = {}
        api_ok = False
        addr, tok, _ = self._api_creds()
        if addr and tok:
            try:
                res = self._rpc("ListConversations", {"pageSize": limit, "includeArchived": False})
                api_ok = True
                for c in res.get("conversations", []):
                    cid = c.get("id", "")
                    if not cid:
                        continue
                    ann = c.get("annotations") or {}
                    st = c.get("state") or {}
                    api_map[cid] = {
                        "title": ann.get("title") or st.get("summary") or "",
                        "runState": st.get("runState", ""),
                        "updateTime": st.get("updateTime", ""),
                    }
            except Exception:
                pass

        items = []
        if os.path.isdir(BRAIN_DIR):
            entries = []
            try:
                for name in os.listdir(BRAIN_DIR):
                    if not UUID_RE.match(name):
                        continue
                    tp = os.path.join(BRAIN_DIR, name, ".system_generated", "logs", "transcript.jsonl")
                    if os.path.isfile(tp):
                        entries.append((os.path.getmtime(tp), name, tp))
            except Exception:
                pass
            entries.sort(reverse=True)
            for mt, cid, tp in entries[:limit + 10]:
                row = self._summarize_transcript(cid, tp, mt)
                if not row:
                    continue
                if cid in api_map:
                    am = api_map[cid]
                    if am["title"]:
                        row["title"] = am["title"]
                        row["search_query"] = _clean_search_query(am["title"])
                    if am["runState"]:
                        row["runState"] = am["runState"]
                        row["busy"] = am["runState"] == "RUN_STATE_RUNNING"
                        row["active"] = row["active"] or row["busy"]
                    row["source"] = "api+transcript"
                items.append(row)
                if len(items) >= limit:
                    break

        return {
            "ok": True,
            "api_configured": api_ok,
            "conversations": items,
        }

    def read_conversation(self, conv_id: str, max_messages: int = 50) -> dict:
        tp = self._brain_transcript_path(conv_id)
        if not tp or not os.path.isfile(tp):
            return {"ok": False, "error": "Sohbet kaydi bulunamadi."}
        full_tp = os.path.join(BRAIN_DIR, conv_id, ".system_generated", "logs", "transcript_full.jsonl")
        mtime = os.path.getmtime(tp)
        first_user = ""
        msgs = []
        last_type = ""
        last_has_text = False
        try:
            with open(tp, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        o = json.loads(line)
                    except Exception:
                        continue
                    typ = o.get("type", "")
                    last_type = typ
                    last_has_text = False
                    trunc = o.get("truncated_fields") or []
                    content = str(o.get("content") or "")
                    if "content" in trunc and isinstance(o.get("step_index"), int):
                        full_c = _read_full_line_content(full_tp, o["step_index"])
                        if full_c:
                            content = full_c
                    if typ == "USER_INPUT":
                        txt = _extract_user_text(content)
                        if txt:
                            if not first_user:
                                first_user = txt
                            msgs.append({
                                "role": "user",
                                "text": txt,
                                "ts": _fmt_ts(str(o.get("created_at") or ""), mtime),
                            })
                            last_has_text = True
                    elif typ == "PLANNER_RESPONSE":
                        txt = content.strip()
                        if txt:
                            msgs.append({
                                "role": "assistant",
                                "text": txt,
                                "ts": _fmt_ts(str(o.get("created_at") or ""), mtime),
                                "model": str(o.get("model") or ""),
                            })
                            last_has_text = True
        except Exception as e:
            return {"ok": False, "error": str(e)}

        age = max(0.0, time.time() - mtime)
        busy = age <= 45.0 and not (last_type == "PLANNER_RESPONSE" and last_has_text)
        title = _clean_preview(first_user, 64) or f"Sohbet {conv_id[:8]}"
        search_q = _clean_search_query(first_user)
        if max_messages > 0 and len(msgs) > max_messages:
            msgs = msgs[-max_messages:]
        return {
            "ok": True,
            "id": conv_id,
            "title": title,
            "search_query": search_q,
            "busy": busy,
            "mtime": mtime,
            "total_returned": len(msgs),
            "messages": msgs,
        }

    def get_search_query_for_id(self, conv_id: str) -> str:
        if not UUID_RE.match(conv_id or ""):
            return ""
        tp = self._brain_transcript_path(conv_id)
        if not tp or not os.path.isfile(tp):
            return ""
        row = self._summarize_transcript(conv_id, tp, os.path.getmtime(tp))
        return (row or {}).get("search_query", "")

    def create_conversation_api(self, prompt: str, title: str = "", model: str = "Gemini Helium (High)", project_id: str = "") -> dict:
        text = (prompt or "").strip()
        if not text:
            return {"ok": False, "error": "Mesaj bos olamaz."}
        _, _, default_pid = self._api_creds()
        payload = {
            "model": model if model in DEFAULT_MODELS else "Gemini Helium (High)",
            "tags": ["koprupc-remote"],
            "prompt": [{"text": text}],
        }
        if title.strip():
            payload["title"] = title.strip()[:80]
        pid = (project_id or default_pid).strip()
        if pid:
            payload["projectId"] = pid
        try:
            res = self._rpc("CreateConversation", payload)
            conv = res.get("conversation") or {}
            return {
                "ok": True,
                "mode": "api",
                "conversation_id": conv.get("id", ""),
                "title": (conv.get("annotations") or {}).get("title") or title or "",
            }
        except Exception as e:
            return {"ok": False, "mode": "api", "error": str(e)}

    def _open_ctrl_k_and_select(self, hwnd, target: str) -> tuple:
        """Safely open Ctrl+K Conversations modal, verify modal opened, select result, and verify switch."""
        _, before_title = _find_antigravity_hwnd()
        _release_modifiers()
        opened = False
        last_reason = "bilinmiyor"
        for attempt in range(3):
            if attempt > 0:
                self.ctrl.key_combo(["esc"])
                time.sleep(0.25)
            focused, _ = focus_antigravity_window()
            if not _is_hwnd_foreground(hwnd):
                last_reason = f"fg=False (focused={focused})"
                time.sleep(0.35)
                continue
            before = _grab_window_center_sample(hwnd)
            if before is None:
                last_reason = "before_sample=None"
                continue
            self.ctrl.key_combo(["ctrl", "k"])
            time.sleep(0.85 if attempt == 0 else 1.05)
            after = _grab_window_center_sample(hwnd)
            if after is None:
                last_reason = "after_sample=None"
                continue
            diff = _sample_diff(before, after)
            if diff >= 3.5:
                opened = True
                break
            last_reason = f"diff={diff:.2f}"
        if not opened:
            return False, f"Sohbet arama penceresi (Ctrl+K) acilamadi ({last_reason}) — yanlis sohbete yazilmamasi icin durduruldu. Acil Yaz butonunu kullanabilirsin."

        # Type query, wait for React filter, then Down+Up+Enter (locks activeIndex in Antigravity!)
        self.ctrl.type_text(target, shift_enter_for_newline=False)
        time.sleep(0.9)
        self.ctrl.key_combo(["down"])
        time.sleep(0.15)
        self.ctrl.key_combo(["up"])
        time.sleep(0.15)
        self.ctrl.key_combo(["enter"])
        time.sleep(1.0)

        _, new_title = _find_antigravity_hwnd()
        if not (self._title_matches_target(new_title, target) or (new_title and before_title and new_title != before_title)):
            # Give Electron slightly more time to update title on busy CPU
            time.sleep(0.6)
            _, new_title = _find_antigravity_hwnd()
        if self._title_matches_target(new_title, target) or (new_title and before_title and new_title != before_title):
            return True, ""

        # Fallback: reopen Ctrl+K, type query, click first result row directly
        import ctypes
        from ctypes import wintypes

        self.ctrl.key_combo(["esc"])
        time.sleep(0.25)
        self.ctrl.key_combo(["ctrl", "k"])
        time.sleep(0.85)
        self.ctrl.type_text(target, shift_enter_for_newline=False)
        time.sleep(0.9)
        rect = wintypes.RECT()
        if ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            cx = int(rect.left + (rect.right - rect.left) * 0.45)
            cy = int(rect.top + (rect.bottom - rect.top) * 0.33)
            u32 = ctypes.windll.user32
            u32.SetCursorPos(cx, cy)
            time.sleep(0.1)
            u32.mouse_event(0x0002, 0, 0, 0, 0)
            u32.mouse_event(0x0004, 0, 0, 0, 0)
            time.sleep(1.0)
        _, final_title = _find_antigravity_hwnd()
        if self._title_matches_target(final_title, target) or (final_title and before_title and final_title != before_title):
            return True, ""
        return False, f"Hedef sohbete gecilemedi (acik pencere: {final_title!r}, hedef: {target!r}). Yanlis sohbete yazilmamasi icin durduruldu."

    def _title_matches_target(self, win_title: str, target: str) -> bool:
        def _norm(s: str) -> str:
            s = (s or "").strip().lower().replace("ı", "i").replace("i\u0307", "i")
            if s.endswith("..."):
                s = s[:-3].strip()
            s = re.sub(r"[^a-z0-9ğüşöç/.\s]", " ", s)
            return " ".join(s.split())

        wt = _norm(win_title)
        tl = _norm(target)
        if not wt or not tl:
            return False
        if tl.startswith(wt[:14]) or wt.startswith(tl[:12]):
            return True
        # Compact check (matches "hw info" <-> "hwinfo")
        w_comp = wt.replace(" ", "")
        t_comp = tl.replace(" ", "")
        if len(t_comp) >= 5 and (t_comp[:6] in w_comp or w_comp[:6] in t_comp):
            return True
        # Token overlap check (handles sidebar title vs first user prompt word order)
        w_toks = {t for t in wt.split() if len(t) >= 4}
        t_toks = {t for t in tl.split() if len(t) >= 4}
        if w_toks and t_toks and (w_toks & t_toks):
            return True
        # Also match leading ratio like "19/20"
        if wt.split() and tl.split() and wt.split()[0] == tl.split()[0] and len(wt.split()[0]) >= 3:
            return True
        return False

    def send_direct_active(self, text: str, send_enter: bool = True) -> dict:
        """Emergency direct send to whichever Antigravity chat is currently open (skips Ctrl+K)."""
        msg = (text or "").strip()
        if not msg:
            return {"ok": False, "error": "Mesaj bos olamaz."}
        launched = False
        if not is_process_running("Antigravity.exe"):
            res = self.launch()
            if not res.get("ok"):
                return res
            launched = bool(res.get("launched"))
            time.sleep(1.8)
        hwnd, win_title = _find_antigravity_hwnd()
        focus_antigravity_window()
        time.sleep(0.25)
        _release_modifiers()
        self.ctrl.key_combo(["ctrl", "l"])
        time.sleep(0.3)
        self.ctrl.type_text(msg, shift_enter_for_newline=True)
        if send_enter:
            time.sleep(0.22)
            self.ctrl.key_combo(["enter"])
        return {
            "ok": True,
            "mode": "direct",
            "launched": launched,
            "used_ctrl_k": False,
            "window_title": win_title,
            "sent_enter": bool(send_enter),
        }

    def open_chat_ui(self, target_chat: str, conversation_id: str = "") -> dict:
        target = (target_chat or "").strip()
        if not target:
            return {"ok": False, "error": "Sohbet adi bos olamaz."}
        if not is_process_running("Antigravity.exe"):
            res = self.launch()
            if not res.get("ok"):
                return res
            time.sleep(1.8)
        hwnd, win_title = _find_antigravity_hwnd()
        focused, win_title = focus_antigravity_window()
        if not focused or not hwnd:
            return {"ok": False, "error": "Antigravity penceresi bulunamadi."}
        ok, err = self._open_ctrl_k_and_select(hwnd, target)
        if not ok:
            return {"ok": False, "error": err}
        with self._lock:
            self._last_conv_id = (conversation_id or "").strip()
            self._last_target = target.lower()
        return {"ok": True, "mode": "ui", "target_chat": target, "window_title": win_title}

    def _window_matches_target(self, win_title: str, conv_id: str, target: str) -> bool:
        wt = (win_title or "").strip().lower()
        if wt.endswith("..."):
            wt = wt[:-3].strip()
        with self._lock:
            last_cid = self._last_conv_id
            last_tgt = self._last_target
        if conv_id and last_cid and conv_id == last_cid:
            return True
        if target and last_tgt and target.lower() == last_tgt:
            return True
        if wt and len(wt) >= 6 and target:
            tl = target.lower()
            if tl.startswith(wt[:14]) or wt.startswith(tl[:12]):
                return True
            w_first = re.sub(r"[^a-z0-9ğüşöçı]", "", wt.split()[0]) if wt.split() else ""
            t_first = re.sub(r"[^a-z0-9ğüşöçı]", "", tl.split()[0]) if tl.split() else ""
            if len(w_first) >= 5 and w_first == t_first:
                return True
        return False

    def send_via_ui(
        self,
        text: str,
        new_chat: bool = False,
        target_chat: str = "",
        conversation_id: str = "",
        focus_input: bool = True,
        send_enter: bool = True,
    ) -> dict:
        msg = (text or "").strip()
        if not msg:
            return {"ok": False, "error": "Mesaj bos olamaz."}

        before_ids = self._list_brain_ids() if new_chat else set()
        launched = False
        if not is_process_running("Antigravity.exe"):
            res = self.launch()
            if not res.get("ok"):
                return res
            launched = bool(res.get("launched"))
            with self._lock:
                self._last_conv_id = ""
                self._last_target = ""
            time.sleep(1.8)
        else:
            focus_antigravity_window()
            time.sleep(0.2)

        hwnd, win_title = _find_antigravity_hwnd()
        focused, win_title = focus_antigravity_window()
        if not focused or not hwnd:
            return {"ok": False, "error": "Antigravity penceresi bulunamadi veya one getirilemedi."}

        target = (target_chat or "").strip()
        if not target and conversation_id:
            target = self.get_search_query_for_id(conversation_id)
        if not new_chat and conversation_id and not target:
            return {"ok": False, "error": "Bu sohbetin aranabilir basligi yok — yanlis sohbete yazilmamasi icin durduruldu."}

        used_ctrl_k = False
        if new_chat:
            _release_modifiers()
            self.ctrl.key_combo(["ctrl", "n"])
            time.sleep(0.8)
        elif target and not launched and self._window_matches_target(win_title, conversation_id, target):
            # Same conversation is already open — skip Ctrl+K!
            _release_modifiers()
            self.ctrl.key_combo(["ctrl", "l"])
            time.sleep(0.3)
        elif target:
            used_ctrl_k = True
            ok, err = self._open_ctrl_k_and_select(hwnd, target)
            if not ok:
                return {"ok": False, "error": err}
            _release_modifiers()
            self.ctrl.key_combo(["ctrl", "l"])
            time.sleep(0.35)
        elif focus_input:
            _release_modifiers()
            self.ctrl.key_combo(["ctrl", "l"])
            time.sleep(0.3)

        self.ctrl.type_text(msg, shift_enter_for_newline=True)
        if send_enter:
            time.sleep(0.22)
            self.ctrl.key_combo(["enter"])

        detected_id = conversation_id
        if new_chat and send_enter:
            deadline = time.time() + 5.0
            while time.time() < deadline:
                time.sleep(0.5)
                new_ids = self._list_brain_ids() - before_ids
                if new_ids:
                    best = max(
                        new_ids,
                        key=lambda cid: os.path.getmtime(self._brain_transcript_path(cid)),
                    )
                    detected_id = best
                    break

        with self._lock:
            self._last_conv_id = (detected_id or "").strip()
            if not new_chat and target:
                self._last_target = target.lower()
            elif new_chat:
                self._last_target = ""

        return {
            "ok": True,
            "mode": "ui",
            "launched": launched,
            "used_ctrl_k": used_ctrl_k,
            "window_title": win_title,
            "new_chat": bool(new_chat),
            "target_chat": target,
            "conversation_id": detected_id,
            "sent_enter": bool(send_enter),
        }
