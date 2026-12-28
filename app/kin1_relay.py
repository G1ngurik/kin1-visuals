# kin1 relay — сервер мессенджера и поддержки kin1 visuals 0.8.4
#
# Запуск:   python kin1_relay.py            (порт 8765, конфиг kin1_relay.json)
# Проверка: python kin1_relay.py --check-discord
#
# Что делает:
#   • мессенджер: личные сообщения, стикеры, сигнализация голосовых звонков
#     (клиенты обмениваются событиями через long-poll /api/events);
#   • поддержка: сообщения пользователей уходят в Discord-ветку support-<ник>
#     вашего сервера, ваши ответы в этой ветке возвращаются пользователю в приложение;
#   • график поддержки: 11:00–00:00 по Владивостоку (UTC+10).
#
# Зависимости: только стандартная библиотека Python 3.10+.

import argparse
import base64
import json
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RELAY_VERSION = "0.8.4"
VLAT = timezone(timedelta(hours=10))
SUPPORT_START = 11
SUPPORT_END = 24
DEFAULT_CONFIG = {
    "host": "0.0.0.0",
    "port": 8765,
    "support_start": SUPPORT_START,
    "support_end": SUPPORT_END,
    "tz_hours": 10,
    "discord": {
        "bot_token": "",
        "support_channel": "",
        "api_base": "https://discord.com/api/v10",
        "poll_sec": 3.0,
    },
}
HERE = os.path.dirname(os.path.abspath(__file__))


def data_dir():
    return os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else HERE


def load_relay_config(path=None):
    path = path or os.path.join(data_dir(), "kin1_relay.json")
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k, v in data.items():
                if k == "discord" and isinstance(v, dict):
                    cfg["discord"].update(v)
                else:
                    cfg[k] = v
    except FileNotFoundError:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
    except Exception:
        pass
    return cfg


def vlat_now(now=None):
    return datetime.fromtimestamp(time.time() if now is None else now, tz=VLAT)


def support_online(cfg, now=None):
    """Поддержка онлайн с 11:00 до 00:00 по Владивостоку."""
    h = vlat_now(now).hour
    start = int(cfg.get("support_start", SUPPORT_START))
    end = int(cfg.get("support_end", SUPPORT_END))
    if start <= end:
        return start <= h < end
    return h >= start or h < end


def support_hours_text(cfg):
    return f"{int(cfg.get('support_start', SUPPORT_START)):02d}:00–{int(cfg.get('support_end', SUPPORT_END)) % 24:02d}:00"


class Store:
    """Память релея: очередь событий, тикеты поддержки, Discord-ветки."""

    def __init__(self, path=None):
        self.path = path
        self.lock = threading.RLock()
        self.seq = 0
        self.inbox = []          # [{seq, to, ev, ts}]
        self.tickets = []        # [{id, user, text, ts, sent, thread_id}]
        self.threads = {}        # user -> {thread_id, after}
        self.presence = {}       # user -> ts
        self.load()

    def load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.seq = int(d.get("seq", 0))
            self.inbox = list(d.get("inbox", []))
            self.tickets = list(d.get("tickets", []))
            self.threads = dict(d.get("threads", {}))
        except Exception:
            pass

    def save(self):
        if not self.path:
            return
        with self.lock:
            data = {"seq": self.seq, "inbox": self.inbox[-400:], "tickets": self.tickets[-300:],
                    "threads": self.threads}
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)
        except Exception:
            pass

    def _next_seq(self):
        self.seq += 1
        return self.seq

    def push(self, user, ev, persist=True):
        with self.lock:
            ev = dict(ev)
            ev["seq"] = self._next_seq()
            ev["to"] = user
            self.inbox.append({"seq": ev["seq"], "to": user, "ev": ev, "ts": time.time()})
            self.inbox = self.inbox[-400:]
            self.seq = ev["seq"]
            if persist:
                self.save()
            return ev

    def events_after(self, user, after, limit=100):
        with self.lock:
            out = [m["ev"] for m in self.inbox if m["to"] == user and m["seq"] > after][:limit]
            return out

    def online_users(self, ttl=45.0):
        now = time.time()
        with self.lock:
            return sorted(u for u, ts in self.presence.items() if now - ts <= ttl)

    def touch(self, user):
        with self.lock:
            self.presence[user] = time.time()

    def add_ticket(self, user, text, tid=None):
        with self.lock:
            t = {"id": tid or f"t{int(time.time() * 1000)}", "user": user, "text": text,
                 "ts": time.time(), "sent": False, "thread_id": self.threads.get(user, {}).get("thread_id", "")}
            self.tickets.append(t)
            self.tickets = self.tickets[-300:]
            self.save()
            return t

    def pending_tickets(self):
        with self.lock:
            return [t for t in self.tickets if not t.get("sent")]

    def mark_sent(self, t, thread_id):
        with self.lock:
            t["sent"] = True
            t["thread_id"] = thread_id
            th = self.threads.setdefault(t["user"], {"thread_id": thread_id, "after": "0"})
            th["thread_id"] = thread_id
            self.save()


# ===================== DISCORD BOT BRIDGE =====================
class DiscordError(Exception):
    def __init__(self, status, text):
        super().__init__(f"discord {status}: {text}")
        self.status = status
        self.text = text


class DiscordREST:
    """Минимальный клиент Discord REST API (stdlib, без внешних зависимостей)."""

    def __init__(self, token, api_base="https://discord.com/api/v10", timeout=12.0):
        self.token = (token or "").strip()
        self.api_base = (api_base or "https://discord.com/api/v10").rstrip("/")
        self.timeout = timeout
        self.me = None

    def request(self, method, path, payload=None, params=None):
        url = self.api_base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Authorization": f"Bot {self.token}", "User-Agent": "kin1-relay/0.8.4",
                   "Content-Type": "application/json"}
        for attempt in range(3):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    body = r.read().decode("utf-8", "replace")
                    return json.loads(body) if body else {}
            except urllib.error.HTTPError as e:
                body = ""
                try:
                    body = e.read().decode("utf-8", "replace")
                except Exception:
                    pass
                if e.code == 429 and attempt < 2:
                    wait = 1.0
                    try:
                        wait = float(json.loads(body).get("retry_after", 1.0)) + 0.1
                    except Exception:
                        pass
                    time.sleep(min(wait, 5.0))
                    continue
                raise DiscordError(e.code, body[:300])
            except Exception as e:
                if attempt < 2:
                    time.sleep(0.6)
                    continue
                raise DiscordError(0, str(e))
        raise DiscordError(0, "unreachable")

    def identify(self):
        self.me = self.request("GET", "/users/@me")
        return self.me

    def send_message(self, channel_id, content):
        return self.request("POST", f"/channels/{channel_id}/messages", {"content": content[:1990]})

    def messages(self, channel_id, after=None, limit=50):
        params = {"limit": int(limit)}
        if after:
            params["after"] = str(after)
        res = self.request("GET", f"/channels/{channel_id}/messages", params=params)
        if isinstance(res, list):
            res.sort(key=lambda m: int(m.get("id", "0")))
        return res

    def active_threads(self, channel_id):
        res = self.request("GET", f"/channels/{channel_id}/threads/active")
        return res.get("threads", []) if isinstance(res, dict) else []

    def create_thread(self, channel_id, name):
        return self.request("POST", f"/channels/{channel_id}/threads",
                            {"name": name[:90], "type": 11, "auto_archive_duration": 10080})


def bridge_format_ticket(user, text):
    return (f"🆘 **Обращение в поддержку** · `{user}`\n"
            f"> {text[:1500]}\n"
            f"— Ответьте в этой ветке, и сообщение придёт пользователю в приложение.")


class DiscordBridge(threading.Thread):
    """Мост поддержки: тикеты → ветки Discord, ответы разработчика → пользователям."""

    def __init__(self, cfg, store):
        super().__init__(daemon=True, name="kin1-discord-bridge")
        d = cfg.get("discord", {})
        self.store = store
        self.channel = str(d.get("support_channel", "") or "").strip()
        self.poll_sec = float(d.get("poll_sec", 3.0) or 3.0)
        self.api = DiscordREST(d.get("bot_token", ""), d.get("api_base") or "https://discord.com/api/v10")
        self.enabled = bool(self.api.token and self.channel)
        self.me_id = ""
        self.stop_evt = threading.Event()
        self.state = "off" if not self.enabled else "connecting"
        self.error = ""

    def stop(self):
        self.stop_evt.set()

    def _ensure_thread(self, user):
        th = self.store.threads.get(user, {})
        if th.get("thread_id"):
            try:
                self.api.messages(th["thread_id"], limit=1)
                return th["thread_id"]
            except DiscordError:
                th["thread_id"] = ""
        name = f"support-{user}"[:90].lower()
        # ищем уже существующую ветку (например, после перезапуска сервера)
        try:
            for t in self.api.active_threads(self.channel):
                if str(t.get("name", "")).lower() == name:
                    self.store.threads.setdefault(user, {})["thread_id"] = str(t["id"])
                    return str(t["id"])
        except DiscordError:
            pass
        t = self.api.create_thread(self.channel, name)
        tid = str(t.get("id", ""))
        if not tid:
            raise DiscordError(0, "thread not created")
        self.store.threads.setdefault(user, {})["thread_id"] = tid
        return tid

    def _flush_tickets(self):
        for t in self.store.pending_tickets():
            try:
                tid = self._ensure_thread(t["user"])
                self.api.send_message(tid, bridge_format_ticket(t["user"], t["text"]))
                self.store.mark_sent(t, tid)
                self.error = ""
            except DiscordError as e:
                self.error = str(e)
                if e.status in (401, 403, 404):
                    self.state = "error"
                    return False
                continue
        return True

    def _poll_replies(self):
        now = time.time()
        for user, th in list(self.store.threads.items()):
            tid = th.get("thread_id")
            if not tid:
                continue
            try:
                msgs = self.api.messages(tid, after=th.get("after") or None)
            except DiscordError as e:
                self.error = str(e)
                continue
            for m in msgs:
                mid = str(m.get("id", "0"))
                if int(mid or 0) <= int(th.get("after") or 0):
                    continue
                th["after"] = mid
                author = m.get("author") or {}
                if str(author.get("id", "")) == self.me_id:
                    continue
                if m.get("webhook_id"):
                    continue
                text = str(m.get("content", "") or "").strip()
                if not text:
                    continue
                self.store.push(user, {"type": "support", "from": "support", "text": text,
                                       "ts": time.time(), "id": f"srv_{mid}"})
            self.store.save()

    def run(self):
        if not self.enabled:
            return
        while not self.stop_evt.is_set():
            try:
                if not self.me_id:
                    me = self.api.identify()
                    self.me_id = str(me.get("id", ""))
                    self.state = "online"
                    self.error = ""
                if self._flush_tickets():
                    self._poll_replies()
                self.state = "online" if not self.error else "degraded"
            except DiscordError as e:
                self.error = str(e)
                self.state = "error" if e.status in (401, 403) else "degraded"
            except Exception as e:  # noqa
                self.error = str(e)
                self.state = "degraded"
            self.stop_evt.wait(self.poll_sec)


# ===================== HTTP SERVER =====================
class Relay:
    def __init__(self, cfg, store, bridge=None):
        self.cfg = cfg
        self.store = store
        self.bridge = bridge
        self.cond = threading.Condition()
        self.started = time.time()

    def notify(self):
        with self.cond:
            self.cond.notify_all()

    def support_state(self):
        online = support_online(self.cfg)
        dstate = self.bridge.state if self.bridge is not None else "off"
        return {"support_online": online, "support_hours": support_hours_text(self.cfg),
                "support_start": int(self.cfg.get("support_start", SUPPORT_START)),
                "support_end": int(self.cfg.get("support_end", SUPPORT_END)),
                "tz_hours": int(self.cfg.get("tz_hours", 10)),
                "discord": dstate,
                "discord_error": (self.bridge.error if self.bridge is not None else "")[:200],
                "vlat_time": vlat_now().strftime("%H:%M")}

    def health(self):
        d = {"ok": True, "service": "kin1-relay", "version": RELAY_VERSION,
             "time": time.time(), "users": self.store.online_users()}
        d.update(self.support_state())
        return d

    def handle(self, method, path, query, body, remote=""):
        if method == "GET" and path == "/api/health":
            return 200, self.health()
        if method == "POST" and path == "/api/hello":
            user = clean_user(body.get("user"))
            if not user:
                return 400, {"ok": False, "error": "bad user"}
            self.store.touch(user)
            return 200, {"ok": True, "seq": self.store.seq, "online": self.store.online_users(),
                         **self.support_state()}
        if method == "GET" and path == "/api/events":
            user = clean_user(query.get("user", [""])[0])
            if not user:
                return 400, {"ok": False, "error": "bad user"}
            try:
                after = int(query.get("after", ["0"])[0] or 0)
            except Exception:
                after = 0
            try:
                wait = max(0.0, min(25.0, float(query.get("wait", ["0"])[0] or 0)))
            except Exception:
                wait = 0.0
            self.store.touch(user)
            evs = self.store.events_after(user, after)
            if not evs and wait > 0.0:
                deadline = time.time() + wait
                with self.cond:
                    while not evs and time.time() < deadline:
                        self.cond.wait(min(0.5, max(0.02, deadline - time.time())))
                        self.store.touch(user)
                        evs = self.store.events_after(user, after)
            return 200, {"ok": True, "events": evs, "seq": self.store.seq,
                         "online": self.store.online_users(), **self.support_state()}
        if method == "POST" and path == "/api/dm":
            src = clean_user(body.get("from"))
            dst = clean_user(body.get("to"))
            text = str(body.get("text", "") or "")[:2000]
            sticker = body.get("sticker")
            if not src or not dst:
                return 400, {"ok": False, "error": "bad user"}
            if not text.strip() and not isinstance(sticker, dict):
                return 400, {"ok": False, "error": "empty"}
            ev = {"type": "dm", "from": src, "to": dst, "text": text, "ts": float(body.get("ts") or time.time()),
                  "id": str(body.get("id") or f"m{int(time.time() * 1000)}")}
            if isinstance(sticker, dict):
                ev["sticker"] = sanitize_sticker(sticker)
            out = self.store.push(dst, ev)
            self.notify()
            return 200, {"ok": True, "seq": out["seq"], "id": ev["id"]}
        if method == "POST" and path == "/api/call":
            src = clean_user(body.get("from"))
            dst = clean_user(body.get("to"))
            action = str(body.get("action", ""))
            if not src or not dst or action not in ("invite", "accept", "decline", "end", "busy"):
                return 400, {"ok": False, "error": "bad call"}
            ev = {"type": "call", "action": action, "from": src, "to": dst, "call_id": str(body.get("call_id", "")),
                  "ts": float(body.get("ts") or time.time())}
            for k in ("host", "port"):
                if k in body:
                    ev[k] = body[k]
            if action in ("invite", "accept") and remote:
                ev["ip"] = remote
            out = self.store.push(dst, ev)
            self.notify()
            return 200, {"ok": True, "seq": out["seq"]}
        if method == "POST" and path == "/api/support":
            user = clean_user(body.get("from"))
            text = str(body.get("text", "") or "").strip()[:2000]
            if not user or not text:
                return 400, {"ok": False, "error": "bad request"}
            tid = str(body.get("id") or f"u{int(time.time() * 1000)}")
            ticket = self.store.add_ticket(user, text, tid)
            online = support_online(self.cfg)
            self.store.push(user, {"type": "support_ack", "id": tid, "online": online,
                                   "ts": time.time(), "from": "support"})
            self.notify()
            if not online:
                hrs = support_hours_text(self.cfg)
                self.store.push(user, {"type": "support", "from": "support", "id": f"auto_{tid}",
                                       "text": f"Сейчас вне графика поддержки ({hrs} по Владивостоку). "
                                               f"Сообщение сохранено и придёт оператору — ответ появится здесь.",
                                       "ts": time.time(), "auto": True})
                self.notify()
            return 200, {"ok": True, "ticket": {"id": tid, "ts": ticket["ts"]},
                         "online": online, "hours": support_hours_text(self.cfg)}
        if method == "POST" and path == "/api/ping":
            user = clean_user(body.get("user"))
            if user:
                self.store.touch(user)
            return 200, {"ok": True, "seq": self.store.seq, "online": self.store.online_users(),
                         **self.support_state()}
        if method == "GET" and path == "/api/support/status":
            return 200, {"ok": True, **self.support_state()}
        return 404, {"ok": False, "error": "not found"}


def clean_user(u):
    u = str(u or "").strip()[:32]
    return u if u and all(c.isalnum() or c in "_-" for c in u) else ""


def sanitize_sticker(s):
    out = {"glyph": str(s.get("glyph", "❄"))[:4], "label": str(s.get("label", ""))[:24],
           "bg": str(s.get("bg", "#1f3b5c"))[:9], "fg": str(s.get("fg", "#ffffff"))[:9],
           "kind": str(s.get("kind", "builtin"))[:12]}
    return out


def make_handler(relay):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, obj):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            try:
                self.wfile.write(raw)
            except Exception:
                pass

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            try:
                code, obj = relay.handle("GET", u.path, q, {}, self.client_address[0])
            except Exception as e:  # noqa
                code, obj = 500, {"ok": False, "error": str(e)}
            self._send(code, obj)

        def do_POST(self):
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            try:
                n = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(min(n, 256 * 1024)) if n else b""
                body = json.loads(raw.decode("utf-8")) if raw else {}
                if not isinstance(body, dict):
                    body = {}
            except Exception:
                body = {}
            try:
                code, obj = relay.handle("POST", u.path, q, body, self.client_address[0])
            except Exception as e:  # noqa
                code, obj = 500, {"ok": False, "error": str(e)}
            self._send(code, obj)

    return Handler


def make_server(cfg, store=None, bridge=None, host=None, port=None, start_bridge=True):
    store = store or Store(os.path.join(data_dir(), "kin1_relay_data.json"))
    relay = Relay(cfg, store, None)
    if bridge is None and start_bridge:
        bridge = DiscordBridge(cfg, store)
    relay.bridge = bridge
    if bridge is not None and start_bridge:
        bridge.start()
    srv = ThreadingHTTPServer((host or cfg.get("host", "0.0.0.0"), int(port or cfg.get("port", 8765))), make_handler(relay))
    srv.daemon_threads = True
    srv.relay = relay
    return srv


def main():
    ap = argparse.ArgumentParser(description="kin1 relay — мессенджер и поддержка kin1 visuals")
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--config", default=None)
    ap.add_argument("--check-discord", action="store_true", help="проверить токен и канал Discord-бота")
    args = ap.parse_args()
    cfg = load_relay_config(args.config)
    if args.check_discord:
        d = cfg["discord"]
        api = DiscordREST(d.get("bot_token", ""), d.get("api_base") or "https://discord.com/api/v10")
        if not api.token:
            print("Токен не задан: впиши discord.bot_token в kin1_relay.json")
            return 2
        try:
            me = api.identify()
            print("OK: бот", me.get("username"), "id", me.get("id"))
            ch = str(d.get("support_channel", "") or "")
            if ch:
                info = api.request("GET", f"/channels/{ch}")
                print("OK: канал #" + str(info.get("name")), "id", info.get("id"))
            else:
                print("ВНИМАНИЕ: support_channel не задан")
            return 0
        except DiscordError as e:
            print("ОШИБКА Discord:", e)
            return 1
    host = args.host if args.host is not None else cfg.get("host", "0.0.0.0")
    port = args.port if args.port is not None else int(cfg.get("port", 8765))
    srv = make_server(cfg, host=host, port=port)
    print(f"kin1 relay {RELAY_VERSION} слушает http://{host}:{port}")
    print("Поддержка онлайн:", "да" if support_online(cfg) else "нет", f"({support_hours_text(cfg)} ВЛД)")
    print("Discord-мост:", "включён" if srv.relay.bridge.enabled else "выключен (заполни kin1_relay.json)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if srv.relay.bridge is not None:
            srv.relay.bridge.stop()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
