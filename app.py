"""
Maya accounts + key generator, Vercel root app.py (WSGI). No api/ folder needed.

Environment variables (Vercel dashboard):
  ADMIN_TOKEN, UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN
Routes: /  and /admin.html (admin page), /api/... (JSON API used by the APK and the admin page)
Rules: one username/password = one login. One key = one login. Time = what the admin set.
"""
import asyncio
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.request
from urllib.parse import urlparse, parse_qs

try:
    from zoneinfo import ZoneInfo
except ImportError:  # very old Python
    ZoneInfo = None

UPSTASH_URL = os.environ.get("UPSTASH_REDIS_REST_URL", "")
UPSTASH_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
HERE = os.path.dirname(os.path.abspath(__file__))

DAY = 86_400_000
UNIT_MS = {"minutes": 60_000, "hours": 3_600_000, "days": 86_400_000}
USER_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
KEY_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


# ---------- storage (Upstash Redis REST) ----------
def redis_cmd(args):
    if not UPSTASH_URL or not UPSTASH_TOKEN:
        raise RuntimeError("UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN set nahi hain")
    req = urllib.request.Request(
        UPSTASH_URL, data=json.dumps(args).encode("utf-8"), method="POST",
        headers={"Authorization": "Bearer " + UPSTASH_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        j = json.loads(r.read().decode("utf-8"))
    if j.get("error"):
        raise RuntimeError(j["error"])
    return j.get("result")


def get_json(key):
    v = redis_cmd(["GET", key])
    return json.loads(v) if v else None


def set_json(key, obj):
    redis_cmd(["SET", key, json.dumps(obj)])


# ---------- helpers ----------
def now_ms():
    return int(time.time() * 1000)


def hash_password(password, salt_hex):
    # same parameters as the Node version, so old accounts keep working
    return hashlib.scrypt(password.encode("utf-8"), salt=salt_hex.encode("utf-8"),
                          n=16384, r=8, p=1, dklen=64).hex()


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def make_key():
    part = lambda: "".join(secrets.choice(KEY_CHARS) for _ in range(4))
    return "MAYA-" + part() + "-" + part() + "-" + part()


def create_account(username, password, expires):
    salt = secrets.token_hex(16)
    set_json("acc:" + username, {"hash": hash_password(password, salt), "salt": salt,
                                 "expires_at": expires, "disabled": False, "used": False,
                                 "created_at": now_ms()})
    redis_cmd(["SADD", "accounts", username])


def expiry_from(kind, value):
    if kind == "lifetime":
        return now_ms() + 100 * 365 * DAY
    if kind in UNIT_MS and value > 0:
        return now_ms() + value * UNIT_MS[kind]
    return None


def is_cron(headers):
    secret = os.environ.get("CRON_SECRET", "")
    return bool(secret) and hmac.compare_digest(headers.get("authorization", "").encode("utf-8"), ("Bearer " + secret).encode("utf-8"))


def is_admin(headers):
    if not ADMIN_TOKEN:
        return False
    return hmac.compare_digest(headers.get("x-admin-token", "").encode("utf-8"), ADMIN_TOKEN.encode("utf-8"))



# ================= Telegram: real login once, messages queued on Telegram's servers =================
# Env vars: TG_API_ID, TG_API_HASH (from https://my.telegram.org). Optional: CRON_SECRET.
TG_DEFAULT = {"bot": "FreeFireLikesApp", "msg": "9029219209", "time": "09:00", "days": 30, "tz": "Asia/Kolkata"}
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def tg_cfg():
    c = dict(TG_DEFAULT)
    c.update(get_json("tg:cfg") or {})
    return c


def tg_zone(name):
    if ZoneInfo is None:
        return dt.timezone(dt.timedelta(hours=5, minutes=30))
    return ZoneInfo(name)


def tg_next_times(hhmm, days, tz, now=None):
    """Next occurrences of HH:MM in the given time zone. Today is skipped if it is less than a minute away."""
    zone = tg_zone(tz)
    now = (now or dt.datetime.now(zone)).astimezone(zone)
    h, m = [int(x) for x in hhmm.split(":")]
    day = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if day <= now + dt.timedelta(seconds=60):
        day = (day.replace(tzinfo=None) + dt.timedelta(days=1)).replace(tzinfo=zone)
    out = []
    for _ in range(max(1, min(int(days), 60))):
        out.append(day)
        day = (day.replace(tzinfo=None) + dt.timedelta(days=1)).replace(tzinfo=zone)
    return out


def tg_client(session=""):
    if not os.environ.get("TG_API_ID") or not os.environ.get("TG_API_HASH"):
        raise RuntimeError("Vercel me TG_API_ID aur TG_API_HASH set karo (my.telegram.org se milte hain)")
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    return TelegramClient(StringSession(session), int(os.environ["TG_API_ID"]), os.environ["TG_API_HASH"])


async def tg_send_code(phone):
    c = tg_client()
    await c.connect()
    try:
        r = await c.send_code_request(phone)
        set_json("tg:pending", {"session": c.session.save(), "phone": phone, "hash": r.phone_code_hash, "need_pw": False, "t": now_ms()})
    finally:
        await c.disconnect()


async def tg_sign_in(code, password):
    from telethon.errors import SessionPasswordNeededError
    p = get_json("tg:pending")
    if not p or now_ms() - p.get("t", 0) > 15 * 60 * 1000:
        raise RuntimeError("Pehle phone number daal kar code mangwao (code 15 minute tak chalta hai)")
    c = tg_client(p["session"])
    await c.connect()
    try:
        if not p.get("need_pw"):
            try:
                await c.sign_in(phone=p["phone"], code=code, phone_code_hash=p["hash"])
            except SessionPasswordNeededError:
                p["session"] = c.session.save()
                p["need_pw"] = True
                set_json("tg:pending", p)
                if not password:
                    return "PASSWORD"
        if p.get("need_pw"):
            if not password:
                return "PASSWORD"
            await c.sign_in(password=password)
        redis_cmd(["SET", "tg:session", c.session.save()])
        redis_cmd(["DEL", "tg:pending"])
        return "OK"
    finally:
        await c.disconnect()


async def tg_with(fn):
    sess = redis_cmd(["GET", "tg:session"])
    if not sess:
        raise RuntimeError("Telegram login nahi hua. Pehle login karo.")
    c = tg_client(sess)
    await c.connect()
    try:
        if not await c.is_user_authorized():
            raise RuntimeError("Telegram session khatam ho gaya. Dobara login karo.")
        out = await fn(c)
        redis_cmd(["SET", "tg:session", c.session.save()])
        return out
    finally:
        await c.disconnect()


async def tg_queued(c, ent, msg):
    try:
        return [m for m in [x async for x in c.iter_messages(ent, scheduled=True)] if (m.message or "") == msg]
    except TypeError:
        return []


async def tg_top_up(c, cfg):
    """Make Telegram's queue exactly the next N days at the chosen time (no duplicates, old time removed)."""
    from telethon.tl.functions.messages import DeleteScheduledMessagesRequest
    ent = await c.get_entity(cfg["bot"].lstrip("@"))
    want = tg_next_times(cfg["time"], cfg["days"], cfg["tz"])
    want_ts = {int(w.timestamp()) for w in want}
    have = await tg_queued(c, ent, cfg["msg"])
    have_ts = {int(m.date.timestamp()) for m in have}
    stale = [m.id for m in have if int(m.date.timestamp()) not in want_ts]
    if stale:
        await c(DeleteScheduledMessagesRequest(peer=ent, id=stale))
    todo = [w for w in want if int(w.timestamp()) not in have_ts]
    for i in range(0, len(todo), 6):
        await asyncio.gather(*[c.send_message(ent, cfg["msg"], schedule=w) for w in todo[i:i + 6]])
    return {"added": len(todo), "removed": len(stale), "total": len(want), "first": want[0].isoformat(), "last": want[-1].isoformat()}


async def tg_now(c, cfg):
    ent = await c.get_entity(cfg["bot"].lstrip("@"))
    await c.send_message(ent, cfg["msg"])


async def tg_status(c, cfg):
    ent = await c.get_entity(cfg["bot"].lstrip("@"))
    q = sorted(await tg_queued(c, ent, cfg["msg"]), key=lambda m: m.date)
    return {"queued": len(q), "next": [m.date.astimezone(tg_zone(cfg["tz"])).strftime("%d %b %H:%M") for m in q[:5]]}


async def tg_clear(c, cfg):
    from telethon.tl.functions.messages import DeleteScheduledMessagesRequest
    ent = await c.get_entity(cfg["bot"].lstrip("@"))
    ids = [m.id for m in await tg_queued(c, ent, cfg["msg"])]
    if ids:
        await c(DeleteScheduledMessagesRequest(peer=ent, id=ids))
    return len(ids)


def tg_route(path, b):
    try:
        cfg = tg_cfg()
        if path == "/api/tg/code":
            phone = str(b.get("phone", "")).strip()
            if not re.match(r"^\+\d{8,15}$", phone):
                return 400, {"ok": False, "message": "Phone number country code ke saath do, jaise +919876543210"}
            asyncio.run(tg_send_code(phone))
            return 200, {"ok": True, "message": "Telegram ne code bheja hai (Telegram app me ya SMS me)"}
        if path == "/api/tg/login":
            r = asyncio.run(tg_sign_in(str(b.get("code", "")).strip(), str(b.get("password", ""))))
            if r == "PASSWORD":
                return 200, {"ok": False, "need_password": True, "message": "2-step password bhi daalo"}
            return 200, {"ok": True, "message": "Telegram login ho gaya. Ab dobara login nahi maangega."}
        if path == "/api/tg/logout":
            redis_cmd(["DEL", "tg:session"])
            return 200, {"ok": True, "message": "Telegram login hata diya"}
        if path == "/api/tg/config":
            for k in ("bot", "msg", "time", "days", "tz"):
                if k in b and str(b[k]).strip() != "":
                    cfg[k] = b[k]
            cfg["bot"] = str(cfg["bot"]).lstrip("@").strip()
            cfg["msg"] = str(cfg["msg"]).strip()
            cfg["days"] = max(1, min(int(cfg["days"]), 60))
            if not TIME_RE.match(str(cfg["time"])):
                return 400, {"ok": False, "message": "Time 24 ghante me HH:MM likho, jaise 09:00"}
            tg_zone(cfg["tz"])
            if not cfg["bot"] or not cfg["msg"]:
                return 400, {"ok": False, "message": "Bot aur message dono chahiye"}
            set_json("tg:cfg", cfg)
            r = asyncio.run(tg_with(lambda c: tg_top_up(c, cfg)))
            return 200, {"ok": True, "message": "Save ho gaya. %d din Telegram ke server par queue hain (roz %s)." % (r["total"], cfg["time"]), "result": r, "config": cfg}
        if path in ("/api/tg/schedule", "/api/tg/cron"):
            r = asyncio.run(tg_with(lambda c: tg_top_up(c, cfg)))
            return 200, {"ok": True, "message": "Queue theek kar di: %d nayi, %d purani hatayi" % (r["added"], r["removed"]), "result": r}
        if path == "/api/tg/now":
            asyncio.run(tg_with(lambda c: tg_now(c, cfg)))
            return 200, {"ok": True, "message": "Abhi bhej diya: @%s <- %s" % (cfg["bot"], cfg["msg"])}
        if path == "/api/tg/status":
            sess = bool(redis_cmd(["GET", "tg:session"]))
            out = {"ok": True, "logged_in": sess, "config": cfg}
            if sess:
                out.update(asyncio.run(tg_with(lambda c: tg_status(c, cfg))))
            return 200, out
        if path == "/api/tg/clear":
            n = asyncio.run(tg_with(lambda c: tg_clear(c, cfg)))
            return 200, {"ok": True, "message": "%d queued message hata diye" % n}
        return 404, {"ok": False, "message": "Not Found"}
    except Exception as e:
        name = type(e).__name__
        extra = " (Telegram ne %s second rukne ko kaha, thodi der baad dobara dabao)" % getattr(e, "seconds", "") if name == "FloodWaitError" else ""
        return 200, {"ok": False, "message": "%s: %s%s" % (name, e, extra)}


# ---------- routes ----------
def route_get(path, headers):
    if path == "/api/tg/cron":
        if not (is_cron(headers) or is_admin(headers)):
            return 401, {"ok": False, "message": "cron secret ya admin token galat"}
        return tg_route(path, {})
    if path == "/api/tg/status":
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        return tg_route(path, {})
    if path == "/api/health":
        return 200, {"ok": True, "service": "maya-accounts"}
    if path == "/api/update":
        return 200, get_json("cfg:update") or {"version": 0, "apk_url": "", "notes": ""}
    if path == "/api/admin/accounts":
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        out = []
        for u in sorted(redis_cmd(["SMEMBERS", "accounts"]) or []):
            r = get_json("acc:" + u) or {}
            exp = r.get("expires_at", 0)
            out.append({"username": u, "expires_at": exp, "disabled": bool(r.get("disabled")),
                        "used": bool(r.get("used")), "left_min": max(0, int((exp - now_ms()) / 60000))})
        return 200, {"ok": True, "accounts": out}
    return 404, {"ok": False, "message": "Not Found"}


def route_post(path, b, headers):
    if path.startswith("/api/tg/"):
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        return tg_route(path, b)
    if path in ("/api/admin/gen", "/api/admin/key"):
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        kind = str(b.get("type", "days"))
        value = int(b.get("value") or 0)
        expires = expiry_from(kind, value)
        if expires is None:
            return 400, {"ok": False, "message": "type lifetime/minutes/hours/days aur value > 0 do"}
        username = "u" + secrets.token_hex(4)
        password = secrets.token_urlsafe(8)
        create_account(username, password, expires)
        key = make_key()
        set_json("gkey:" + sha(key), {"username": username})
        return 200, {"ok": True, "key": key, "username": username, "password": password,
                     "type": kind, "expires_at": expires}

    if path == "/api/login_key":
        key = str(b.get("key", "")).strip().upper()
        link = get_json("gkey:" + sha(key)) if key else None
        acc = get_json("acc:" + link["username"]) if link else None
        if not acc:
            return 200, {"ok": False, "message": "Key galat hai"}
        if acc.get("disabled"):
            return 200, {"ok": False, "message": "Ye key band hai"}
        if acc.get("used"):
            return 200, {"ok": False, "message": "Ye key pehle hi use ho chuki hai"}
        if now_ms() > acc["expires_at"]:
            return 200, {"ok": False, "message": "Key ki time khatam ho gayi"}
        acc["used"] = True
        set_json("acc:" + link["username"], acc)
        return 200, {"ok": True, "username": link["username"], "expires_at": acc["expires_at"],
                     "message": "Key se login ho gaya"}

    if path == "/api/status":
        # read-only: username + password se baaki time / lifetime. Login ko "used" nahi karta.
        username = str(b.get("username", "")).strip().lower()
        password = str(b.get("password", ""))
        acc = get_json("acc:" + username) if USER_RE.match(username) else None
        if not acc or not hmac.compare_digest(hash_password(password, acc["salt"]), acc["hash"]):
            return 200, {"ok": False, "message": "Username ya password galat"}
        exp = acc["expires_at"]
        lifetime = exp - now_ms() > 50 * 365 * DAY
        left_ms = max(0, exp - now_ms())
        return 200, {"ok": True, "username": username, "expires_at": exp, "lifetime": lifetime,
                     "days_left": None if lifetime else round(left_ms / DAY, 2),
                     "hours_left": None if lifetime else round(left_ms / 3_600_000, 2),
                     "active": (not acc.get("disabled")) and left_ms > 0,
                     "used": bool(acc.get("used")),
                     "message": "Lifetime" if lifetime else ("%.2f din baaki" % (left_ms / DAY))}

    if path == "/api/login":
        username = str(b.get("username", "")).strip().lower()
        password = str(b.get("password", ""))
        bad = {"ok": False, "message": "Username ya password galat"}
        acc = get_json("acc:" + username) if USER_RE.match(username) else None
        if not acc:
            return 200, bad
        if not hmac.compare_digest(hash_password(password, acc["salt"]), acc["hash"]):
            return 200, bad
        if acc.get("disabled"):
            return 200, {"ok": False, "message": "Ye account band hai. Admin se baat karo"}
        if now_ms() > acc["expires_at"]:
            return 200, {"ok": False, "message": "Account ki time khatam ho gayi. Admin se baat karo"}
        if acc.get("used"):
            return 200, {"ok": False, "message": "Ye username/password pehle hi use ho chuka hai. Admin se naya account lo"}
        acc["used"] = True
        set_json("acc:" + username, acc)
        return 200, {"ok": True, "username": username, "expires_at": acc["expires_at"], "message": "Login ho gaya"}

    if path == "/api/admin/account":
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        username = str(b.get("username", "")).strip().lower()
        password = str(b.get("password", ""))
        if not USER_RE.match(username) or len(password) < 6:
            return 400, {"ok": False, "message": "username 3-32 (a-z, 0-9, _ . -) aur password 6+ chahiye"}
        value = int(b.get("duration_value") or 0)
        unit = b.get("duration_unit") if b.get("duration_unit") in UNIT_MS else "days"
        if value <= 0:
            return 400, {"ok": False, "message": "duration galat"}
        expires = now_ms() + value * UNIT_MS[unit]
        create_account(username, password, expires)
        return 200, {"ok": True, "username": username, "expires_at": expires}

    if path == "/api/admin/account_action":
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        username = str(b.get("username", "")).strip().lower()
        action = str(b.get("action", ""))
        if action == "delete":
            redis_cmd(["DEL", "acc:" + username])
            redis_cmd(["SREM", "accounts", username])
            return 200, {"ok": True}
        acc = get_json("acc:" + username)
        if not acc:
            return 404, {"ok": False, "message": "account nahi mila"}
        if action == "disable":
            acc["disabled"] = True
        elif action == "enable":
            acc["disabled"] = False
        elif action in ("reset_use", "reset_device"):
            acc["used"] = False
        elif action == "extend":
            value = int(b.get("duration_value") or 0)
            unit = b.get("duration_unit") if b.get("duration_unit") in UNIT_MS else "days"
            if value <= 0:
                return 400, {"ok": False, "message": "duration galat"}
            acc["expires_at"] = max(now_ms(), acc["expires_at"]) + value * UNIT_MS[unit]
        else:
            return 400, {"ok": False, "message": "action galat"}
        set_json("acc:" + username, acc)
        return 200, {"ok": True, "expires_at": acc["expires_at"], "disabled": bool(acc.get("disabled"))}

    if path == "/api/admin/update":
        if not is_admin(headers):
            return 401, {"ok": False, "message": "admin token galat"}
        u = {"version": int(b.get("version") or 0), "apk_url": str(b.get("apk_url", "")), "notes": str(b.get("notes", ""))}
        set_json("cfg:update", u)
        return 200, {"ok": True, "update": u}

    return 404, {"ok": False, "message": "Not Found"}


# ---------- WSGI entry point (Vercel runs `app`) ----------
def app(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "/") or "/"
    headers = {"x-admin-token": environ.get("HTTP_X_ADMIN_TOKEN", ""), "authorization": environ.get("HTTP_AUTHORIZATION", "")}
    cors = [("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Headers", "Content-Type, x-admin-token"),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS")]

    if method == "OPTIONS":
        start_response("200 OK", [("Content-Type", "application/json")] + cors)
        return [b"{}"]

    if method == "GET" and path in ("/", "/admin.html", "/tgbot", "/tgbot.html"):
        with open(os.path.join(HERE, "tgbot.html" if path.startswith("/tgbot") else "admin.html"), "rb") as f:
            data = f.read()
        start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
        return [data]

    try:
        if method == "GET":
            code, obj = route_get(path, headers)
        elif method == "POST":
            n = int(environ.get("CONTENT_LENGTH") or 0)
            raw = environ["wsgi.input"].read(n) if n > 0 else b"{}"
            try:
                b = json.loads(raw or b"{}")
            except Exception:
                b = {}
            code, obj = route_post(path, b, headers)
        else:
            code, obj = 405, {"ok": False, "message": "method nahi chalta"}
    except Exception as e:
        code, obj = 500, {"ok": False, "message": str(e)}

    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    status = {200: "200 OK", 400: "400 Bad Request", 401: "401 Unauthorized", 404: "404 Not Found",
              405: "405 Method Not Allowed", 500: "500 Internal Server Error"}.get(code, str(code))
    start_response(status, [("Content-Type", "application/json; charset=utf-8"),
                            ("Content-Length", str(len(body)))] + cors)
    return [body]
