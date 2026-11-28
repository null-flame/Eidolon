"""
aparat — Aparat login + comment on shorts
==========================================
AUXILIARY module. Exactly two capabilities:
  action=login   -> 3-step reversed auth flow, saves session to disk
  action=comment -> loads/validates session (re-login only if dead), posts comment

OPTIONS are set from the console:
  set action login ; set account you@x.com ; set password s3cret ; run
  set action comment ; set post_id 2125184651497185280 ; set text "..." ; run

NOTE: if the framework persists module options (save/export), the password
can be stored on disk with them — prefer setting it per-run, not saving it.
"""

import json
import time
import uuid
from pathlib import Path

import httpx

from eidolon.utils import ok, err, info, warn

NAME        = "aparat"
VERSION     = "0.3.0"
DESCRIPTION = "Aparat: account login + posting comments on shorts (action: login / comment)"
CATEGORY    = "custom"
MODULE_TYPE = "auxiliary"
AUTHOR      = "root"

RANK        = "normal"
TARGETS     = [("web", "aparat.com")]
REFERENCES  = []
ASSETS      = []

# ----------------------------------------------------------------- constants ---
BASE_AUTH   = "https://www.aparat.com/api/fa/v1/user/Authenticate"
SIGNIN_PAGE = "https://www.aparat.com/signin"
ME_URL      = "https://www.aparat.com/api/fa/v1/user/me"   # endpoint با احراز هویت — اگر آپارات تغییرش داد همین‌جا اصلاح شود
SHORTS_COMMENT_URL = "https://shorts.aparat.com/api/v1/posts/{post_id}/comments"

USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36")
# هدر سفارشی Useragent (بدون خط تیره) — سرور آپارات آن را چک می‌کند
CUSTOM_UA = ('{"browser":"chrome","id":"aparat-046a7905-4317-4e76-b635-c4797d25c410",'
             '"deviceType":"web"}')

TIMEOUT = 15.0

OPTIONS = {
    "action":       {"value": "login", "required": True,
                     "desc":  "login | comment | spam"},
    "account":      {"value": "", "required": False,
                     "desc":  "email / username / phone — only for action=login (falls back to env APARAT_EMAIL)"},
    "password":     {"value": "", "required": False,
                     "desc":  "password — only for action=login (falls back to env APARAT_PASS); don't persist in saved options"},
    "post_id":      {"value": "", "required": False,
                     "desc":  "numeric shorts ID: aparat.com/shorts/{ID} — only for action=comment"},
    "text":         {"value": "", "required": False,
                     "desc":  "comment text — only for action=comment"},
    "guid":         {"value": "", "required": False,
                     "desc":  "device GUID (empty = stored one or generated)"},
    "session_file": {"value": "aparat_session.json", "required": False,
                     "desc":  "session file path, relative to operator cwd"},
    "recommendation_source": {"value": "explore", "required": False,
                     "desc":  "value of recommendation_source field sent with the comment"},
    "output":       {"value": "", "required": False,
                     "desc":  "write machine-readable JSON report here (empty = console only)"},
    "delay":       {"value": "3", "required": False,
                     "desc":  "delay for spam mode"},
}

# ------------------------------------------------------------- http session ---
def _client():
    """HTTP/2 client؛ کوکی‌ها (AFCN/AuthV1) داخل خود client نگه داشته می‌شوند."""
    return httpx.Client(
        http2=True,
        timeout=TIMEOUT,
        headers={
            "User-Agent":      USER_AGENT,
            "Useragent":       CUSTOM_UA,
            "Accept":          "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin":          "https://www.aparat.com",
            "Sec-Fetch-Site":  "same-origin",
            "Sec-Fetch-Mode":  "cors",
            "Sec-Fetch-Dest":  "empty",
        },
        follow_redirects=True,
    )

def _auth_post(client, step, payload, referer):
    r = client.post(
        f"{BASE_AUTH}/{step}",
        params={"callbackType": "postmessage", "theme": "dark"},
        json=payload,
        headers={"Referer": referer, "Content-Type": "application/json; charset=UTF-8"},
    )
    info(f"POST Authenticate/{step:15s} -> {r.status_code}")
    if r.status_code != 200:
        raise RuntimeError(f"{step} failed: {r.status_code} — {r.text[:300]}")
    return r.json()["data"]["attributes"]

# ------------------------------------------------------------ session io ------
def _load_session(path):
    if Path(path).exists():
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
    return None

def _save_session(path, session):
    Path(path).write_text(json.dumps(session, ensure_ascii=False, indent=2),
                          encoding="utf-8")

def _find_username(obj):
    """username را در هر شکلی از پاسخ API پیدا می‌کند (ساختار پاسخ ممکن است تغییر کند)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("username", "user_name") and isinstance(v, str) and v.strip():
                return v.strip()
            found = _find_username(v)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_username(item)
            if found:
                return found
    return None

# ---------------------------------------------------------------- session check
def check_session(client, session):
    """اعتبارسنجی واقعی: endpoint نیازمند لاگین + مقایسه username.
    هیچ‌وقت لاگین نمی‌کند — فقط (valid, username) برمی‌گرداند.
    (به‌عنوان action مستقل نیست؛ فقط داخل جریان comment استفاده می‌شود.)"""
    if not session or not session.get("AuthV1") or not session.get("AFCN"):
        return False, None
    client.cookies.update({"AuthV1": session["AuthV1"], "AFCN": session["AFCN"]})
    try:
        r = client.get(ME_URL, headers={"Referer": "https://www.aparat.com/"})
    except httpx.HTTPError as e:
        warn(f"session check network error: {e}")
        return False, None
    if r.status_code != 200:
        return False, None
    try:
        username = _find_username(r.json())
    except ValueError:
        return False, None
    valid = bool(username)
    if valid and session.get("username") not in (None, "?", username):
        warn(f"session username mismatch: file={session.get('username')!r} server={username!r}")
    return valid, username

# ---------------------------------------------------------------- login -------
def login(client, account, password, guid):
    """جریان سه‌مرحله‌ای ورود؛ در پایان session کامل را برمی‌گرداند."""
    client.cookies.clear()
    # گام صفر: لود صفحه ورود — صدور کوکی‌های اولیه AFCN + AuthV1 ناشناس
    client.get(SIGNIN_PAGE, headers={"Referer": "https://www.aparat.com/"})
    info("signin page loaded (initial cookies issued)")

    a  = _auth_post(client, "auth", {"guid": guid}, referer=SIGNIN_PAGE)
    s1 = _auth_post(client, "signin_step1",
                    {"account": account, "temp_id": a["temp_id"], "guid": guid},
                    referer=SIGNIN_PAGE)
    if s1.get("code_pass_type") != "pass":
        raise RuntimeError(f"این حساب ورود با رمز ندارد (code_pass_type={s1.get('code_pass_type')})")

    s2 = _auth_post(client, "signin_step2",
                    {"temp_id": s1["temp_id"], "account": account,
                     "codepass_type": "pass", "code": password, "guid": guid},
                    referer="https://www.aparat.com/signin/password")

    session = {
        "AuthV1":   client.cookies.get("AuthV1"),
        "AFCN":     client.cookies.get("AFCN"),
        "guid":     guid,
        "username": s2.get("username") or _find_username(s2) or "?",
        "saved_at": time.time(),
    }
    if not session["AuthV1"]:
        raise RuntimeError("پس از signin_step2 کوکی AuthV1 دریافت نشد!")
    return session

# ---------------------------------------------------------------- comment -----
def send_short_comment(client, post_id, text, rec_source):
    payload = json.dumps({"mentions": [], "text": text,
                          "recommendation_source": rec_source})
    return client.post(
        SHORTS_COMMENT_URL.format(post_id=post_id),
        headers={
            "Content-Type":    "text/plain;charset=UTF-8",   # عمداً مثل خود سایت
            "Referer":         "https://www.aparat.com/",
            "Sec-Fetch-Site":  "same-site",                  # shorts روی ساب‌دامین دیگر است
        },
        content=payload,
    )

# ------------------------------------------------------------------ run -------
def run(opts):
    try:
        G = EIDOLON_GLOBALS          # injected by the framework
    except NameError:
        G = {}

    action     = str(opts.get("action", "login")).strip().lower()
    account    = str(opts.get("account", "")).strip()
    password   = str(opts.get("password", ""))
    post_id    = str(opts.get("post_id", "")).strip()
    text       = str(opts.get("text", "")).strip()
    rec_source = str(opts.get("recommendation_source", "explore")).strip()
    sess_path  = str(opts.get("session_file", "aparat_session.json")).strip()
    out        = str(opts.get("output", "")).strip()
    delay = str(opts.get("delay", "3")).strip().lower()

    findings = []
    client = _client()

    if action not in ("login", "comment", "spam"):
        return err(f"unknown action {action!r} — use: login | comment | spam")

    session = _load_session(sess_path)
    guid = (str(opts.get("guid", "")).strip()
            or (session or {}).get("guid")
            or str(uuid.uuid4()).upper())

    def _credentials():
        acc = account or __import__("os").environ.get("APARAT_EMAIL", "")
        pwd = password or __import__("os").environ.get("APARAT_PASS", "")
        return acc, pwd

    # ---------- action = login (کار ۱) ----------
    if action == "login":
        acc, pwd = _credentials()
        if not acc or not pwd:
            return err("set account and password (set account … / set password …) "
                       "or env APARAT_EMAIL/APARAT_PASS")
        info(f"logging in as {acc} (guid: {guid})")
        try:
            session = login(client, acc, pwd, guid)
        except (RuntimeError, httpx.HTTPError) as e:
            return err(f"login failed: {e}")
        _save_session(sess_path, session)
        findings.append({"event": "login", "username": session["username"],
                         "guid": guid, "session_file": sess_path})
        ok(f"login OK: {session['username']} — session saved to {sess_path}")

    # ---------- action = comment (کار ۲) ----------
    elif action == "comment":
        if not post_id:
            return err("set post_id: set post_id <ID>")
        if not text:
            return err("set text: set text \"...\"")

        acc, pwd = _credentials()

        # اعتماد مطلق به فایل session — هیچ چک شبکه‌ای انجام نمی‌شود
        if session and session.get("AuthV1"):
            client.cookies.update({"AuthV1": session["AuthV1"], "AFCN": session["AFCN"]})
            info(f"trusting saved session (username: {session.get('username', '?')})")
        else:
            warn("no saved session — logging in first…")
            if not acc or not pwd:
                return err("need login first: set action login ; set account … ; set password … ; run")
            try:
                session = login(client, acc, pwd, guid)
            except (RuntimeError, httpx.HTTPError) as e:
                return err(f"login failed: {e}")
            _save_session(sess_path, session)
            findings.append({"event": "login", "username": session["username"],
                             "reason": "no-session-file"})

        for attempt in (1, 2):
            try:
                r = send_short_comment(client, post_id, text, rec_source)
            except httpx.HTTPError as e:
                return err(f"comment request failed: {e}")
            info(f"comment -> HTTP/{r.status_code} ({r.http_version})")

            # 200 و 201 هر دو موفقیت هستند
            if r.status_code in (200, 201):
                comment_id = None
                try:
                    comment_id = r.json().get("data", {}).get("id")
                except ValueError:
                    pass
                findings.append({"event": "comment", "post_id": post_id,
                                 "comment_id": comment_id, "text": text,
                                 "http_status": r.status_code})
                ok(f"comment posted: «{text}» (id={comment_id})")
                break

            if r.status_code in (401, 403) and attempt == 1:
                warn("token rejected — force re-login and retry once…")
                client.cookies.clear()
                if not acc or not pwd:
                    return err("token rejected and no credentials available for re-login — set account/password")
                try:
                    session = login(client, acc, pwd, guid)
                except (RuntimeError, httpx.HTTPError) as e:
                    return err(f"re-login failed: {e}")
                _save_session(sess_path, session)
            else:
                return err(f"comment failed HTTP {r.status_code}: {r.text[:400]}")
    elif action == "spam":
        if not post_id:
            return err("set post_id: set post_id <ID>")
        if not text:
            return err("set text: set text \"...\"")

        acc, pwd = _credentials()

        # اعتماد مطلق به فایل session — هیچ چک شبکه‌ای انجام نمی‌شود
        if session and session.get("AuthV1"):
            client.cookies.update({"AuthV1": session["AuthV1"], "AFCN": session["AFCN"]})
            info(f"trusting saved session (username: {session.get('username', '?')})")
        else:
            warn("no saved session — logging in first…")
            if not acc or not pwd:
                return err("need login first: set action login ; set account … ; set password … ; run")
            try:
                session = login(client, acc, pwd, guid)
            except (RuntimeError, httpx.HTTPError) as e:
                return err(f"login failed: {e}")
            _save_session(sess_path, session)
            findings.append({"event": "login", "username": session["username"],
                             "reason": "no-session-file"})

        for attempt in (1, 2):
            count = 0
            while True:
                try:
                    r = send_short_comment(client, post_id, text, rec_source)
                except httpx.HTTPError as e:
                    warn(f"network error : {e}")
                count += 1
                info(f"{count}: comment -> HTTP/{r.status_code} ({r.http_version})")
                time.sleep(float(delay))

            # 200 و 201 هر دو موفقیت هستند
            if r.status_code in (200, 201):
                comment_id = None
                try:
                    comment_id = r.json().get("data", {}).get("id")
                except ValueError:
                    pass
                findings.append({"event": "comment", "post_id": post_id,
                                 "comment_id": comment_id, "text": text,
                                 "http_status": r.status_code})
                ok(f"comment posted: «{text}» (id={comment_id})")
                break

            if r.status_code in (401, 403) and attempt == 1:
                warn("token rejected — force re-login and retry once…")
                client.cookies.clear()
                if not acc or not pwd:
                    return err("token rejected and no credentials available for re-login — set account/password")
                try:
                    session = login(client, acc, pwd, guid)
                except (RuntimeError, httpx.HTTPError) as e:
                    return err(f"re-login failed: {e}")
                _save_session(sess_path, session)
    # ---------------------------------------------------------------- output ---
    if out:   # گزارش ماشین‌خوان، مسیر نسبت به cwd اپراتور — نه temp
        try:
            with open(out, "w", encoding="utf-8") as f:
                json.dump(findings, f, ensure_ascii=False, indent=2)
            ok(f"{len(findings)} finding(s) -> {out}")
        except OSError as e:
            warn(f"could not write report: {e}")
            for row in findings:
                print("   ", row)
    else:
        for row in findings:
            print("   ", row)
