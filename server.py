#!/usr/bin/env python3
"""FanNote backend. Python stdlib only. Run: python3 server.py
Env: PORT(8787) RELAY_TOKEN(optional shared token)
     ADMIN_TOKEN(required to enable POST /api/v1/admin/reset-password)
     SMTP_HOST, SMTP_USER, SMTP_PASS (optional; enables email password reset)
     SMTP_PORT(587) SMTP_FROM(=SMTP_USER) SMTP_STARTTLS(1; 0 to disable)
     VISION_API_KEY, VISION_BASE_URL(default DashScope compatible),
     VISION_MODEL(default qwen-vl-max)  -- key lives ONLY here, never in app.
No key -> mock recognition (clearly marked "mock": true) for testing.
"""
import hashlib, hmac, json, math, os, re, secrets, smtplib, sqlite3, time, urllib.parse, urllib.request, uuid, threading
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = os.environ.get("DB_PATH") or os.path.join(os.path.dirname(__file__), "fannote.db")
TOKEN = os.environ.get("RELAY_TOKEN", "")
OWNER = os.environ.get("OWNER_ACCOUNT", "")
DAILY_LIMIT = int(os.environ.get("DAILY_LIMIT", "20"))
VISION_KEY = os.environ.get("VISION_API_KEY", "")
# Provider presets (switch by env only, app unchanged):
#  zhipu (default): VISION_BASE_URL=https://open.bigmodel.cn/api/paas/v4
#                   VISION_MODEL=glm-4.6v-flash (free tier, time-limited)
#  qwen:            VISION_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
#                   VISION_MODEL=qwen-vl-max (Bailian, free quota expires in 90d)
VISION_BASE = os.environ.get("VISION_BASE_URL",
    "https://open.bigmodel.cn/api/paas/v4").rstrip("/")
VISION_MODEL = os.environ.get("VISION_MODEL", "glm-4.6v-flash")
VISION2_KEY = os.environ.get("VISION2_API_KEY", "")
VISION2_BASE = os.environ.get("VISION2_BASE_URL",
    "https://dashscope.aliyuncs.com/compatible-mode/v1").rstrip("/")
VISION2_MODEL = os.environ.get("VISION2_MODEL", "qwen-vl-max")

# Nutrition per 100g: kcal, carb, protein, fat, fiber, sugar, sodium(mg)
FOOD_DB = {
 "米饭":(116,25.9,2.6,0.3,0.3,0.1,2),"面条":(110,24.3,3.0,0.7,1.0,0.5,120),
 "番茄鸡蛋面":(105,16.5,4.2,2.4,1.1,2.0,320),"饺子":(210,26,8.5,8.0,1.2,1.0,480),
 "包子":(190,32,6.5,4.0,1.0,2.0,380),"馒头":(223,47,7.0,1.1,1.3,1.0,165),
 "粥":(46,9.8,1.1,0.3,0.2,0.1,30),"汉堡":(250,30,12,9.5,1.5,4.0,520),
 "沙拉":(85,8,4.5,4.0,2.0,3.0,220),"鸡胸肉":(133,2.5,24.6,3.0,0,0,60),
 "鸡腿":(181,0.6,16.4,12.6,0,0,70),"鱼":(113,0.5,17.1,4.9,0,0,60),
 "鸡蛋":(144,2.8,13.3,8.8,0,1.0,131),"牛肉":(125,2.0,19.9,4.2,0,0,53),
 "猪肉":(242,1.5,17.1,18.9,0,0,59),"火锅":(180,8,10,12,1.5,1.5,650),
 "烧烤":(220,5,16,15,0.5,1.0,600),"奶茶":(65,11,1.2,1.8,0,9.0,40),
 "咖啡":(15,2.5,0.5,0.3,0,1.5,10),"水果":(55,13,0.7,0.3,1.8,10,2),
 "蔬菜":(25,4.5,1.5,0.3,1.8,2.0,40),"豆腐":(82,4.2,8.1,3.7,0.4,0.5,7),
 "虾":(93,2.8,18.6,0.8,0,0,165),"披萨":(266,33,11,10,2.3,3.6,598),
 "寿司":(150,28,5,2.0,0.8,3.0,380),"炒饭":(174,26,4.5,5.5,0.8,0.5,420),
 "拉面":(120,20,4.5,2.5,1.0,0.8,550),"麻辣烫":(140,12,7,7.0,1.5,1.0,700),
 "蛋糕":(347,50,6.5,13.5,1.0,32,180),"面包":(313,50,9.0,7.5,2.5,8.0,450),
}
def nutrition(name, g_lo, g_hi):
    for k, v in FOOD_DB.items():
        if k in name or name in k:
            keys = ["kcal","carb","protein","fat","fiber","sugar","sodium"]
            out = {"matched": k, "confidence": "high"}
            for i, key in enumerate(keys):
                out[key+"_min"] = round(v[i]*g_lo/100)
                out[key+"_max"] = round(v[i]*g_hi/100)
            return out
    return None

def db():
    c = sqlite3.connect(DB, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=15000")
    c.execute("PRAGMA foreign_keys=ON")
    return c


# Small in-process abuse guard. Production deployments with multiple workers should
# additionally rate-limit at the reverse proxy/WAF.
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS = {}
_LOGIN_FAILURES = {}

def rate_limited(key, limit, window_seconds):
    now = time.time()
    with _RATE_LOCK:
        bucket = [stamp for stamp in _RATE_BUCKETS.get(key, []) if now - stamp < window_seconds]
        if len(bucket) >= limit:
            _RATE_BUCKETS[key] = bucket
            return True
        bucket.append(now)
        _RATE_BUCKETS[key] = bucket
        return False

def login_locked(key):
    now = time.time()
    with _RATE_LOCK:
        failures = [stamp for stamp in _LOGIN_FAILURES.get(key, []) if now - stamp < 900]
        _LOGIN_FAILURES[key] = failures
        return len(failures) >= 5

def record_login_failure(key):
    now = time.time()
    with _RATE_LOCK:
        failures = [stamp for stamp in _LOGIN_FAILURES.get(key, []) if now - stamp < 900]
        failures.append(now)
        _LOGIN_FAILURES[key] = failures

def clear_login_failures(key):
    with _RATE_LOCK:
        _LOGIN_FAILURES.pop(key, None)

# Any provider/domain works (qq.com, 163.com, gmail.com, outlook.com, ...):
# we only check the address shape, never a domain allow-list.
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
                      r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
def norm_email(v):
    e = str(v or "").strip().lower()
    return e if e and len(e) <= 254 and EMAIL_RE.match(e) else None

def pw_hash(pw):
    # PBKDF2-HMAC-SHA256 with per-password random salt; stdlib-only deployment.
    salt = secrets.token_bytes(16)
    rounds = 310000
    digest = hashlib.pbkdf2_hmac("sha256", str(pw).encode(), salt, rounds)
    return "pbkdf2_sha256${}${}${}".format(rounds, salt.hex(), digest.hex())

def pw_verify(pw, stored):
    stored = str(stored or "")
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, rounds, salt_hex, digest_hex = stored.split("$", 3)
            actual = hashlib.pbkdf2_hmac("sha256", str(pw).encode(),
                                         bytes.fromhex(salt_hex), int(rounds)).hex()
            return hmac.compare_digest(actual, digest_hex)
        except Exception:
            return False
    # Backward-compatible verification for existing SHA-256 accounts. A
    # successful login transparently upgrades the stored hash below.
    return hmac.compare_digest(hashlib.sha256(str(pw).encode()).hexdigest(), stored)

def user_by_account(c, account):
    account = str(account or "").strip()
    if "@" in account:
        e = norm_email(account)
        if e:
            row = c.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (e,)).fetchone()
            if row: return row
    return c.execute("SELECT * FROM users WHERE phone=?", (account,)).fetchone()

def smtp_configured():
    return bool(os.environ.get("SMTP_HOST") and os.environ.get("SMTP_USER")
                and os.environ.get("SMTP_PASS"))

def send_reset_email(to_addr, code):
    host = os.environ["SMTP_HOST"]; user = os.environ["SMTP_USER"]
    password = os.environ["SMTP_PASS"]
    port = int(os.environ.get("SMTP_PORT", "587"))
    msg = EmailMessage()
    msg["Subject"] = "饭小记密码重置验证码"
    msg["From"] = os.environ.get("SMTP_FROM") or user
    msg["To"] = to_addr
    msg.set_content(f"你的饭小记密码重置验证码是：{code}\n10 分钟内有效，请勿告诉他人。")
    starttls = os.environ.get("SMTP_STARTTLS", "1").strip().lower() not in ("0", "false", "no")
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=20) as s:
            s.login(user, password); s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=20) as s:
            if starttls: s.starttls()
            s.login(user, password); s.send_message(msg)

def init():
    c = db()
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, device TEXT, time INT,
      name TEXT, kcal INT, carb REAL, protein REAL, fat REAL, fiber REAL,
      sugar REAL, sodium REAL, ratio INT, note TEXT, review TEXT);
    CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, device TEXT,
      question TEXT, yes INT DEFAULT 0, no INT DEFAULT 0, time INT);
    CREATE TABLE IF NOT EXISTS buddies(device TEXT, buddy TEXT, PRIMARY KEY(device,buddy));
    CREATE TABLE IF NOT EXISTS live_docs(device TEXT PRIMARY KEY, doc TEXT, updated INT);
    CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, pw TEXT, token TEXT,
      partner TEXT, wechat_openid TEXT, nickname TEXT, avatar TEXT, email TEXT,
      reset_code_hash TEXT, reset_expires INT, reset_sent INT, partner_verified INT DEFAULT 0);
    CREATE TABLE IF NOT EXISTS comments(id TEXT PRIMARY KEY, record_id TEXT,
      record_owner TEXT, author TEXT, text TEXT, tag TEXT, time INT);
    CREATE TABLE IF NOT EXISTS review_queue(id TEXT PRIMARY KEY, record_id TEXT,
      device TEXT, name TEXT, image TEXT, status TEXT DEFAULT 'pending',
      result TEXT, created INT, done INT);
    CREATE TABLE IF NOT EXISTS pair_invites(code TEXT PRIMARY KEY, inviter TEXT NOT NULL,
      invitee TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
      created INT NOT NULL, expires INT NOT NULL, accepted INT);
    CREATE INDEX IF NOT EXISTS idx_pair_invites_invitee
      ON pair_invites(invitee, status, expires);
    """)
    # Migrate pre-email databases in place (old users table has no email cols).
    cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
    for col, typ in (("email", "TEXT"), ("reset_code_hash", "TEXT"),
                     ("reset_expires", "INT"), ("reset_sent", "INT"),
                     ("partner_verified", "INT DEFAULT 0")):
        if col not in cols:
            c.execute(f"ALTER TABLE users ADD COLUMN {col} {typ}")
    rcols = {r[1] for r in c.execute("PRAGMA table_info(records)")}
    for col in ("reply", "tag"):
        if col not in rcols:
            c.execute(f"ALTER TABLE records ADD COLUMN {col} TEXT")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email "
              "ON users(email COLLATE NOCASE) WHERE email IS NOT NULL AND email<>''")
    c.commit(); c.close()

PROMPT = ("看图只认食物和估份量克数区间，只输出JSON不要解释："
  "{\"name\":\"食物名\",\"grams_min\":0,\"grams_max\":0,\"review\":\"一句点评\"}"
  "。参考图中手/筷子/碗口等参照物估克数，区间诚实反映不确定性。不要估热量。")

def call_model(base, key, model, body):
    content = [{"type": "text", "text": PROMPT + " 用户备注:" + str(body.get("note", ""))}]
    if body.get("imageBase64"):
        content.append({"type": "image_url", "image_url":
            {"url": "data:image/jpeg;base64," + body["imageBase64"]}})
    elif body.get("name"):
        content[0]["text"] += " 食物:" + body["name"]
    req = urllib.request.Request(base + "/chat/completions",
        data=json.dumps({"model": model,
            "messages": [{"role": "user", "content": content}]}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.load(r)
    text = data["choices"][0]["message"]["content"]
    return json.loads(text[text.index("{"):text.rindex("}") + 1])

def recognize(body):
    image_b64 = str(body.get("imageBase64") or "")
    if len(image_b64) > 8 * 1024 * 1024:
        raise ValueError("图片过大，请压缩后重试")
    providers = []
    if VISION_KEY: providers.append((VISION_BASE, VISION_KEY, VISION_MODEL))
    if VISION2_KEY: providers.append((VISION2_BASE, VISION2_KEY, VISION2_MODEL))
    if not providers:
        name = body.get("name") or "番茄鸡蛋面"
        out = {"mock": True, "name": name, "portion": "约400–500g",
               "review": "mock 结果，配上任一 VISION_API_KEY 后为真实识别"}
        out.update(nutrition(name, 400, 500) or {})
        return out
    results, errors = [], []
    for base, key, model in providers:
        try: results.append(call_model(base, key, model, body))
        except Exception as e: errors.append(model + ": " + str(e))
    if not results: raise RuntimeError("; ".join(errors))
    # cross-validate: grams intersect if overlap, else median span
    lo = max(r.get("grams_min", 0) for r in results)
    hi = min(r.get("grams_max", 0) for r in results)
    if lo > hi:
        mids = sorted((r.get("grams_min",0)+r.get("grams_max",0))/2 for r in results)
        mid = mids[len(mids)//2]
        lo, hi = round(mid*0.85), round(mid*1.15)
    name = results[0].get("name") or body.get("name") or "未知食物"
    out = {"name": name, "portion": f"约{lo}–{hi}g", "grams_min": lo, "grams_max": hi,
           "providers": len(results), "review": results[0].get("review", "")}
    nut = nutrition(name, lo, hi)
    if nut: out.update(nut)
    else:
        out["confidence"] = "low"
        out["nutrition_unknown"] = True
        out["kcal_min"] = None; out["kcal_max"] = None
        for k in ("carb","protein","fat","fiber","sugar","sodium"):
            out[k+"_min"] = None; out[k+"_max"] = None
    return out

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/health":
            return self.send_json({"ok": True, "mock": not bool(VISION_KEY), "model": VISION_MODEL})
        if self.path in ("/api/v1/review/count", "/api/v1/review/next", "/api/v1/review/batch"):
            if not TOKEN or not secrets.compare_digest(
                    self.headers.get("Authorization", ""), "Bearer " + TOKEN):
                return self.send_json({"error": "review worker unauthorized or not configured"}, 401)
        if self.path == "/api/v1/review/count":
            c = db()
            n = c.execute("SELECT COUNT(*) FROM review_queue WHERE status='pending'").fetchone()[0]
            c.close()
            return self.send_json({"pending": n})
        if self.path == "/api/v1/review/next":
            c = db()
            r = c.execute("SELECT id,record_id,name,image,created FROM review_queue "
                          "WHERE status='pending' ORDER BY (device=?) DESC, created LIMIT 1",
                          (OWNER,)).fetchone()
            c.close()
            return self.send_json({"task": dict(r) if r else None})
        if self.path == "/api/v1/review/batch":
            c = db()
            rows = c.execute("SELECT id,record_id,name,image,created FROM review_queue "
                "WHERE status='pending' ORDER BY (device=?) DESC, created LIMIT 10",
                (OWNER,)).fetchall()
            c.close()
            return self.send_json({"tasks": [dict(r) for r in rows]})
        return self.send_json({"error": "not found"}, 404)
    def do_POST(self):
        try:
            raw_length = self.headers.get("Content-Length", "0")
            length = int(raw_length)
            if length < 0 or length > 12 * 1024 * 1024:
                return self.send_json({"error": "request body too large"}, 413)
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                return self.send_json({"error": "JSON object required"}, 400)
        except (ValueError, TypeError, json.JSONDecodeError):
            return self.send_json({"error": "bad json"}, 400)
        device = body.get("deviceId") or "default"
        c = db()
        try:
            p = self.path
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if p in ("/api/v1/auth/register", "/api/v1/auth/login",
                     "/api/v1/auth/forgot-password", "/api/v1/auth/forgot"):
                if rate_limited("auth-ip:" + client_ip, 30, 300):
                    return self.send_json({"error": "请求过于频繁，请稍后再试", "code": "RATE_LIMITED"}, 429)
            if p == "/api/v1/admin/reset-password":
                # Highest-privilege recovery is disabled unless an operator
                # explicitly provisions a strong secret in the environment.
                # Never ship a fallback credential or credential verifier.
                admin_token = os.environ.get("ADMIN_TOKEN", "")
                provided = self.headers.get("X-Admin-Token", "")
                if len(admin_token) < 32 or not secrets.compare_digest(provided, admin_token):
                    return self.send_json({"error": "unauthorized"}, 401)
                account = str(body.get("account") or "").strip()
                new_password = str(body.get("newPassword") or "")
                if not account or len(new_password) < 8 or len(new_password) > 128:
                    return self.send_json({"error": "account 或 newPassword 不对；密码需为 8–128 个字符"}, 400)
                row = user_by_account(c, account)
                if not row:
                    return self.send_json({"error": "账号不存在"}, 404)
                c.execute("UPDATE users SET pw=?, token=?, reset_code_hash=NULL, "
                          "reset_expires=NULL WHERE phone=?",
                          (pw_hash(body["newPassword"]), secrets.token_hex(16),
                           row["phone"]))
                c.commit()
                # Do not echo account identifiers from a privileged recovery route.
                return self.send_json({"ok": True})
            if p in ("/api/v1/auth/register", "/api/v1/auth/login"):
                account = str(body.get("account") or body.get("phone")
                              or body.get("email") or "").strip()
                password = str(body.get("password") or "")
                if not account or not password:
                    return self.send_json({"error": "账号或密码不对"}, 400)
                if len(account) > 254:
                    return self.send_json({"error": "账号长度不正确"}, 400)
                if p.endswith("register"):
                    if len(password) < 8 or len(password) > 128:
                        return self.send_json({"error": "密码长度需为 8–128 个字符"}, 400)
                    pw = pw_hash(password)
                    email_raw = str(body.get("email") or "").strip()
                    email = norm_email(email_raw) if email_raw else None
                    if email_raw and not email:
                        return self.send_json({"error": "邮箱格式不对", "code": "EMAIL_INVALID"}, 400)
                    if "@" in account:
                        # Registering with an email as the account itself.
                        acct_email = norm_email(account)
                        if not acct_email:
                            return self.send_json({"error": "邮箱格式不对", "code": "EMAIL_INVALID"}, 400)
                        if email and email != acct_email:
                            return self.send_json({"error": "账号邮箱和绑定邮箱不一致"}, 400)
                        email = acct_email; phone = email
                    else:
                        phone = account
                        if not re.fullmatch(r"\+?[0-9]{8,15}", phone):
                            return self.send_json({"error": "手机号格式不正确"}, 400)
                    if c.execute("SELECT 1 FROM users WHERE phone=?", (phone,)).fetchone():
                        return self.send_json({"error": "已注册，直接登录"}, 409)
                    if email and c.execute(
                            "SELECT 1 FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone():
                        return self.send_json({"error": "该邮箱已被绑定", "code": "EMAIL_TAKEN"}, 409)
                    token = secrets.token_urlsafe(32)
                    c.execute("INSERT INTO users(phone,pw,token,email) VALUES(?,?,?,?)",
                              (phone, pw, token, email))
                    c.commit()
                    return self.send_json({"ok": True, "token": token, "phone": phone,
                                           "email": email})
                failure_key = client_ip + ":" + account.lower()
                if login_locked(failure_key):
                    return self.send_json({"error": "登录尝试过多，请 15 分钟后再试",
                                            "code": "LOGIN_LOCKED"}, 429)
                row = user_by_account(c, account)
                if not row or not pw_verify(password, row["pw"]):
                    record_login_failure(failure_key)
                    return self.send_json({"error": "手机号/邮箱或密码错误"}, 401)
                clear_login_failures(failure_key)
                if not str(row["pw"]).startswith("pbkdf2_sha256$"):
                    c.execute("UPDATE users SET pw=? WHERE phone=?",
                              (pw_hash(body.get("password", "")), row["phone"]))
                    c.commit()
                return self.send_json({"ok": True, "token": row["token"], "phone": row["phone"],
                                       "email": row["email"], "partner": row["partner"]})
            if p in ("/api/v1/auth/bind-email", "/api/v1/profile/bind-email"):
                # This route is handled before the shared auth gate below, so perform
                # its own Bearer validation and derive identity exclusively from it.
                auth_header = self.headers.get("Authorization", "")
                bearer = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
                principal_row = c.execute("SELECT phone,token FROM users WHERE token=?", (bearer,)).fetchone()
                if not bearer or not principal_row or not secrets.compare_digest(principal_row["token"], bearer):
                    return self.send_json({"error": "需要登录，请重新登录", "code": "AUTH_REQUIRED"}, 401)
                principal = principal_row["phone"]
                claimed = str(body.get("phone") or body.get("account") or body.get("deviceId") or "")
                if claimed and claimed != principal:
                    return self.send_json({"error": "不能访问其他账号的数据", "code": "ACCOUNT_MISMATCH"}, 403)
                row = c.execute("SELECT * FROM users WHERE phone=?", (principal,)).fetchone()
                if not row: return self.send_json({"error": "账号不存在"}, 404)
                authed = bool(body.get("password") and pw_verify(body["password"], row["pw"]))
                if not authed:
                    return self.send_json({"error": "请填当前账号密码确认绑定"}, 401)
                email = norm_email(body.get("email"))
                if not email:
                    return self.send_json({"error": "邮箱格式不对", "code": "EMAIL_INVALID"}, 400)
                other = c.execute("SELECT phone FROM users WHERE email=? COLLATE NOCASE",
                                  (email,)).fetchone()
                if other and other["phone"] != row["phone"]:
                    return self.send_json({"error": "该邮箱已被绑定", "code": "EMAIL_TAKEN"}, 409)
                c.execute("UPDATE users SET email=? WHERE phone=?", (email, row["phone"]))
                c.commit()
                return self.send_json({"ok": True, "phone": row["phone"], "email": email})
            if p in ("/api/v1/auth/forgot-password", "/api/v1/auth/forgot"):
                if not smtp_configured():
                    return self.send_json(
                        {"error": "邮件服务未配置，无法发送验证码",
                         "code": "SMTP_NOT_CONFIGURED"}, 501)
                email = norm_email(body.get("email") or body.get("account"))
                if not email:
                    return self.send_json({"error": "邮箱格式不对", "code": "EMAIL_INVALID"}, 400)
                row = c.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE",
                                (email,)).fetchone()
                if row:
                    now = int(time.time())
                    if row["reset_sent"] and now - row["reset_sent"] < 60:
                        return self.send_json(
                            {"error": "验证码刚发过，请 1 分钟后再试",
                             "code": "RESET_TOO_FREQUENT"}, 429)
                    code = f"{secrets.randbelow(1000000):06d}"
                    c.execute("UPDATE users SET reset_code_hash=?, reset_expires=?, "
                              "reset_sent=? WHERE phone=?",
                              (pw_hash(code), now + 600, now, row["phone"]))
                    c.commit()
                    try:
                        send_reset_email(email, code)
                    except Exception as e:
                        # Avoid account enumeration through different HTTP responses.
                        print("FanNote password-reset mail delivery failed:", type(e).__name__)
                # Same response whether or not the email is registered or delivery failed.
                return self.send_json({"ok": True, "message": "若该邮箱已绑定且邮件服务正常，验证码将发送"})
            if p in ("/api/v1/auth/reset-password", "/api/v1/auth/reset"):
                email = norm_email(body.get("email") or body.get("account"))
                code = str(body.get("code") or "").strip()
                new_password = str(body.get("newPassword") or "")
                if not email or not code or len(new_password) < 8 or len(new_password) > 128:
                    return self.send_json({"error": "邮箱、验证码或新密码不对；新密码需为 8–128 个字符"}, 400)
                row = c.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE",
                                (email,)).fetchone()
                if (not row or not row["reset_code_hash"]
                        or not pw_verify(code, row["reset_code_hash"])
                        or int(time.time()) > (row["reset_expires"] or 0)):
                    return self.send_json({"error": "验证码不对或已过期",
                                           "code": "RESET_CODE_INVALID"}, 401)
                token = secrets.token_urlsafe(32)
                c.execute("UPDATE users SET pw=?, token=?, reset_code_hash=NULL, "
                          "reset_expires=NULL WHERE phone=?",
                          (pw_hash(new_password), token, row["phone"]))
                c.commit()
                return self.send_json({"ok": True, "token": token, "phone": row["phone"],
                                       "email": email})
            if p == "/api/v1/auth/wechat":
                # Needs user's own WeChat Open Platform app: WECHAT_APPID/SECRET env.
                appid = os.environ.get("WECHAT_APPID", "")
                secret = os.environ.get("WECHAT_SECRET", "")
                if not appid or not secret:
                    return self.send_json({"error": "微信登录未配置：需在微信开放平台注册应用后填 WECHAT_APPID/SECRET"}, 501)
                url = ("https://api.weixin.qq.com/sns/oauth2/access_token?appid=" + appid
                       + "&secret=" + secret + "&code=" + urllib.parse.quote(body.get("code",""))
                       + "&grant_type=authorization_code")
                with urllib.request.urlopen(url, timeout=15) as r:
                    wx = json.load(r)
                if "openid" not in wx: return self.send_json({"error": str(wx)}, 401)
                row = c.execute("SELECT * FROM users WHERE wechat_openid=?", (wx["openid"],)).fetchone()
                if not row:
                    token = secrets.token_urlsafe(32)
                    phone = "wx_" + wx["openid"][:16]
                    c.execute("INSERT INTO users(phone,pw,token,wechat_openid) VALUES(?,?,?,?)",
                              (phone, "", token, wx["openid"])); c.commit()
                    return self.send_json({"ok": True, "token": token, "phone": phone})
                return self.send_json({"ok": True, "token": row["token"], "phone": row["phone"]})
            # Public endpoints are limited to account creation/login/recovery and
            # the OAuth code exchange. Every data-bearing endpoint requires a
            # per-user session token; caller-supplied phone/deviceId is never identity.
            public_paths = {
                "/api/v1/auth/register", "/api/v1/auth/login",
                "/api/v1/auth/forgot-password", "/api/v1/auth/forgot",
                "/api/v1/auth/reset-password", "/api/v1/auth/reset",
                "/api/v1/auth/wechat", "/api/v1/review/result",
            }
            if p not in public_paths:
                auth_header = self.headers.get("Authorization", "")
                bearer = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
                if not bearer:
                    return self.send_json({"error": "需要登录，请重新登录", "code": "AUTH_REQUIRED"}, 401)
                user = c.execute("SELECT phone,token FROM users WHERE token=?", (bearer,)).fetchone()
                if not user or not secrets.compare_digest(user["token"], bearer):
                    return self.send_json({"error": "登录已失效，请重新登录", "code": "AUTH_INVALID"}, 401)
                principal = user["phone"]
                claimed = str(body.get("phone") or body.get("account") or body.get("deviceId") or "")
                if claimed and claimed != principal:
                    return self.send_json({"error": "不能访问其他账号的数据", "code": "ACCOUNT_MISMATCH"}, 403)
                body["phone"] = principal
                body["deviceId"] = principal
                device = principal

            if p == "/api/v1/space/bind":
                return self.send_json({"error": "请使用双向邀请：发送邀请后由对方登录并确认",
                                       "code": "USE_TWO_PARTY_INVITE"}, 409)
            if p == "/api/v1/space/invite":
                if rate_limited("pair-invite:" + device, 5, 3600):
                    return self.send_json({"error": "邀请发送过于频繁，请稍后再试", "code": "RATE_LIMITED"}, 429)
                invitee = str(body.get("partnerPhone") or body.get("invitee") or "").strip()
                if not re.fullmatch(r"\+?[0-9]{8,15}", invitee):
                    return self.send_json({"error": "请输入有效的对方手机号"}, 400)
                if invitee == device:
                    return self.send_json({"error": "不能邀请自己"}, 400)
                target = c.execute("SELECT phone,partner,partner_verified FROM users WHERE phone=?",
                                   (invitee,)).fetchone()
                if not target:
                    return self.send_json({"error": "对方尚未注册，请让对方先创建账号"}, 404)
                mine = c.execute("SELECT partner,partner_verified FROM users WHERE phone=?",
                                 (device,)).fetchone()
                if (mine and mine["partner_verified"] and mine["partner"]) or target["partner"]:
                    return self.send_json({"error": "你或对方已经绑定其他双人空间，请先解绑"}, 409)
                now = int(time.time())
                # Invalidate older pending invitations from this inviter to this invitee.
                c.execute("UPDATE pair_invites SET status='superseded' "
                          "WHERE inviter=? AND invitee=? AND status='pending'", (device, invitee))
                code = secrets.token_urlsafe(9)
                c.execute("INSERT INTO pair_invites(code,inviter,invitee,status,created,expires) "
                          "VALUES(?,?,?,'pending',?,?)",
                          (code, device, invitee, now, now + 7 * 86400))
                c.commit()
                return self.send_json({"ok": True, "inviteCode": code,
                                       "expiresAt": now + 7 * 86400,
                                       "message": "邀请已创建，需由对方登录并确认"})
            if p == "/api/v1/space/invite/accept":
                if rate_limited("pair-accept-ip:" + client_ip, 20, 900):
                    return self.send_json({"error": "邀请码尝试过于频繁", "code": "RATE_LIMITED"}, 429)
                c.execute("BEGIN IMMEDIATE")
                code = str(body.get("inviteCode") or "").strip()
                if not code or len(code) > 64:
                    return self.send_json({"error": "邀请码格式不正确"}, 400)
                invite = c.execute("SELECT * FROM pair_invites WHERE code=? AND status='pending'",
                                   (code,)).fetchone()
                if not invite or invite["invitee"] != device:
                    return self.send_json({"error": "邀请码无效或不是发给当前账号的", "code": "INVITE_INVALID"}, 404)
                now = int(time.time())
                if invite["expires"] < now:
                    c.execute("UPDATE pair_invites SET status='expired' WHERE code=?", (code,))
                    c.commit()
                    return self.send_json({"error": "邀请已过期，请让对方重新发送", "code": "INVITE_EXPIRED"}, 410)
                inviter = invite["inviter"]
                mine = c.execute("SELECT partner FROM users WHERE phone=?", (device,)).fetchone()
                theirs = c.execute("SELECT partner FROM users WHERE phone=?", (inviter,)).fetchone()
                if not mine or not theirs or mine["partner"] or theirs["partner"]:
                    return self.send_json({"error": "你或邀请方已经加入其他双人空间", "code": "ALREADY_PAIRED"}, 409)
                c.execute("UPDATE users SET partner=?,partner_verified=1 WHERE phone=?", (inviter, device))
                c.execute("UPDATE users SET partner=?,partner_verified=1 WHERE phone=?", (device, inviter))
                c.execute("UPDATE pair_invites SET status='accepted',accepted=? WHERE code=?", (now, code))
                c.execute("UPDATE pair_invites SET status='cancelled' WHERE status='pending' "
                          "AND (inviter=? OR invitee=?) AND code<>?", (device, device, code))
                c.execute("UPDATE pair_invites SET status='cancelled' WHERE status='pending' "
                          "AND (inviter=? OR invitee=?) AND code<>?", (inviter, inviter, code))
                c.commit()
                return self.send_json({"ok": True, "partner": inviter,
                                       "message": "双人空间已建立，双方均已确认"})
            if p == "/api/v1/space/unbind":
                row = c.execute("SELECT partner,partner_verified FROM users WHERE phone=?",
                                (device,)).fetchone()
                partner = row["partner"] if row and row["partner_verified"] else None
                if partner:
                    c.execute("UPDATE users SET partner=NULL,partner_verified=0 WHERE phone IN (?,?)",
                              (device, partner))
                else:
                    c.execute("UPDATE users SET partner=NULL,partner_verified=0 WHERE phone=?", (device,))
                c.execute("UPDATE pair_invites SET status='cancelled' WHERE status='pending' "
                          "AND (inviter=? OR invitee=?)", (device, device))
                c.commit()
                return self.send_json({"ok": True, "unbound": bool(partner)})
            if p == "/api/v1/space/dashboard":
                me = body.get("phone","")
                row = c.execute("SELECT partner,partner_verified FROM users WHERE phone=?", (me,)).fetchone()
                partner = row["partner"] if row and row["partner_verified"] else None
                if partner:
                    reciprocal = c.execute("SELECT partner,partner_verified FROM users WHERE phone=?",
                                            (partner,)).fetchone()
                    if not reciprocal or reciprocal["partner"] != me or not reciprocal["partner_verified"]:
                        partner = None
                def today(acct):
                    if not acct: return {"kcal": 0, "records": []}
                    # 'today' in China time (cloud hosts run UTC)
                    rows = c.execute("SELECT * FROM records WHERE device=? AND "
                        "date(time/1000,'unixepoch','+8 hours')=date('now','+8 hours') "
                        "ORDER BY time DESC", (acct,)).fetchall()
                    return {"kcal": sum(r["kcal"]*r["ratio"]//100 for r in rows),
                            "records": [dict(r) for r in rows]}
                return self.send_json({"me": today(me), "partner": today(partner),
                                       "partnerPhone": partner})
            if p == "/api/v1/profile/update":
                avatar = body.get("avatarBase64")
                if avatar is not None and (not isinstance(avatar, str) or len(avatar) > 3 * 1024 * 1024):
                    return self.send_json({"error": "头像数据过大或格式不正确"}, 413)
                nickname = body.get("nickname")
                if nickname is not None and (not isinstance(nickname, str) or len(nickname) > 40):
                    return self.send_json({"error": "昵称最多 40 个字符"}, 400)
                c.execute("UPDATE users SET nickname=COALESCE(?,nickname), "
                          "avatar=COALESCE(?,avatar) WHERE phone=?",
                          (nickname, avatar, body.get("phone","")))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/profile/get":
                row = c.execute("SELECT nickname,avatar,partner,email FROM users WHERE phone=?",
                                (body.get("phone",""),)).fetchone()
                if not row: return self.send_json({"error": "not found"}, 404)
                out = dict(row)
                if row["partner"]:
                    own = c.execute("SELECT partner_verified FROM users WHERE phone=?",
                                    (body.get("phone",""),)).fetchone()
                    reciprocal = c.execute("SELECT partner,partner_verified FROM users WHERE phone=?",
                                           (row["partner"],)).fetchone()
                    if (own and own["partner_verified"] and reciprocal
                            and reciprocal["partner"] == body.get("phone")
                            and reciprocal["partner_verified"]):
                        pr = c.execute("SELECT nickname,avatar FROM users WHERE phone=?",
                                       (row["partner"],)).fetchone()
                        out["partnerProfile"] = dict(pr) if pr else None
                    else:
                        out["partnerProfile"] = None
                        out["partner"] = None
                return self.send_json(out)
            if p in ("/api/v1/food/recognize", "/api/v1/food/analyze"):
                return self.send_json(recognize(body))
            if p == "/api/v1/records/create":
                rid = str(body.get("id") or uuid.uuid4().hex).strip()
                name = body.get("name", "")
                text_fields = {
                    "note": (body.get("note", ""), 1000),
                    "review": (body.get("review", ""), 500),
                    "reply": (body.get("reply", ""), 500),
                    "tag": (body.get("tag", ""), 50),
                }
                if not rid or len(rid) > 128 or not isinstance(name, str) or not name.strip() or len(name) > 120:
                    return self.send_json({"error": "记录ID或食物名称格式不正确"}, 400)
                for field, (value, limit) in text_fields.items():
                    if not isinstance(value, str) or len(value) > limit:
                        return self.send_json({"error": field + "内容过长或格式不正确"}, 400)
                try:
                    record_time = int(body.get("time", int(time.time()*1000)))
                    ratio = int(body.get("ratio", 100))
                except (TypeError, ValueError, OverflowError):
                    return self.send_json({"error": "时间或食用比例格式不正确"}, 400)
                if record_time < 0 or record_time > 4102444800000 or ratio < 1 or ratio > 100:
                    return self.send_json({"error": "时间或食用比例超出允许范围"}, 400)
                numeric_limits = {
                    "kcal": (0, 100000), "carb": (0, 10000), "protein": (0, 10000),
                    "fat": (0, 10000), "fiber": (0, 10000), "sugar": (0, 10000),
                    "sodium": (0, 100000),
                }
                numbers = {}
                for field, (low, high) in numeric_limits.items():
                    value = body.get(field, 0)
                    if isinstance(value, bool):
                        return self.send_json({"error": field + "必须是有效数字"}, 400)
                    try:
                        number = float(value)
                    except (TypeError, ValueError, OverflowError):
                        return self.send_json({"error": field + "必须是有效数字"}, 400)
                    if not math.isfinite(number) or number < low or number > high:
                        return self.send_json({"error": field + "超出允许范围"}, 400)
                    numbers[field] = int(number) if field == "kcal" else number
                existing = c.execute("SELECT device FROM records WHERE id=?", (rid,)).fetchone()
                if existing and existing["device"] != device:
                    return self.send_json({"error": "记录ID冲突", "code": "RECORD_ID_CONFLICT"}, 409)
                c.execute("INSERT OR REPLACE INTO records(id,device,time,name,kcal,carb,"
                    "protein,fat,fiber,sugar,sodium,ratio,note,review,reply,tag) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rid, device, record_time, name.strip(), numbers["kcal"], numbers["carb"],
                     numbers["protein"], numbers["fat"], numbers["fiber"], numbers["sugar"],
                     numbers["sodium"], ratio, text_fields["note"][0], text_fields["review"][0],
                     text_fields["reply"][0], text_fields["tag"][0]))
                c.commit(); return self.send_json({"ok": True, "id": rid})
            if p == "/api/v1/records/list":
                rows = c.execute("SELECT * FROM records WHERE device=? ORDER BY time DESC LIMIT 500",
                                 (device,)).fetchall()
                return self.send_json({"records": [dict(r) for r in rows]})
            if p == "/api/v1/records/delete":
                c.execute("DELETE FROM records WHERE id=? AND device=?", (body.get("id"), device))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/comments/add":
                text = str(body.get("text") or "").strip()[:30]
                if not body.get("recordId") or not text:
                    return self.send_json({"error": "recordId 或回复内容不对"}, 400)
                target = c.execute("SELECT device FROM records WHERE id=?", (str(body["recordId"]),)).fetchone()
                if not target or target["device"] != device:
                    return self.send_json({"error": "只能回复自己的记录"}, 403)
                cid = uuid.uuid4().hex
                c.execute("INSERT INTO comments VALUES(?,?,?,?,?,?,?)",
                    (cid, str(body["recordId"]), device,
                     device, text,
                     str(body.get("tag") or "")[:20], int(time.time()*1000)))
                # also mirror onto the record itself for dashboard reads
                c.execute("UPDATE records SET reply=?, tag=? WHERE id=?",
                    (text, str(body.get("tag") or "")[:20], str(body["recordId"])))
                c.commit(); return self.send_json({"ok": True, "id": cid})
            if p == "/api/v1/comments/list":
                owner = device
                rows = c.execute("SELECT * FROM comments WHERE record_owner=? "
                    "ORDER BY time DESC LIMIT 200", (owner,)).fetchall()
                return self.send_json({"comments": [dict(r) for r in rows]})
            if p == "/api/v1/comments/delete":
                rid = str(body.get("recordId", ""))
                target = c.execute("SELECT device FROM records WHERE id=?", (rid,)).fetchone()
                if target and target["device"] != device:
                    return self.send_json({"error": "无权删除这条回复"}, 403)
                c.execute("DELETE FROM comments WHERE (id=? OR record_id=?) AND record_owner=?",
                    (body.get("id",""), rid, device))
                c.execute("UPDATE records SET reply='', tag='' WHERE id=? AND device=?",
                    (rid, device))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/auth/delete-account":
                # The authenticated principal may delete only their own account.
                row = c.execute("SELECT * FROM users WHERE phone=?", (device,)).fetchone()
                if not row: return self.send_json({"error": "账号不存在"}, 404)
                authed = (body.get("token") and body.get("token") == row["token"]) or \
                    (body.get("password") and pw_verify(body["password"], row["pw"]))
                if not authed:
                    return self.send_json({"error": "请填当前密码确认注销"}, 401)
                c.execute("DELETE FROM records WHERE device=?", (row["phone"],))
                c.execute("DELETE FROM comments WHERE author=? OR record_owner=?",
                          (row["phone"], row["phone"]))
                c.execute("DELETE FROM approvals WHERE device=?", (row["phone"],))
                c.execute("DELETE FROM buddies WHERE device=? OR buddy=?",
                          (row["phone"], row["phone"]))
                c.execute("DELETE FROM live_docs WHERE device=?", (row["phone"],))
                c.execute("DELETE FROM review_queue WHERE device=?", (row["phone"],))
                c.execute("UPDATE users SET partner=NULL,partner_verified=0 WHERE partner=?", (row["phone"],))
                c.execute("UPDATE pair_invites SET status='cancelled' WHERE inviter=? OR invitee=?",
                          (row["phone"], row["phone"]))
                c.execute("DELETE FROM users WHERE phone=?", (row["phone"],))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/stats":
                rows = c.execute("SELECT date(time/1000,'unixepoch','+8 hours') d,"
                    "SUM(kcal*ratio/100) kcal FROM records WHERE device=? GROUP BY d "
                    "ORDER BY d DESC LIMIT 30", (device,)).fetchall()
                return self.send_json({"days": [dict(r) for r in rows]})
            if p == "/api/v1/buddy/bind":
                c.execute("INSERT OR IGNORE INTO buddies VALUES(?,?)",
                          (device, body.get("inviteCode","")))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/approval/create":
                aid = uuid.uuid4().hex
                c.execute("INSERT INTO approvals VALUES(?,?,?,0,0,?)",
                          (aid, device, body.get("question",""), int(time.time()*1000)))
                c.commit(); return self.send_json({"id": aid})
            if p == "/api/v1/approval/vote":
                col = "yes" if body.get("agree") else "no"
                c.execute(f"UPDATE approvals SET {col}={col}+1 WHERE id=? AND device=?",
                          (body.get("id"), device))
                c.commit()
                r = c.execute("SELECT yes,no FROM approvals WHERE id=? AND device=?",
                              (body.get("id"), device)).fetchone()
                return self.send_json(dict(r) if r else {"error": "not found"})
            if p == "/api/v1/live/sync":
                if body.get("doc") is not None:
                    c.execute("INSERT OR REPLACE INTO live_docs VALUES(?,?,?)",
                              (device, json.dumps(body["doc"], ensure_ascii=False),
                               int(time.time()*1000))); c.commit()
                r = c.execute("SELECT doc,updated FROM live_docs WHERE device=?", (device,)).fetchone()
                return self.send_json({"doc": json.loads(r["doc"]) if r else None,
                                       "updated": r["updated"] if r else 0})
            if p == "/api/v1/review/enqueue":
                day_start = int(time.time()*1000) - 86400000
                n = c.execute("SELECT COUNT(*) FROM review_queue WHERE device=? AND created>?",
                              (device, day_start)).fetchone()[0]
                if device != OWNER and n >= DAILY_LIMIT:
                    return self.send_json({"error": "daily limit reached"}, 429)
                qid = uuid.uuid4().hex
                c.execute("INSERT INTO review_queue(id,record_id,device,name,image,created) "
                          "VALUES(?,?,?,?,?,?)", (qid, body.get("recordId",""), device,
                          body.get("name",""), body.get("imageBase64",""),
                          int(time.time()*1000)))
                c.commit(); return self.send_json({"ok": True, "queueId": qid})
            if p == "/api/v1/review/result":
                if not TOKEN or not secrets.compare_digest(
                        self.headers.get("Authorization", ""), "Bearer " + TOKEN):
                    return self.send_json({"error": "review worker unauthorized or not configured"}, 401)
                # Shadan (cloud patrol) writes back structured ranges; image deleted after review
                updated = c.execute("UPDATE review_queue SET status='done', result=?, image='', done=? "
                          "WHERE id=?", (json.dumps(body.get("result",{}), ensure_ascii=False),
                          int(time.time()*1000), body.get("id"))).rowcount
                if not updated:
                    return self.send_json({"error": "review task not found"}, 404)
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/review/status":
                r = c.execute("SELECT status,result FROM review_queue WHERE record_id=? AND device=? "
                              "ORDER BY created DESC LIMIT 1", (body.get("recordId"), device)).fetchone()
                if not r: return self.send_json({"status": "none"})
                return self.send_json({"status": r["status"],
                    "result": json.loads(r["result"]) if r["result"] else None})
            return self.send_json({"error": "not found"}, 404)
        except Exception as e:
            print("FanNote API internal error:", type(e).__name__)
            return self.send_json({"error": "服务器内部错误", "code": "INTERNAL_ERROR"}, 500)
        finally:
            c.close()

if __name__ == "__main__":
    init()
    port = int(os.environ.get("PORT", "8787"))
    print(f"FanNote backend on :{port} mock={not bool(VISION_KEY)} model={VISION_MODEL}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
