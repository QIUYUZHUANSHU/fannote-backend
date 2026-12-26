#!/usr/bin/env python3
"""FanNote backend. Python stdlib only. Run: python3 server.py
Env: PORT(8787) RELAY_TOKEN(optional shared token)
     VISION_API_KEY, VISION_BASE_URL(default DashScope compatible),
     VISION_MODEL(default qwen-vl-max)  -- key lives ONLY here, never in app.
No key -> mock recognition (clearly marked "mock": true) for testing.
"""
import hashlib, json, os, secrets, sqlite3, time, urllib.parse, urllib.request, uuid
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
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, device TEXT, time INT,
      name TEXT, kcal INT, carb REAL, protein REAL, fat REAL, fiber REAL,
      sugar REAL, sodium REAL, ratio INT, note TEXT, review TEXT);
    CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, device TEXT,
      question TEXT, yes INT DEFAULT 0, no INT DEFAULT 0, time INT);
    CREATE TABLE IF NOT EXISTS buddies(device TEXT, buddy TEXT, PRIMARY KEY(device,buddy));
    CREATE TABLE IF NOT EXISTS live_docs(device TEXT PRIMARY KEY, doc TEXT, updated INT);
    CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, pw TEXT, token TEXT,
      partner TEXT, wechat_openid TEXT, nickname TEXT, avatar TEXT);
    CREATE TABLE IF NOT EXISTS review_queue(id TEXT PRIMARY KEY, record_id TEXT,
      device TEXT, name TEXT, image TEXT, status TEXT DEFAULT 'pending',
      result TEXT, created INT, done INT);
    """); c.commit(); c.close()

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
        out["kcal_min"] = round(lo*1.5); out["kcal_max"] = round(hi*1.5)
        for k in ("carb","protein","fat","fiber","sugar","sodium"):
            out[k+"_min"] = 0; out[k+"_max"] = 0
    return out

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/health":
            return self.send_json({"ok": True, "mock": not bool(VISION_KEY), "model": VISION_MODEL})
        if self.path == "/api/v1/review/count":
            c = db()
            n = c.execute("SELECT COUNT(*) FROM review_queue WHERE status='pending'").fetchone()[0]
            c.close()
            return self.send_json({"pending": n})
        if self.path == "/api/v1/review/next":
            if TOKEN and self.headers.get("Authorization") != "Bearer " + TOKEN:
                return self.send_json({"error": "unauthorized"}, 401)
            c = db()
            r = c.execute("SELECT id,record_id,name,image,created FROM review_queue "
                          "WHERE status='pending' ORDER BY (device=?) DESC, created LIMIT 1",
                          (OWNER,)).fetchone()
            c.close()
            return self.send_json({"task": dict(r) if r else None})
        if self.path == "/api/v1/review/batch":
            if TOKEN and self.headers.get("Authorization") != "Bearer " + TOKEN:
                return self.send_json({"error": "unauthorized"}, 401)
            c = db()
            rows = c.execute("SELECT id,record_id,name,image,created FROM review_queue "
                "WHERE status='pending' ORDER BY (device=?) DESC, created LIMIT 10",
                (OWNER,)).fetchall()
            c.close()
            return self.send_json({"tasks": [dict(r) for r in rows]})
        return self.send_json({"error": "not found"}, 404)
    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except Exception:
            return self.send_json({"error": "bad json"}, 400)
        if TOKEN and body.get("relayToken") != TOKEN and \
           self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.send_json({"error": "unauthorized"}, 401)
        device = body.get("deviceId") or "default"
        c = db()
        try:
            p = self.path
            if p in ("/api/v1/auth/register", "/api/v1/auth/login"):
                phone = str(body.get("phone","")).strip()
                pw = hashlib.sha256(str(body.get("password","")).encode()).hexdigest()
                if len(phone) < 11 or not body.get("password"):
                    return self.send_json({"error": "手机号或密码不对"}, 400)
                row = c.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
                if p.endswith("register"):
                    if row: return self.send_json({"error": "已注册，直接登录"}, 409)
                    token = secrets.token_hex(16)
                    c.execute("INSERT INTO users(phone,pw,token) VALUES(?,?,?)", (phone, pw, token))
                    c.commit(); return self.send_json({"ok": True, "token": token, "phone": phone})
                if not row or row["pw"] != pw:
                    return self.send_json({"error": "手机号或密码错误"}, 401)
                return self.send_json({"ok": True, "token": row["token"], "phone": phone,
                                       "partner": row["partner"]})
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
                    token = secrets.token_hex(16)
                    phone = "wx_" + wx["openid"][:16]
                    c.execute("INSERT INTO users(phone,pw,token,wechat_openid) VALUES(?,?,?,?)",
                              (phone, "", token, wx["openid"])); c.commit()
                    return self.send_json({"ok": True, "token": token, "phone": phone})
                return self.send_json({"ok": True, "token": row["token"], "phone": row["phone"]})
            if p == "/api/v1/space/bind":
                me, partner = body.get("phone",""), str(body.get("partnerPhone","")).strip()
                if not c.execute("SELECT 1 FROM users WHERE phone=?", (partner,)).fetchone():
                    return self.send_json({"error": "对方还没注册，先让她注册"}, 404)
                c.execute("UPDATE users SET partner=? WHERE phone=?", (partner, me))
                c.execute("UPDATE users SET partner=? WHERE phone=?", (me, partner))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/space/dashboard":
                me = body.get("phone","")
                row = c.execute("SELECT partner FROM users WHERE phone=?", (me,)).fetchone()
                partner = row["partner"] if row else None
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
                c.execute("UPDATE users SET nickname=COALESCE(?,nickname), "
                          "avatar=COALESCE(?,avatar) WHERE phone=?",
                          (body.get("nickname"), body.get("avatarBase64"), body.get("phone","")))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/profile/get":
                row = c.execute("SELECT nickname,avatar,partner FROM users WHERE phone=?",
                                (body.get("phone",""),)).fetchone()
                if not row: return self.send_json({"error": "not found"}, 404)
                out = dict(row)
                if row["partner"]:
                    pr = c.execute("SELECT nickname,avatar FROM users WHERE phone=?",
                                   (row["partner"],)).fetchone()
                    out["partnerProfile"] = dict(pr) if pr else None
                return self.send_json(out)
            if p in ("/api/v1/food/recognize", "/api/v1/food/analyze"):
                return self.send_json(recognize(body))
            if p == "/api/v1/records/create":
                rid = body.get("id") or uuid.uuid4().hex
                c.execute("INSERT OR REPLACE INTO records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rid, device, body.get("time", int(time.time()*1000)), body.get("name",""),
                     body.get("kcal",0), body.get("carb",0), body.get("protein",0), body.get("fat",0),
                     body.get("fiber",0), body.get("sugar",0), body.get("sodium",0),
                     body.get("ratio",100), body.get("note",""), body.get("review","")))
                c.commit(); return self.send_json({"ok": True, "id": rid})
            if p == "/api/v1/records/list":
                rows = c.execute("SELECT * FROM records WHERE device=? ORDER BY time DESC LIMIT 500",
                                 (device,)).fetchall()
                return self.send_json({"records": [dict(r) for r in rows]})
            if p == "/api/v1/records/delete":
                c.execute("DELETE FROM records WHERE id=? AND device=?", (body.get("id"), device))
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
                c.execute(f"UPDATE approvals SET {col}={col}+1 WHERE id=?", (body.get("id"),))
                c.commit()
                r = c.execute("SELECT yes,no FROM approvals WHERE id=?", (body.get("id"),)).fetchone()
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
                # Shadan (cloud patrol) writes back structured ranges; image deleted after review
                c.execute("UPDATE review_queue SET status='done', result=?, image='', done=? "
                          "WHERE id=?", (json.dumps(body.get("result",{}), ensure_ascii=False),
                          int(time.time()*1000), body.get("id")))
                c.commit(); return self.send_json({"ok": True})
            if p == "/api/v1/review/status":
                r = c.execute("SELECT status,result FROM review_queue WHERE record_id=? "
                              "ORDER BY created DESC LIMIT 1", (body.get("recordId"),)).fetchone()
                if not r: return self.send_json({"status": "none"})
                return self.send_json({"status": r["status"],
                    "result": json.loads(r["result"]) if r["result"] else None})
            return self.send_json({"error": "not found"}, 404)
        except Exception as e:
            return self.send_json({"error": str(e)}, 500)
        finally:
            c.close()

if __name__ == "__main__":
    init()
    port = int(os.environ.get("PORT", "8787"))
    print(f"FanNote backend on :{port} mock={not bool(VISION_KEY)} model={VISION_MODEL}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
