import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
ADMIN_ID = 8995414481
CHANNEL_USERNAME = "@MavoraDrop"
BASE_DIR = Path(__file__).resolve().parent

TASKS = [
    {
        "id": "sub_mavoradrop",
        "title": "Subscribe to @MavoraDrop",
        "description": "Stay subscribed to claim rewards.",
        "reward": 1,
        "url": "https://t.me/MavoraDrop",
        "requires_subscription": True,
    },
]

app = FastAPI(title="MAVORA ZONE API", default_response_class=JSONResponse)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AuthRequest(BaseModel):
    init_data: str
    referrer_id: int | None = None


class ClaimTaskRequest(BaseModel):
    init_data: str
    task_id: str


class AdminStarsRequest(BaseModel):
    init_data: str
    target_user_id: int
    delta_stars: int


def verify_init_data(init_data: str) -> dict[str, Any]:
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN is not configured")
    if not init_data:
        raise HTTPException(status_code=401, detail="Missing init_data")

    parsed = dict(urllib.parse.parse_qsl(init_data, keep_blank_values=True))
    received_hash = parsed.pop("hash", None)
    if not received_hash:
        raise HTTPException(status_code=401, detail="Missing hash in init_data")

    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256).digest()
    computed_hash = hmac.new(
        secret_key, data_check_string.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(computed_hash, received_hash):
        raise HTTPException(status_code=401, detail="Invalid initData signature")

    user_raw = parsed.get("user")
    if not user_raw:
        raise HTTPException(status_code=401, detail="Missing user in init_data")

    try:
        user_obj = json.loads(user_raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=401, detail="Invalid user JSON") from exc

    if "id" not in user_obj:
        raise HTTPException(status_code=401, detail="Missing user.id")

    return user_obj


def get_db_connection():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="DATABASE_URL is not configured")
    try:
        return psycopg.connect(DATABASE_URL, autocommit=False, connect_timeout=10)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"DB connection failed: {exc}") from exc


def init_db() -> None:
    if not DATABASE_URL:
        return
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        user_id BIGINT PRIMARY KEY,
                        username TEXT,
                        stars INTEGER NOT NULL DEFAULT 0,
                        referred_by BIGINT,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS claimed_tasks (
                        user_id BIGINT NOT NULL,
                        task_id TEXT NOT NULL,
                        claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        PRIMARY KEY (user_id, task_id)
                    );
                    """
                )
            conn.commit()
    except HTTPException:
        pass


def check_channel_subscription(user_id: int) -> bool:
    if not BOT_TOKEN:
        return False
    query = urllib.parse.urlencode({"chat_id": CHANNEL_USERNAME, "user_id": user_id})
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/getChatMember?{query}"
    try:
        with urllib.request.urlopen(url, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        if not payload.get("ok"):
            return False
        status = (payload.get("result") or {}).get("status", "")
        return status in {"creator", "administrator", "member", "restricted"}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return False


def json_utf8(data: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        content=data,
        status_code=status_code,
        media_type="application/json; charset=utf-8",
    )


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/")
def serve_index():
    index_path = BASE_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="index.html not found")
    return FileResponse(index_path, media_type="text/html; charset=utf-8")


@app.get("/health")
def health():
    return json_utf8({"status": "ok", "channel": CHANNEL_USERNAME})


@app.post("/api/auth")
def api_auth(req: AuthRequest):
    tg_user = verify_init_data(req.init_data)
    user_id = int(tg_user["id"])
    username = tg_user.get("username")
    ref_id = req.referrer_id if (req.referrer_id and req.referrer_id != user_id) else None

    init_db()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id, stars, referred_by FROM users WHERE user_id = %s", (user_id,))
            existing = cur.fetchone()

            if existing is None:
                valid_ref = None
                if ref_id is not None:
                    cur.execute("SELECT user_id FROM users WHERE user_id = %s", (ref_id,))
                    if cur.fetchone() is not None:
                        valid_ref = ref_id

                cur.execute(
                    """
                    INSERT INTO users (user_id, username, stars, referred_by)
                    VALUES (%s, %s, 0, %s)
                    """,
                    (user_id, username, valid_ref),
                )
                if valid_ref is not None:
                    cur.execute(
                        "UPDATE users SET stars = stars + 2 WHERE user_id = %s",
                        (valid_ref,),
                    )
                stars = 0
            else:
                stars = int(existing[1])
                if username:
                    cur.execute(
                        "UPDATE users SET username = %s WHERE user_id = %s",
                        (username, user_id),
                    )

            cur.execute("SELECT COUNT(*) FROM users WHERE referred_by = %s", (user_id,))
            referrals_count = int(cur.fetchone()[0])
        conn.commit()

    subscribed = check_channel_subscription(user_id)
    return json_utf8(
        {
            "user_id": user_id,
            "username": username,
            "stars": stars,
            "referrals_count": referrals_count,
            "subscribed_gramkan": subscribed,
            "subscribed_channel": subscribed,
            "channel": CHANNEL_USERNAME,
            "is_admin": user_id == ADMIN_ID,
        }
    )


@app.get("/api/tasks")
def api_tasks(x_telegram_init: str | None = Header(default=None)):
    user_id: int | None = None
    claimed_ids: set[str] = set()
    subscribed = False

    if x_telegram_init:
        try:
            tg_user = verify_init_data(x_telegram_init)
            user_id = int(tg_user["id"])
            subscribed = check_channel_subscription(user_id)
            init_db()
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT task_id FROM claimed_tasks WHERE user_id = %s",
                        (user_id,),
                    )
                    claimed_ids = {row[0] for row in cur.fetchall()}
        except HTTPException:
            user_id = None

    items = []
    for t in TASKS:
        item = dict(t)
        item["claimed"] = t["id"] in claimed_ids
        item["subscribed"] = subscribed if t.get("requires_subscription") else True
        items.append(item)

    return json_utf8({"tasks": items, "channel": CHANNEL_USERNAME})


@app.post("/api/tasks/claim")
def api_claim_task(req: ClaimTaskRequest):
    tg_user = verify_init_data(req.init_data)
    user_id = int(tg_user["id"])

    task = next((t for t in TASKS if t["id"] == req.task_id), None)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    if task.get("requires_subscription") and not check_channel_subscription(user_id):
        raise HTTPException(
            status_code=403,
            detail=f"Subscribe to {CHANNEL_USERNAME} first",
        )

    init_db()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (user_id, stars) VALUES (%s, 0) ON CONFLICT (user_id) DO NOTHING",
                (user_id,),
            )
            cur.execute(
                """
                INSERT INTO claimed_tasks (user_id, task_id)
                VALUES (%s, %s)
                ON CONFLICT (user_id, task_id) DO NOTHING
                RETURNING task_id
                """,
                (user_id, task["id"]),
            )
            inserted = cur.fetchone()
            if inserted is None:
                raise HTTPException(status_code=409, detail="Task already claimed")

            reward = int(task["reward"])
            cur.execute(
                "UPDATE users SET stars = stars + %s WHERE user_id = %s RETURNING stars",
                (reward, user_id),
            )
            new_stars = int(cur.fetchone()[0])
        conn.commit()

    return json_utf8({"ok": True, "reward": reward, "stars": new_stars})


@app.post("/api/admin/stars")
def api_admin_stars(req: AdminStarsRequest):
    tg_user = verify_init_data(req.init_data)
    caller_id = int(tg_user["id"])
    if caller_id != ADMIN_ID:
        raise HTTPException(status_code=403, detail="Admin access required")

    init_db()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (user_id, stars) VALUES (%s, 0) ON CONFLICT (user_id) DO NOTHING",
                (req.target_user_id,),
            )
            cur.execute(
                """
                UPDATE users
                SET stars = GREATEST(0, stars + %s)
                WHERE user_id = %s
                RETURNING user_id, stars
                """,
                (req.delta_stars, req.target_user_id),
            )
            row = cur.fetchone()
        conn.commit()

    return json_utf8({"ok": True, "user_id": int(row[0]), "stars": int(row[1])})
