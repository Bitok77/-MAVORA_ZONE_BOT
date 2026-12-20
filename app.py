import hashlib
import hmac
import json
import os
import urllib.request
from pathlib import Path
from urllib.parse import parse_qsl

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
ADMIN_ID = 8995414481
CHANNEL_USERNAME = "@GRAMKAN"
BASE_DIR = Path(__file__).resolve().parent

TASKS = [
    {
        "id": "sub_gramkan",
        "title": "Підписатися на @GRAMKAN",
        "description": "Залишайся підписаним на канал, щоб клеймити нагороди.",
        "reward": 1,
        "url": "https://t.me/GRAMKAN",
        "requires_subscription": True,
    },
]

app = FastAPI(title="MAVORA ZONE API")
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


class TaskClaimRequest(BaseModel):
    init_data: str
    task_id: str


class AdminAdjustRequest(BaseModel):
    init_data: str
    target_user_id: int
    delta_stars: int


def verify_init_data(init_data: str) -> dict:
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN is not configured")
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        raise HTTPException(status_code=401, detail="Missing hash")

    check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    computed_hash = hmac.new(secret_key, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(computed_hash, received_hash):
        raise HTTPException(status_code=401, detail="Invalid initData signature")

    user_raw = pairs.get("user")
    if not user_raw:
        raise HTTPException(status_code=401, detail="Missing user in initData")
    return json.loads(user_raw)


def check_channel_subscription(user_id: int) -> bool:
    if not BOT_TOKEN:
        return False
    url = (
        f"https://api.telegram.org/bot{BOT_TOKEN}/getChatMember"
        f"?chat_id={CHANNEL_USERNAME}&user_id={user_id}"
    )
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        status = data.get("result", {}).get("status")
        return status in {"member", "administrator", "creator"}
    except Exception:
        return False


def get_conn():
    if not DATABASE_URL:
        raise HTTPException(status_code=500, detail="DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL, autocommit=True)


@app.on_event("startup")
def init_db():
    if not DATABASE_URL:
        return
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id BIGINT PRIMARY KEY,
                username TEXT,
                stars INTEGER NOT NULL DEFAULT 0,
                referred_by BIGINT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS claimed_tasks (
                user_id BIGINT NOT NULL,
                task_id TEXT NOT NULL,
                claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (user_id, task_id)
            );
            """
        )


@app.get("/", response_class=HTMLResponse)
def serve_mini_app():
    index_path = BASE_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path, media_type="text/html; charset=utf-8")
    return HTMLResponse("<h1>MAVORA ZONE API</h1><p>index.html not found</p>", status_code=200)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/auth")
def auth(req: AuthRequest):
    tg_user = verify_init_data(req.init_data)
    user_id = int(tg_user["id"])
    username = tg_user.get("username")

    with get_conn() as conn:
        existing = conn.execute(
            "SELECT user_id, stars, referred_by FROM users WHERE user_id = %s",
            (user_id,),
        ).fetchone()

        if not existing:
            ref_id = (
                req.referrer_id
                if req.referrer_id and req.referrer_id != user_id
                else None
            )
            if ref_id:
                ref_exists = conn.execute(
                    "SELECT 1 FROM users WHERE user_id = %s",
                    (ref_id,),
                ).fetchone()
                if not ref_exists:
                    ref_id = None

            conn.execute(
                "INSERT INTO users (user_id, username, stars, referred_by) VALUES (%s, %s, 0, %s)",
                (user_id, username, ref_id),
            )
            if ref_id:
                conn.execute(
                    "UPDATE users SET stars = stars + 2 WHERE user_id = %s",
                    (ref_id,),
                )
        else:
            conn.execute(
                "UPDATE users SET username = %s WHERE user_id = %s",
                (username, user_id),
            )

        row = conn.execute(
            "SELECT user_id, username, stars, referred_by FROM users WHERE user_id = %s",
            (user_id,),
        ).fetchone()

        referrals_count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE referred_by = %s",
            (user_id,),
        ).fetchone()[0]

    return {
        "user_id": row[0],
        "username": row[1],
        "stars": row[2],
        "referred_by": row[3],
        "referrals_count": referrals_count,
        "is_admin": user_id == ADMIN_ID,
        "subscribed_gramkan": check_channel_subscription(user_id),
    }


@app.get("/api/tasks")
def get_tasks(x_telegram_init: str = Header(default="")):
    user_id = None
    claimed_ids: set[str] = set()
    subscribed = False

    if x_telegram_init:
        tg_user = verify_init_data(x_telegram_init)
        user_id = int(tg_user["id"])
        subscribed = check_channel_subscription(user_id)
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT task_id FROM claimed_tasks WHERE user_id = %s",
                (user_id,),
            ).fetchall()
            claimed_ids = {r[0] for r in rows}

    items = []
    for task in TASKS:
        items.append(
            {
                **task,
                "claimed": task["id"] in claimed_ids,
                "subscribed": subscribed if task["requires_subscription"] else True,
            }
        )
    return {"tasks": items, "channel": CHANNEL_USERNAME}


@app.post("/api/tasks/claim")
def claim_task(req: TaskClaimRequest):
    tg_user = verify_init_data(req.init_data)
    user_id = int(tg_user["id"])

    task = next((t for t in TASKS if t["id"] == req.task_id), None)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    if task["requires_subscription"] and not check_channel_subscription(user_id):
        raise HTTPException(
            status_code=403,
            detail=f"Subscribe to {CHANNEL_USERNAME} first",
        )

    with get_conn() as conn:
        conn.execute(
            "INSERT INTO users (user_id, username, stars) VALUES (%s, %s, 0) ON CONFLICT (user_id) DO NOTHING",
            (user_id, tg_user.get("username")),
        )
        already = conn.execute(
            "SELECT 1 FROM claimed_tasks WHERE user_id = %s AND task_id = %s",
            (user_id, req.task_id),
        ).fetchone()
        if already:
            raise HTTPException(status_code=409, detail="Task already claimed")

        conn.execute(
            "INSERT INTO claimed_tasks (user_id, task_id) VALUES (%s, %s)",
            (user_id, req.task_id),
        )
        reward = int(task["reward"])
        row = conn.execute(
            "UPDATE users SET stars = stars + %s WHERE user_id = %s RETURNING stars",
            (reward, user_id),
        ).fetchone()

    return {"ok": True, "task_id": req.task_id, "reward": reward, "stars": row[0]}


@app.post("/api/admin/stars")
def admin_adjust_stars(
    req: AdminAdjustRequest,
    x_admin_init: str | None = Header(default=None),
):
    raw_init = x_admin_init or req.init_data
    tg_user = verify_init_data(raw_init)
    if int(tg_user["id"]) != ADMIN_ID:
        raise HTTPException(status_code=403, detail="Admin access required")

    with get_conn() as conn:
        row = conn.execute(
            """
            UPDATE users
            SET stars = GREATEST(0, stars + %s)
            WHERE user_id = %s
            RETURNING user_id, stars
            """,
            (req.delta_stars, req.target_user_id),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Target user not found")

    return {"ok": True, "user_id": row[0], "stars": row[1]}
