"""
Qurilish xarajatlari daftari - backend server
Ishga tushirish: uvicorn main:app --reload
"""
import hashlib
import os
import secrets
import sqlite3
import uuid
from datetime import date
from typing import Optional

from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

DB_PATH = os.path.join(os.path.dirname(__file__), "app.db")
SALT = "qurilish-daftari-v1"

# Boshlang'ich foydalanuvchilar - faqat birinchi marta baza yaratilganda ishlatiladi.
# Shundan keyin har kim ilova ichidan o'z parolini o'zgartira oladi.
DEFAULT_USERS = {
    "Temur": {"password": "7421", "role": "admin"},
    "Suhrob": {"password": "3184", "role": "member"},
    "Kamoladdin": {"password": "5902", "role": "member"},
    "Siroj": {"password": "6637", "role": "member"},
}


def hash_password(password: str) -> str:
    return hashlib.sha256((SALT + password).encode()).hexdigest()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            name TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS houses (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            start_date TEXT NOT NULL,
            end_date TEXT,
            status TEXT NOT NULL DEFAULT 'faol',
            created_by TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS expenses (
            id TEXT PRIMARY KEY,
            house_id TEXT NOT NULL,
            date TEXT NOT NULL,
            category TEXT NOT NULL,
            amount REAL NOT NULL,
            note TEXT,
            added_by TEXT NOT NULL,
            currency TEXT NOT NULL DEFAULT 'sum'
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS transfers (
            id TEXT PRIMARY KEY,
            date TEXT NOT NULL,
            entered_by TEXT NOT NULL,
            counterparty TEXT NOT NULL,
            direction TEXT NOT NULL,
            amount REAL NOT NULL,
            currency TEXT NOT NULL DEFAULT 'sum'
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            username TEXT NOT NULL
        )"""
    )
    # Foydalanuvchilar jadvali bo'sh bo'lsa - standart 4 kishini yaratamiz
    count = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    if count == 0:
        for name, info in DEFAULT_USERS.items():
            conn.execute(
                "INSERT INTO users (name, password_hash, role) VALUES (?, ?, ?)",
                (name, hash_password(info["password"]), info["role"]),
            )
    conn.commit()
    conn.close()


init_db()

app = FastAPI(title="Qurilish xarajatlari daftari")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ---------------------------------------------------------------------------
# Modellar
# ---------------------------------------------------------------------------
class LoginBody(BaseModel):
    name: str
    password: str


class ChangePasswordBody(BaseModel):
    old_password: str
    new_password: str


class HouseBody(BaseModel):
    name: str


class ExpenseBody(BaseModel):
    houseId: str
    date: str
    category: str
    amount: float
    note: Optional[str] = ""
    currency: str = "sum"


class TransferBody(BaseModel):
    date: str
    counterparty: str
    direction: str  # "oldim" yoki "berdim"
    amount: float
    currency: str = "sum"


def get_user_row(name: str):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()
    conn.close()
    return row


def all_usernames():
    conn = get_db()
    rows = conn.execute("SELECT name FROM users").fetchall()
    conn.close()
    return [r["name"] for r in rows]


def current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Kirish talab qilinadi")
    token = authorization.replace("Bearer ", "").strip()
    conn = get_db()
    row = conn.execute("SELECT username FROM sessions WHERE token = ?", (token,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(401, "Sessiya tugagan, qayta kiring")
    user_row = get_user_row(row["username"])
    if not user_row:
        raise HTTPException(401, "Foydalanuvchi topilmadi")
    return {"name": user_row["name"], "role": user_row["role"]}


def require_admin(user):
    if user["role"] != "admin":
        raise HTTPException(403, "Faqat admin bajara oladi")


def valid_currency(c: str):
    if c not in ("sum", "usd"):
        raise HTTPException(400, "currency 'sum' yoki 'usd' bo'lishi kerak")


# ---------------------------------------------------------------------------
# Autentifikatsiya
# ---------------------------------------------------------------------------
@app.post("/api/login")
def login(body: LoginBody):
    user_row = get_user_row(body.name)
    if not user_row or not secrets.compare_digest(hash_password(body.password), user_row["password_hash"]):
        raise HTTPException(401, "Ism yoki kod noto'g'ri")
    token = str(uuid.uuid4())
    conn = get_db()
    conn.execute("INSERT INTO sessions (token, username) VALUES (?, ?)", (token, body.name))
    conn.commit()
    conn.close()
    return {"token": token, "name": user_row["name"], "role": user_row["role"]}


@app.get("/api/me")
def me(user=Depends(current_user)):
    return user


@app.get("/api/users")
def list_users(user=Depends(current_user)):
    return all_usernames()


@app.post("/api/change-password")
def change_password(body: ChangePasswordBody, user=Depends(current_user)):
    user_row = get_user_row(user["name"])
    if not secrets.compare_digest(hash_password(body.old_password), user_row["password_hash"]):
        raise HTTPException(401, "Joriy kod noto'g'ri")
    if not body.new_password or len(body.new_password) < 4:
        raise HTTPException(400, "Yangi kod kamida 4 belgidan iborat bo'lishi kerak")
    conn = get_db()
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE name = ?",
        (hash_password(body.new_password), user["name"]),
    )
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Uylar
# ---------------------------------------------------------------------------
@app.get("/api/houses")
def list_houses(user=Depends(current_user)):
    conn = get_db()
    rows = conn.execute("SELECT * FROM houses ORDER BY start_date DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/houses")
def create_house(body: HouseBody, user=Depends(current_user)):
    hid = str(uuid.uuid4())
    conn = get_db()
    conn.execute(
        "INSERT INTO houses (id, name, start_date, status, created_by) VALUES (?, ?, ?, 'faol', ?)",
        (hid, body.name, str(date.today()), user["name"]),
    )
    conn.commit()
    conn.close()
    return {"id": hid}


@app.post("/api/houses/{house_id}/finish")
def finish_house(house_id: str, user=Depends(current_user)):
    require_admin(user)
    conn = get_db()
    conn.execute("UPDATE houses SET status = 'tugallangan', end_date = ? WHERE id = ?", (str(date.today()), house_id))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/api/houses/{house_id}/reopen")
def reopen_house(house_id: str, user=Depends(current_user)):
    require_admin(user)
    conn = get_db()
    conn.execute("UPDATE houses SET status = 'faol', end_date = NULL WHERE id = ?", (house_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.delete("/api/houses/{house_id}")
def delete_house(house_id: str, user=Depends(current_user)):
    require_admin(user)
    conn = get_db()
    conn.execute("DELETE FROM houses WHERE id = ?", (house_id,))
    conn.execute("DELETE FROM expenses WHERE house_id = ?", (house_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# Xarajatlar
# ---------------------------------------------------------------------------
@app.get("/api/expenses")
def list_expenses(user=Depends(current_user)):
    conn = get_db()
    rows = conn.execute("SELECT * FROM expenses ORDER BY date DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/expenses")
def create_expense(body: ExpenseBody, user=Depends(current_user)):
    valid_currency(body.currency)
    eid = str(uuid.uuid4())
    conn = get_db()
    conn.execute(
        "INSERT INTO expenses (id, house_id, date, category, amount, note, added_by, currency) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (eid, body.houseId, body.date, body.category, body.amount, body.note or "", user["name"], body.currency),
    )
    conn.commit()
    conn.close()
    return {"id": eid}


@app.put("/api/expenses/{expense_id}")
def update_expense(expense_id: str, body: ExpenseBody, user=Depends(current_user)):
    valid_currency(body.currency)
    conn = get_db()
    row = conn.execute("SELECT added_by FROM expenses WHERE id = ?", (expense_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Topilmadi")
    if row["added_by"] != user["name"]:
        conn.close()
        raise HTTPException(403, "Faqat o'zingiz qo'shgan xarajatni o'zgartira olasiz")
    conn.execute(
        "UPDATE expenses SET house_id = ?, date = ?, category = ?, amount = ?, note = ?, currency = ? WHERE id = ?",
        (body.houseId, body.date, body.category, body.amount, body.note or "", body.currency, expense_id),
    )
    conn.commit()
    conn.close()
    return {"ok": True}


@app.delete("/api/expenses/{expense_id}")
def delete_expense(expense_id: str, user=Depends(current_user)):
    conn = get_db()
    row = conn.execute("SELECT added_by FROM expenses WHERE id = ?", (expense_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Topilmadi")
    if row["added_by"] != user["name"]:
        conn.close()
        raise HTTPException(403, "Faqat o'zingiz qo'shgan xarajatni o'chira olasiz")
    conn.execute("DELETE FROM expenses WHERE id = ?", (expense_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# O'zaro pul hisob-kitobi
# ---------------------------------------------------------------------------
def valid_direction(d: str):
    if d not in ("oldim", "berdim"):
        raise HTTPException(400, "direction 'oldim' yoki 'berdim' bo'lishi kerak")


@app.get("/api/transfers")
def list_transfers(user=Depends(current_user)):
    conn = get_db()
    rows = conn.execute("SELECT * FROM transfers ORDER BY date DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/transfers")
def create_transfer(body: TransferBody, user=Depends(current_user)):
    valid_direction(body.direction)
    valid_currency(body.currency)
    if body.counterparty not in all_usernames():
        raise HTTPException(400, "Foydalanuvchi topilmadi")
    if body.counterparty == user["name"]:
        raise HTTPException(400, "O'zingizga pul berolmaysiz")
    tid = str(uuid.uuid4())
    conn = get_db()
    conn.execute(
        "INSERT INTO transfers (id, date, entered_by, counterparty, direction, amount, currency) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (tid, body.date, user["name"], body.counterparty, body.direction, body.amount, body.currency),
    )
    conn.commit()
    conn.close()
    return {"id": tid}


@app.delete("/api/transfers/{transfer_id}")
def delete_transfer(transfer_id: str, user=Depends(current_user)):
    conn = get_db()
    row = conn.execute("SELECT entered_by FROM transfers WHERE id = ?", (transfer_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Topilmadi")
    if row["entered_by"] != user["name"]:
        conn.close()
        raise HTTPException(403, "Faqat o'zingiz qo'shgan yozuvni o'chira olasiz")
    conn.execute("DELETE FROM transfers WHERE id = ?", (transfer_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.get("/api/transfers/reconcile")
def reconcile(a: str, b: str, user=Depends(current_user)):
    if a not in all_usernames() or b not in all_usernames() or a == b:
        raise HTTPException(400, "Ikkita turli foydalanuvchi kerak")
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM transfers WHERE (entered_by = ? AND counterparty = ?) OR (entered_by = ? AND counterparty = ?)",
        (a, b, b, a),
    ).fetchall()
    conn.close()
    # Xom holda qaytaramiz - valyuta bo'yicha jonli kursda solishtirishni frontend bajaradi
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Frontend (static fayllar)
# ---------------------------------------------------------------------------
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/favicon.ico")
def favicon():
    return FileResponse(os.path.join(STATIC_DIR, "favicon.ico"))
