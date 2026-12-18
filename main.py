"""
익명 질문함 - 백엔드 (FastAPI + SQLite / PostgreSQL)

이 파일이 "서버 프로그램"입니다. 실행되면 계속 켜져 있으면서
브라우저가 보내는 요청(/api/...)을 받아 처리하고 DB에 저장합니다.

- 내 PC에서는: questions.db (SQLite 파일)에 저장
- 배포 서버에서는: DATABASE_URL 환경변수가 있으면 그 PostgreSQL(Neon)에 저장

실행:  uvicorn main:app --reload
"""
import hashlib
import hmac
import os
import sqlite3
from datetime import datetime, timezone

from fastapi import Cookie, FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# ── 설정 ──────────────────────────────────────────────
# 비밀번호 같은 값은 코드에 적지 않고 "환경변수"로 받습니다.
# (배포할 때 Render 설정 화면에서 넣어줄 값)
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin1234")  # 로컬 테스트용 기본값
SECRET_KEY = os.environ.get("SECRET_KEY", "local-dev-secret")
DATABASE_URL = os.environ.get("DATABASE_URL")  # 없으면 SQLite 사용
DB_PATH = os.environ.get("DB_PATH", "questions.db")

# Render 서버 위에서는(RENDER 환경변수가 자동으로 생김) 기본 비밀번호를 쓰지 못하게 막습니다.
if os.environ.get("RENDER") and "ADMIN_PASSWORD" not in os.environ:
    raise RuntimeError("Render 설정에서 ADMIN_PASSWORD 환경변수를 넣어 주세요")

app = FastAPI(title="익명 질문함")


# ── 데이터베이스 ──────────────────────────────────────
# SQLite와 PostgreSQL은 문법이 조금 달라서, 차이를 여기 한 곳에서만 처리합니다.
if DATABASE_URL:
    import psycopg
    from psycopg.rows import dict_row

    def run(sql: str, params: tuple = (), fetch: bool = False):
        sql = sql.replace("?", "%s")  # PostgreSQL은 ? 대신 %s 를 씀
        with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
            cur = conn.execute(sql, params)
            return cur.fetchall() if fetch else cur.rowcount

    ID_COLUMN = "id SERIAL PRIMARY KEY"
else:
    def run(sql: str, params: tuple = (), fetch: bool = False):
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                cur = conn.execute(sql, params)
                return [dict(r) for r in cur.fetchall()] if fetch else cur.rowcount
        finally:
            conn.close()

    ID_COLUMN = "id INTEGER PRIMARY KEY AUTOINCREMENT"


run(
    f"""
    CREATE TABLE IF NOT EXISTS questions (
        {ID_COLUMN},
        content     TEXT NOT NULL,
        answer      TEXT,
        created_at  TEXT NOT NULL,
        answered_at TEXT
    )
    """
)


def now():
    return datetime.now(timezone.utc).isoformat()


# ── 관리자 인증 ───────────────────────────────────────
# 로그인에 성공하면 "토큰"을 쿠키에 넣어 줍니다.
# 이후 요청마다 브라우저가 쿠키를 자동으로 보내고, 서버는 토큰이 맞는지 확인합니다.
def make_token() -> str:
    return hmac.new(SECRET_KEY.encode(), ADMIN_PASSWORD.encode(), hashlib.sha256).hexdigest()


def require_admin(token: str | None):
    if not token or not hmac.compare_digest(token, make_token()):
        raise HTTPException(status_code=401, detail="관리자 로그인이 필요합니다")


# ── 요청 데이터 형식 ───────────────────────────────────
class QuestionIn(BaseModel):
    content: str = Field(min_length=1, max_length=500)


class AnswerIn(BaseModel):
    answer: str = Field(min_length=1, max_length=2000)


class LoginIn(BaseModel):
    password: str


# ── 누구나 쓰는 API ───────────────────────────────────
@app.post("/api/questions")
def ask(q: QuestionIn):
    """익명 질문 보내기"""
    run("INSERT INTO questions (content, created_at) VALUES (?, ?)", (q.content.strip(), now()))
    return {"ok": True}


@app.get("/api/questions")
def answered_list():
    """답변이 달린 질문만 공개"""
    return run(
        "SELECT id, content, answer, answered_at FROM questions "
        "WHERE answer IS NOT NULL ORDER BY answered_at DESC",
        fetch=True,
    )


# ── 관리자 API ────────────────────────────────────────
@app.post("/api/login")
def login(body: LoginIn, response: Response):
    if not hmac.compare_digest(body.password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="비밀번호가 틀렸습니다")
    response.set_cookie("token", make_token(), httponly=True, samesite="lax", max_age=60 * 60 * 24 * 7)
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("token")
    return {"ok": True}


@app.get("/api/admin/questions")
def all_questions(token: str | None = Cookie(default=None)):
    """관리자: 전체 질문 (답변 안 된 것 먼저)"""
    require_admin(token)
    return run(
        "SELECT * FROM questions ORDER BY answer IS NOT NULL, created_at DESC",
        fetch=True,
    )


@app.post("/api/admin/questions/{qid}/answer")
def answer(qid: int, body: AnswerIn, token: str | None = Cookie(default=None)):
    require_admin(token)
    changed = run(
        "UPDATE questions SET answer = ?, answered_at = ? WHERE id = ?",
        (body.answer.strip(), now(), qid),
    )
    if changed == 0:
        raise HTTPException(status_code=404, detail="없는 질문입니다")
    return {"ok": True}


@app.delete("/api/admin/questions/{qid}")
def delete(qid: int, token: str | None = Cookie(default=None)):
    require_admin(token)
    run("DELETE FROM questions WHERE id = ?", (qid,))
    return {"ok": True}


# ── 화면(프론트엔드) 파일 전달 ──────────────────────────
@app.get("/")
def index_page():
    return FileResponse("static/index.html")


@app.get("/admin")
def admin_page():
    return FileResponse("static/admin.html")


app.mount("/static", StaticFiles(directory="static"), name="static")
