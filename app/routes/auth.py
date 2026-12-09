from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.db import get_conn
from app.security import issue_token, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(body: LoginRequest):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
    conn.close()
    if row is None or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = issue_token(row["id"], row["username"], row["role"], row["patient_id"])
    return {"access_token": token, "token_type": "bearer"}
