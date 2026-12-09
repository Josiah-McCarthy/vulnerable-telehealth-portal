import os

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from app import config
from app.db import get_conn
from app.security import current_user

router = APIRouter(prefix="/api/labs", tags=["labs"])


@router.get("")
def list_my_labs(user: dict = Depends(current_user)):
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, test_name, filename FROM lab_results WHERE patient_id = ?", (user.get("patient_id"),)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@router.get("/download", response_class=PlainTextResponse)
def download_lab(file: str, user: dict = Depends(current_user)):
    """Download a lab result document by filename."""
    path = os.path.join(config.LAB_RESULTS_DIR, file)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Not found")
    with open(path) as fh:
        return fh.read()
