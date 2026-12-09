from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse

from app import audit, config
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


def _can_read_lab(user: dict, lab_patient_id: int) -> bool:
    if user.get("role") == "provider":
        return True
    return user.get("role") == "patient" and user.get("patient_id") == lab_patient_id


@router.get("/download", response_class=PlainTextResponse)
def download_lab(file: str, request: Request, user: dict = Depends(current_user)):
    """Download a lab result document the caller is allowed to see."""
    conn = get_conn()
    row = conn.execute(
        "SELECT id, patient_id, filename FROM lab_results WHERE filename = ?", (file,)
    ).fetchone()
    conn.close()

    # Same 404 for "doesn't exist" and "not yours" so filenames can't be enumerated.
    # The audit trail records the real reason. The requested filename is not logged:
    # it is attacker-controlled (traversal payloads) and can embed patient identifiers.
    if row is None:
        audit.record("lab.download", "not_found", request=request, actor=user)
        raise HTTPException(status_code=404, detail="Not found")
    if not _can_read_lab(user, row["patient_id"]):
        audit.record("lab.download", "denied", request=request, actor=user,
                     patient_id=row["patient_id"], resource_id=row["id"])
        raise HTTPException(status_code=404, detail="Not found")

    # The path comes from the database row, never from the request, and must stay inside the lab directory.
    base = config.LAB_RESULTS_DIR.resolve()
    path = (base / row["filename"]).resolve()
    if not path.is_relative_to(base) or not path.is_file():
        audit.record("lab.download", "not_found", request=request, actor=user,
                     patient_id=row["patient_id"], resource_id=row["id"])
        raise HTTPException(status_code=404, detail="Not found")
    audit.record("lab.download", "allowed", request=request, actor=user,
                 patient_id=row["patient_id"], resource_id=row["id"])
    return path.read_text()
