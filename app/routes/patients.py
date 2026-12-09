from fastapi import APIRouter, Depends, HTTPException, Request

from app import audit
from app.db import get_conn
from app.security import current_user

router = APIRouter(prefix="/api/patients", tags=["patients"])


def _mask_ssn(ssn: str) -> str:
    """Minimum necessary: no portal screen needs the full SSN."""
    return f"***-**-{ssn[-4:]}"


@router.get("/me")
def my_profile(request: Request, user: dict = Depends(current_user)):
    if user.get("patient_id") is None:
        raise HTTPException(status_code=404, detail="No patient profile")
    return get_patient_record(user["patient_id"], request, user)


def _can_read_patient(user: dict, patient_id: int) -> bool:
    if user["role"] == "provider":
        return True
    return user["role"] == "patient" and user["patient_id"] == patient_id


@router.get("/{patient_id}/record")
def get_patient_record(patient_id: int, request: Request, user: dict = Depends(current_user)):
    # Same 404 for "not yours" and "doesn't exist" so patient ids can't be enumerated.
    # The audit trail still records the real reason.
    if not _can_read_patient(user, patient_id):
        audit.record("patient.record.view", "denied", request=request, actor=user, patient_id=patient_id)
        raise HTTPException(status_code=404, detail="Patient not found")
    conn = get_conn()
    patient = conn.execute("SELECT * FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if patient is None:
        conn.close()
        audit.record("patient.record.view", "not_found", request=request, actor=user, patient_id=patient_id)
        raise HTTPException(status_code=404, detail="Patient not found")
    notes = conn.execute(
        "SELECT author, created_at, note FROM clinical_notes WHERE patient_id = ?", (patient_id,)
    ).fetchall()
    conn.close()

    audit.record("patient.record.view", "allowed", request=request, actor=user, patient_id=patient_id)

    return {
        "id": patient["id"],
        "full_name": patient["full_name"],
        "dob": patient["dob"],
        "ssn_masked": _mask_ssn(patient["ssn"]),
        "phone": patient["phone"],
        "insurance_member_id_last4": patient["insurance_member_id"][-4:],
        "primary_condition": patient["primary_condition"],
        "notes": [dict(n) for n in notes],
    }
