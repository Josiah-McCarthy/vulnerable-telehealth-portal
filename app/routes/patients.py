import logging

from fastapi import APIRouter, Depends, HTTPException

from app.db import get_conn
from app.security import current_user

router = APIRouter(prefix="/api/patients", tags=["patients"])
log = logging.getLogger("portal")


@router.get("/me")
def my_profile(user: dict = Depends(current_user)):
    if user.get("patient_id") is None:
        raise HTTPException(status_code=404, detail="No patient profile")
    return get_patient_record(user["patient_id"], user)


def _can_read_patient(user: dict, patient_id: int) -> bool:
    if user["role"] == "provider":
        return True
    return user["role"] == "patient" and user["patient_id"] == patient_id


@router.get("/{patient_id}/record")
def get_patient_record(patient_id: int, user: dict = Depends(current_user)):
    # Same 404 for "not yours" and "doesn't exist" so patient ids can't be enumerated.
    if not _can_read_patient(user, patient_id):
        raise HTTPException(status_code=404, detail="Patient not found")
    conn = get_conn()
    patient = conn.execute("SELECT * FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if patient is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Patient not found")
    notes = conn.execute(
        "SELECT author, created_at, note FROM clinical_notes WHERE patient_id = ?", (patient_id,)
    ).fetchall()
    conn.close()

    ssn = patient["ssn"]
    log.info("record lookup by %s for patient %s ssn=%s dob=%s", user["username"], patient["full_name"], ssn, patient["dob"])

    return {
        "id": patient["id"],
        "full_name": patient["full_name"],
        "dob": patient["dob"],
        "ssn": patient["ssn"],
        "phone": patient["phone"],
        "insurance_member_id": patient["insurance_member_id"],
        "primary_condition": patient["primary_condition"],
        "notes": [dict(n) for n in notes],
    }
