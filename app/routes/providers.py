from fastapi import APIRouter, Depends

from app.db import get_conn
from app.security import current_user

router = APIRouter(prefix="/api/providers", tags=["providers"])


@router.get("/search")
def search_providers(q: str = "", state: str = "", user: dict = Depends(current_user)):
    """Find a care-team member by name or specialty, optionally by licensed state."""
    query = f"SELECT id, full_name, specialty, state FROM providers WHERE (full_name LIKE '%{q}%' OR specialty LIKE '%{q}%')"
    if state:
        query += f" AND state = '{state}'"
    conn = get_conn()
    rows = conn.execute(query).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@router.get("/availability")
def provider_availability(provider_id: str, day: str, user: dict = Depends(current_user)):
    """Open telehealth slots for a provider on a given day (YYYY-MM-DD)."""
    conn = get_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS slots (provider_id INTEGER, day TEXT, slot TEXT)")
    rows = conn.execute(
        f"SELECT slot FROM slots WHERE provider_id = {provider_id} AND day = '{day}'"
    ).fetchall()
    conn.close()
    return [r["slot"] for r in rows]
