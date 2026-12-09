from fastapi import APIRouter, Depends

from app.db import get_conn
from app.security import current_user

router = APIRouter(prefix="/api/providers", tags=["providers"])


def _like_pattern(term: str) -> str:
    """Treat the search term as literal text inside a LIKE, including % and _."""
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get("/search")
def search_providers(q: str = "", state: str = "", user: dict = Depends(current_user)):
    """Find a care-team member by name or specialty, optionally by licensed state."""
    # User input only ever travels as bound parameters, never as SQL text.
    sql = (
        "SELECT id, full_name, specialty, state FROM providers "
        "WHERE (full_name LIKE ? ESCAPE '\\' OR specialty LIKE ? ESCAPE '\\')"
    )
    params: list[str] = [_like_pattern(q), _like_pattern(q)]
    if state:
        sql += " AND state = ?"
        params.append(state)
    conn = get_conn()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]
