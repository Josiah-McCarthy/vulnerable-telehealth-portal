"""SQLite storage and synthetic seed data. Every record here is fake."""
from app import config
from app.db_conn import get_conn
from app.security import hash_password


SCHEMA = """
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS providers;
DROP TABLE IF EXISTS clinical_notes;
DROP TABLE IF EXISTS lab_results;

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('patient', 'provider', 'admin')),
    patient_id INTEGER,
    email TEXT UNIQUE,
    okta_sub TEXT UNIQUE
);

CREATE TABLE patients (
    id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    dob TEXT NOT NULL,
    ssn TEXT NOT NULL,
    phone TEXT NOT NULL,
    insurance_member_id TEXT NOT NULL,
    primary_condition TEXT NOT NULL
);

CREATE TABLE providers (
    id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    specialty TEXT NOT NULL,
    state TEXT NOT NULL
);

CREATE TABLE clinical_notes (
    id INTEGER PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    author TEXT NOT NULL,
    created_at TEXT NOT NULL,
    note TEXT NOT NULL
);

CREATE TABLE lab_results (
    id INTEGER PRIMARY KEY,
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    test_name TEXT NOT NULL,
    filename TEXT NOT NULL
);
"""

PATIENTS = [
    (1, "Avery Testpatient", "1988-03-14", "900-00-0001", "555-0101", "SYN-MBR-0001", "IBS-D"),
    (2, "Jordan Sampleton", "1979-11-02", "900-00-0002", "555-0102", "SYN-MBR-0002", "Crohn's disease"),
    (3, "Riley Fakename", "1995-06-30", "900-00-0003", "555-0103", "SYN-MBR-0003", "GERD"),
]

USERS = [
    ("avery", "avery-pass", "patient", 1, "avery@example.test"),
    ("jordan", "jordan-pass", "patient", 2, "jordan@example.test"),
    ("riley", "riley-pass", "patient", 3, "riley@example.test"),
    ("dr.lee", "provider-pass", "provider", None, "dr.lee@example.test"),
]

PROVIDERS = [
    (1, "Dr. Morgan Lee", "Gastroenterology", "GA"),
    (2, "Sam Patel, RD", "GI Dietitian", "GA"),
    (3, "Dr. Casey Kim", "GI Psychology", "NY"),
]

NOTES = [
    (1, 1, "Dr. Morgan Lee", "2026-11-02", "Low-FODMAP trial started. Follow up in 4 weeks."),
    (2, 2, "Dr. Morgan Lee", "2026-11-05", "Flare. Adjusting biologic dosing schedule."),
    (3, 3, "Sam Patel, RD", "2026-11-09", "Reflux diary reviewed; late meals are the trigger."),
]

LABS = [
    (1, 1, "Fecal calprotectin", "patient_1_calprotectin.txt"),
    (2, 2, "CRP panel", "patient_2_crp.txt"),
    (3, 3, "H. pylori breath test", "patient_3_hpylori.txt"),
]


def init_db() -> None:
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO patients VALUES (?,?,?,?,?,?,?)", PATIENTS)
    conn.executemany(
        "INSERT INTO users (username, password_hash, role, patient_id, email) VALUES (?,?,?,?,?)",
        [(u, hash_password(p), r, pid, e) for u, p, r, pid, e in USERS],
    )
    conn.executemany("INSERT INTO providers VALUES (?,?,?,?)", PROVIDERS)
    conn.executemany("INSERT INTO clinical_notes VALUES (?,?,?,?,?)", NOTES)
    conn.executemany("INSERT INTO lab_results VALUES (?,?,?,?)", LABS)
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Seeded synthetic data into {config.DB_PATH}")
