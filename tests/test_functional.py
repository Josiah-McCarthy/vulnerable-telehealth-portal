"""Happy-path behavior. These must stay green through every security fix."""
from tests.conftest import login


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_login_rejects_bad_password(client):
    r = client.post("/api/auth/login", json={"username": "avery", "password": "wrong"})
    assert r.status_code == 401


def test_patient_sees_own_record(client, avery):
    r = client.get("/api/patients/me", headers=avery)
    assert r.status_code == 200
    assert r.json()["full_name"] == "Avery Testpatient"


def test_provider_search(client, avery):
    r = client.get("/api/providers/search", params={"q": "Gastro"}, headers=avery)
    assert r.status_code == 200
    assert [p["full_name"] for p in r.json()] == ["Dr. Morgan Lee"]


def test_patient_downloads_own_lab(client, avery):
    labs = client.get("/api/labs", headers=avery).json()
    assert len(labs) == 1
    r = client.get("/api/labs/download", params={"file": labs[0]["filename"]}, headers=avery)
    assert r.status_code == 200
    assert "Fecal calprotectin" in r.text


def test_provider_can_read_any_record(client):
    dr = login(client, "dr.lee", "provider-pass")
    assert client.get("/api/patients/2/record", headers=dr).status_code == 200


def test_provider_can_download_any_lab(client):
    dr = login(client, "dr.lee", "provider-pass")
    r = client.get("/api/labs/download", params={"file": "patient_2_crp.txt"}, headers=dr)
    assert r.status_code == 200
    assert "C-reactive protein" in r.text


def test_provider_search_by_state(client, avery):
    r = client.get("/api/providers/search", params={"q": "", "state": "GA"}, headers=avery)
    assert {p["full_name"] for p in r.json()} == {"Dr. Morgan Lee", "Sam Patel, RD"}


def test_successful_login_clears_account_failures(client):
    for _ in range(4):
        client.post("/api/auth/login", json={"username": "avery", "password": "wrong"})
    assert client.post("/api/auth/login", json={"username": "avery", "password": "avery-pass"}).status_code == 200
    for _ in range(4):
        client.post("/api/auth/login", json={"username": "avery", "password": "wrong"})
    assert client.post("/api/auth/login", json={"username": "avery", "password": "avery-pass"}).status_code == 200
