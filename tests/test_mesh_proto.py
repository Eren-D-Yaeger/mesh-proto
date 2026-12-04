from fastapi.testclient import TestClient

from backend.app import app

client = TestClient(app)


def test_health_and_cpp17_fsm():
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["cpp17_core"]["available"] is True
    assert "4/4_ASSERTIONS_PASSED" in body["cpp17_core"]["banner"]


def test_nominal_handshake_attests():
    res = client.post("/api/handshake", json={"fault_mode": "nominal"})
    assert res.status_code == 200
    assert res.json()["final_state"] == "ATTESTED_OK"


def test_scope_escalation_blocked():
    res = client.post("/api/handshake", json={"fault_mode": "scope_escalation"})
    assert res.status_code == 200
    assert res.json()["final_state"] == "REJECTED_SCOPE_ESCALATION"


def test_replay_nonce_and_lease_expired_blocked():
    r1 = client.post("/api/handshake", json={"fault_mode": "replay_nonce"}).json()
    r2 = client.post("/api/handshake", json={"fault_mode": "lease_expired"}).json()
    assert r1["final_state"] == "REJECTED_REPLAY_NONCE"
    assert r2["final_state"] == "REJECTED_LEASE_EXPIRED"
