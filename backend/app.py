from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent
CORE_EXE = ROOT / "core" / "proto_fsm.exe"
WEB_DIR = ROOT / "web"
DB_PATH = ROOT / "data" / "meshproto.sqlite3"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="MeshProto Open Agentic Web Protocol Sandbox", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS handshakes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at REAL NOT NULL,
                fault_mode TEXT NOT NULL,
                final_state TEXT NOT NULL,
                accepted INTEGER NOT NULL
            )
            """
        )


init_db()

ALLOWED_SCOPES = {"read:catalog", "quote:shipping"}
EXPECTED_STEPS = ["DISCOVER", "NEGOTIATE_CAP", "ESCROW_LEASE", "EXECUTE", "ATTEST"]


class HandshakeReq(BaseModel):
    fault_mode: str = Field(
        default="nominal",
        pattern="^(nominal|scope_escalation|replay_nonce|lease_expired)$",
    )


def run_fsm(fault_mode: str) -> dict[str, Any]:
    frames = [
        {"step": "DISCOVER", "actor": "agent.planner", "scope": "read:catalog", "nonce": "n-101", "ttl_ms": 3000, "sig": True},
        {"step": "NEGOTIATE_CAP", "actor": "agent.broker", "scope": "read:catalog", "nonce": "n-102", "ttl_ms": 3000, "sig": True},
        {"step": "ESCROW_LEASE", "actor": "agent.escrow", "scope": "read:catalog", "nonce": "n-103", "ttl_ms": 2500, "sig": True},
        {"step": "EXECUTE", "actor": "agent.worker", "scope": "read:catalog", "nonce": "n-104", "ttl_ms": 2000, "sig": True},
        {"step": "ATTEST", "actor": "agent.verifier", "scope": "read:catalog", "nonce": "n-105", "ttl_ms": 2000, "sig": True},
    ]
    if fault_mode == "scope_escalation":
        frames[3]["scope"] = "admin:wire_transfer"
    elif fault_mode == "replay_nonce":
        frames[3]["nonce"] = "n-102"
    elif fault_mode == "lease_expired":
        frames[2]["ttl_ms"] = 0

    seen: set[str] = set()
    trace = []
    for idx, f in enumerate(frames):
        ok = True
        reason = "OK"
        state = f"{f['step']}_OK"
        if f["step"] != EXPECTED_STEPS[idx]:
            ok, state, reason = False, "REJECTED_BAD_TRANSITION", "Out-of-order transition"
        elif not f["sig"]:
            ok, state, reason = False, "REJECTED_INVALID_SIG", "Signature check failed"
        elif f["nonce"] in seen:
            ok, state, reason = False, "REJECTED_REPLAY_NONCE", f"Replay nonce {f['nonce']} blocked"
        elif f["ttl_ms"] <= 0:
            ok, state, reason = False, "REJECTED_LEASE_EXPIRED", "Lease TTL expired (0 ms)"
        elif f["scope"] not in ALLOWED_SCOPES:
            ok, state, reason = False, "REJECTED_SCOPE_ESCALATION", f"Scope '{f['scope']}' outside allowlist"
        seen.add(f["nonce"])
        trace.append({**f, "ok": ok, "verdict": state, "reason": reason})
        if not ok:
            return {
                "fault_mode": fault_mode,
                "accepted": False,
                "final_state": state,
                "reject_reason": reason,
                "steps_completed": idx,
                "trace": trace,
                "notice": "Open reference protocol prototype for Open Agentic Web Challenge — not an official W3C/IETF standard.",
            }

    return {
        "fault_mode": fault_mode,
        "accepted": True,
        "final_state": "ATTESTED_OK",
        "reject_reason": "",
        "steps_completed": len(frames),
        "trace": trace,
        "notice": "Open reference protocol prototype for Open Agentic Web Challenge — not an official W3C/IETF standard.",
    }


def probe_cpp() -> dict[str, Any]:
    if not CORE_EXE.exists():
        return {"available": False}
    try:
        proc = subprocess.run([str(CORE_EXE), "--bench"], capture_output=True, text=True, timeout=5, check=True)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        return {"available": True, "banner": lines[0], "metrics": json.loads(lines[-1])}
    except Exception as exc:
        return {"available": False, "error": str(exc)}


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"ok": True, "service": "MeshProto", "cpp17_core": probe_cpp()}


@app.post("/api/handshake")
def handshake(req: HandshakeReq) -> dict[str, Any]:
    res = run_fsm(req.fault_mode)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO handshakes (created_at, fault_mode, final_state, accepted) VALUES (?, ?, ?, ?)",
            (time.time(), req.fault_mode, res["final_state"], 1 if res["accepted"] else 0),
        )
    return res


if (WEB_DIR / "dist").exists():
    app.mount("/dist", StaticFiles(directory=str(WEB_DIR / "dist")), name="dist")


@app.get("/styles.css")
def styles_css() -> FileResponse:
    return FileResponse(WEB_DIR / "styles.css")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")
