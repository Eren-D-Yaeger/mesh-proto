# MeshProto

**Open Agentic Web Capability Handshake & Protocol Sandbox** built for **Open Agentic Web Challenge (\$10,000, Cognizant)**.

## Architecture
- **C++17 Protocol FSM (`core/proto_fsm.cpp`)**: Deterministic 5-stage capability handshake (`DISCOVER → NEGOTIATE_CAP → ESCROW_LEASE → EXECUTE → ATTEST`) rejecting scope escalation, replay nonces, and expired leases in `< 2 µs` (`4/4` assertions).
- **Python FastAPI + SQLite WAL (`backend/app.py`)**: Local fault-injection API (`/api/health`, `/api/handshake`) with persistent handshake ledger.
- **TypeScript Xuan-Paper Indigo Manuscript UI (`web/` & `docs/`)**: Interactive SVG protocol sequence diagram and frame-by-frame trace with zero-backend GitHub Pages parity.
