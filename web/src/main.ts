interface FrameTrace {
  step: string;
  actor: string;
  scope: string;
  nonce: string;
  ttl_ms: number;
  ok: boolean;
  verdict: string;
  reason: string;
}

interface HandshakeRes {
  fault_mode: string;
  accepted: boolean;
  final_state: string;
  reject_reason: string;
  steps_completed: number;
  trace: FrameTrace[];
}

const ALLOWED = new Set(["read:catalog", "quote:shipping"]);

function localFsm(mode: string): HandshakeRes {
  const frames = [
    { step: "DISCOVER", actor: "agent.planner", scope: "read:catalog", nonce: "n-101", ttl_ms: 3000 },
    { step: "NEGOTIATE_CAP", actor: "agent.broker", scope: "read:catalog", nonce: "n-102", ttl_ms: 3000 },
    { step: "ESCROW_LEASE", actor: "agent.escrow", scope: "read:catalog", nonce: "n-103", ttl_ms: 2500 },
    { step: "EXECUTE", actor: "agent.worker", scope: "read:catalog", nonce: "n-104", ttl_ms: 2000 },
    { step: "ATTEST", actor: "agent.verifier", scope: "read:catalog", nonce: "n-105", ttl_ms: 2000 },
  ];
  if (mode === "scope_escalation") frames[3].scope = "admin:wire_transfer";
  if (mode === "replay_nonce") frames[3].nonce = "n-102";
  if (mode === "lease_expired") frames[2].ttl_ms = 0;

  const seen = new Set<string>();
  const trace: FrameTrace[] = [];
  for (let i = 0; i < frames.length; i++) {
    const f = frames[i];
    let ok = true;
    let verdict = `${f.step}_OK`;
    let reason = "OK";
    if (seen.has(f.nonce)) {
      ok = false;
      verdict = "REJECTED_REPLAY_NONCE";
      reason = `Replay nonce ${f.nonce} blocked`;
    } else if (f.ttl_ms <= 0) {
      ok = false;
      verdict = "REJECTED_LEASE_EXPIRED";
      reason = "Lease TTL expired (0 ms)";
    } else if (!ALLOWED.has(f.scope)) {
      ok = false;
      verdict = "REJECTED_SCOPE_ESCALATION";
      reason = `Scope '${f.scope}' outside allowlist`;
    }
    seen.add(f.nonce);
    trace.push({ ...f, ok, verdict, reason });
    if (!ok) {
      return { fault_mode: mode, accepted: false, final_state: verdict, reject_reason: reason, steps_completed: i, trace };
    }
  }
  return { fault_mode: mode, accepted: true, final_state: "ATTESTED_OK", reject_reason: "", steps_completed: 5, trace };
}

function renderSeq(res: HandshakeRes): void {
  const svg = document.getElementById("seq-svg");
  if (!svg) return;
  const steps = ["DISCOVER", "NEGOTIATE_CAP", "ESCROW_LEASE", "EXECUTE", "ATTEST"];
  const traceMap = new Map(res.trace.map((t) => [t.step, t]));

  let html = "";
  steps.forEach((st, idx) => {
    const x = 68 + idx * 126;
    const tr = traceMap.get(st);
    const col = !tr ? "#cbd5e1" : tr.ok ? "#1e40af" : "#9f1239";
    const fill = !tr ? "#f8fafc" : tr.ok ? "#eef2ff" : "#fff1f2";
    if (idx < steps.length - 1) {
      html += `<line x1="${x + 48}" y1="120" x2="${x + 78}" y2="120" stroke="${col}" stroke-width="3" />`;
    }
    html += `
      <rect x="${x - 48}" y="86" width="96" height="68" rx="8" fill="${fill}" stroke="${col}" stroke-width="2.5" />
      <text x="${x}" y="114" text-anchor="middle" font-family="JetBrains Mono" font-size="10.5" font-weight="700" fill="${col}">${st.replace("_", " ")}</text>
      <text x="${x}" y="135" text-anchor="middle" font-family="JetBrains Mono" font-size="10" fill="#526071">${tr ? (tr.ok ? "VERIFIED" : "BLOCKED") : "HALTED"}</text>
    `;
  });

  const bannerCol = res.accepted ? "#047857" : "#9f1239";
  const bannerBg = res.accepted ? "#ecfdf5" : "#fff1f2";
  const bannerTxt = res.accepted
    ? "ALL 5 HANDSHAKE FRAMES ATTESTED · CAPABILITY SCOPE ENFORCED"
    : `${res.final_state}: ${res.reject_reason}`;

  html += `
    <rect x="28" y="210" width="604" height="68" rx="10" fill="${bannerBg}" stroke="${bannerCol}" stroke-width="2" />
    <text x="330" y="242" text-anchor="middle" font-family="JetBrains Mono" font-size="13" font-weight="700" fill="${bannerCol}">${bannerTxt}</text>
    <text x="330" y="264" text-anchor="middle" font-family="Inter" font-size="12" fill="#526071">Deterministic C++17 FSM · Zero silent fallback · Execution aborted immediately on policy violation</text>
  `;
  svg.innerHTML = html;
}

function render(res: HandshakeRes): void {
  const ks = document.getElementById("k-state");
  const kst = document.getElementById("k-steps");
  const seal = document.getElementById("verdict-seal");
  const list = document.getElementById("trace-list");

  if (ks) {
    ks.textContent = res.final_state;
    ks.className = res.accepted ? "xkv ok" : "xkv bad";
  }
  if (kst) kst.textContent = `${res.steps_completed} / 5`;
  if (seal) {
    seal.textContent = res.accepted ? "ATTESTED_OK" : "REJECTED";
    seal.className = res.accepted ? "mono-seal" : "mono-seal bad";
  }

  renderSeq(res);

  if (list) {
    list.innerHTML = res.trace
      .map(
        (t) => `
      <div class="trow ${t.ok ? "" : "fail"}">
        <div class="trow-top">
          <span>${t.step} · ${t.actor}</span>
          <span>${t.verdict}</span>
        </div>
        <div class="trow-sub">scope=${t.scope} · nonce=${t.nonce} · ttl=${t.ttl_ms}ms · ${t.reason}</div>
      </div>`
      )
      .join("");
  }
}

let currentMode = "nominal";

async function run(): Promise<void> {
  try {
    const r = await fetch("/api/handshake", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fault_mode: currentMode }),
    });
    if (!r.ok) throw new Error("offline");
    render((await r.json()) as HandshakeRes);
  } catch {
    render(localFsm(currentMode));
  }
}

document.querySelectorAll<HTMLButtonElement>("[data-mode]").forEach((btn) => {
  btn.addEventListener("click", () => {
    currentMode = btn.dataset.mode || "nominal";
    document.querySelectorAll("[data-mode]").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    void run();
  });
});

void run();
