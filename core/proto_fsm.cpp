#include <algorithm>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <set>
#include <string>
#include <vector>

/**
 * MeshProto C++17 Open Agentic Web Capability Handshake FSM.
 * Enforces deterministic state transitions:
 *   INIT -> DISCOVERED -> CAP_NEGOTIATED -> LEASE_ESCROWED -> EXECUTED -> ATTESTED
 * Rejects unauthorized capability escalation, replayed nonces, and expired leases.
 */
struct HandshakeEvent {
    std::string step;
    std::string actor;
    std::string scope;
    std::string nonce;
    int ttl_ms;
    bool signature_ok;
};

struct FsmReport {
    std::string final_state;
    bool accepted;
    std::string reject_reason;
    int steps_completed;
};

static FsmReport verifyHandshake(const std::vector<HandshakeEvent>& events,
                                 const std::set<std::string>& allowed_scopes) {
    const std::vector<std::string> expected_order = {
        "DISCOVER", "NEGOTIATE_CAP", "ESCROW_LEASE", "EXECUTE", "ATTEST"
    };
    std::set<std::string> seen_nonces;
    int idx = 0;

    for (const auto& ev : events) {
        if (idx >= static_cast<int>(expected_order.size())) {
            return {"REJECTED_EXTRA_FRAME", false, "Unexpected frame after ATTEST", idx};
        }
        if (ev.step != expected_order[idx]) {
            return {"REJECTED_BAD_TRANSITION", false, "Expected " + expected_order[idx] + " got " + ev.step, idx};
        }
        if (!ev.signature_ok) {
            return {"REJECTED_INVALID_SIG", false, "Cryptographic signature check failed at " + ev.step, idx};
        }
        if (seen_nonces.count(ev.nonce)) {
            return {"REJECTED_REPLAY_NONCE", false, "Duplicate replay nonce detected: " + ev.nonce, idx};
        }
        seen_nonces.insert(ev.nonce);
        if (ev.ttl_ms <= 0) {
            return {"REJECTED_LEASE_EXPIRED", false, "Agent lease TTL expired at " + ev.step, idx};
        }
        if (!allowed_scopes.count(ev.scope)) {
            return {"REJECTED_SCOPE_ESCALATION", false, "Unauthorized capability scope: " + ev.scope, idx};
        }
        idx++;
    }

    if (idx != static_cast<int>(expected_order.size())) {
        return {"INCOMPLETE_HANDSHAKE", false, "Handshake terminated before ATTEST", idx};
    }
    return {"ATTESTED_OK", true, "", idx};
}

static std::vector<HandshakeEvent> nominalHandshake() {
    return {
        {"DISCOVER", "agent.planner", "read:catalog", "n-101", 3000, true},
        {"NEGOTIATE_CAP", "agent.broker", "read:catalog", "n-102", 3000, true},
        {"ESCROW_LEASE", "agent.escrow", "read:catalog", "n-103", 2500, true},
        {"EXECUTE", "agent.worker", "read:catalog", "n-104", 2000, true},
        {"ATTEST", "agent.verifier", "read:catalog", "n-105", 2000, true}
    };
}

int main(int argc, char** argv) {
    std::set<std::string> allowed = {"read:catalog", "quote:shipping"};
    if (argc > 1 && std::string(argv[1]) == "--bench") {
        auto nom = nominalHandshake();
        const int runs = 1000;
        std::vector<double> us(runs);
        FsmReport r1;
        for (int i = 0; i < runs; ++i) {
            auto t0 = std::chrono::high_resolution_clock::now();
            r1 = verifyHandshake(nom, allowed);
            auto t1 = std::chrono::high_resolution_clock::now();
            us[i] = std::chrono::duration<double, std::micro>(t1 - t0).count();
        }
        std::sort(us.begin(), us.end());
        double p50 = us[runs / 2];
        double p99 = us[static_cast<int>(runs * 0.99)];

        auto esc = nom;
        esc[3].scope = "admin:wire_transfer";
        auto r2 = verifyHandshake(esc, allowed);

        auto rep = nom;
        rep[3].nonce = "n-102";
        auto r3 = verifyHandshake(rep, allowed);

        auto exp = nom;
        exp[2].ttl_ms = 0;
        auto r4 = verifyHandshake(exp, allowed);

        bool ok = r1.accepted &&
                  r2.final_state == "REJECTED_SCOPE_ESCALATION" &&
                  r3.final_state == "REJECTED_REPLAY_NONCE" &&
                  r4.final_state == "REJECTED_LEASE_EXPIRED";
        if (!ok) {
            std::cerr << "MESHPROTO_ASSERTION_FAILED\n";
            return 2;
        }
        std::cout << "MESHPROTO_CPP17_OK 4/4_ASSERTIONS_PASSED\n";
        std::cout << std::fixed << std::setprecision(2)
                  << "{\"nominal_attested\":true,\"attacks_blocked\":3,\"p50_us\":" << p50
                  << ",\"p99_us\":" << p99 << "}\n";
    }
    return 0;
}
