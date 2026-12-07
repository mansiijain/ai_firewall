import { useCallback, useEffect, useState } from "react";

type TabId = "traffic" | "enforcement" | "topology" | "models" | "security" | "reports";

interface AlertItem {
  correlation_id: string;
  flow_id: string;
  target_cidr: string;
  predicted_class: string;
  attack_prob: number;
  confidence: number;
  model_id: string;
  osmotic_variant: string;
  declassified_to: string;
  enforcement_status: string;
  enforcement_action: string;
  latency_ms: number;
  trilemma_wait_billed_ms: number;
}

interface Overview {
  version: string;
  workflow_name: string;
  workflow_stages: number;
  osmotic_mode: string;
  total_flows_scored: number;
  total_attacks_detected: number;
  enforcement: {
    profile: string;
    default_mode: string;
    enforce_enabled: boolean;
    kill_switch_active: boolean;
    active_rules_count: number;
    pending_approvals_count: number;
  };
}

export function App() {
  const [tab, setTab] = useState<TabId>("traffic");
  const [token, setToken] = useState<string>(
    () => sessionStorage.getItem("fogguard_token") || ""
  );
  const [overview, setOverview] = useState<Overview | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [enfState, setEnfState] = useState<any>(null);
  const [modelsData, setModelsData] = useState<any>(null);
  const [placementData, setPlacementData] = useState<any>(null);
  const [securityData, setSecurityData] = useState<any>(null);
  const [reportData, setReportData] = useState<any>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);
  const [enforceOptIn, setEnforceOptIn] = useState(false);

  const authHeaders = useCallback((): Record<string, string> => {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (token.trim()) {
      h["Authorization"] = `Bearer ${token.trim()}`;
    }
    return h;
  }, [token]);

  const refreshAll = useCallback(async () => {
    const [ov, al, enf, mod, pl, sec] = await Promise.all([
      fetch("/api/v1/overview").then((r) => r.json()),
      fetch("/api/v1/alerts?limit=40").then((r) => r.json()),
      fetch("/api/v1/enforcement/status").then((r) => r.json()),
      fetch("/api/v1/models").then((r) => r.json()),
      fetch("/api/v1/placement").then((r) => r.json()),
      fetch("/api/v1/security/posture").then((r) => r.json()),
    ]);
    setOverview(ov);
    setAlerts(al.items || []);
    setEnfState(enf);
    setModelsData(mod);
    setPlacementData(pl);
    setSecurityData(sec);
  }, []);

  useEffect(() => {
    refreshAll().catch((err) => setBanner(`API offline: ${err.message}`));
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/stream`);
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "flow_scored" && msg.data) {
          setAlerts((prev) => [msg.data, ...prev].slice(0, 50));
          refreshAll().catch(() => {});
        }
      } catch {
        // ignore malformed frames
      }
    };
    return () => ws.close();
  }, [refreshAll]);

  const handleTokenChange = (val: string) => {
    setToken(val);
    sessionStorage.setItem("fogguard_token", val);
  };

  const replayTraffic = async (osmoticMode: string) => {
    setBusy(true);
    setBanner(null);
    try {
      const resp = await fetch("/api/v1/flows/replay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ count: 10, osmotic_mode: osmoticMode }),
      });
      const body = await resp.json();
      setBanner(`Replayed ${body.replayed} flows (${body.source})`);
      await refreshAll();
    } catch (err: any) {
      setBanner(`Replay error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const switchPolicy = async (profile: "observe-only" | "balanced" | "strict") => {
    setBusy(true);
    setBanner(null);
    try {
      const resp = await fetch("/api/v1/policy/profile", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ profile, enforce_opt_in: enforceOptIn }),
      });
      const body = await resp.json();
      if (!resp.ok) throw new Error(body.detail || resp.statusText);
      setBanner(
        `Policy switched -> ${body.profile} (enforce_enabled=${body.enforce_enabled})`
      );
      await refreshAll();
    } catch (err: any) {
      setBanner(`Policy switch rejected: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const triggerKillSwitch = async () => {
    setBusy(true);
    setBanner(null);
    try {
      const resp = await fetch("/api/v1/enforcement/kill-switch", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ reason: "Dashboard operator emergency stop" }),
      });
      const body = await resp.json();
      if (!resp.ok) throw new Error(body.detail || resp.statusText);
      setBanner("EMERGENCY KILL SWITCH ENGAGED — all active firewall blocks flushed.");
      await refreshAll();
    } catch (err: any) {
      setBanner(`Kill switch error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const approvePending = async (actionId: string) => {
    setBusy(true);
    try {
      const resp = await fetch(`/api/v1/enforcement/approve/${actionId}`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ note: "Approved in SecOps UI" }),
      });
      const body = await resp.json();
      if (!resp.ok) throw new Error(body.detail || resp.statusText);
      setBanner(`Approval ${actionId} -> ${body.status}`);
      await refreshAll();
    } catch (err: any) {
      setBanner(`Approval failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const loadReport = async () => {
    const res = await fetch("/api/v1/report/summary");
    setReportData(await res.json());
  };

  const isKill = overview?.enforcement.kill_switch_active;
  const isEnf = overview?.enforcement.enforce_enabled;

  return (
    <div className="layout">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">FG</div>
          <div>
            <h1>FogGuard AI Firewall</h1>
            <div className="subtitle">
              Secure FaaS-Orchestrated Deep-Learning IDS/IPS • Cloud-IoT Continuum
            </div>
          </div>
        </div>
        <div className="controls">
          <span className={`badge ${wsConnected ? "ok" : "warn"}`}>
            {wsConnected ? "WS LIVE" : "POLLING"}
          </span>
          <span className={`badge ${isKill ? "danger" : isEnf ? "warn" : "ok"}`}>
            {isKill ? "KILL SWITCH ACTIVE" : isEnf ? "ENFORCE ACTIVE" : "OBSERVE DEFAULT"}
          </span>
          <input
            className="token-input"
            type="password"
            placeholder="Bearer SecOps Token (for mutations)"
            value={token}
            onChange={(e) => handleTokenChange(e.target.value)}
          />
        </div>
      </header>

      <nav className="navtabs">
        {(
          [
            ["traffic", "Live Traffic & Triage"],
            ["enforcement", "Enforcement & Policy"],
            ["topology", "Cloud-IoT Topology"],
            ["models", "Models & Edge ONNX"],
            ["security", "Security & Audit Log"],
            ["reports", "Executive Report"],
          ] as [TabId, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            className={`tab ${tab === id ? "active" : ""}`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>

      <main className="main">
        {banner && (
          <div className="card" style={{ marginBottom: "1rem", borderColor: "var(--cyan)" }}>
            <strong>Status:</strong> {banner}
          </div>
        )}

        <div className="kpi-grid">
          <div className="card">
            <h3>Flows Scored</h3>
            <div className="kpi-val">{overview?.total_flows_scored ?? 0}</div>
          </div>
          <div className="card">
            <h3>Attack Detections</h3>
            <div className="kpi-val" style={{ color: "var(--red)" }}>
              {overview?.total_attacks_detected ?? 0}
            </div>
          </div>
          <div className="card">
            <h3>Active Blocks / Policy</h3>
            <div className="kpi-val">
              {overview?.enforcement.active_rules_count ?? 0}
              <span style={{ fontSize: "0.8rem", color: "var(--muted)", marginLeft: "0.5rem" }}>
                ({overview?.enforcement.profile ?? "observe-only"})
              </span>
            </div>
          </div>
          <div className="card">
            <h3>Audit Chain Integrity</h3>
            <div className="kpi-val">
              <span className={`badge ${securityData?.audit_log?.ok ? "ok" : "danger"}`}>
                {securityData?.audit_log?.ok ? "VERIFIED" : "CHECK"}
              </span>
              <span style={{ fontSize: "0.8rem", color: "var(--muted)", marginLeft: "0.5rem" }}>
                {securityData?.audit_log?.entries_checked ?? 0} entries
              </span>
            </div>
          </div>
        </div>

        {tab === "traffic" && (
          <div className="card">
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "0.5rem",
                marginBottom: "1rem",
              }}
            >
              <h2>Live Flow Detections & Policy Triage</h2>
              <div style={{ display: "flex", gap: "0.5rem" }}>
                <button
                  className="btn primary"
                  disabled={busy}
                  onClick={() => replayTraffic("auto")}
                >
                  Replay 10 Real Flows (Auto)
                </button>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() => replayTraffic("lite")}
                >
                  Replay Osmotic Lite
                </button>
              </div>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Flow ID</th>
                  <th>Target</th>
                  <th>Predicted Class</th>
                  <th>Attack Prob</th>
                  <th>Model / Variant</th>
                  <th>IFC Label</th>
                  <th>Decision</th>
                  <th>Latency</th>
                  <th>Wait Bill</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.correlation_id}>
                    <td className="mono">{a.flow_id}</td>
                    <td className="mono">{a.target_cidr}</td>
                    <td>
                      <span
                        className={`badge ${
                          a.predicted_class.toLowerCase() === "benign" ? "ok" : "danger"
                        }`}
                      >
                        {a.predicted_class}
                      </span>
                    </td>
                    <td className="mono">{a.attack_prob.toFixed(3)}</td>
                    <td className="mono">{a.model_id}</td>
                    <td>
                      <span className="badge info">{a.declassified_to}</span>
                    </td>
                    <td className="mono">{a.enforcement_status}</td>
                    <td className="mono">{a.latency_ms.toFixed(1)} ms</td>
                    <td className="mono">{a.trilemma_wait_billed_ms.toFixed(1)} ms</td>
                  </tr>
                ))}
                {alerts.length === 0 && (
                  <tr>
                    <td colSpan={9} style={{ color: "var(--muted)" }}>
                      Click "Replay 10 Real Flows" to stream CSE-CIC-IDS2018 traffic through the
                      orchestrated pipeline.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        {tab === "enforcement" && (
          <div style={{ display: "grid", gap: "1rem" }}>
            <div className="card">
              <h2>Policy Mode & Guarded Enforcement Controls</h2>
              <p style={{ color: "var(--muted)", fontSize: "0.85rem" }}>
                Observe-only safe default. Active packet filtering requires an explicit opt-in,
                CIDR allowlists, blast-radius limits, and a SecOps RBAC token.
              </p>
              <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap", alignItems: "center" }}>
                <label style={{ fontSize: "0.84rem", display: "flex", alignItems: "center", gap: "0.4rem" }}>
                  <input
                    type="checkbox"
                    checked={enforceOptIn}
                    onChange={(e) => setEnforceOptIn(e.target.checked)}
                  />
                  Explicit Enforcement Opt-In
                </label>
                <button className="btn" disabled={busy} onClick={() => switchPolicy("observe-only")}>
                  Apply Observe-Only
                </button>
                <button className="btn" disabled={busy} onClick={() => switchPolicy("balanced")}>
                  Apply Balanced
                </button>
                <button className="btn primary" disabled={busy} onClick={() => switchPolicy("strict")}>
                  Apply Strict
                </button>
                <button className="btn danger" disabled={busy} onClick={triggerKillSwitch}>
                  EMERGENCY KILL SWITCH
                </button>
              </div>
            </div>
            <div className="card">
              <h2>Pending Approval Queue</h2>
              <table>
                <thead>
                  <tr>
                    <th>Action ID</th>
                    <th>Target CIDR</th>
                    <th>Recommended</th>
                    <th>Risk Score</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {(enfState?.pending_approvals || []).map((p: any) => (
                    <tr key={p.action_id}>
                      <td className="mono">{p.action_id}</td>
                      <td className="mono">{p.target_cidr}</td>
                      <td className="mono">{p.action}</td>
                      <td className="mono">{Number(p.risk_score).toFixed(3)}</td>
                      <td>
                        <span className="badge warn">{p.status}</span>
                      </td>
                      <td>
                        {p.status === "pending" && (
                          <button
                            className="btn primary"
                            disabled={busy}
                            onClick={() => approvePending(p.action_id)}
                          >
                            Approve
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {(enfState?.pending_approvals || []).length === 0 && (
                    <tr>
                      <td colSpan={6} style={{ color: "var(--muted)" }}>
                        No pending operator approvals.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "topology" && (
          <div style={{ display: "grid", gap: "1rem" }}>
            <div className="card">
              <h2>
                Cloud-IoT Continuum Workflow DAG (Critical Path:{" "}
                {placementData?.critical_path_ms ?? 0} ms)
              </h2>
              <div className="tier-strip">
                {["iot", "edge", "fog", "cloud"].map((tier) => (
                  <div key={tier} className="card" style={{ background: "var(--bg)" }}>
                    <h3 style={{ color: "var(--cyan)" }}>{tier.toUpperCase()} TIER</h3>
                    {(placementData?.workflow_stages || [])
                      .filter((s: any) => s.target_tier === tier)
                      .map((s: any) => (
                        <div key={s.id} className="stage-pill">
                          <span className="mono">{s.id}</span>
                          <span className="badge info">{s.effective_confidentiality}</span>
                        </div>
                      ))}
                  </div>
                ))}
              </div>
            </div>

            <div className="card">
              <h2>Paper A 8-Strategy Placement Comparison (Failures + Cloud Disconnect)</h2>
              <table>
                <thead>
                  <tr>
                    <th>Strategy</th>
                    <th>Placed Rate</th>
                    <th>p50 (ms)</th>
                    <th>p95 (ms)</th>
                    <th>Cross-Tier MB</th>
                    <th>Trust Viol</th>
                    <th>Privacy Viol</th>
                    <th>Compliant Rate</th>
                  </tr>
                </thead>
                <tbody>
                  {(placementData?.simulations?.results || []).map((r: any) => (
                    <tr key={r.strategy}>
                      <td className="mono">{r.strategy}</td>
                      <td className="mono">{r.placed_flow_rate.toFixed(3)}</td>
                      <td className="mono">{r.p50_latency_ms.toFixed(2)}</td>
                      <td className="mono">{r.p95_latency_ms.toFixed(2)}</td>
                      <td className="mono">{r.cross_tier_bandwidth_mb.toFixed(2)}</td>
                      <td className="mono">{r.trust_violation_rate.toFixed(4)}</td>
                      <td className="mono">{r.privacy_violation_rate.toFixed(4)}</td>
                      <td>
                        <span
                          className={`badge ${r.security_compliant_rate === 1.0 ? "ok" : "warn"}`}
                        >
                          {(r.security_compliant_rate * 100).toFixed(1)}%
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "models" && (
          <div style={{ display: "grid", gap: "1rem" }}>
            <div className="card">
              <h2>Signed Model Registry Lifecycle</h2>
              <table>
                <thead>
                  <tr>
                    <th>Model ID</th>
                    <th>Architecture</th>
                    <th>Stage</th>
                    <th>Macro-F1</th>
                    <th>ECE</th>
                    <th>Leakage Audit</th>
                    <th>Signature</th>
                  </tr>
                </thead>
                <tbody>
                  {(modelsData?.registry || []).map((m: any) => (
                    <tr key={m.model_id}>
                      <td className="mono">{m.model_id}</td>
                      <td className="mono">{m.model_type}</td>
                      <td>
                        <span
                          className={`badge ${
                            m.stage === "production"
                              ? "ok"
                              : m.stage === "canary"
                              ? "info"
                              : "warn"
                          }`}
                        >
                          {m.stage} ({m.canary_percent}%)
                        </span>
                      </td>
                      <td className="mono">{Number(m.macro_f1).toFixed(4)}</td>
                      <td className="mono">{Number(m.ece).toFixed(4)}</td>
                      <td>
                        <span className={`badge ${m.audit_passed ? "ok" : "danger"}`}>
                          {m.audit_passed ? "PASS" : "BLOCKED"}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${m.signature_verified ? "ok" : "danger"}`}>
                          {m.signature_verified ? "Ed25519 OK" : "FAILED"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="card">
              <h2>CPU Edge Runtime Benchmarks ({modelsData?.benchmark?.hardware})</h2>
              <table>
                <thead>
                  <tr>
                    <th>Runtime</th>
                    <th>Size (KB)</th>
                    <th>p95 (ms)</th>
                    <th>Throughput (flows/s)</th>
                    <th>Speedup Visual</th>
                  </tr>
                </thead>
                <tbody>
                  {(modelsData?.benchmark?.runtimes || []).map((rt: any) => {
                    const pct = Math.min(100, (rt.throughput_flows_per_sec / 16000) * 100);
                    return (
                      <tr key={rt.runtime}>
                        <td className="mono">{rt.runtime}</td>
                        <td className="mono">{rt.size_kb}</td>
                        <td className="mono">{rt.p95_ms}</td>
                        <td className="mono">{rt.throughput_flows_per_sec}</td>
                        <td style={{ width: "220px" }}>
                          <div className="bar-track">
                            <div className="bar-fill" style={{ width: `${pct}%` }} />
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "security" && (
          <div style={{ display: "grid", gap: "1rem" }}>
            <div className="card">
              <h2>Defense-in-Depth Security Controls & ADR 0005 Attestation Posture</h2>
              <p className="mono" style={{ fontSize: "0.82rem", color: "var(--cyan)" }}>
                Root Hash: {securityData?.audit_log?.root_hash} | Checkpoint Verified:{" "}
                {String(securityData?.audit_log?.checkpoint_verified)}
              </p>
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <span className="badge ok">Zero-Pickle ONNX + Safetensors</span>
                <span className="badge ok">Static Lattice IFC + Anzer Maybe</span>
                <span className="badge ok">Wasmtime Fuel-Metered Sandbox</span>
                <span className="badge ok">Ed25519 Signed Plans & Bundles</span>
                <span className="badge warn">CI Attestation: Honest Simulation Mode (ADR 0005)</span>
              </div>
            </div>
            <div className="card">
              <h2>Hash-Chained Audit Log Tail</h2>
              <pre className="json-box">
                {JSON.stringify(securityData?.recent_audit_tail || [], null, 2)}
              </pre>
            </div>
          </div>
        )}

        {tab === "reports" && (
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
              <h2>Stored Artifact Summary Report</h2>
              <button className="btn primary" onClick={loadReport}>
                Refresh Stored Summary
              </button>
            </div>
            {reportData ? (
              <pre className="json-box">{JSON.stringify(reportData, null, 2)}</pre>
            ) : (
              <p style={{ color: "var(--muted)" }}>
                Click "Refresh Stored Summary" to assemble live audit, placement, and registry JSON.
              </p>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
