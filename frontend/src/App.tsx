import { useEffect, useState } from "react";
import { apiFetch, getWsUrl } from "./api";

type Tab = "soc" | "cases" | "models" | "datasets" | "audit";

interface AlertItem {
  id: number;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  threat_type: string;
  severity: string;
  confidence: number;
  hit_count: number;
  status: string;
  analyst_feedback: string | null;
  case_id: number | null;
  last_seen: string;
}

interface CaseItem {
  id: number;
  title: string;
  status: string;
  severity: string;
  summary: string;
  alert_count: number;
  updated_at: string;
}

interface ModelItem {
  id: number;
  name: string;
  version: string;
  metrics: {
    precision: number;
    recall: number;
    f1: number;
    fpr: number;
    roc_auc: number;
  };
  is_active: boolean;
}

export default function App() {
  const [token, setToken] = useState<string | null>(localStorage.getItem("cs_token"));
  const [username, setUsername] = useState<string>(localStorage.getItem("cs_user") || "");
  const [role, setRole] = useState<string>(localStorage.getItem("cs_role") || "");

  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("Admin123!");
  const [authError, setAuthError] = useState("");
  const [loggingIn, setLoggingIn] = useState(false);

  const [tab, setTab] = useState<Tab>("soc");
  const [summary, setSummary] = useState<any>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [models, setModels] = useState<ModelItem[]>([]);
  const [drift, setDrift] = useState<any>(null);
  const [datasets, setDatasets] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [liveEvents, setLiveEvents] = useState<any[]>([]);
  const [sevFilter, setSevFilter] = useState("");
  const [botCode, setBotCode] = useState<string | null>(null);
  const [busyMsg, setBusyMsg] = useState("");

  async function refreshAll(tok: string) {
    try {
      const [sum, al, cs, md, dr, ds, au, rec] = await Promise.all([
        apiFetch("/api/v1/dashboard/summary", tok),
        apiFetch<AlertItem[]>(`/api/v1/alerts${sevFilter ? `?severity=${sevFilter}` : ""}`, tok),
        apiFetch<CaseItem[]>("/api/v1/cases", tok),
        apiFetch<ModelItem[]>("/api/v1/models", tok),
        apiFetch("/api/v1/monitoring/drift", tok),
        apiFetch<any[]>("/api/v1/datasets", tok),
        apiFetch<any[]>("/api/v1/audit-logs", tok),
        apiFetch<any[]>("/api/v1/telemetry/recent?limit=15", tok),
      ]);
      setSummary(sum);
      setAlerts(al);
      setCases(cs);
      setModels(md);
      setDrift(dr);
      setDatasets(ds);
      setAuditLogs(au);
      setLiveEvents(rec);
    } catch (e: any) {
      if (e.message.includes("Token") || e.message.includes("Avtorizatsiya")) {
        logout();
      }
    }
  }

  useEffect(() => {
    if (!token) return;
    refreshAll(token);
  }, [token, sevFilter]);

  useEffect(() => {
    if (!token) return;
    const ws = new WebSocket(getWsUrl());
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "telemetry") {
          setLiveEvents((prev) => [msg.data, ...prev].slice(0, 20));
        }
      } catch {}
    };
    return () => ws.close();
  }, [token]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setAuthError("");
    setLoggingIn(true);
    try {
      const res = await apiFetch<any>("/api/v1/auth/login", null, {
        method: "POST",
        body: JSON.stringify({ username: loginUser, password: loginPass }),
      });
      localStorage.setItem("cs_token", res.access_token);
      localStorage.setItem("cs_user", res.username);
      localStorage.setItem("cs_role", res.role);
      setToken(res.access_token);
      setUsername(res.username);
      setRole(res.role);
    } catch (err: any) {
      setAuthError(err.message || "Server bilan aloqa yo'q");
    } finally {
      setLoggingIn(false);
    }
  }

  function logout() {
    localStorage.removeItem("cs_token");
    localStorage.removeItem("cs_user");
    localStorage.removeItem("cs_role");
    setToken(null);
  }

  async function simulateTraffic() {
    if (!token) return;
    setBusyMsg("Oqim simulyatsiya qilinmoqda...");
    try {
      await apiFetch("/api/v1/telemetry/simulate", token, {
        method: "POST",
        body: JSON.stringify({ count: 20, attack_ratio: 0.4 }),
      });
      await refreshAll(token);
    } finally {
      setBusyMsg("");
    }
  }

  async function updateAlert(id: number, status: string) {
    if (!token) return;
    await apiFetch(`/api/v1/alerts/${id}`, token, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
    await refreshAll(token);
  }

  async function updateCase(id: number, status: string) {
    if (!token) return;
    await apiFetch(`/api/v1/cases/${id}`, token, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    });
    await refreshAll(token);
  }

  async function generateBotCode() {
    if (!token) return;
    const res = await apiFetch<{ link_code: string }>("/api/v1/bot/link-code", token, { method: "POST" });
    setBotCode(res.link_code);
  }

  async function handleUploadCsv(e: React.ChangeEvent<HTMLInputElement>) {
    if (!token || !e.target.files?.[0]) return;
    const fd = new FormData();
    fd.append("file", e.target.files[0]);
    setBusyMsg("Dataset yuklanmoqda...");
    try {
      await apiFetch("/api/v1/datasets/upload", token, { method: "POST", body: fd });
      await refreshAll(token);
    } finally {
      setBusyMsg("");
    }
  }

  if (!token) {
    return (
      <div className="login-wrap">
        <form className="card login-card" onSubmit={handleLogin}>
          <h2 style={{ marginTop: 0, color: "var(--accent)" }}>CyberSentinel SOC</h2>
          <p style={{ color: "var(--muted)", fontSize: "0.85rem" }}>
            Ko'p qatlamli tarmoq anomaliya monitoringi (Lab Telemetry)
          </p>
          {authError && <p style={{ color: "var(--critical)", fontSize: "0.85rem" }}>{authError}</p>}
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <input value={loginUser} onChange={(e) => setLoginUser(e.target.value)} placeholder="Username" required />
            <input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} placeholder="Parol" required />
            <button className="btn" type="submit" disabled={loggingIn}>
              {loggingIn ? "Kirilmoqda (server uyg'onmoqda)..." : "Kirish"}
            </button>
          </div>
          <p style={{ color: "var(--muted)", fontSize: "0.75rem", marginTop: 12 }}>
            Demo: <code>admin / Admin123!</code> yoki <code>analyst / Analyst123!</code>
          </p>
        </form>
      </div>
    );
  }

  return (
    <div>
      <header className="topbar">
        <div className="brand">CyberSentinel SOC</div>
        <div className="tabs">
          {(["soc", "cases", "models", "datasets", "audit"] as Tab[]).map((t) => (
            <button key={t} className={`tab-btn ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {t === "soc" && "SOC & Alertlar"}
              {t === "cases" && "Caselar"}
              {t === "models" && "ML & Drift"}
              {t === "datasets" && "Datasetlar"}
              {t === "audit" && "Audit Log"}
            </button>
          ))}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <button className="btn" onClick={simulateTraffic}>+20 Stream Simulyatsiya</button>
          <button className="btn-sm" onClick={generateBotCode}>Telegram /link</button>
          <span style={{ fontSize: "0.82rem", color: "var(--muted)" }}>{username} ({role})</span>
          <button className="btn-sm" onClick={logout}>Chiqish</button>
        </div>
      </header>

      <main className="container">
        {busyMsg && <div className="card" style={{ marginBottom: 14, borderColor: "var(--accent)" }}>{busyMsg}</div>}
        {botCode && (
          <div className="card" style={{ marginBottom: 14, borderColor: "var(--low)" }}>
            Telegram botda yuboring: <code>/link {botCode}</code>
          </div>
        )}

        {summary && (
          <div className="kpi-grid">
            <div className="card">
              <div className="kpi-label">Jami Flowlar</div>
              <div className="kpi-value">{summary.total_flows}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Anomaliyalar</div>
              <div className="kpi-value" style={{ color: "var(--high)" }}>{summary.anomaly_flows}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Ochiq Alertlar</div>
              <div className="kpi-value" style={{ color: "var(--critical)" }}>{summary.open_alerts}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Faol Caselar</div>
              <div className="kpi-value">{summary.open_cases}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Analyst FPR</div>
              <div className="kpi-value">{(summary.analyst_fpr * 100).toFixed(1)}%</div>
            </div>
          </div>
        )}

        {tab === "soc" && (
          <>
            <div className="grid-2">
              <div className="card">
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 10 }}>
                  <h3 style={{ margin: 0 }}>Alert Queue (Deduplikatsiyalangan)</h3>
                  <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
                    <option value="">Barcha severity</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Severity</th>
                      <th>Turi</th>
                      <th>Manba → Nishon</th>
                      <th>Hits</th>
                      <th>Holat</th>
                      <th>Amal</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.id}>
                        <td>#{a.id}</td>
                        <td><span className={`badge sev-${a.severity}`}>{a.severity}</span></td>
                        <td>{a.threat_type} ({(a.confidence * 100).toFixed(0)}%)</td>
                        <td>{a.src_ip} → {a.dst_ip}:{a.dst_port}</td>
                        <td>{a.hit_count}</td>
                        <td>{a.status}</td>
                        <td>
                          <button className="btn-sm" onClick={() => updateAlert(a.id, "acknowledged")}>Ack</button>
                          <button className="btn-sm" onClick={() => updateAlert(a.id, "confirmed")}>Confirm</button>
                          <button className="btn-sm" onClick={() => updateAlert(a.id, "false_positive")}>FP</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="card">
                <h3 style={{ marginTop: 0 }}>Jonli Telemetry Oqimi</h3>
                {summary && (
                  <div style={{ marginBottom: 16 }}>
                    {(["critical", "high", "medium", "low"] as const).map((s) => {
                      const val = summary.severity_breakdown?.[s] || 0;
                      const pct = Math.min(100, (val / Math.max(1, summary.total_alerts)) * 100);
                      return (
                        <div className="bar-row" key={s}>
                          <span style={{ width: 65, fontSize: "0.78rem", textTransform: "uppercase" }}>{s}</span>
                          <div className="bar-track">
                            <div className="bar-fill" style={{ width: `${pct}%`, background: `var(--${s})` }} />
                          </div>
                          <span style={{ width: 28, textAlign: "right", fontSize: "0.8rem" }}>{val}</span>
                        </div>
                      );
                    })}
                  </div>
                )}
                <table>
                  <thead>
                    <tr>
                      <th>Flow</th>
                      <th>Manba → Nishon</th>
                      <th>Bashorat</th>
                      <th>Score</th>
                    </tr>
                  </thead>
                  <tbody>
                    {liveEvents.slice(0, 10).map((ev, i) => (
                      <tr key={ev.flow_id || i}>
                        <td>{ev.flow_id}</td>
                        <td>{ev.src_ip} → {ev.dst_ip}:{ev.dst_port}</td>
                        <td style={{ color: ev.is_anomaly ? "var(--high)" : "var(--low)" }}>{ev.predicted_label}</td>
                        <td>{(ev.anomaly_score * 100).toFixed(0)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {tab === "cases" && (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>SOC Case Management</h3>
            <table>
              <thead>
                <tr>
                  <th>Case</th>
                  <th>Severity</th>
                  <th>Holat</th>
                  <th>Alertlar</th>
                  <th>Izoh</th>
                  <th>Boshqarish</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c) => (
                  <tr key={c.id}>
                    <td>#{c.id} {c.title}</td>
                    <td><span className={`badge sev-${c.severity}`}>{c.severity}</span></td>
                    <td>{c.status}</td>
                    <td>{c.alert_count}</td>
                    <td>{c.summary}</td>
                    <td>
                      <button className="btn-sm" onClick={() => updateCase(c.id, "investigating")}>Ko'rib chiqish</button>
                      <button className="btn-sm" onClick={() => updateCase(c.id, "closed")}>Yopish</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "models" && (
          <div className="grid-2">
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Modellar Taqqoslanishi (Time-Ordered Split)</h3>
              <table>
                <thead>
                  <tr>
                    <th>Model</th>
                    <th>Versiya</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1</th>
                    <th>FPR</th>
                    <th>ROC-AUC</th>
                  </tr>
                </thead>
                <tbody>
                  {models.slice(0, 6).map((m) => (
                    <tr key={m.id}>
                      <td>{m.name} {m.is_active ? "★" : ""}</td>
                      <td>{m.version}</td>
                      <td>{m.metrics.precision}</td>
                      <td>{m.metrics.recall}</td>
                      <td>{m.metrics.f1}</td>
                      <td>{m.metrics.fpr}</td>
                      <td>{m.metrics.roc_auc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="card">
              <h3 style={{ marginTop: 0 }}>Model Drift Monitoring</h3>
              {drift && (
                <>
                  <p>Holat: <strong>{drift.status}</strong> | Drift Score: <strong>{drift.drift_score}</strong></p>
                  <table>
                    <thead><tr><th>Feature</th><th>Z-Score Drift</th></tr></thead>
                    <tbody>
                      {Object.entries(drift.features || {}).map(([k, v]) => (
                        <tr key={k}><td>{k}</td><td>{String(v)}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}
            </div>
          </div>
        )}

        {tab === "datasets" && (
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>Lab Datasetlar va Sifat Auditi</h3>
              <label className="btn" style={{ cursor: "pointer" }}>
                CSV Yuklash
                <input type="file" accept=".csv" onChange={handleUploadCsv} style={{ display: "none" }} />
              </label>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Nomi</th>
                  <th>Manba</th>
                  <th>Qatorlar</th>
                  <th>Hujum ulushi</th>
                  <th>Takroriy</th>
                  <th>Ogohlantirishlar</th>
                </tr>
              </thead>
              <tbody>
                {datasets.map((d) => (
                  <tr key={d.id}>
                    <td>{d.name}</td>
                    <td>{d.source}</td>
                    <td>{d.row_count}</td>
                    <td>{(d.attack_ratio * 100).toFixed(1)}%</td>
                    <td>{d.quality_report?.duplicate_rows ?? 0}</td>
                    <td>{(d.quality_report?.leakage_warnings || []).join("; ") || "Yo'q"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "audit" && (
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Operatorlar Audit Logi</h3>
            <table>
              <thead>
                <tr>
                  <th>Vaqt</th>
                  <th>Foydalanuvchi</th>
                  <th>Amal</th>
                  <th>Obyekt</th>
                  <th>Tafsilotlar</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((l) => (
                  <tr key={l.id}>
                    <td>{l.created_at?.slice(0, 19).replace("T", " ")}</td>
                    <td>{l.username}</td>
                    <td>{l.action}</td>
                    <td>{l.target_type} #{l.target_id}</td>
                    <td><code>{JSON.stringify(l.details)}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  );
}
