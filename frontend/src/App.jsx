import { useState, useEffect } from "react";
import axios from "axios";
import {
  ShieldAlert,
  Lock,
  LogOut,
  Activity,
  AlertTriangle,
  PlusCircle,
  Bug,
  Trash2,
  Download,
  Search,
  FileText,
  CheckSquare,
  BookOpen,
  Users,
  Bell,
  Sparkles,
  RefreshCw,
  Printer,
  Zap,
  ShieldCheck,
} from "lucide-react";

const API_URL = "http://127.0.0.1:5000/api";

const AWARENESS_MODULES = [
  {
    id: 1,
    tag: "Phishing Defense",
    title: "Spot Suspicious Links & Spoofed Senders",
    tip: "Verify sender domains carefully before entering credentials or downloading unexpected attachments.",
  },
  {
    id: 2,
    tag: "Access & Identity",
    title: "Enforce Strong Passwords & MFA",
    tip: "Use unique passphrases paired with multi-factor authentication on admin and email accounts.",
  },
  {
    id: 3,
    tag: "Vulnerability Hygiene",
    title: "Patch High-Risk Exposures Promptly",
    tip: "Prioritize internet-facing servers and authentication services when critical CVEs are disclosed.",
  },
  {
    id: 4,
    tag: "Incident Response",
    title: "Isolate Threats & Preserve Audit Trails",
    tip: "Contain affected hosts early, update incident status accurately, and review audit logs regularly.",
  },
];

export default function App() {
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem("cybershield_user");
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  const [incidents, setIncidents] = useState([]);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("High");

  const [vulns, setVulns] = useState([]);
  const [cveId, setCveId] = useState("");
  const [systemName, setSystemName] = useState("");
  const [riskLevel, setRiskLevel] = useState("High");

  const [checklist, setChecklist] = useState([]);
  const [newControlItem, setNewControlItem] = useState("");
  const [newControlCategory, setNewControlCategory] = useState("Access Control");
  const [checklistCategoryFilter, setChecklistCategoryFilter] = useState("All");

  const [usersList, setUsersList] = useState([]);
  const [newUserName, setNewUserName] = useState("");
  const [newUserEmail, setNewUserEmail] = useState("");
  const [newUserPassword, setNewUserPassword] = useState("");
  const [newUserRole, setNewUserRole] = useState("Analyst");

  const [logs, setLogs] = useState([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState("All");
  const [selectedPlaybookIncident, setSelectedPlaybookIncident] = useState("Brute Force Attack");
  const [isScanning, setIsScanning] = useState(false);

  const [aiReport, setAiReport] = useState({
    ai_risk_score: 0,
    posture: "Healthy / Controlled",
    suspicious_alerts: [],
    log_findings: [],
    prioritized_vulns: [],
  });

  const fetchAll = async () => {
    setIsScanning(true);
    const ts = Date.now();

    const safeGet = async (path, fallback) => {
      try {
        const sep = path.includes("?") ? "&" : "?";
        const r = await axios.get(`${API_URL}${path}${sep}_t=${ts}`);
        return r.data ?? fallback;
      } catch {
        return fallback;
      }
    };

    try {
      const [incData, vulnData, logData, chkData, usrData, aiData] = await Promise.all([
        safeGet("/incidents", null),
        safeGet("/vulnerabilities", null),
        safeGet("/logs", null),
        safeGet("/checklist", null),
        safeGet("/users", null),
        safeGet("/ai/analyze", null),
      ]);

      if (Array.isArray(incData)) {
        setIncidents(incData);
        if (incData.length > 0) {
          setSelectedPlaybookIncident((prev) =>
            incData.some((i) => i.title === prev) ? prev : incData[0].title
          );
        }
      }
      if (Array.isArray(vulnData)) setVulns(vulnData);
      if (Array.isArray(logData)) setLogs(logData);
      if (Array.isArray(chkData)) setChecklist(chkData);
      if (Array.isArray(usrData)) setUsersList(usrData);
      if (aiData && typeof aiData === "object") setAiReport(aiData);
    } finally {
      setIsScanning(false);
    }
  };

  const addLog = async (actionType, details) => {
    try {
      await axios.post(`${API_URL}/logs`, { action_type: actionType, details });
      await fetchAll();
    } catch {
      // ignore log error
    }
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setError("");
    try {
      const res = await axios.post(`${API_URL}/login`, { email, password });
      if (res.data.success) {
        setUser(res.data.user);
        localStorage.setItem("cybershield_user", JSON.stringify(res.data.user));
        await addLog("USER_LOGIN", `${res.data.user.email} signed in`);
      }
    } catch (err) {
      setError(err.response?.data?.message || "Login failed. Check backend server.");
    }
  };

  useEffect(() => {
    if (user) {
      fetchAll();
    }
  }, [user]);

  const handleAddIncident = async (e) => {
    e.preventDefault();
    if (!title.trim()) return;
    await axios.post(`${API_URL}/incidents`, {
      title,
      description,
      severity,
      reported_by: user.user_id,
    });
    await addLog("INCIDENT_CREATED", `Reported "${title}" (${severity})`);
    setTitle("");
    setDescription("");
    setSeverity("High");
    fetchAll();
  };

  const handleStatusChange = async (id, newStatus) => {
    await axios.patch(`${API_URL}/incidents/${id}`, { status: newStatus });
    await addLog("INCIDENT_UPDATED", `Incident #${id} status -> ${newStatus}`);
    fetchAll();
  };

  const handleDeleteIncident = async (id, incTitle) => {
    await axios.delete(`${API_URL}/incidents/${id}`);
    await addLog("INCIDENT_DELETED", `Removed "${incTitle}" (#${id})`);
    fetchAll();
  };

  const handleAddVuln = async (e) => {
    e.preventDefault();
    if (!systemName.trim()) return;
    await axios.post(`${API_URL}/vulnerabilities`, {
      cve_id: cveId,
      system_name: systemName,
      risk_level: riskLevel,
    });
    await addLog(
      "VULN_LOGGED",
      `${cveId ? cveId + " on " : ""}${systemName} (${riskLevel} Risk)`
    );
    setCveId("");
    setSystemName("");
    setRiskLevel("High");
    fetchAll();
  };

  const handleVulnStatusChange = async (id, newStatus) => {
    await axios.patch(`${API_URL}/vulnerabilities/${id}`, { status: newStatus });
    await addLog("VULN_STATUS_UPDATED", `Vulnerability #${id} -> ${newStatus}`);
    fetchAll();
  };

  const handleDeleteVuln = async (id, sysName) => {
    await axios.delete(`${API_URL}/vulnerabilities/${id}`);
    await addLog("VULN_DELETED", `Removed vulnerability on "${sysName}" (#${id})`);
    fetchAll();
  };

  const handleToggleChecklist = async (item) => {
    const nextState = item.is_checked ? 0 : 1;
    await axios.patch(`${API_URL}/checklist/${item.check_id}`, { is_checked: nextState });
    fetchAll();
  };

  const handleAddChecklistItem = async (e) => {
    e.preventDefault();
    if (!newControlItem.trim()) return;
    await axios.post(`${API_URL}/checklist`, {
      control_item: newControlItem,
      category: newControlCategory,
    });
    setNewControlItem("");
    fetchAll();
  };

  const handleAddUser = async (e) => {
    e.preventDefault();
    if (!newUserName.trim() || !newUserEmail.trim() || !newUserPassword.trim()) return;
    await axios.post(`${API_URL}/users`, {
      name: newUserName,
      email: newUserEmail,
      password: newUserPassword,
      role: newUserRole,
    });
    setNewUserName("");
    setNewUserEmail("");
    setNewUserPassword("");
    setNewUserRole("Analyst");
    fetchAll();
  };

  const handleUserRoleChange = async (userId, nextRole) => {
    await axios.patch(`${API_URL}/users/${userId}/role`, { role: nextRole });
    fetchAll();
  };

  const handleSeedDemoThreat = async () => {
    await axios.post(`${API_URL}/demo/seed-threat`);
    await fetchAll();
  };

  const handleExportCSV = () => {
    const rows = [
      ["Type", "ID", "Name / Title", "CVE / Details", "Risk / Severity", "Status"],
      ...incidents.map((i) => [
        "Incident",
        i.incident_id,
        i.title,
        i.description || "",
        i.severity,
        i.status,
      ]),
      ...vulns.map((v) => [
        "Vulnerability",
        v.vuln_id,
        v.system_name,
        v.cve_id || "",
        v.risk_level,
        v.status,
      ]),
    ];

    const csvContent =
      "data:text/csv;charset=utf-8," +
      rows.map((r) => r.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(",")).join("\n");

    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "cybershield_security_report.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    addLog("REPORT_EXPORTED", "Downloaded CyberShield CSV security report");
  };

  const filteredIncidents = incidents.filter((item) => {
    const matchesSearch =
      item.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (item.description || "").toLowerCase().includes(searchQuery.toLowerCase());
    const matchesLevel = riskFilter === "All" || item.severity === riskFilter;
    return matchesSearch && matchesLevel;
  });

  const filteredVulns = vulns.filter((v) => {
    const matchesSearch =
      v.system_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (v.cve_id || "").toLowerCase().includes(searchQuery.toLowerCase());
    const matchesLevel = riskFilter === "All" || v.risk_level === riskFilter;
    return matchesSearch && matchesLevel;
  });

  const filteredChecklist = checklist.filter((item) =>
    checklistCategoryFilter === "All" ? true : item.category === checklistCategoryFilter
  );

  const highCount = vulns.filter((v) => v.risk_level === "High").length;
  const medCount = vulns.filter((v) => v.risk_level === "Medium").length;
  const lowCount = vulns.filter((v) => v.risk_level === "Low").length;
  const totalVulns = vulns.length || 1;
  const completedChecks = checklist.filter((c) => Boolean(c.is_checked)).length;
  const checklistPct = checklist.length > 0 ? Math.round((completedChecks / checklist.length) * 100) : 0;

  const activeAlerts = [
    ...incidents
      .filter((i) => i.status !== "Resolved" && (i.severity === "High" || i.severity === "Critical"))
      .map((i) => ({
        id: `inc-${i.incident_id}`,
        level: i.severity,
        text: `Active ${i.severity} Incident: ${i.title} (${i.status})`,
      })),
    ...vulns
      .filter((v) => v.status === "Open" && v.risk_level === "High")
      .map((v) => ({
        id: `vuln-${v.vuln_id}`,
        level: "High",
        text: `Unpatched High-Risk Exposure: ${v.cve_id ? v.cve_id + " — " : ""}${v.system_name}`,
      })),
  ];

  const playbookSteps = [
    {
      phase: "1. Contain",
      detail: `Isolate affected endpoints linked to "${selectedPlaybookIncident}" and rate-limit suspicious IPs.`,
    },
    {
      phase: "2. Eradicate",
      detail: "Remove malicious artifacts, revoke exposed tokens/sessions, and apply relevant patches.",
    },
    {
      phase: "3. Recover",
      detail: "Restore clean services from verified backups and monitor logs for re-occurrence.",
    },
    {
      phase: "4. Post-Incident Review",
      detail: "Record root cause, update audit checklist items, and export incident report.",
    },
  ];

  if (!user) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4">
        <div className="w-full max-w-md bg-slate-900/90 border border-cyan-500/30 rounded-2xl p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <div className="p-3 rounded-xl bg-cyan-500/15 border border-cyan-400/40 text-cyan-400">
              <ShieldAlert size={28} />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wide text-white">CyberShield</h1>
              <p className="text-xs text-slate-400">Threat Monitoring & Incident Portal</p>
            </div>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-sm text-slate-300 mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@cybershield.com"
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-800 border border-slate-700 text-white focus:outline-none focus:border-cyan-400"
              />
            </div>

            <div>
              <label className="block text-sm text-slate-300 mb-1">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-800 border border-slate-700 text-white focus:outline-none focus:border-cyan-400"
              />
            </div>

            {error && (
              <div className="text-sm text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-lg p-2.5">
                {error}
              </div>
            )}

            <button
              type="submit"
              className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold flex items-center justify-center gap-2 transition cursor-pointer"
            >
              <Lock size={16} />
              Sign In
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6">
      <div className="max-w-5xl mx-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <div className="flex items-center gap-3">
            <ShieldAlert className="text-cyan-400" size={28} />
            <div>
              <h1 className="text-xl font-bold">CyberShield Security Dashboard</h1>
              <p className="text-xs text-slate-400">
                Welcome, <span className="text-cyan-300 font-medium">{user.name}</span> ({user.role})
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={handleExportCSV}
              className="px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 text-sm flex items-center gap-2 cursor-pointer"
            >
              <Download size={15} />
              Export CSV
            </button>
            <button
              onClick={() => window.print()}
              className="px-3.5 py-2 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/40 text-indigo-300 text-sm flex items-center gap-2 cursor-pointer"
            >
              <Printer size={15} />
              Print / PDF
            </button>
            <button
              onClick={() => {
                localStorage.removeItem("cybershield_user");
                setUser(null);
              }}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm flex items-center gap-2 cursor-pointer"
            >
              <LogOut size={15} />
              Logout
            </button>
          </div>
        </header>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-400">Total Security Incidents</p>
              <p className="text-3xl font-bold text-cyan-400 mt-1">{incidents.length}</p>
            </div>
            <Activity className="text-cyan-400/70" size={32} />
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-400">Tracked Vulnerabilities</p>
              <p className="text-3xl font-bold text-amber-400 mt-1">{vulns.length}</p>
            </div>
            <Bug className="text-amber-400/70" size={32} />
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 flex items-center justify-between">
            <div>
              <p className="text-xs text-slate-400">High Risk Assets</p>
              <p className="text-3xl font-bold text-rose-400 mt-1">{highCount}</p>
            </div>
            <AlertTriangle className="text-rose-400/80" size={32} />
          </div>
        </div>

        <div className="bg-slate-900 border border-indigo-500/35 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-lg font-semibold flex items-center gap-2 text-indigo-300">
              <Sparkles size={18} />
              AI Threat, Log & Risk Intelligence
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs px-2.5 py-1 rounded bg-indigo-500/15 text-indigo-200 font-medium">
                AI Risk Score: {aiReport.ai_risk_score}/100 ({aiReport.posture})
              </span>
              <button
                onClick={handleSeedDemoThreat}
                className="px-2.5 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 text-xs flex items-center gap-1 cursor-pointer"
              >
                <Zap size={12} />
                Simulate Threat
              </button>
              <button
                onClick={fetchAll}
                disabled={isScanning}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs flex items-center gap-1 cursor-pointer disabled:opacity-60"
              >
                <RefreshCw size={12} className={isScanning ? "animate-spin" : ""} />
                {isScanning ? "Scanning..." : "Re-scan"}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wide text-amber-300">
                Suspicious Activity & Log Analysis ({aiReport.suspicious_alerts.length + aiReport.log_findings.length})
              </p>
              {aiReport.suspicious_alerts.length === 0 && aiReport.log_findings.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No anomalous or high-risk log patterns detected in recent activity.
                </p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {[...aiReport.suspicious_alerts, ...aiReport.log_findings].map((item, idx) => (
                    <li key={idx} className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-700/50 space-y-1">
                      <div className="flex justify-between">
                        <span className="font-semibold text-amber-300">{item.pattern}</span>
                        <span className="text-rose-300">{item.severity}</span>
                      </div>
                      <p className="text-slate-200">{item.summary}</p>
                      <p className="text-cyan-300/90">AI Action: {item.recommendation}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wide text-cyan-300">
                Automatic Risk Prioritization ({aiReport.prioritized_vulns.length})
              </p>
              {aiReport.prioritized_vulns.length === 0 ? (
                <p className="text-xs text-slate-400">Add vulnerabilities to see AI risk prioritization.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {aiReport.prioritized_vulns.map((pv) => (
                    <li key={pv.vuln_id} className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-700/50 space-y-1">
                      <div className="flex justify-between items-center">
                        <span className="font-semibold text-white">
                          {pv.cve_id ? `${pv.cve_id} — ` : ""}
                          {pv.system_name}
                        </span>
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300">
                          AI Priority: {pv.suggested_risk}
                        </span>
                      </div>
                      <p className="text-slate-300">{pv.action}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>

        <div className="bg-slate-900 border border-cyan-500/30 rounded-2xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold flex items-center gap-2 text-cyan-300">
              <ShieldCheck size={18} />
              AI Incident Response Playbook Simulator
            </h2>
            <select
              value={selectedPlaybookIncident}
              onChange={(e) => setSelectedPlaybookIncident(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-white"
            >
              {incidents.length === 0 ? (
                <option value="Brute Force Attack">Brute Force Attack</option>
              ) : (
                incidents.map((inc) => (
                  <option key={inc.incident_id} value={inc.title}>
                    {inc.title}
                  </option>
                ))
              )}
            </select>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
            {playbookSteps.map((step) => (
              <div key={step.phase} className="p-3 rounded-xl bg-slate-800/70 border border-slate-700/60">
                <p className="font-semibold text-cyan-300 mb-1">{step.phase}</p>
                <p className="text-slate-300">{step.detail}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-slate-900 border border-rose-500/30 rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold flex items-center gap-2 text-rose-300">
              <Bell size={18} />
              Threat & Alert Monitoring
            </h2>
            <span className="text-xs px-2.5 py-1 rounded bg-rose-500/15 text-rose-300">
              {activeAlerts.length} Active Alerts
            </span>
          </div>
          {activeAlerts.length === 0 ? (
            <p className="text-xs text-slate-400">
              No active high/critical alerts right now. All high-risk exposures are mitigated or resolved.
            </p>
          ) : (
            <ul className="space-y-2 text-xs">
              {activeAlerts.map((alert) => (
                <li
                  key={alert.id}
                  className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/25 text-rose-200 flex items-center justify-between"
                >
                  <span>{alert.text}</span>
                  <span className="px-2 py-0.5 rounded bg-rose-500/25 text-rose-200 font-semibold">
                    {alert.level}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold">Risk Assessment Breakdown</h2>
            <span className="text-xs text-slate-400">{vulns.length} total records</span>
          </div>
          <div className="space-y-2.5 text-xs">
            <div>
              <div className="flex justify-between mb-1">
                <span className="text-rose-300 font-medium">High Risk</span>
                <span>{highCount}</span>
              </div>
              <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-rose-500 transition-all"
                  style={{ width: `${(highCount / totalVulns) * 100}%` }}
                />
              </div>
            </div>
            <div>
              <div className="flex justify-between mb-1">
                <span className="text-amber-300 font-medium">Medium Risk</span>
                <span>{medCount}</span>
              </div>
              <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-amber-400 transition-all"
                  style={{ width: `${(medCount / totalVulns) * 100}%` }}
                />
              </div>
            </div>
            <div>
              <div className="flex justify-between mb-1">
                <span className="text-cyan-300 font-medium">Low Risk</span>
                <span>{lowCount}</span>
              </div>
              <div className="w-full h-2.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-cyan-400 transition-all"
                  style={{ width: `${(lowCount / totalVulns) * 100}%` }}
                />
              </div>
            </div>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search size={16} className="absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search incidents, systems, or CVE IDs..."
              className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
          </div>
          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
          >
            <option value="All">All Levels</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Critical">Critical</option>
          </select>
        </div>

        <form onSubmit={handleAddIncident} className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <PlusCircle size={18} className="text-cyan-400" />
            Report New Security Incident
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Incident Title (e.g., Brute Force Attack)"
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Short details..."
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            >
              <option value="Low">Low Severity</option>
              <option value="Medium">Medium Severity</option>
              <option value="High">High Severity</option>
              <option value="Critical">Critical Severity</option>
            </select>
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm cursor-pointer"
          >
            Save Incident
          </button>
        </form>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <h2 className="text-lg font-semibold mb-3">Recent Incidents</h2>
          {filteredIncidents.length === 0 ? (
            <p className="text-sm text-slate-400">No matching incidents found.</p>
          ) : (
            <ul className="space-y-2.5">
              {filteredIncidents.map((item) => (
                <li
                  key={item.incident_id}
                  className="p-3.5 rounded-xl bg-slate-800/70 border border-slate-700/60 flex flex-wrap justify-between items-center gap-3"
                >
                  <div>
                    <p className="font-medium">{item.title}</p>
                    {item.description && <p className="text-xs text-slate-400 mt-0.5">{item.description}</p>}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300">
                      {item.severity}
                    </span>
                    <select
                      value={item.status}
                      onChange={(e) => handleStatusChange(item.incident_id, e.target.value)}
                      className="text-xs px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200"
                    >
                      <option value="Open">Open</option>
                      <option value="In Progress">In Progress</option>
                      <option value="Resolved">Resolved</option>
                    </select>
                    <button
                      onClick={() => handleDeleteIncident(item.incident_id, item.title)}
                      title="Delete Incident"
                      className="p-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-400 cursor-pointer"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <form onSubmit={handleAddVuln} className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Bug size={18} className="text-amber-400" />
            Log Vulnerability & Risk Assessment
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              value={cveId}
              onChange={(e) => setCveId(e.target.value)}
              placeholder="CVE ID (e.g., CVE-2026-1001)"
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <input
              type="text"
              required
              value={systemName}
              onChange={(e) => setSystemName(e.target.value)}
              placeholder="Affected System (e.g., Auth Server)"
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <select
              value={riskLevel}
              onChange={(e) => setRiskLevel(e.target.value)}
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            >
              <option value="Low">Low Risk</option>
              <option value="Medium">Medium Risk</option>
              <option value="High">High Risk</option>
            </select>
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-sm cursor-pointer"
          >
            Save Vulnerability
          </button>
        </form>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <h2 className="text-lg font-semibold mb-3">Tracked Vulnerabilities & Risk</h2>
          {filteredVulns.length === 0 ? (
            <p className="text-sm text-slate-400">No matching vulnerabilities found.</p>
          ) : (
            <ul className="space-y-2.5">
              {filteredVulns.map((v) => (
                <li
                  key={v.vuln_id}
                  className="p-3.5 rounded-xl bg-slate-800/70 border border-slate-700/60 flex flex-wrap justify-between items-center gap-3"
                >
                  <div>
                    <p className="font-medium">
                      {v.cve_id ? `${v.cve_id} — ` : ""}
                      {v.system_name}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs px-2.5 py-1 rounded bg-amber-500/15 text-amber-300">
                      {v.risk_level} Risk
                    </span>
                    <select
                      value={v.status}
                      onChange={(e) => handleVulnStatusChange(v.vuln_id, e.target.value)}
                      className="text-xs px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200"
                    >
                      <option value="Open">Open</option>
                      <option value="Patched">Patched</option>
                    </select>
                    <button
                      onClick={() => handleDeleteVuln(v.vuln_id, v.system_name)}
                      title="Delete Vulnerability"
                      className="p-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-400 cursor-pointer"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-lg font-semibold flex items-center gap-2">
              <CheckSquare size={18} className="text-emerald-400" />
              Security Audit Checklist
            </h2>
            <div className="flex items-center gap-2">
              <select
                value={checklistCategoryFilter}
                onChange={(e) => setChecklistCategoryFilter(e.target.value)}
                className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-xs text-white"
              >
                <option value="All">All Categories</option>
                <option value="Access Control">Access Control</option>
                <option value="Patch Management">Patch Management</option>
                <option value="Data Protection">Data Protection</option>
                <option value="Network Security">Network Security</option>
              </select>
              <span className="text-xs px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-300">
                {completedChecks} / {checklist.length} ({checklistPct}%)
              </span>
            </div>
          </div>

          <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-emerald-400 transition-all"
              style={{ width: `${checklistPct}%` }}
            />
          </div>

          <form onSubmit={handleAddChecklistItem} className="flex flex-wrap gap-2.5">
            <input
              type="text"
              value={newControlItem}
              onChange={(e) => setNewControlItem(e.target.value)}
              placeholder="Add security control item..."
              className="flex-1 min-w-[200px] px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <select
              value={newControlCategory}
              onChange={(e) => setNewControlCategory(e.target.value)}
              className="px-3.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            >
              <option value="Access Control">Access Control</option>
              <option value="Patch Management">Patch Management</option>
              <option value="Data Protection">Data Protection</option>
              <option value="Network Security">Network Security</option>
            </select>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold text-sm cursor-pointer"
            >
              Add Control
            </button>
          </form>

          <ul className="space-y-2">
            {filteredChecklist.map((item) => (
              <li
                key={item.check_id}
                onClick={() => handleToggleChecklist(item)}
                className="p-3 rounded-xl bg-slate-800/70 border border-slate-700/60 flex items-center justify-between gap-3 cursor-pointer"
              >
                <div className="flex items-center gap-3">
                  <input
                    type="checkbox"
                    checked={Boolean(item.is_checked)}
                    onChange={() => {}}
                    className="w-4 h-4 accent-emerald-400 cursor-pointer"
                  />
                  <span className={item.is_checked ? "line-through text-slate-400 text-sm" : "text-sm"}>
                    {item.control_item}
                  </span>
                </div>
                <span className="text-xs px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300">
                  {item.category}
                </span>
              </li>
            ))}
          </ul>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Users size={18} className="text-cyan-400" />
            User & Role Management
          </h2>

          <form onSubmit={handleAddUser} className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
            <input
              type="text"
              value={newUserName}
              onChange={(e) => setNewUserName(e.target.value)}
              placeholder="Full Name"
              className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <input
              type="email"
              value={newUserEmail}
              onChange={(e) => setNewUserEmail(e.target.value)}
              placeholder="Email Address"
              className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <input
              type="password"
              value={newUserPassword}
              onChange={(e) => setNewUserPassword(e.target.value)}
              placeholder="Password"
              className="px-3 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
            />
            <div className="flex gap-2">
              <select
                value={newUserRole}
                onChange={(e) => setNewUserRole(e.target.value)}
                className="flex-1 px-2.5 py-2 rounded-lg bg-slate-800 border border-slate-700 text-sm text-white"
              >
                <option value="Analyst">Analyst</option>
                <option value="Admin">Admin</option>
                <option value="Auditor">Auditor</option>
              </select>
              <button
                type="submit"
                className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm cursor-pointer"
              >
                Add
              </button>
            </div>
          </form>

          <ul className="space-y-2 text-sm">
            {usersList.map((u) => (
              <li
                key={u.user_id}
                className="p-3 rounded-xl bg-slate-800/70 border border-slate-700/60 flex flex-wrap items-center justify-between gap-2"
              >
                <div>
                  <span className="font-medium text-white">{u.name}</span>{" "}
                  <span className="text-xs text-slate-400">({u.email})</span>
                </div>
                <select
                  value={u.role}
                  onChange={(e) => handleUserRoleChange(u.user_id, e.target.value)}
                  className="text-xs px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-cyan-300"
                >
                  <option value="Admin">Admin</option>
                  <option value="Analyst">Analyst</option>
                  <option value="Auditor">Auditor</option>
                </select>
              </li>
            ))}
          </ul>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <BookOpen size={18} className="text-cyan-400" />
            Cybersecurity Awareness Module
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {AWARENESS_MODULES.map((mod) => (
              <div
                key={mod.id}
                className="p-4 rounded-xl bg-slate-800/60 border border-slate-700/60 space-y-1.5"
              >
                <span className="text-[11px] px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-medium">
                  {mod.tag}
                </span>
                <p className="font-semibold text-sm text-white">{mod.title}</p>
                <p className="text-xs text-slate-300 leading-relaxed">{mod.tip}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5">
          <h2 className="text-lg font-semibold mb-3 flex items-center gap-2">
            <FileText size={18} className="text-indigo-400" />
            Security Audit Logs
          </h2>
          {logs.length === 0 ? (
            <p className="text-sm text-slate-400">No audit events recorded yet.</p>
          ) : (
            <ul className="space-y-2 text-xs">
              {logs.map((log) => (
                <li
                  key={log.log_id}
                  className="p-3 rounded-xl bg-slate-800/60 border border-slate-700/50 flex flex-wrap justify-between items-center gap-2"
                >
                  <div>
                    <span className="px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 font-semibold mr-2">
                      {log.action_type}
                    </span>
                    <span className="text-slate-200">{log.details}</span>
                  </div>
                  <span className="text-slate-400">{String(log.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}