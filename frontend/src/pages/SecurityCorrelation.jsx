import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Eye,
  GitMerge,
  LoaderCircle,
  RefreshCw,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  getCorrelatedIncident,
  getCorrelatedIncidents,
  getCorrelationStatistics,
  runCorrelation,
  updateCorrelatedIncident,
} from "../api";

const statuses = ["Open", "Investigating", "Resolved", "False Positive"];
const severityStyle = {
  Critical: "border-red-500/30 bg-red-500/10 text-red-300",
  High: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  Medium: "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
  Low: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
};
const statusStyle = {
  Open: "text-red-300",
  Investigating: "text-yellow-300",
  Resolved: "text-emerald-300",
  "False Positive": "text-slate-300",
};

function SeverityBadge({ severity }) {
  return <span className={`rounded-md border px-2 py-1 text-xs font-semibold ${severityStyle[severity] || "border-slate-700 text-slate-300"}`}>{severity}</span>;
}

export default function SecurityCorrelation() {
  const [incidents, setIncidents] = useState([]);
  const [statistics, setStatistics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [selectedIncident, setSelectedIncident] = useState(null);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const [incidentData, statisticData] = await Promise.all([
        getCorrelatedIncidents({ limit: 50, ...(statusFilter && { status: statusFilter }), ...(severityFilter && { severity: severityFilter }) }),
        getCorrelationStatistics(),
      ]);
      setIncidents(incidentData.incidents || []);
      setStatistics(statisticData);
    } catch (err) {
      console.error("Correlation API error:", err);
      setError(err.response?.data?.detail || "Unable to load correlated incidents. Confirm the backend is running.");
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter]);

  useEffect(() => { loadData(); }, [loadData]);

  const handleRunCorrelation = async () => {
    try {
      setRunning(true);
      setError("");
      await runCorrelation();
      await loadData();
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to run correlation.");
    } finally {
      setRunning(false);
    }
  };

  const openInvestigation = async (id) => {
    try {
      setError("");
      const data = await getCorrelatedIncident(id);
      setSelectedIncident(data.incident);
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to load incident details.");
    }
  };

  const updateStatus = async (status) => {
    if (!selectedIncident) return;
    try {
      setSaving(true);
      const data = await updateCorrelatedIncident(selectedIncident.id, status);
      setSelectedIncident(data.incident);
      await loadData();
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to update the incident status.");
    } finally {
      setSaving(false);
    }
  };

  const severity = statistics?.severity_distribution || {};
  const typeDistribution = Object.entries(statistics?.correlation_type_distribution || {});
  const cards = [
    ["Total Incidents", statistics?.total_incidents ?? 0, GitMerge, "text-cyan-300"],
    ["Critical", severity.critical ?? 0, ShieldAlert, "text-red-300"],
    ["High", severity.high ?? 0, AlertTriangle, "text-orange-300"],
    ["Pending Triage", statistics?.pending_investigations ?? 0, Activity, "text-yellow-300"],
  ];

  return <div className="space-y-6 p-4 sm:p-6">
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div>
        <h2 className="text-2xl font-bold">Security Event Correlation</h2>
        <p className="mt-1 text-sm text-slate-400">Connect related IDS and DLP activity into investigation-ready incidents.</p>
      </div>
      <div className="flex gap-3">
        <button onClick={loadData} disabled={loading || running} className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 disabled:opacity-50"><RefreshCw size={16} className={loading ? "animate-spin" : ""} /> Refresh</button>
        <button onClick={handleRunCorrelation} disabled={running} className="flex items-center gap-2 rounded-lg bg-cyan-400 px-4 py-2 text-sm font-bold text-slate-950 disabled:opacity-50">{running ? <LoaderCircle size={16} className="animate-spin" /> : <GitMerge size={16} />}{running ? "Running..." : "Run Correlation"}</button>
      </div>
    </div>

    {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-200">{error}</div>}

    <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map(([title, value, Icon, color]) => <div key={title} className="rounded-xl border border-slate-800 bg-[#111b2d] p-5"><div className="flex items-center justify-between"><p className="text-sm text-slate-400">{title}</p><Icon size={22} className={color} /></div><p className="mt-4 text-3xl font-bold">{value}</p></div>)}
    </section>

    <section className="grid gap-4 lg:grid-cols-3">
      <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5 lg:col-span-2"><h3 className="font-semibold">Correlation Type Distribution</h3><div className="mt-4 space-y-3">{typeDistribution.length ? typeDistribution.map(([type, count]) => <div key={type} className="flex items-center justify-between gap-4"><span className="text-sm text-slate-300">{type}</span><div className="flex flex-1 items-center gap-3"><div className="h-2 flex-1 overflow-hidden rounded bg-slate-800"><div className="h-full rounded bg-cyan-400" style={{ width: `${Math.max(8, (count / Math.max(statistics.total_incidents, 1)) * 100)}%` }} /></div><span className="w-6 text-right text-sm text-cyan-300">{count}</span></div></div>) : <p className="text-sm text-slate-500">No correlated incidents yet.</p>}</div></div>
      <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5"><h3 className="font-semibold">Severity Profile</h3><div className="mt-4 grid grid-cols-2 gap-3">{["critical", "high", "medium", "low"].map((level) => <div key={level} className="rounded-lg bg-slate-900/60 p-3"><p className="text-xs capitalize text-slate-400">{level}</p><p className="mt-1 text-xl font-bold">{severity[level] ?? 0}</p></div>)}</div></div>
    </section>

    <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#111b2d]"><div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 p-5"><div><h3 className="font-semibold">Recent Correlated Incidents</h3><p className="mt-1 text-xs text-slate-500">{incidents.length} incidents shown</p></div><div className="flex gap-2"><select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="rounded-lg border border-slate-700 bg-[#0d1423] p-2 text-sm"><option value="">All severities</option>{Object.keys(severityStyle).map((item) => <option key={item}>{item}</option>)}</select><select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="rounded-lg border border-slate-700 bg-[#0d1423] p-2 text-sm"><option value="">All statuses</option>{statuses.map((item) => <option key={item}>{item}</option>)}</select></div></div>
      {loading ? <p className="p-6 text-sm text-cyan-300">Loading correlated incidents...</p> : <div className="overflow-x-auto"><table className="w-full min-w-[1020px] text-left text-sm"><thead className="border-b border-slate-800 text-xs uppercase text-slate-500"><tr><th className="p-4">Incident</th><th className="p-4">Source IP</th><th className="p-4">Risk</th><th className="p-4">Severity</th><th className="p-4">Events</th><th className="p-4">Status</th><th className="p-4">Created</th><th className="p-4" /></tr></thead><tbody>{incidents.map((incident) => <tr key={incident.id} className="border-b border-slate-800/80 hover:bg-slate-800/30"><td className="p-4"><p className="font-medium">{incident.title}</p><p className="mt-1 text-xs text-slate-500">{incident.correlation_type}</p></td><td className="p-4 font-mono text-xs text-slate-300">{incident.source_ip || "Not applicable"}</td><td className="p-4 font-semibold text-cyan-300">{incident.risk_score}/100</td><td className="p-4"><SeverityBadge severity={incident.severity} /></td><td className="p-4">{incident.event_count}</td><td className={`p-4 font-medium ${statusStyle[incident.status] || "text-slate-300"}`}>{incident.status}</td><td className="p-4 text-xs text-slate-400">{incident.created_at ? new Date(incident.created_at).toLocaleString() : "Unknown"}</td><td className="p-4"><button onClick={() => openInvestigation(incident.id)} className="flex items-center gap-1 rounded-md border border-slate-700 px-3 py-2 text-xs hover:border-cyan-400 hover:text-cyan-300"><Eye size={14} /> Investigate</button></td></tr>)}{!incidents.length && <tr><td colSpan="8" className="p-8 text-center text-slate-500">No correlated incidents match these filters.</td></tr>}</tbody></table></div>}</section>

    {selectedIncident && <IncidentModal incident={selectedIncident} saving={saving} onClose={() => setSelectedIncident(null)} onUpdate={updateStatus} />}
  </div>;
}

function IncidentModal({ incident, saving, onClose, onUpdate }) {
  return <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"><div role="dialog" aria-modal="true" className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-700 bg-[#111b2d] p-6 shadow-2xl"><div className="flex items-start justify-between gap-4"><div><p className="text-xs uppercase tracking-widest text-cyan-300">Incident #{incident.id}</p><h3 className="mt-1 text-xl font-bold">{incident.title}</h3></div><button onClick={onClose} aria-label="Close investigation" className="text-slate-400 hover:text-white"><X /></button></div><div className="mt-5 grid gap-3 sm:grid-cols-3"><div className="rounded-lg bg-slate-900/70 p-3"><p className="text-xs text-slate-500">Severity</p><div className="mt-2"><SeverityBadge severity={incident.severity} /></div></div><div className="rounded-lg bg-slate-900/70 p-3"><p className="text-xs text-slate-500">Risk score</p><p className="mt-1 text-xl font-bold text-cyan-300">{incident.risk_score}/100</p></div><div className="rounded-lg bg-slate-900/70 p-3"><p className="text-xs text-slate-500">Source IP</p><p className="mt-1 font-mono text-sm">{incident.source_ip || "Not applicable"}</p></div></div><p className="mt-5 text-sm leading-6 text-slate-300">{incident.description || "No description provided."}</p><div className="mt-6"><h4 className="font-semibold">Related Event Details</h4><div className="mt-3 space-y-2">{incident.event_details?.length ? incident.event_details.map((event, index) => <pre key={index} className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0a1020] p-3 text-xs text-slate-300">{JSON.stringify(event, null, 2)}</pre>) : <p className="text-sm text-slate-500">No related-event payload is available.</p>}</div></div><div className="mt-6 border-t border-slate-800 pt-5"><label className="text-sm font-medium">Investigation status</label><div className="mt-2 flex flex-wrap gap-2">{statuses.map((status) => <button key={status} disabled={saving || incident.status === status} onClick={() => onUpdate(status)} className={`rounded-lg border px-3 py-2 text-sm disabled:cursor-not-allowed disabled:opacity-50 ${incident.status === status ? "border-cyan-400 bg-cyan-400/10 text-cyan-200" : "border-slate-700 text-slate-300 hover:border-cyan-500"}`}>{saving ? "Saving..." : status}</button>)}</div>{incident.status === "Resolved" && <p className="mt-3 flex items-center gap-2 text-sm text-emerald-300"><CheckCircle2 size={16} /> This incident is resolved.</p>}</div></div></div>;
}
