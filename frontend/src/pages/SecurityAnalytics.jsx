import { useEffect, useState } from "react";
import { Activity, BarChart3, RefreshCw, Search, ShieldAlert, TrendingUp } from "lucide-react";
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { getAttackPatterns, getRiskAssessment, getSecurityTrends, getThreatIntelligence } from "../api";

const chartLines = [
  ["intrusions", "Intrusions", "#f87171"],
  ["dlp_incidents", "DLP incidents", "#fbbf24"],
  ["security_alerts", "Security alerts", "#a78bfa"],
  ["correlated_incidents", "Correlated incidents", "#22d3ee"],
];

export default function SecurityAnalytics() {
  const [days, setDays] = useState(7);
  const [trends, setTrends] = useState([]);
  const [patterns, setPatterns] = useState([]);
  const [riskAssessment, setRiskAssessment] = useState({ findings: [], risk_distribution: {} });
  const [lookupIp, setLookupIp] = useState("");
  const [intelligence, setIntelligence] = useState(null);
  const [lookupError, setLookupError] = useState("");
  const [lookingUp, setLookingUp] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadTrends = async () => {
    try {
      setLoading(true);
      setError("");
      const [trendData, patternData, riskData] = await Promise.all([
        getSecurityTrends(days),
        getAttackPatterns(days),
        getRiskAssessment(10),
      ]);
      setTrends(trendData.trends || []);
      setPatterns(patternData.patterns || []);
      setRiskAssessment(riskData);
    } catch (err) {
      console.error("Trends API error:", err);
      setError(err.response?.data?.detail || "Unable to load security event trends.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadTrends(); }, [days]);

  const totalEvents = trends.reduce((sum, item) => sum + item.total_events, 0);
  const activeDays = trends.filter((item) => item.total_events > 0).length;
  const peak = trends.reduce((highest, item) => item.total_events > highest.total_events ? item : highest, { total_events: 0, date: "—" });

  const runLookup = async (event) => {
    event.preventDefault();
    try { setLookingUp(true); setLookupError(""); setIntelligence(null); const data = await getThreatIntelligence(lookupIp.trim()); setIntelligence(data.intelligence); }
    catch (err) { setLookupError(err.response?.data?.detail || "Threat-intelligence lookup failed."); }
    finally { setLookingUp(false); }
  };

  return <div className="space-y-6 p-4 sm:p-6">
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div><h2 className="text-2xl font-bold">Advanced Security Analytics</h2><p className="mt-1 text-sm text-slate-400">Phase 2 · Security event trends across IDS, DLP, alerts, and correlation.</p></div>
      <div className="flex gap-3"><select value={days} onChange={(event) => setDays(Number(event.target.value))} className="rounded-lg border border-slate-700 bg-[#111b2d] px-3 py-2 text-sm"><option value={7}>Last 7 days</option><option value={14}>Last 14 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option></select><button onClick={loadTrends} disabled={loading} className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-200 disabled:opacity-50"><RefreshCw size={16} className={loading ? "animate-spin" : ""} /> Refresh</button></div>
    </div>
    {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-200">{error}</div>}
    <section className="grid gap-4 sm:grid-cols-3"><Metric title="Events in Period" value={totalEvents} icon={Activity} color="text-cyan-300" /><Metric title="Days with Activity" value={activeDays} icon={TrendingUp} color="text-emerald-300" /><Metric title="Peak Event Day" value={peak.total_events} subtitle={peak.date === "—" ? "No events" : new Date(`${peak.date}T00:00:00`).toLocaleDateString()} icon={BarChart3} color="text-yellow-300" /></section>
    <section className="rounded-xl border border-slate-800 bg-[#111b2d] p-5 sm:p-6"><div><h3 className="font-semibold">Daily Security Event Trend</h3><p className="mt-1 text-sm text-slate-500">Counts are read from existing records. No network or operating-system enforcement is implied.</p></div>{loading ? <p className="py-28 text-center text-cyan-300">Loading event trends...</p> : <div className="mt-5 h-80"><ResponsiveContainer width="100%" height="100%"><LineChart data={trends} margin={{ top: 5, right: 10, left: -20, bottom: 5 }}><CartesianGrid stroke="#243044" strokeDasharray="3 3" /><XAxis dataKey="date" tickFormatter={(value) => new Date(`${value}T00:00:00`).toLocaleDateString(undefined, { month: "short", day: "numeric" })} stroke="#94a3b8" fontSize={12} /><YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} /><Tooltip contentStyle={{ background: "#111b2d", border: "1px solid #334155", borderRadius: "8px" }} labelFormatter={(value) => new Date(`${value}T00:00:00`).toLocaleDateString()} /><Legend />{chartLines.map(([key, label, color]) => <Line key={key} type="monotone" dataKey={key} name={label} stroke={color} strokeWidth={2} dot={{ r: 3 }} activeDot={{ r: 5 }} />)}</LineChart></ResponsiveContainer></div>}</section>
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#111b2d]"><div className="flex items-center gap-2 border-b border-slate-800 p-5"><Search className="text-cyan-300" size={19} /><div><h3 className="font-semibold">Attack Pattern Analysis</h3><p className="mt-1 text-sm text-slate-500">Repeated IDS activity grouped by source IP and attack type.</p></div></div>{loading ? <p className="p-6 text-cyan-300">Loading attack patterns...</p> : <div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-sm"><thead className="border-b border-slate-800 text-xs uppercase text-slate-500"><tr><th className="p-4">Source IP</th><th className="p-4">Attack Type</th><th className="p-4">Events</th><th className="p-4">Highest Severity</th><th className="p-4">Protocols</th><th className="p-4">Last Seen</th></tr></thead><tbody>{patterns.map((pattern) => <tr key={`${pattern.source_ip}-${pattern.attack_type}`} className="border-b border-slate-800/80"><td className="p-4 font-mono text-xs">{pattern.source_ip}</td><td className="p-4 font-medium">{pattern.attack_type}</td><td className="p-4 text-cyan-300">{pattern.event_count}</td><td className="p-4">{pattern.highest_severity}</td><td className="p-4 text-slate-400">{pattern.protocols.join(", ") || "Unknown"}</td><td className="p-4 text-xs text-slate-400">{pattern.last_seen ? new Date(pattern.last_seen).toLocaleString() : "Unknown"}</td></tr>)}{!patterns.length && <tr><td colSpan="6" className="p-8 text-center text-slate-500">No attack patterns in the selected period.</td></tr>}</tbody></table></div>}</section>
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#111b2d]"><div className="flex items-center gap-2 border-b border-slate-800 p-5"><ShieldAlert className="text-orange-300" size={19} /><div><h3 className="font-semibold">Prioritized Risk Assessment</h3><p className="mt-1 text-sm text-slate-500">Deterministic ranking from existing IDS severity, DLP risk score, and correlation risk score.</p></div></div><div className="grid gap-px bg-slate-800 sm:grid-cols-4">{["critical", "high", "medium", "low"].map((level) => <div key={level} className="bg-[#111b2d] p-4"><p className="text-xs capitalize text-slate-500">{level}</p><p className="mt-1 text-2xl font-bold">{riskAssessment.risk_distribution?.[level] ?? 0}</p></div>)}</div><div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-sm"><thead className="border-b border-slate-800 text-xs uppercase text-slate-500"><tr><th className="p-4">Priority</th><th className="p-4">Source</th><th className="p-4">Finding</th><th className="p-4">Source IP</th><th className="p-4">Scoring factors</th></tr></thead><tbody>{riskAssessment.findings?.map((finding) => <tr key={`${finding.source}-${finding.record_id}`} className="border-b border-slate-800/80"><td className="p-4 font-bold text-orange-300">{finding.risk_score}/100</td><td className="p-4 text-cyan-300">{finding.source}</td><td className="p-4 font-medium">{finding.title}</td><td className="p-4 font-mono text-xs">{finding.source_ip || "—"}</td><td className="p-4 text-xs text-slate-400">{finding.factors.join(" · ")}</td></tr>)}{!riskAssessment.findings?.length && <tr><td colSpan="5" className="p-8 text-center text-slate-500">No security records available for scoring.</td></tr>}</tbody></table></div></section>
    <section className="rounded-xl border border-slate-800 bg-[#111b2d] p-5"><h3 className="font-semibold">Threat Intelligence Lookup</h3><p className="mt-1 text-sm text-slate-500">Optional AbuseIPDB enrichment. Lookups occur only after you submit a valid IP address.</p><form onSubmit={runLookup} className="mt-4 flex flex-wrap gap-3"><input value={lookupIp} onChange={(event) => setLookupIp(event.target.value)} required placeholder="e.g. 203.0.113.25" className="min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-[#0d1423] px-3 py-2 text-sm" /><button disabled={lookingUp} className="rounded-lg bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50">{lookingUp ? "Looking up..." : "Lookup IP"}</button></form>{lookupError && <p className="mt-3 text-sm text-red-300">{lookupError}</p>}{intelligence && <div className="mt-4 rounded-lg border border-slate-800 bg-[#0d1423] p-4 text-sm">{intelligence.configured ? <div className="grid gap-3 sm:grid-cols-2"><p>Provider: <span className="text-cyan-300">{intelligence.provider}</span></p><p>Abuse confidence: <span className="text-orange-300">{intelligence.abuse_confidence_score ?? "Unknown"}</span></p><p>Reports: {intelligence.total_reports ?? "Unknown"}</p><p>Country: {intelligence.country_code || "Unknown"}</p></div> : <p className="text-slate-300">{intelligence.message}</p>}</div>}</section>
  </div>;
}

function Metric({ title, value, subtitle, icon: Icon, color }) {
  return <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5"><div className="flex items-center justify-between"><p className="text-sm text-slate-400">{title}</p><Icon className={color} size={22} /></div><p className="mt-4 text-3xl font-bold">{value}</p>{subtitle && <p className="mt-1 text-xs text-slate-500">{subtitle}</p>}</div>;
}
