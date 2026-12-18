import { useEffect, useState } from "react";
import {
  RefreshCw,
  ShieldAlert,
  FileWarning,
  Ban,
  AlertTriangle,
  CheckCircle,
  Eye,
  X,
} from "lucide-react";

import {
  getDlpIncidents,
  getDlpStatistics,
  getDlpIncident,
  updateDlpIncident,
} from "../api";

export default function DataLeakPrevention() {
  const [incidents, setIncidents] = useState([]);
  const [statistics, setStatistics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [investigationStatus, setInvestigationStatus] = useState("Open");
  const [investigationNotes, setInvestigationNotes] = useState("");  
  const [saving, setSaving] = useState(false);

  const loadData = async () => {
    try {
      setLoading(true);
      setError("");

      const [incidentResponse, statisticsResponse] =
        await Promise.all([
          getDlpIncidents(),
          getDlpStatistics(),
        ]);

      setIncidents(incidentResponse.incidents || []);
      setStatistics(statisticsResponse);
    } catch (err) {
      console.error("DLP API error:", err);
      setError("Unable to load DLP incidents.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const actions = statistics?.actions || {};

  const cards = [
    {
      title: "Total Incidents",
      value: statistics?.total_incidents ?? incidents.length,
      icon: FileWarning,
      color: "text-cyan-400",
    },
    {
      title: "Blocked Files",
      value: actions.block ?? 0,
      icon: Ban,
      color: "text-red-400",
    },
    {
      title: "Quarantined",
      value: actions.quarantine ?? 0,
      icon: ShieldAlert,
      color: "text-orange-400",
    },
    {
      title: "Warned",
      value: actions.warn ?? 0,
      icon: AlertTriangle,
      color: "text-yellow-400",
    },
  ];

  const getRiskLabel = (score) => {
    if (score >= 80) return "Critical";
    if (score >= 60) return "High";
    if (score >= 30) return "Medium";
    return "Low";
  };

  const getRiskColor = (score) => {
    if (score >= 80) return "text-red-400 bg-red-500/10";
    if (score >= 60) return "text-orange-400 bg-orange-500/10";
    if (score >= 30) return "text-yellow-400 bg-yellow-500/10";
    return "text-green-400 bg-green-500/10";
  };

  const getActionColor = (action) => {
    const colors = {
      Block: "text-red-400 bg-red-500/10",
      Quarantine: "text-orange-400 bg-orange-500/10",
      Warn: "text-yellow-400 bg-yellow-500/10",
      Allow: "text-green-400 bg-green-500/10",
    };

    return colors[action] || "text-slate-400 bg-slate-500/10";
  };

  const openInvestigation = async (incidentId) => {
    try {
        setError("");

        const response = await getDlpIncident(incidentId);
        const incident = response.incident || response;

        setSelectedIncident(incident);
        setInvestigationStatus(incident.status || "Open");
        setInvestigationNotes(incident.investigation_notes || "");
    } catch (err) {
        console.error("Incident details error:", err);
        setError("Unable to load incident details.");
    }
    };

  const saveInvestigation = async () => {
    if (!selectedIncident) return;

    try {
        setSaving(true);
        setError("");

        await updateDlpIncident(selectedIncident.id, {
        status: investigationStatus,
        investigation_notes: investigationNotes,
        });

        setSelectedIncident(null);

        await loadData();
    } catch (err) {
        console.error("Investigation update error:", err);
        setError(
        err.response?.data?.detail || "Unable to update investigation."
        );
    } finally {
        setSaving(false);
    }
    };

  return (
    <div className="space-y-6 p-6">

      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold">
            Data Leak Prevention
          </h2>

          <p className="mt-1 text-sm text-slate-400">
            Detect and monitor sensitive information exposure.
          </p>
        </div>

        <button
          onClick={loadData}
          className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950"
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {/* Loading */}
      {loading && (
        <p className="text-cyan-400">
          Loading DLP incidents...
        </p>
      )}

      {/* Error */}
      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-red-400">
          {error}
        </div>
      )}

      {/* Statistics */}
      {!loading && !error && (
        <>
          <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">

            {cards.map((card) => (
              <div
                key={card.title}
                className="rounded-xl border border-slate-800 bg-[#111b2d] p-5"
              >
                <div className="flex items-center justify-between">
                  <p className="text-sm text-slate-400">
                    {card.title}
                  </p>

                  <card.icon
                    className={card.color}
                    size={23}
                  />
                </div>

                <p className="mt-4 text-3xl font-bold">
                  {card.value}
                </p>
              </div>
            ))}

          </section>

          {/* Investigation Statistics */}
          <section className="grid gap-4 sm:grid-cols-3">

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5">
              <p className="text-sm text-slate-400">
                Pending Investigations
              </p>
              <p className="mt-3 text-2xl font-bold text-orange-400">
                {statistics?.incident_metrics?.pending_investigations ?? 0}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5">
              <p className="text-sm text-slate-400">
                Resolution Percentage
              </p>
              <p className="mt-3 text-2xl font-bold text-green-400">
                {statistics?.incident_metrics?.resolution_percentage ?? 0}%
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5">
              <p className="text-sm text-slate-400">
                False Positive Percentage
              </p>
              <p className="mt-3 text-2xl font-bold text-yellow-400">
                {statistics?.incident_metrics?.false_positive_percentage ?? 0}%
              </p>
            </div>

          </section>

          {/* Incident Table */}
          <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#111b2d]">

            <div className="border-b border-slate-800 p-5">
              <h3 className="text-lg font-semibold">
                Data Leak Incidents
              </h3>

              <p className="mt-1 text-xs text-slate-400">
                {incidents.length} incidents retrieved
              </p>
            </div>

            <div className="overflow-x-auto">

              <table className="w-full min-w-[950px] text-left text-sm">

                <thead className="text-slate-400">
                  <tr className="border-b border-slate-700">
                    <th className="p-4">ID</th>
                    <th className="p-4">File Name</th>
                    <th className="p-4">Sensitive Data</th>
                    <th className="p-4">Risk Score</th>
                    <th className="p-4">Risk Level</th>
                    <th className="p-4">Action</th>
                    <th className="p-4">Date</th>
                    <th className="p-4">Investigation</th>
                  </tr>
                </thead>

                <tbody>
                  {incidents.map((incident) => (

                    <tr
                      key={incident.id}
                      className="border-b border-slate-800 hover:bg-slate-800/30"
                    >

                      <td className="p-4">
                        {incident.id}
                      </td>

                      <td className="p-4 font-medium">
                        {incident.file_name}
                      </td>

                      <td className="max-w-xs p-4 text-slate-400">
                        {incident.sensitive_data_type}
                      </td>

                      <td className="p-4 font-bold">
                        {incident.risk_score}/100
                      </td>

                      <td className="p-4">
                        <span className={`rounded-md px-2 py-1 text-xs ${getRiskColor(incident.risk_score)}`}>
                          {getRiskLabel(incident.risk_score)}
                        </span>
                      </td>

                      <td className="p-4">
                        <span className={`rounded-md px-2 py-1 text-xs ${getActionColor(incident.action_taken)}`}>
                          {incident.action_taken}
                        </span>
                      </td>

                      <td className="p-4 text-slate-400">
                        {new Date(incident.created_at).toLocaleString()}
                      </td>
                      <td className="p-4">
                        <button
                            onClick={() => openInvestigation(incident.id)}
                            className="flex items-center gap-2 rounded-lg bg-cyan-500/10 px-3 py-2 text-xs text-cyan-400 hover:bg-cyan-500/20"
                        >
                            <Eye size={15} />
                            Investigate
                        </button>
                     </td>

                    </tr>

                  ))}

                  {incidents.length === 0 && (
                    <tr>
                      <td
                        colSpan="8"
                        className="p-8 text-center text-slate-500"
                      >
                        No data leak incidents found.
                      </td>
                    </tr>
                  )}

                </tbody>
              </table>

            </div>
          </section>

          {/* Investigation Status */}
          <section className="rounded-xl border border-slate-800 bg-[#111b2d] p-5">

            <h3 className="mb-5 text-lg font-semibold">
              Investigation Status
            </h3>

            <div className="grid gap-4 sm:grid-cols-4">

              {[
                ["Open", statistics?.investigation_status?.open],
                ["Investigating", statistics?.investigation_status?.investigating],
                ["Resolved", statistics?.investigation_status?.resolved],
                ["False Positive", statistics?.investigation_status?.false_positive],
              ].map(([label, value]) => (

                <div
                  key={label}
                  className="rounded-lg border border-slate-800 bg-[#0d1423] p-4"
                >
                  <p className="text-sm text-slate-400">
                    {label}
                  </p>

                  <p className="mt-2 text-2xl font-bold">
                    {value ?? 0}
                  </p>
                </div>

              ))}

            </div>

          </section>
        {selectedIncident && (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">

                <div className="w-full max-w-2xl rounded-xl border border-slate-700 bg-[#111b2d] p-6 shadow-2xl">

                <div className="mb-6 flex items-center justify-between">

                    <div>
                        <h3 className="text-xl font-bold">
                            Investigate Incident #{selectedIncident.id}
                        </h3>

                        <p className="mt-1 text-sm text-slate-400">
                            Review and update the incident.
                        </p>
                        </div>

                        <button
                        onClick={() => setSelectedIncident(null)}
                        className="text-slate-400 hover:text-white"
                        >
                        <X size={22} />
                        </button>

                    </div>

                    <div className="space-y-4">

                        <div className="rounded-lg bg-[#0d1423] p-4">
                            <p className="text-xs text-slate-500">File Name</p>
                            <p className="mt-1 font-medium">
                                {selectedIncident.file_name}
                            </p>
                        </div>

                        <div className="grid grid-cols-2 gap-4">

                            <div className="rounded-lg bg-[#0d1423] p-4">
                                <p className="text-xs text-slate-500">Risk Score</p>
                                <p className="mt-1 text-xl font-bold text-red-400">
                                {selectedIncident.risk_score}/100
                                </p>
                            </div>

                            <div className="rounded-lg bg-[#0d1423] p-4">
                                <p className="text-xs text-slate-500">Action</p>
                                <p className="mt-1 font-bold">
                                {selectedIncident.action_taken}
                                </p>
                            </div>

                        </div>

                        <div>
                            <label className="text-sm text-slate-400">
                                Detected Sensitive Data
                            </label>

                            <p className="mt-2 rounded-lg bg-[#0d1423] p-3 text-sm">
                                {selectedIncident.sensitive_data_type}
                            </p>
                        </div>

                        <div>
                            <label className="mb-2 block text-sm text-slate-400">
                                Investigation Status
                            </label>

                            <select
                                value={investigationStatus}
                                onChange={(e) => setInvestigationStatus(e.target.value)}
                                className="w-full rounded-lg border border-slate-700 bg-[#0d1423] p-3 text-white"
                            >
                                <option value="Open">Open</option>
                                <option value="Investigating">Investigating</option>
                                <option value="Resolved">Resolved</option>
                                <option value="False Positive">False Positive</option>
                            </select>
                        </div>

                        <div>
                            <label className="mb-2 block text-sm text-slate-400">
                                Investigation Notes
                            </label>

                            <textarea
                                value={investigationNotes}
                                onChange={(e) => setInvestigationNotes(e.target.value)}
                                rows="4"
                                placeholder="Enter investigation findings..."
                                className="w-full rounded-lg border border-slate-700 bg-[#0d1423] p-3 text-white outline-none focus:border-cyan-500"
                            />
                        </div>

                    </div>

                    <div className="mt-6 flex justify-end gap-3">

                        <button
                        onClick={() => setSelectedIncident(null)}
                        className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300"
                        >
                        Cancel
                        </button>

                        <button
                        onClick={saveInvestigation}
                        disabled={saving}
                        className="rounded-lg bg-cyan-500 px-5 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50"
                        >
                        {saving ? "Saving..." : "Save Investigation"}
                        </button>

                    </div>

                </div>
            </div>
            )}
        </>
      )}
    </div>
  );
}