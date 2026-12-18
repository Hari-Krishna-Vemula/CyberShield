import { useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, Network, Activity } from "lucide-react";
import { getIntrusionLogs } from "../api";

export default function IntrusionDetection() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadLogs = async () => {
    try {
      setLoading(true);
      setError("");

      const data = await getIntrusionLogs();

      // Support either a direct array or an object containing logs.
      const records = Array.isArray(data)
        ? data
        : data.logs || data.intrusions || data.data || [];

      setLogs(records);
    } catch (err) {
      console.error("IDS API error:", err);
      setError("Unable to retrieve intrusion logs from the backend.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLogs();
  }, []);

  const criticalCount = logs.filter(
    (log) => log.severity?.toLowerCase() === "critical"
  ).length;

  const highCount = logs.filter(
    (log) => log.severity?.toLowerCase() === "high"
  ).length;

  return (
    <div className="space-y-6 p-6">

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold">Intrusion Detection</h2>
          <p className="mt-1 text-sm text-slate-400">
            Monitor detected network intrusion events.
          </p>
        </div>

        <button
          onClick={loadLogs}
          className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950"
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {/* Statistics */}
      <div className="grid gap-4 sm:grid-cols-3">

        <StatCard
          title="Total Intrusions"
          value={logs.length}
          icon={Activity}
        />

        <StatCard
          title="Critical Threats"
          value={criticalCount}
          icon={ShieldAlert}
        />

        <StatCard
          title="High Threats"
          value={highCount}
          icon={Network}
        />

      </div>

      {/* Intrusion Logs */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#111b2d]">

        <div className="border-b border-slate-800 p-5">
          <h3 className="font-semibold">Intrusion Logs</h3>
        </div>

        {loading && (
          <p className="p-6 text-cyan-400">Loading intrusion logs...</p>
        )}

        {error && (
          <p className="p-6 text-red-400">{error}</p>
        )}

        {!loading && !error && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[700px] text-left text-sm">

              <thead className="text-slate-400">
                <tr className="border-b border-slate-700">
                  <th className="p-4">ID</th>
                  <th className="p-4">Source IP</th>
                  <th className="p-4">Attack Type</th>
                  <th className="p-4">Protocol</th>
                  <th className="p-4">Severity</th>
                  <th className="p-4">Date</th>
                </tr>
              </thead>

              <tbody>
                {logs.map((log) => (
                  <tr
                    key={log.id}
                    className="border-b border-slate-800 hover:bg-slate-800/30"
                  >
                    <td className="p-4">{log.id}</td>

                    <td className="p-4">
                      {log.source_ip || "Unknown"}
                    </td>

                    <td className="p-4">
                      {log.attack_type || "Unknown"}
                    </td>

                    <td className="p-4">
                      {log.protocol || "Unknown"}
                    </td>

                    <td className="p-4">
                      <span className="rounded-md bg-red-500/10 px-2 py-1 text-xs text-red-400">
                        {log.severity || "Unknown"}
                      </span>
                    </td>

                    <td className="p-4 text-slate-400">
                      {log.created_at
                        ? new Date(log.created_at).toLocaleString()
                        : "Unknown"}
                    </td>
                  </tr>
                ))}

                {logs.length === 0 && (
                  <tr>
                    <td colSpan="6" className="p-8 text-center text-slate-500">
                      No intrusion records found.
                    </td>
                  </tr>
                )}
              </tbody>

            </table>
          </div>
        )}
      </div>

    </div>
  );
}

function StatCard({ title, value, icon: Icon }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">{title}</p>
        <Icon className="text-cyan-400" size={22} />
      </div>

      <p className="mt-4 text-3xl font-bold">{value}</p>
    </div>
  );
}