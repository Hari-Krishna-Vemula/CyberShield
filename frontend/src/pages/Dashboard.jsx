import { useEffect, useState } from "react";
import {
  Shield,
  LayoutDashboard,
  Network,
  FileWarning,
  Bell,
  Settings,
  Search,
  RefreshCw,
  ShieldAlert,
  Activity,
  CheckCircle,
  Clock,
} from "lucide-react";

import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
} from "recharts";

import { getDashboard } from "../api";

function App() {
  const [dashboard, setDashboard] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadDashboard = async () => {
    try {
      setLoading(true);
      setError("");

      const data = await getDashboard();
      setDashboard(data.dashboard);
    } catch (err) {
      console.error("Dashboard API error:", err);
      setError(
        "Unable to connect to CyberShield API. Check whether the backend is running."
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void Promise.resolve().then(loadDashboard);
  }, []);

  const overview = dashboard?.overview || {};
  const ids = dashboard?.ids || {};
  const dlp = dashboard?.dlp || {};
  const alerts = dashboard?.security_alerts || {};

  const activityData = dashboard?.recent_activity || [];

  const pieData = [
    { name: "Blocked", value: dlp.blocked || 0 },
    { name: "Quarantined", value: dlp.quarantined || 0 },
    { name: "Warned", value: dlp.warned || 0 },
  ].filter((item) => item.value > 0);

  const COLORS = ["#ef4444", "#f59e0b", "#3b82f6"];

  const stats = [
    {
      title: "Total Security Records",
      value: overview.total_security_records ?? 0,
      icon: Shield,
      color: "text-cyan-400",
    },
    {
      title: "Intrusion Attacks",
      value: overview.total_intrusion_attacks ?? 0,
      icon: ShieldAlert,
      color: "text-red-400",
    },
    {
      title: "Data Leak Incidents",
      value: overview.total_data_leak_incidents ?? 0,
      icon: FileWarning,
      color: "text-orange-400",
    },
    {
      title: "Security Alerts",
      value: overview.total_security_alerts ?? 0,
      icon: Bell,
      color: "text-purple-400",
    },
  ];

  return (
    <div className="min-h-screen bg-[#080d18] text-white md:flex">

      {/* Sidebar */}
      <aside className="w-full border-b border-slate-800 bg-[#0d1423] md:min-h-screen md:w-64 md:border-b-0 md:border-r">
        <div className="flex items-center gap-3 border-b border-slate-800 p-6">
          <div className="rounded-xl bg-cyan-500/10 p-2">
            <Shield className="text-cyan-400" size={27} />
          </div>

          <div>
            <h1 className="text-xl font-bold tracking-wide">
              CyberShield
            </h1>
            <p className="text-xs text-slate-500">
              Security Intelligence
            </p>
          </div>
        </div>

        <nav className="space-y-2 p-4">
          <p className="mb-3 px-3 text-xs font-semibold uppercase tracking-wider text-slate-500">
            Main Menu
          </p>

          <NavItem icon={LayoutDashboard} label="Dashboard" active />
          <NavItem icon={Network} label="Intrusion Detection" />
          <NavItem icon={FileWarning} label="Data Leak Prevention" />
          <NavItem icon={Bell} label="Security Alerts" />

          <p className="mb-3 mt-8 px-3 text-xs font-semibold uppercase tracking-wider text-slate-500">
            System
          </p>

          <NavItem icon={Settings} label="Settings" />
        </nav>

        <div className="mx-4 mt-6 rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-4">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-green-400"></span>
            <span className="text-sm text-green-400">
              Security System
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Dashboard connected to the CyberShield frontend.
          </p>
        </div>
      </aside>

      {/* Main Content */}
      <main className="min-w-0 flex-1">

        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 bg-[#0d1423] px-6 py-5">
          <div>
            <h2 className="text-2xl font-bold">
              Security Dashboard
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Monitor your intrusion detection and data protection system.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <button className="rounded-lg border border-slate-700 p-2 text-slate-400">
              <Search size={19} />
            </button>

            <button
              onClick={loadDashboard}
              className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <RefreshCw size={16} />
              Refresh
            </button>
          </div>
        </header>

        <div className="space-y-7 p-6">

          {loading && (
            <p className="text-sm text-cyan-400">
              Loading security analytics...
            </p>
          )}

          {error && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
              {error}
              <button
                onClick={loadDashboard}
                className="ml-3 underline"
              >
                Retry
              </button>
            </div>
          )}

          {/* Statistics */}
          <section>
            <div className="mb-4 flex items-center gap-2">
              <Activity className="text-cyan-400" size={20} />
              <h3 className="text-lg font-semibold">
                Security Overview
              </h3>
            </div>

            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {stats.map((stat) => (
                <div
                  key={stat.title}
                  className="rounded-xl border border-slate-800 bg-[#111b2d] p-5 transition hover:border-cyan-500/40"
                >
                  <div className="flex items-center justify-between">
                    <p className="text-sm text-slate-400">
                      {stat.title}
                    </p>
                    <stat.icon className={stat.color} size={23} />
                  </div>

                  <h3 className="mt-4 text-3xl font-bold">
                    {stat.value}
                  </h3>

                  <p className="mt-2 text-xs text-slate-500">
                    Records in database
                  </p>
                </div>
              ))}
            </div>
          </section>

          {/* IDS and DLP */}
          <section className="grid gap-5 lg:grid-cols-2">

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-6">
              <h3 className="mb-5 text-lg font-semibold">
                Intrusion Detection System
              </h3>

              <div className="grid grid-cols-2 gap-4">
                <Metric label="Total Intrusions" value={ids.total} />
                <Metric label="Critical Threats" value={ids.critical} />
                <Metric label="High Threats" value={ids.high} />
                <Metric label="Medium Threats" value={ids.medium} />
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-6">
              <h3 className="mb-5 text-lg font-semibold">
                Data Leak Prevention
              </h3>

              <div className="grid grid-cols-2 gap-4">
                <Metric label="Total Incidents" value={dlp.total} />
                <Metric label="Blocked" value={dlp.blocked} />
                <Metric label="Quarantined" value={dlp.quarantined} />
                <Metric label="Warned" value={dlp.warned} />
                <Metric label="Resolved" value={dlp.resolved} />
                <Metric label="Pending" value={dlp.pending} />
              </div>
            </div>
          </section>

          {/* Charts and Alerts */}
          <section className="grid gap-5 lg:grid-cols-2">

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-6">
              <h3 className="mb-4 text-lg font-semibold">
                DLP Action Distribution
              </h3>

              {pieData.length > 0 ? (
                <>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={pieData}
                          dataKey="value"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          innerRadius={65}
                          outerRadius={95}
                          paddingAngle={4}
                        >
                          {pieData.map((entry, index) => (
                            <Cell
                              key={entry.name}
                              fill={COLORS[index]}
                            />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            background: "#111b2d",
                            border: "1px solid #334155",
                            borderRadius: "8px",
                            color: "#fff",
                          }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="flex flex-wrap justify-center gap-5 text-sm">
                    {pieData.map((item, index) => (
                      <div key={item.name} className="flex items-center gap-2">
                        <span
                          className="h-2.5 w-2.5 rounded-full"
                          style={{ backgroundColor: COLORS[index] }}
                        />
                        <span className="text-slate-400">
                          {item.name}: {item.value}
                        </span>
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <p className="py-20 text-center text-slate-500">
                  No DLP action data available.
                </p>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-6">
              <h3 className="mb-5 text-lg font-semibold">
                Security Alert Summary
              </h3>

              <div className="space-y-5">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Total Alerts</span>
                  <span className="text-xl font-bold">{alerts.total ?? 0}</span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Open Alerts</span>
                  <span className="text-xl font-bold text-red-400">
                    {alerts.open ?? 0}
                  </span>
                </div>

                <div className="rounded-lg border border-green-500/20 bg-green-500/5 p-4">
                  <div className="flex items-center gap-2 text-green-400">
                    <CheckCircle size={19} />
                    <span className="font-medium">Analytics Available</span>
                  </div>
                  <p className="mt-2 text-sm text-slate-400">
                    Security statistics are retrieved from your backend API.
                  </p>
                </div>
              </div>
            </div>
          </section>

          {/* Recent Activities */}
          <section className="rounded-xl border border-slate-800 bg-[#111b2d] p-6">
            <div className="mb-5 flex items-center justify-between">
              <h3 className="text-lg font-semibold">
                Recent Security Activities
              </h3>
              <Clock className="text-cyan-400" size={20} />
            </div>

            <div className="overflow-x-auto">
              <table className="w-full min-w-[650px] text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-700 text-slate-400">
                    <th className="p-3">ID</th>
                    <th className="p-3">Activity</th>
                    <th className="p-3">Source</th>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Status</th>
                  </tr>
                </thead>

                <tbody>
                  {activityData.map((activity, index) => (
                    <tr
                      key={`${activity.source}-${activity.id}-${index}`}
                      className="border-b border-slate-800/70 hover:bg-slate-800/30"
                    >
                      <td className="p-3 text-slate-400">
                        {activity.id}
                      </td>
                      <td className="p-3 font-medium">
                        {activity.activity || activity.attack_type || activity.file_name || activity.alert_type || "Security Activity"}
                      </td>
                      <td className="p-3 text-slate-400">
                        {activity.source || "System"}
                      </td>
                      <td className="p-3">
                        <span className="rounded-md bg-red-500/10 px-2 py-1 text-xs text-red-400">
                          {activity.severity || "Unknown"}
                        </span>
                      </td>
                      <td className="p-3 text-slate-400">
                        {activity.status || activity.action_taken || "Recorded"}
                      </td>
                    </tr>
                  ))}

                  {activityData.length === 0 && (
                    <tr>
                      <td colSpan="5" className="p-6 text-center text-slate-500">
                        No recent activities available.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

        </div>
      </main>
    </div>
  );
}

function NavItem({ icon: Icon, label, active = false }) {
  return (
    <button
      className={`flex w-full items-center gap-3 rounded-lg px-4 py-3 text-left text-sm transition ${
        active
          ? "bg-cyan-500/10 text-cyan-400"
          : "text-slate-400 hover:bg-slate-800 hover:text-white"
      }`}
    >
      <Icon size={19} />
      {label}
    </button>
  );
}

function Metric({ label, value }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#0d1423] p-4">
      <p className="text-sm text-slate-400">{label}</p>
      <p className="mt-2 text-2xl font-bold">{value ?? 0}</p>
    </div>
  );
}

export default App;