import { useEffect, useState } from "react";

import {
    Bell,
    ShieldAlert,
    AlertTriangle,
    CheckCircle,
    RefreshCw,
    Search,
    Plus,
    X,
} from "lucide-react";

import {
    getSecurityAlerts,
    getAlertStatistics,
    updateAlertStatus,
    createSecurityAlert,
} from "../api";

export default function SecurityAlerts() {
    const [alerts, setAlerts] = useState([]);
    const [statistics, setStatistics] = useState(null);

    const [severityFilter, setSeverityFilter] = useState("");
    const [statusFilter, setStatusFilter] = useState("");

    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState("");

    const [showCreateModal, setShowCreateModal] = useState(false);

    const [form, setForm] = useState({
        alert_type: "",
        severity: "Medium",
        description: "",
    });

    // Load alerts and statistics
    const loadData = async () => {
        try {
            setLoading(true);
            setError("");

            const [alertData, statsData] = await Promise.all([
                getSecurityAlerts(severityFilter, statusFilter),
                getAlertStatistics(),
            ]);

            setAlerts(alertData.alerts || []);
            setStatistics(statsData);

        } catch (err) {
            console.error("Security Alerts API Error:", err);
            setError("Unable to load security alerts.");
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadData();
    }, [severityFilter, statusFilter]);

    // Update alert status
    const handleStatusUpdate = async (alertId, newStatus) => {
        try {
            setSaving(true);
            setError("");

            await updateAlertStatus(alertId, newStatus);

            await loadData();

        } catch (err) {
            console.error(err);
            setError("Unable to update alert status.");
        } finally {
            setSaving(false);
        }
    };

    // Create new alert
    const handleCreateAlert = async (e) => {
        e.preventDefault();

        try {
            setSaving(true);
            setError("");

            await createSecurityAlert(form);

            setForm({
                alert_type: "",
                severity: "Medium",
                description: "",
            });

            setShowCreateModal(false);

            await loadData();

        } catch (err) {
            console.error(err);
            setError(
                err.response?.data?.detail || "Unable to create security alert."
            );
        } finally {
            setSaving(false);
        }
    };

    const cards = [
        {
            title: "Total Alerts",
            value: statistics?.total ?? 0,
            icon: Bell,
            color: "text-cyan-400",
        },
        {
            title: "Critical Alerts",
            value: statistics?.critical ?? 0,
            icon: ShieldAlert,
            color: "text-red-400",
        },
        {
            title: "High Alerts",
            value: statistics?.high ?? 0,
            icon: AlertTriangle,
            color: "text-orange-400",
        },
        {
            title: "Resolved Alerts",
            value: statistics?.resolved ?? 0,
            icon: CheckCircle,
            color: "text-green-400",
        },
    ];

    const severityColor = {
        Critical: "text-red-400 bg-red-500/10",
        High: "text-orange-400 bg-orange-500/10",
        Medium: "text-yellow-400 bg-yellow-500/10",
        Low: "text-green-400 bg-green-500/10",
    };

    const statusColor = {
        open: "text-red-400 bg-red-500/10",
        investigating: "text-yellow-400 bg-yellow-500/10",
        resolved: "text-green-400 bg-green-500/10",
    };

    return (
        <div className="space-y-6 p-6">

            {/* Header */}
            <div className="flex flex-wrap items-center justify-between gap-4">

                <div>
                    <h2 className="text-2xl font-bold">
                        Security Alerts
                    </h2>

                    <p className="mt-1 text-sm text-slate-400">
                        Monitor and manage security alerts across CyberShield.
                    </p>
                </div>

                <div className="flex gap-3">

                    <button
                        onClick={loadData}
                        className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300"
                    >
                        <RefreshCw size={16} />
                        Refresh
                    </button>

                    <button
                        onClick={() => setShowCreateModal(true)}
                        className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950"
                    >
                        <Plus size={16} />
                        Create Alert
                    </button>

                </div>
            </div>

            {/* Error */}
            {error && (
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-red-400">
                    {error}
                </div>
            )}

            {/* Statistics */}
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

                            <card.icon className={card.color} size={23} />
                        </div>

                        <p className="mt-4 text-3xl font-bold">
                            {card.value}
                        </p>

                    </div>
                ))}

            </section>

            {/* Additional Statistics */}
            <section className="grid gap-4 sm:grid-cols-3">

                <StatCard
                    title="Open Alerts"
                    value={statistics?.open ?? 0}
                    color="text-red-400"
                />

                <StatCard
                    title="Medium Alerts"
                    value={statistics?.medium ?? 0}
                    color="text-yellow-400"
                />

                <StatCard
                    title="Low Alerts"
                    value={statistics?.low ?? 0}
                    color="text-green-400"
                />

            </section>

            {/* Alert Table */}
            <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#111b2d]">

                <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 p-5">

                    <div>
                        <h3 className="text-lg font-semibold">
                            Security Alert Records
                        </h3>

                        <p className="mt-1 text-xs text-slate-400">
                            {alerts.length} alerts retrieved
                        </p>
                    </div>

                    <div className="flex flex-wrap gap-3">

                        <select
                            value={severityFilter}
                            onChange={(e) => setSeverityFilter(e.target.value)}
                            className="rounded-lg border border-slate-700 bg-[#0d1423] p-2 text-sm"
                        >
                            <option value="">All Severities</option>
                            <option value="Critical">Critical</option>
                            <option value="High">High</option>
                            <option value="Medium">Medium</option>
                            <option value="Low">Low</option>
                        </select>

                        <select
                            value={statusFilter}
                            onChange={(e) => setStatusFilter(e.target.value)}
                            className="rounded-lg border border-slate-700 bg-[#0d1423] p-2 text-sm"
                        >
                            <option value="">All Statuses</option>
                            <option value="open">Open</option>
                            <option value="investigating">Investigating</option>
                            <option value="resolved">Resolved</option>
                        </select>

                    </div>

                </div>

                {loading ? (
                    <p className="p-6 text-cyan-400">
                        Loading security alerts...
                    </p>
                ) : (

                    <div className="overflow-x-auto">

                        <table className="w-full min-w-[850px] text-left text-sm">

                            <thead className="text-slate-400">
                                <tr className="border-b border-slate-700">
                                    <th className="p-4">ID</th>
                                    <th className="p-4">Alert Type</th>
                                    <th className="p-4">Description</th>
                                    <th className="p-4">Severity</th>
                                    <th className="p-4">Status</th>
                                    <th className="p-4">Date</th>
                                    <th className="p-4">Update Status</th>
                                </tr>
                            </thead>

                            <tbody>

                                {alerts.map((alert) => (

                                    <tr
                                        key={alert.id}
                                        className="border-b border-slate-800 hover:bg-slate-800/30"
                                    >

                                        <td className="p-4">{alert.id}</td>

                                        <td className="p-4 font-medium">
                                            {alert.alert_type}
                                        </td>

                                        <td className="max-w-xs p-4 text-slate-400">
                                            {alert.description || "No description"}
                                        </td>

                                        <td className="p-4">
                                            <span className={`rounded-md px-2 py-1 text-xs ${severityColor[alert.severity] || ""}`}>
                                                {alert.severity}
                                            </span>
                                        </td>

                                        <td className="p-4">
                                            <span className={`rounded-md px-2 py-1 text-xs ${statusColor[alert.status] || ""}`}>
                                                {alert.status}
                                            </span>
                                        </td>

                                        <td className="p-4 text-slate-400">
                                            {alert.created_at
                                                ? new Date(alert.created_at).toLocaleString()
                                                : "Unknown"}
                                        </td>

                                        <td className="p-4">

                                            <select
                                                value={alert.status}
                                                disabled={saving}
                                                onChange={(e) =>
                                                    handleStatusUpdate(alert.id, e.target.value)
                                                }
                                                className="rounded-lg border border-slate-700 bg-[#0d1423] p-2 text-xs"
                                            >
                                                <option value="open">Open</option>
                                                <option value="investigating">Investigating</option>
                                                <option value="resolved">Resolved</option>
                                            </select>

                                        </td>

                                    </tr>

                                ))}

                                {alerts.length === 0 && (
                                    <tr>
                                        <td colSpan="7" className="p-8 text-center text-slate-500">
                                            No security alerts found.
                                        </td>
                                    </tr>
                                )}

                            </tbody>

                        </table>

                    </div>
                )}

            </section>

            {/* Create Alert Modal */}
            {showCreateModal && (

                <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">

                    <form
                        onSubmit={handleCreateAlert}
                        className="w-full max-w-lg space-y-5 rounded-xl border border-slate-700 bg-[#111b2d] p-6"
                    >

                        <div className="flex items-center justify-between">
                            <h3 className="text-xl font-bold">
                                Create Security Alert
                            </h3>

                            <button
                                type="button"
                                onClick={() => setShowCreateModal(false)}
                            >
                                <X size={22} />
                            </button>
                        </div>

                        <div>
                            <label className="mb-2 block text-sm text-slate-400">
                                Alert Type
                            </label>

                            <input
                                required
                                value={form.alert_type}
                                onChange={(e) =>
                                    setForm({ ...form, alert_type: e.target.value })
                                }
                                placeholder="e.g. Unauthorized Access"
                                className="w-full rounded-lg border border-slate-700 bg-[#0d1423] p-3"
                            />
                        </div>

                        <div>
                            <label className="mb-2 block text-sm text-slate-400">
                                Severity
                            </label>

                            <select
                                value={form.severity}
                                onChange={(e) =>
                                    setForm({ ...form, severity: e.target.value })
                                }
                                className="w-full rounded-lg border border-slate-700 bg-[#0d1423] p-3"
                            >
                                <option>Critical</option>
                                <option>High</option>
                                <option>Medium</option>
                                <option>Low</option>
                            </select>
                        </div>

                        <div>
                            <label className="mb-2 block text-sm text-slate-400">
                                Description
                            </label>

                            <textarea
                                value={form.description}
                                onChange={(e) =>
                                    setForm({ ...form, description: e.target.value })
                                }
                                rows="4"
                                placeholder="Describe the security event..."
                                className="w-full rounded-lg border border-slate-700 bg-[#0d1423] p-3"
                            />
                        </div>

                        <button
                            type="submit"
                            disabled={saving}
                            className="w-full rounded-lg bg-cyan-500 p-3 font-semibold text-slate-950 disabled:opacity-50"
                        >
                            {saving ? "Creating..." : "Create Alert"}
                        </button>

                    </form>

                </div>

            )}

        </div>
    );
}

function StatCard({ title, value, color }) {
    return (
        <div className="rounded-xl border border-slate-800 bg-[#111b2d] p-5">
            <p className="text-sm text-slate-400">{title}</p>
            <p className={`mt-3 text-2xl font-bold ${color}`}>
                {value}
            </p>
        </div>
    );
}