import { useEffect, useState } from "react";
import {
  Settings as SettingsIcon,
  Bell,
  Shield,
  Monitor,
  Database,
  Save,
  RotateCcw,
  Info,
  Server,
} from "lucide-react";

import {
  getUserSettings,
  updateUserSettings,
  getCurrentUser,
} from "../api";

import api from "../api";

const DEFAULT_SETTINGS = {
  general: {
    language: "English",
    theme: "Dark",
  },
  notifications: {
    securityAlerts: true,
    criticalAlerts: true,
    dlpAlerts: true,
    intrusionAlerts: true,
  },
  detection: {
    showRiskScores: true,
    showSourceIP: true,
    showEventDetails: true,
  },
};

function Settings() {
  const [settings, setSettings] = useState(DEFAULT_SETTINGS);
  const [user, setUser] = useState(null);
  const [health, setHealth] = useState({
    backend: "Checking...",
    database: "Checking...",
  });

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    loadSettings();
    loadHealth();
  }, []);

  const loadSettings = async () => {
    try {
      setLoading(true);

      const [data, profile] = await Promise.all([
        getUserSettings(),
        getCurrentUser(),
      ]);

      setSettings({
        general: {
          ...DEFAULT_SETTINGS.general,
          ...data.general,
        },
        notifications: {
          ...DEFAULT_SETTINGS.notifications,
          ...data.notifications,
        },
        detection: {
          ...DEFAULT_SETTINGS.detection,
          ...data.detection,
        },
      });

      setUser(profile);
      setError("");
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Unable to load settings. Please sign in again."
      );
    } finally {
      setLoading(false);
    }
  };

  const loadHealth = async () => {
    try {
      const backendResponse = await api.get("/health");

      setHealth((previous) => ({
        ...previous,
        backend: backendResponse.data.status,
      }));
    } catch {
      setHealth((previous) => ({
        ...previous,
        backend: "Unavailable",
      }));
    }

    try {
      const databaseResponse = await api.get("/db-check");

      setHealth((previous) => ({
        ...previous,
        database: databaseResponse.data.status,
      }));
    } catch {
      setHealth((previous) => ({
        ...previous,
        database: "Unavailable",
      }));
    }
  };

  const updateSetting = (section, key, value) => {
    setSettings((previous) => ({
      ...previous,
      [section]: {
        ...previous[section],
        [key]: value,
      },
    }));

    setMessage("");
  };

  const saveSettings = async () => {
    try {
      setSaving(true);
      setError("");
      setMessage("");

      await updateUserSettings(settings);

      setMessage("Settings saved successfully to PostgreSQL.");
    } catch (err) {
      setError(
        err.response?.data?.detail || "Unable to save settings."
      );
    } finally {
      setSaving(false);
    }
  };

  const resetSettings = async () => {
    try {
      setSaving(true);
      setError("");
      setMessage("");

      await updateUserSettings(DEFAULT_SETTINGS);

      setSettings(DEFAULT_SETTINGS);

      setMessage("Default settings restored successfully.");
    } catch (err) {
      setError(
        err.response?.data?.detail || "Unable to reset settings."
      );
    } finally {
      setSaving(false);
    }
  };

  const Toggle = ({ label, description, checked, onChange }) => (
    <div className="flex items-center justify-between gap-4 border-b border-slate-800 py-4 last:border-0">
      <div>
        <p className="text-sm font-medium text-slate-200">{label}</p>
        <p className="mt-1 text-xs text-slate-500">{description}</p>
      </div>

      <button
        type="button"
        onClick={() => onChange(!checked)}
        className={`relative h-6 w-11 shrink-0 rounded-full transition ${
          checked ? "bg-cyan-500" : "bg-slate-700"
        }`}
        aria-label={label}
        aria-pressed={checked}
      >
        <span
          className={`absolute top-1 h-4 w-4 rounded-full bg-white transition ${
            checked ? "left-6" : "left-1"
          }`}
        />
      </button>
    </div>
  );

  const Section = ({ icon: Icon, title, description, children }) => (
    <section className="rounded-xl border border-slate-800 bg-[#0d1423] p-5">
      <div className="mb-5 flex items-center gap-3">
        <div className="rounded-lg bg-cyan-500/10 p-2">
          <Icon className="text-cyan-400" size={21} />
        </div>

        <div>
          <h3 className="font-semibold text-white">{title}</h3>
          <p className="text-xs text-slate-500">{description}</p>
        </div>
      </div>

      {children}
    </section>
  );

  if (loading) {
    return (
      <div className="p-8 text-slate-400">
        Loading your settings...
      </div>
    );
  }

  return (
    <div className="min-h-screen space-y-6 p-6">

      <div>
        <div className="flex items-center gap-3">
          <SettingsIcon className="text-cyan-400" size={28} />

          <h2 className="text-2xl font-bold text-white">
            Settings
          </h2>
        </div>

        <p className="mt-2 text-sm text-slate-400">
          Manage your CyberShield account and preferences.
        </p>

        {user && (
          <p className="mt-2 text-sm text-cyan-400">
            Signed in as {user.username} · {user.email}
          </p>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-400">
          {error}
        </div>
      )}

      {message && (
        <div className="rounded-lg border border-green-500/30 bg-green-500/10 p-4 text-sm text-green-400">
          {message}
        </div>
      )}

      <Section
        icon={Monitor}
        title="General Preferences"
        description="Configure your application preferences"
      >
        <div className="grid gap-5 md:grid-cols-2">

          <div>
            <label className="mb-2 block text-sm text-slate-300">
              Application Name
            </label>

            <input
              value="CyberShield"
              disabled
              className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-4 py-3 text-slate-400"
            />
          </div>

          <div>
            <label className="mb-2 block text-sm text-slate-300">
              Language
            </label>

            <select
              value={settings.general.language}
              onChange={(e) =>
                updateSetting("general", "language", e.target.value)
              }
              className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-4 py-3 text-white"
            >
              <option value="English">English</option>
            </select>
          </div>

          <div>
            <label className="mb-2 block text-sm text-slate-300">
              Appearance
            </label>

            <select
              value={settings.general.theme}
              onChange={(e) =>
                updateSetting("general", "theme", e.target.value)
              }
              className="w-full rounded-lg border border-slate-700 bg-[#080d18] px-4 py-3 text-white"
            >
              <option value="Dark">Dark</option>
              <option value="Light">Light (preference only)</option>
            </select>
          </div>

        </div>
      </Section>

      <Section
        icon={Bell}
        title="Notification Preferences"
        description="Manage your security notification preferences"
      >
        <Toggle
          label="Security Alerts"
          description="Security alert notification preference"
          checked={settings.notifications.securityAlerts}
          onChange={(v) => updateSetting("notifications", "securityAlerts", v)}
        />

        <Toggle
          label="Critical Alerts"
          description="Critical security event notification preference"
          checked={settings.notifications.criticalAlerts}
          onChange={(v) => updateSetting("notifications", "criticalAlerts", v)}
        />

        <Toggle
          label="Data Leak Prevention"
          description="DLP notification preference"
          checked={settings.notifications.dlpAlerts}
          onChange={(v) => updateSetting("notifications", "dlpAlerts", v)}
        />

        <Toggle
          label="Intrusion Detection"
          description="IDS notification preference"
          checked={settings.notifications.intrusionAlerts}
          onChange={(v) => updateSetting("notifications", "intrusionAlerts", v)}
        />
      </Section>

      <Section
        icon={Shield}
        title="Detection Preferences"
        description="Configure security information display"
      >
        <Toggle
          label="Show Risk Scores"
          description="Display risk scores"
          checked={settings.detection.showRiskScores}
          onChange={(v) => updateSetting("detection", "showRiskScores", v)}
        />

        <Toggle
          label="Show Source IP"
          description="Display source IP addresses"
          checked={settings.detection.showSourceIP}
          onChange={(v) => updateSetting("detection", "showSourceIP", v)}
        />

        <Toggle
          label="Show Event Details"
          description="Display detailed security event information"
          checked={settings.detection.showEventDetails}
          onChange={(v) => updateSetting("detection", "showEventDetails", v)}
        />
      </Section>

      <Section
        icon={Server}
        title="System Health"
        description="Live backend and database connectivity"
      >
        <div className="grid gap-4 md:grid-cols-2">

          <div className="rounded-lg bg-[#080d18] p-4">
            <p className="text-xs text-slate-500">FastAPI Backend</p>
            <p className="mt-2 font-semibold text-green-400">
              {health.backend}
            </p>
          </div>

          <div className="rounded-lg bg-[#080d18] p-4">
            <p className="text-xs text-slate-500">PostgreSQL Database</p>
            <p className="mt-2 font-semibold text-green-400">
              {health.database}
            </p>
          </div>

        </div>
      </Section>

      <Section
        icon={Database}
        title="System Information"
        description="CyberShield technology stack"
      >
        <div className="grid gap-4 md:grid-cols-2">

          {[
            ["Application", "CyberShield"],
            ["Frontend", "React + Vite"],
            ["Backend", "FastAPI"],
            ["Database", "PostgreSQL"],
          ].map(([label, value]) => (
            <div key={label} className="rounded-lg bg-[#080d18] p-4">
              <p className="text-xs text-slate-500">{label}</p>
              <p className="mt-2 font-semibold text-white">{value}</p>
            </div>
          ))}

        </div>
      </Section>

      <div className="flex gap-3 rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-4">
        <Info className="shrink-0 text-cyan-400" size={20} />

        <p className="text-sm text-slate-400">
          Preferences are stored in PostgreSQL and associated with your
          authenticated account.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">

        <button
          onClick={saveSettings}
          disabled={saving}
          className="flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-3 text-sm font-semibold text-black hover:bg-cyan-400 disabled:opacity-50"
        >
          <Save size={18} />
          {saving ? "Saving..." : "Save Settings"}
        </button>

        <button
          onClick={resetSettings}
          disabled={saving}
          className="flex items-center gap-2 rounded-lg border border-slate-700 px-5 py-3 text-sm text-slate-300 hover:bg-slate-800"
        >
          <RotateCcw size={18} />
          Reset Defaults
        </button>

      </div>

    </div>
  );
}

export default Settings;