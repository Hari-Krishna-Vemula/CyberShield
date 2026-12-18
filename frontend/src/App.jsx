import {
  BrowserRouter,
  Routes,
  Route,
  NavLink,
  Navigate,
  Outlet,
  useNavigate,
} from "react-router-dom";

import { useEffect, useState } from "react";

import {
  Shield,
  LayoutDashboard,
  Network,
  FileWarning,
  Bell,
  GitMerge,
  ChartNoAxesCombined,
  Settings,
  LogOut,
  User,
} from "lucide-react";

import SecurityAlerts from "./pages/SecurityAlerts";
import Dashboard from "./pages/Dashboard";
import IntrusionDetection from "./pages/IntrusionDetection";
import DataLeakPrevention from "./pages/DataLeakPrevention";
import SecurityCorrelation from "./pages/SecurityCorrelation";
import SecurityAnalytics from "./pages/SecurityAnalytics";
import SettingsPage from "./pages/Settings";
import Login from "./pages/Login";

import {
  getCurrentUser,
  logoutUser,
} from "./api";


/* -----------------------------
   Protected Route
----------------------------- */

function ProtectedRoute() {
  const token = sessionStorage.getItem("cybershield_token");

  return token
    ? <Outlet />
    : <Navigate to="/login" replace />;
}


/* -----------------------------
   Authenticated Layout
----------------------------- */

function AuthenticatedLayout() {
  const navigate = useNavigate();

  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    const verifySession = async () => {
      try {
        const profile = await getCurrentUser();

        if (active) {
          setUser(profile);
        }
      } catch {
        logoutUser();

        if (active) {
          navigate("/login", { replace: true });
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    verifySession();

    return () => {
      active = false;
    };
  }, [navigate]);

  const handleLogout = () => {
    logoutUser();
    navigate("/login", { replace: true });
  };

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#080d18] text-cyan-400">
        Verifying authentication...
      </div>
    );
  }

  if (!user) {
    return null;
  }

  return (
    <div className="min-h-screen bg-[#080d18] text-white md:flex">

      {/* Sidebar */}

      <aside className="w-full border-r border-slate-800 bg-[#0d1423] md:min-h-screen md:w-64">

        {/* Logo */}

        <div className="flex items-center gap-3 border-b border-slate-800 p-6">

          <Shield className="text-cyan-400" size={28} />

          <div>
            <h1 className="text-xl font-bold">
              CyberShield
            </h1>

            <p className="text-xs text-slate-500">
              Security Intelligence
            </p>
          </div>

        </div>


        {/* Navigation */}

        <nav className="space-y-2 p-4">

          <p className="mb-3 text-xs uppercase text-slate-500">
            Main Menu
          </p>

          <MenuItem
            to="/"
            icon={LayoutDashboard}
            label="Dashboard"
          />

          <MenuItem
            to="/intrusion-detection"
            icon={Network}
            label="Intrusion Detection"
          />

          <MenuItem
            to="/data-leak-prevention"
            icon={FileWarning}
            label="Data Leak Prevention"
          />

          <MenuItem
            to="/security-alerts"
            icon={Bell}
            label="Security Alerts"
          />

          <MenuItem
            to="/security-correlation"
            icon={GitMerge}
            label="Event Correlation"
          />

          <MenuItem
            to="/security-analytics"
            icon={ChartNoAxesCombined}
            label="Advanced Analytics"
          />


          <p className="mb-3 mt-8 text-xs uppercase text-slate-500">
            System
          </p>

          <MenuItem
            to="/settings"
            icon={Settings}
            label="Settings"
          />

        </nav>


        {/* User Information */}

        <div className="mx-4 rounded-xl border border-slate-700 bg-[#080d18] p-4">

          <div className="flex items-center gap-3">

            <div className="rounded-full bg-cyan-500/10 p-2">
              <User className="text-cyan-400" size={20} />
            </div>

            <div className="min-w-0">

              <p className="truncate text-sm font-semibold text-white">
                {user.username}
              </p>

              <p className="text-xs capitalize text-slate-500">
                {user.role}
              </p>

            </div>

          </div>


          <button
            onClick={handleLogout}
            className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-sm text-red-400 transition hover:bg-red-500/10"
          >
            <LogOut size={17} />
            Logout
          </button>

        </div>


        {/* System Status */}

        <div className="mx-4 mt-4 rounded-xl border border-green-500/20 bg-green-500/5 p-4">

          <p className="text-sm text-green-400">
            ● Security System
          </p>

          <p className="mt-2 text-xs text-slate-400">
            CyberShield is running.
          </p>

        </div>

      </aside>


      {/* Main Content */}

      <main className="min-w-0 flex-1">

        <Outlet />

      </main>

    </div>
  );
}


/* -----------------------------
   Navigation Item
----------------------------- */

function MenuItem({ to, icon: Icon, label }) {

  return (
    <NavLink
      to={to}
      end={to === "/"}
      className={({ isActive }) =>
        `flex items-center gap-3 rounded-lg px-4 py-3 text-sm ${
          isActive
            ? "bg-cyan-500/10 text-cyan-400"
            : "text-slate-400 hover:bg-slate-800 hover:text-white"
        }`
      }
    >

      <Icon size={19} />

      {label}

    </NavLink>
  );
}


/* -----------------------------
   Main Application
----------------------------- */

function App() {

  return (

    <BrowserRouter>

      <Routes>

        {/* Public Login */}

        <Route
          path="/login"
          element={<Login />}
        />

        <Route
          element={<ProtectedRoute />}
        >

          <Route element={<AuthenticatedLayout />}>

            <Route
              path="/"
              element={<Dashboard />}
            />

            <Route
              path="/intrusion-detection"
              element={<IntrusionDetection />}
            />

            <Route
              path="/data-leak-prevention"
              element={<DataLeakPrevention />}
            />

            <Route
              path="/security-alerts"
              element={<SecurityAlerts />}
            />

            <Route
              path="/security-correlation"
              element={<SecurityCorrelation />}
            />

            <Route
              path="/security-analytics"
              element={<SecurityAnalytics />}
            />

            <Route
              path="/settings"
              element={<SettingsPage />}
            />

          </Route>

        </Route>


        {/* Unknown routes */}

        <Route
          path="*"
          element={<Navigate to="/" replace />}
        />

      </Routes>

    </BrowserRouter>

  );
}

export default App;