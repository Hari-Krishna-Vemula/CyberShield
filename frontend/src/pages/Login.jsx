import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Shield, Lock, Mail, LogIn } from "lucide-react";
import { loginUser } from "../api";

function Login() {
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e) => {
    e.preventDefault();

    setError("");
    setLoading(true);

    try {
      await loginUser(email, password);
      navigate("/", { replace: true });
    } catch (err) {
      setError(
        err.response?.data?.detail || "Login failed. Check your credentials."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#080d18] p-5">

      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0d1423] p-8">

        <div className="mb-8 text-center">
          <div className="mb-4 flex justify-center">
            <div className="rounded-xl bg-cyan-500/10 p-4">
              <Shield size={38} className="text-cyan-400" />
            </div>
          </div>

          <h1 className="text-2xl font-bold text-white">
            CyberShield
          </h1>

          <p className="mt-2 text-sm text-slate-400">
            Security Intelligence Platform
          </p>
        </div>

        <h2 className="mb-6 text-xl font-semibold text-white">
          Sign in to your account
        </h2>

        {error && (
          <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-400">
            {error}
          </div>
        )}

        <form onSubmit={handleLogin} className="space-y-5">

          <div>
            <label className="mb-2 block text-sm text-slate-300">
              Email Address
            </label>

            <div className="flex items-center rounded-lg border border-slate-700 bg-[#080d18] px-3">
              <Mail size={18} className="text-slate-500" />

              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Enter your email"
                required
                className="w-full bg-transparent p-3 text-white outline-none"
              />
            </div>
          </div>

          <div>
            <label className="mb-2 block text-sm text-slate-300">
              Password
            </label>

            <div className="flex items-center rounded-lg border border-slate-700 bg-[#080d18] px-3">
              <Lock size={18} className="text-slate-500" />

              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                required
                className="w-full bg-transparent p-3 text-white outline-none"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 py-3 font-semibold text-black hover:bg-cyan-400 disabled:opacity-50"
          >
            <LogIn size={19} />
            {loading ? "Signing in..." : "Sign In"}
          </button>

        </form>

        <p className="mt-6 text-center text-xs text-slate-500">
          Protected by CyberShield Authentication
        </p>

      </div>
    </div>
  );
}

export default Login;