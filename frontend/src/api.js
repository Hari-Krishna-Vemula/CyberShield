import axios from "axios";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "http://127.0.0.1:8001",
  headers: {
    "Content-Type": "application/json",
  },
});

// Automatically attach JWT token to API requests
api.interceptors.request.use((config) => {
  const token = sessionStorage.getItem("cybershield_token");

  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }

  return config;
});

// Authentication
export const loginUser = async (email, password) => {
  const formData = new URLSearchParams();

  formData.append("username", email);
  formData.append("password", password);

  const response = await api.post(
    "/api/auth/login",
    formData,
    {
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
    }
  );

  sessionStorage.setItem(
    "cybershield_token",
    response.data.access_token
  );

  return response.data;
};

export const logoutUser = () => {
  sessionStorage.removeItem("cybershield_token");
};

export const getCurrentUser = async () => {
  const response = await api.get("/api/auth/me");
  return response.data;
};

// Settings API
export const getUserSettings = async () => {
  const response = await api.get("/api/settings/");
  return response.data;
};

export const updateUserSettings = async (settings) => {
  const response = await api.put("/api/settings/", settings);
  return response.data;
};

// Dashboard
export const getDashboard = async () => {
  const response = await api.get("/api/analytics/dashboard?limit=8");
  return response.data;
};

export const getSecurityTrends = async (days = 7) => {
  const response = await api.get("/api/analytics/trends", {
    params: { days },
  });
  return response.data;
};

export const getAttackPatterns = async (days = 30) => {
  const response = await api.get("/api/analytics/attack-patterns", {
    params: { days },
  });
  return response.data;
};

export const getRiskAssessment = async (limit = 10) => {
  const response = await api.get("/api/analytics/risk-assessment", {
    params: { limit },
  });
  return response.data;
};

export const getThreatIntelligence = async (ipAddress) => {
  const response = await api.get(
    `/api/analytics/threat-intelligence/${encodeURIComponent(ipAddress)}`
  );
  return response.data;
};

// Intrusion Detection
export const getIntrusionLogs = async () => {
  const response = await api.get("/api/ids/logs");
  return response.data;
};

// Data Leak Prevention
export const getDlpIncidents = async () => {
  const response = await api.get("/api/dlp/incidents?skip=0&limit=50");
  return response.data;
};

export const getDlpStatistics = async () => {
  const response = await api.get("/api/dlp/statistics");
  return response.data;
};

export const getDlpIncident = async (incidentId) => {
  const response = await api.get(`/api/dlp/incidents/${incidentId}`);
  return response.data;
};

export const updateDlpIncident = async (incidentId, data) => {
  const response = await api.patch(
    `/api/dlp/incidents/${incidentId}/investigate`,
    data
  );
  return response.data;
};

// Security Alerts
export const getSecurityAlerts = async (severity = "", status = "") => {
  const response = await api.get("/api/alerts/", {
    params: {
      ...(severity && { severity }),
      ...(status && { status }),
    },
  });
  return response.data;
};

export const getAlertStatistics = async () => {
  const response = await api.get("/api/alerts/statistics");
  return response.data;
};

export const createSecurityAlert = async (data) => {
  const response = await api.post("/api/alerts/", data);
  return response.data;
};

export const updateAlertStatus = async (alertId, status) => {
  const response = await api.patch(
    `/api/alerts/${alertId}/status`,
    { status }
  );
  return response.data;
};

// Event Correlation
export const runCorrelation = async () => {
  const response = await api.post("/api/correlation/run");
  return response.data;
};

export const getCorrelatedIncidents = async (params = {}) => {
  const response = await api.get("/api/correlation/incidents", { params });
  return response.data;
};

export const getCorrelationStatistics = async () => {
  const response = await api.get("/api/correlation/statistics");
  return response.data;
};

export const getCorrelatedIncident = async (incidentId) => {
  const response = await api.get(
    `/api/correlation/incidents/${incidentId}`
  );
  return response.data;
};

export const updateCorrelatedIncident = async (incidentId, status) => {
  const response = await api.patch(
    `/api/correlation/incidents/${incidentId}/investigate`,
    { status }
  );
  return response.data;
};

export default api;