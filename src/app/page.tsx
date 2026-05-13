/**
 * DonScan — Frontend Layout & Dashboard
 *
 * Intelligent Vulnerability Discovery Platform
 * Built by Cysec Don | cysecdon@gmail.com
 */

"use client";

import React, { useState, useEffect, useCallback } from "react";
import {
  Shield,
  Scan,
  AlertTriangle,
  Server,
  FileText,
  Settings,
  Activity,
  ChevronRight,
  Clock,
  Globe,
  Zap,
  BarChart3,
  Bell,
  Menu,
  X,
  CheckCircle2,
  XCircle,
  Info,
} from "lucide-react";

/* ─── Types ────────────────────────────────────────────────────── */

interface VulnerabilityStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  withExploit: number;
  withPatch: number;
}

interface ScanRecord {
  id: string;
  name: string;
  target: string;
  scan_type: string;
  status: string;
  progress: number;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

interface SystemStats {
  scans: { total: number };
  assets: { total: number };
  vulnerabilities: VulnerabilityStats;
  users: { total: number };
}

/* ─── API Base ─────────────────────────────────────────────────── */

const API_BASE = "/api/v1";

async function fetchAPI<T>(endpoint: string): Promise<T> {
  const res = await fetch(`${API_BASE}${endpoint}`);
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  const json = await res.json();
  return json.data as T;
}

/* ─── Sidebar Navigation ──────────────────────────────────────── */

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: BarChart3 },
  { id: "scans", label: "Scans", icon: Scan },
  { id: "vulnerabilities", label: "Vulnerabilities", icon: AlertTriangle },
  { id: "assets", label: "Assets", icon: Server },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "settings", label: "Settings", icon: Settings },
];

/* ─── Severity Badge Component ─────────────────────────────────── */

function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: "bg-red-100 text-red-800 border-red-200",
    high: "bg-orange-100 text-orange-800 border-orange-200",
    medium: "bg-yellow-100 text-yellow-800 border-yellow-200",
    low: "bg-green-100 text-green-800 border-green-200",
    info: "bg-blue-100 text-blue-800 border-blue-200",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${colors[severity] || colors.info}`}
    >
      {severity.toUpperCase()}
    </span>
  );
}

/* ─── Status Badge Component ───────────────────────────────────── */

function StatusBadge({ status }: { status: string }) {
  const config: Record<string, { color: string; icon: React.ElementType }> = {
    running: { color: "text-blue-600 bg-blue-50 border-blue-200", icon: Activity },
    completed: { color: "text-green-600 bg-green-50 border-green-200", icon: CheckCircle2 },
    failed: { color: "text-red-600 bg-red-50 border-red-200", icon: XCircle },
    pending: { color: "text-yellow-600 bg-yellow-50 border-yellow-200", icon: Clock },
    cancelled: { color: "text-gray-600 bg-gray-50 border-gray-200", icon: XCircle },
  };
  const c = config[status] || config.pending;
  const Icon = c.icon;
  return (
    <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${c.color}`}>
      <Icon className="w-3 h-3" />
      {status.toUpperCase()}
    </span>
  );
}

/* ─── Stat Card Component ──────────────────────────────────────── */

function StatCard({
  title,
  value,
  icon: Icon,
  color,
  subtitle,
}: {
  title: string;
  value: number | string;
  icon: React.ElementType;
  color: string;
  subtitle?: string;
}) {
  return (
    <div className="bg-white rounded-xl border border-gray-200 p-5 shadow-sm hover:shadow-md transition-shadow">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm font-medium text-gray-500">{title}</p>
          <p className={`text-3xl font-bold mt-1 ${color}`}>{value}</p>
          {subtitle && <p className="text-xs text-gray-400 mt-1">{subtitle}</p>}
        </div>
        <div className={`p-3 rounded-lg ${color.replace("text-", "bg-").replace(/\d{3}$/, "100")}`}>
          <Icon className={`w-6 h-6 ${color}`} />
        </div>
      </div>
    </div>
  );
}

/* ─── Severity Chart (CSS-based) ───────────────────────────────── */

function SeverityChart({ stats }: { stats: VulnerabilityStats }) {
  const total = stats.total || 1;
  const items = [
    { label: "Critical", value: stats.critical, color: "bg-red-500" },
    { label: "High", value: stats.high, color: "bg-orange-500" },
    { label: "Medium", value: stats.medium, color: "bg-yellow-500" },
    { label: "Low", value: stats.low, color: "bg-green-500" },
    { label: "Info", value: stats.info, color: "bg-blue-500" },
  ];

  return (
    <div className="bg-white rounded-xl border border-gray-200 p-6 shadow-sm">
      <h3 className="text-lg font-semibold text-gray-900 mb-4">Vulnerability Distribution</h3>
      <div className="flex h-6 rounded-full overflow-hidden bg-gray-100">
        {items.map(
          (item) =>
            item.value > 0 && (
              <div
                key={item.label}
                className={`${item.color} transition-all duration-500`}
                style={{ width: `${(item.value / total) * 100}%` }}
                title={`${item.label}: ${item.value}`}
              />
            )
        )}
      </div>
      <div className="mt-4 space-y-2">
        {items.map((item) => (
          <div key={item.label} className="flex items-center justify-between text-sm">
            <div className="flex items-center gap-2">
              <div className={`w-3 h-3 rounded-full ${item.color}`} />
              <span className="text-gray-600">{item.label}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="font-semibold text-gray-900">{item.value}</span>
              <span className="text-gray-400">({((item.value / total) * 100).toFixed(1)}%)</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ─── New Scan Form ────────────────────────────────────────────── */

function NewScanForm({ onScanCreated }: { onScanCreated: () => void }) {
  const [target, setTarget] = useState("");
  const [scanType, setScanType] = useState("quick");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    setLoading(true);
    setError("");

    try {
      const res = await fetch(`${API_BASE}/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target.trim(), scan_type: scanType }),
      });
      if (!res.ok) {
        let errMsg = "Failed to create scan";
        try {
          const err = await res.json();
          errMsg = err.detail || errMsg;
        } catch {
          // response body was not valid JSON
        }
        throw new Error(errMsg);
      }
      setTarget("");
      onScanCreated();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to create scan");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="bg-white rounded-xl border border-gray-200 p-6 shadow-sm">
      <h3 className="text-lg font-semibold text-gray-900 mb-4 flex items-center gap-2">
        <Zap className="w-5 h-5 text-amber-500" />
        Launch New Scan
      </h3>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Target</label>
          <div className="relative">
            <Globe className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="IP, Domain, CIDR, or URL (e.g., 192.168.1.0/24)"
              className="w-full pl-10 pr-4 py-2.5 border border-gray-300 rounded-lg focus:ring-2 focus:ring-amber-500 focus:border-amber-500 outline-none text-sm"
            />
          </div>
        </div>
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Scan Type</label>
          <select
            value={scanType}
            onChange={(e) => setScanType(e.target.value)}
            className="w-full px-3 py-2.5 border border-gray-300 rounded-lg focus:ring-2 focus:ring-amber-500 focus:border-amber-500 outline-none text-sm"
          >
            <option value="quick">Quick Scan (Top ports)</option>
            <option value="full">Full Scan (All 65535 ports)</option>
            <option value="web">Web Application Scan</option>
            <option value="stealth">Stealth Scan</option>
            <option value="cve">CVE Focused Scan</option>
          </select>
        </div>
        {error && <p className="text-red-600 text-sm">{error}</p>}
        <button
          type="submit"
          disabled={loading || !target.trim()}
          className="w-full py-2.5 bg-gradient-to-r from-amber-500 to-orange-600 text-white font-semibold rounded-lg hover:from-amber-600 hover:to-orange-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-2"
        >
          {loading ? (
            <>
              <Activity className="w-4 h-4 animate-spin" />
              Starting Scan...
            </>
          ) : (
            <>
              <Scan className="w-4 h-4" />
              Start Scan
            </>
          )}
        </button>
      </form>
    </div>
  );
}

/* ─── Recent Scans Table ───────────────────────────────────────── */

function RecentScans({ scans }: { scans: ScanRecord[] }) {
  if (scans.length === 0) {
    return (
      <div className="bg-white rounded-xl border border-gray-200 p-6 shadow-sm text-center text-gray-400">
        <Scan className="w-12 h-12 mx-auto mb-3 opacity-30" />
        <p>No scans yet. Launch your first scan above!</p>
      </div>
    );
  }

  return (
    <div className="bg-white rounded-xl border border-gray-200 shadow-sm overflow-hidden">
      <div className="p-5 border-b border-gray-100">
        <h3 className="text-lg font-semibold text-gray-900 flex items-center gap-2">
          <Clock className="w-5 h-5 text-gray-500" />
          Recent Scans
        </h3>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="bg-gray-50 text-left">
              <th className="px-5 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Target</th>
              <th className="px-5 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Type</th>
              <th className="px-5 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Status</th>
              <th className="px-5 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Progress</th>
              <th className="px-5 py-3 text-xs font-semibold text-gray-500 uppercase tracking-wider">Date</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100">
            {scans.map((scan) => (
              <tr key={scan.id} className="hover:bg-gray-50 transition-colors">
                <td className="px-5 py-3">
                  <div className="flex items-center gap-2">
                    <Globe className="w-4 h-4 text-gray-400" />
                    <span className="font-medium text-gray-900 text-sm">{scan.target}</span>
                  </div>
                </td>
                <td className="px-5 py-3 text-sm text-gray-600 capitalize">{scan.scan_type}</td>
                <td className="px-5 py-3"><StatusBadge status={scan.status} /></td>
                <td className="px-5 py-3">
                  <div className="flex items-center gap-2">
                    <div className="flex-1 h-2 bg-gray-200 rounded-full overflow-hidden max-w-[100px]">
                      <div
                        className="h-full bg-amber-500 rounded-full transition-all duration-300"
                        style={{ width: `${scan.progress}%` }}
                      />
                    </div>
                    <span className="text-xs text-gray-500">{Number(scan.progress).toFixed(0)}%</span>
                  </div>
                </td>
                <td className="px-5 py-3 text-sm text-gray-500">
                  {new Date(scan.created_at).toLocaleDateString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ─── Main Dashboard ───────────────────────────────────────────── */

export default function DonScanDashboard() {
  const [activePage, setActivePage] = useState("dashboard");
  const [systemStats, setSystemStats] = useState<SystemStats | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [loading, setLoading] = useState(true);

  const loadData = useCallback(async () => {
    try {
      const [statsData, scansData] = await Promise.all([
        fetchAPI<SystemStats>("/system/stats"),
        fetchAPI<{ items: ScanRecord[] }>("/scans?page_size=10"),
      ]);
      setSystemStats(statsData);
      setScans(scansData.items || []);
    } catch (err) {
      console.error("Failed to load dashboard data:", err);
      // Use demo data if API is not available
      setSystemStats({
        scans: { total: 24 },
        assets: { total: 156 },
        vulnerabilities: {
          total: 89,
          critical: 7,
          high: 18,
          medium: 34,
          low: 22,
          info: 8,
          withExploit: 12,
          withPatch: 45,
        },
        users: { total: 5 },
      });
      setScans([
        {
          id: "1",
          name: "Network Sweep",
          target: "192.168.1.0/24",
          scan_type: "quick",
          status: "completed",
          progress: 100,
          started_at: new Date().toISOString(),
          completed_at: new Date().toISOString(),
          created_at: new Date().toISOString(),
        },
        {
          id: "2",
          name: "Web App Scan",
          target: "example.com",
          scan_type: "web",
          status: "running",
          progress: 67,
          started_at: new Date().toISOString(),
          completed_at: null,
          created_at: new Date().toISOString(),
        },
        {
          id: "3",
          name: "Full Audit",
          target: "10.0.0.5",
          scan_type: "full",
          status: "pending",
          progress: 0,
          started_at: null,
          completed_at: null,
          created_at: new Date().toISOString(),
        },
      ]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const vulnStats = systemStats?.vulnerabilities || {
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    withExploit: 0,
    withPatch: 0,
  };

  return (
    <div className="min-h-screen bg-gray-50 flex">
      {/* ── Sidebar ──────────────────────────────────────────── */}
      <aside
        className={`${sidebarOpen ? "w-64" : "w-0 -ml-64"} bg-gradient-to-b from-gray-900 to-gray-800 text-white transition-all duration-300 flex-shrink-0 flex flex-col`}
      >
        {/* Logo */}
        <div className="p-5 border-b border-gray-700">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-amber-500 rounded-lg">
              <Shield className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="font-bold text-lg tracking-tight">DonScan</h1>
              <p className="text-xs text-gray-400">Vulnerability Platform</p>
            </div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              onClick={() => setActivePage(item.id)}
              className={`w-full flex items-center gap-3 px-4 py-2.5 rounded-lg text-sm font-medium transition-all ${
                activePage === item.id
                  ? "bg-amber-500 text-white"
                  : "text-gray-300 hover:bg-gray-700 hover:text-white"
              }`}
            >
              <item.icon className="w-5 h-5" />
              {item.label}
            </button>
          ))}
        </nav>

        {/* Creator Credit */}
        <div className="p-4 border-t border-gray-700">
          <p className="text-xs text-gray-500">Built by</p>
          <p className="text-sm font-semibold text-gray-300">Cysec Don</p>
          <p className="text-xs text-gray-500">cysecdon@gmail.com</p>
        </div>
      </aside>

      {/* ── Main Content ─────────────────────────────────────── */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="bg-white border-b border-gray-200 px-6 py-3 flex items-center justify-between shadow-sm">
          <div className="flex items-center gap-4">
            <button
              onClick={() => setSidebarOpen(!sidebarOpen)}
              className="p-2 rounded-lg hover:bg-gray-100 text-gray-600"
            >
              {sidebarOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
            <h2 className="text-lg font-semibold text-gray-900 capitalize">{activePage}</h2>
          </div>
          <div className="flex items-center gap-3">
            <button className="p-2 rounded-lg hover:bg-gray-100 text-gray-600 relative">
              <Bell className="w-5 h-5" />
              {vulnStats.critical > 0 && (
                <span className="absolute -top-0.5 -right-0.5 w-4 h-4 bg-red-500 text-white text-[10px] font-bold rounded-full flex items-center justify-center">
                  {vulnStats.critical}
                </span>
              )}
            </button>
            <div className="w-8 h-8 bg-amber-500 rounded-full flex items-center justify-center text-white font-bold text-sm">
              D
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 p-6 overflow-y-auto">
          {loading ? (
            <div className="flex items-center justify-center h-64">
              <Activity className="w-8 h-8 text-amber-500 animate-spin" />
            </div>
          ) : (
            <>
              {/* Stats Row */}
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
                <StatCard
                  title="Total Scans"
                  value={systemStats?.scans.total || 0}
                  icon={Scan}
                  color="text-blue-600"
                  subtitle="All time"
                />
                <StatCard
                  title="Discovered Assets"
                  value={systemStats?.assets.total || 0}
                  icon={Server}
                  color="text-emerald-600"
                  subtitle="Tracked hosts"
                />
                <StatCard
                  title="Vulnerabilities"
                  value={vulnStats.total}
                  icon={AlertTriangle}
                  color="text-red-600"
                  subtitle={`${vulnStats.critical} critical`}
                />
                <StatCard
                  title="Exploit Available"
                  value={vulnStats.withExploit}
                  icon={Zap}
                  color="text-orange-600"
                  subtitle={`${vulnStats.withPatch} have patches`}
                />
              </div>

              {/* Main Grid */}
              <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
                {/* Left Column: Scan Form + Severity Chart */}
                <div className="xl:col-span-1 space-y-6">
                  <NewScanForm onScanCreated={loadData} />
                  <SeverityChart stats={vulnStats} />
                </div>

                {/* Right Column: Recent Scans */}
                <div className="xl:col-span-2">
                  <RecentScans scans={scans} />
                </div>
              </div>

              {/* Vulnerability Breakdown */}
              <div className="mt-6 grid grid-cols-1 md:grid-cols-5 gap-4">
                {[
                  { label: "Critical", value: vulnStats.critical, color: "from-red-500 to-red-700", icon: AlertTriangle },
                  { label: "High", value: vulnStats.high, color: "from-orange-500 to-orange-700", icon: AlertTriangle },
                  { label: "Medium", value: vulnStats.medium, color: "from-yellow-500 to-yellow-700", icon: Info },
                  { label: "Low", value: vulnStats.low, color: "from-green-500 to-green-700", icon: CheckCircle2 },
                  { label: "Info", value: vulnStats.info, color: "from-blue-500 to-blue-700", icon: Info },
                ].map((item) => (
                  <div
                    key={item.label}
                    className={`bg-gradient-to-br ${item.color} rounded-xl p-5 text-white shadow-lg`}
                  >
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm opacity-80">{item.label}</p>
                        <p className="text-3xl font-bold mt-1">{item.value}</p>
                      </div>
                      <item.icon className="w-8 h-8 opacity-60" />
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </main>

        {/* Footer */}
        <footer className="bg-white border-t border-gray-200 px-6 py-3 text-center text-sm text-gray-400">
          DonScan — Intelligent Vulnerability Discovery Platform | Built by{" "}
          <span className="font-semibold text-gray-600">Cysec Don</span> |{" "}
          <a href="mailto:cysecdon@gmail.com" className="text-amber-600 hover:underline">
            cysecdon@gmail.com
          </a>
        </footer>
      </div>
    </div>
  );
}
