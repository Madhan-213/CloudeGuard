import React from 'react'
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  AreaChart,
  Area,
  Cell,
} from 'recharts'
import {
  ShieldAlert,
  Layers,
  AlertTriangle,
  Download,
  FileJson,
  FileText,
  ArrowRight,
  Info,
} from 'lucide-react'
import { ScoreRing, SeverityBadge, SimulatedBadge, ScanStatusBadge } from '../components/Badges'
import { api } from '../api'

const SEV_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#22c55e',
  Informational: '#64748b',
}

export function OverviewPage({ summary, onSelectFinding, onNavigate, onSelectScan }) {
  if (!summary || !summary.has_data) {
    return (
      <div className="cyber-card p-10 text-center space-y-4">
        <ShieldAlert className="w-12 h-12 text-cyber mx-auto" />
        <h2 className="text-xl font-semibold text-slate-100">No Audit Data Available Yet</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Launch a simulated Demo Audit or connect your read-only AWS account to analyze S3, EC2, IAM, and governance controls.
        </p>
        <button
          onClick={() => onNavigate('scanner')}
          className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-sm transition"
        >
          Open Security Scanner
        </button>
      </div>
    )
  }

  const grade = summary.score_breakdown?.grade || 'N/A'
  const critCount = summary.findings_by_severity?.find((x) => x.severity === 'Critical')?.count || 0
  const highCount = summary.findings_by_severity?.find((x) => x.severity === 'High')?.count || 0

  return (
    <div className="space-y-6">
      {/* Banner */}
      {summary.is_simulated && (
        <div className="flex items-center justify-between gap-3 px-4 py-3 rounded-xl bg-amber-500/10 border border-amber-500/35 text-amber-200 text-sm">
          <div className="flex items-center gap-2.5">
            <Info className="w-4 h-4 shrink-0 text-amber-400" />
            <span>
              Viewing a <strong>Simulated Demo Audit</strong> (Account <code className="font-mono">{summary.aws_account_id}</code>). Connect an AWS account in AWS Connection to scan live infrastructure.
            </span>
          </div>
          <button
            onClick={() => onNavigate('connection')}
            className="shrink-0 text-xs font-semibold text-amber-300 hover:text-amber-100 underline"
          >
            Connect AWS
          </button>
        </div>
      )}

      {/* Top Action Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 flex-wrap">
          <SimulatedBadge isSimulated={summary.is_simulated} />
          <span className="text-xs font-mono text-slate-400">
            Scan: {summary.active_scan_id} · Account: {summary.aws_account_id}
          </span>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => api.downloadReport(summary.active_scan_id, 'json')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-panelElevated border border-borderSubtle hover:border-sky-400/60 text-xs font-medium text-slate-200 transition"
          >
            <FileJson className="w-3.5 h-3.5 text-sky-400" /> Download JSON
          </button>
          <button
            onClick={() => api.downloadReport(summary.active_scan_id, 'html')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-500/15 border border-sky-500/40 hover:bg-sky-500/25 text-xs font-medium text-sky-200 transition"
          >
            <FileText className="w-3.5 h-3.5 text-sky-300" /> HTML Report
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="cyber-card cyber-card-glow p-5 flex items-center gap-5">
          <ScoreRing score={summary.security_score} grade={grade} size={96} />
          <div>
            <div className="text-xs font-medium uppercase tracking-wider text-slate-400">Security Score</div>
            <div className="text-sm text-slate-300 mt-1">
              Pass rate: <strong className="text-emerald-400">{summary.score_breakdown?.pass_rate ?? 0}%</strong>
            </div>
            <div className="text-xs text-slate-500 mt-1">
              Penalty: -{summary.score_breakdown?.severity_penalty ?? 0}
              {summary.score_breakdown?.coverage_penalty > 0 && ` / -${summary.score_breakdown.coverage_penalty} cov.`}
            </div>
          </div>
        </div>

        <div className="cyber-card p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">Resources Scanned</span>
            <Layers className="w-4 h-4 text-cyber" />
          </div>
          <div className="text-3xl font-bold text-slate-50 mt-2">{summary.resources_scanned}</div>
          <div className="text-xs text-slate-400 mt-1">
            {summary.total_checks} checks evaluated across {summary.regions?.length || 0} region(s)
          </div>
        </div>

        <div className="cyber-card p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">Total Findings</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-bold text-slate-50 mt-2">{summary.total_findings}</div>
          <div className="text-xs text-slate-400 mt-1">
            <span className="text-emerald-400">{summary.passed_checks} passed</span> ·{' '}
            <span className="text-purple-300">{summary.unknown_checks + summary.error_checks} unknown/error</span>
          </div>
        </div>

        <div className="cyber-card p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">Critical &amp; High Risk</span>
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-3xl font-bold text-red-400 mt-2">{summary.critical_and_high_count}</div>
          <div className="text-xs text-slate-400 mt-1">
            <span className="text-red-400 font-semibold">{critCount} Critical</span> ·{' '}
            <span className="text-orange-400 font-semibold">{highCount} High</span>
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Findings by Severity */}
        <div className="cyber-card p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Findings by Severity</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.findings_by_severity} margin={{ top: 5, right: 16, left: -16, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2c48" vertical={false} />
                <XAxis dataKey="severity" tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={{ stroke: '#1e2c48' }} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={{ stroke: '#1e2c48' }} />
                <Tooltip
                  contentStyle={{ background: '#0d1424', border: '1px solid #1e2c48', borderRadius: 8, color: '#e2e8f0' }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {(summary.findings_by_severity || []).map((entry, idx) => (
                    <Cell key={idx} fill={SEV_COLORS[entry.severity] || '#38bdf8'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Findings by AWS Service */}
        <div className="cyber-card p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Findings by AWS Service</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.findings_by_service} layout="vertical" margin={{ top: 5, right: 16, left: 24, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2c48" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} />
                <YAxis type="category" dataKey="service" tick={{ fill: '#cbd5e1', fontSize: 12 }} width={80} />
                <Tooltip
                  contentStyle={{ background: '#0d1424', border: '1px solid #1e2c48', borderRadius: 8, color: '#e2e8f0' }}
                />
                <Bar dataKey="critical" stackId="a" fill="#ef4444" name="Critical" />
                <Bar dataKey="high" stackId="a" fill="#f97316" name="High" />
                <Bar dataKey="medium" stackId="a" fill="#eab308" name="Medium" />
                <Bar dataKey="low" stackId="a" fill="#22c55e" name="Low" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Trend & Recent History */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="cyber-card p-5 lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Security Posture Trend</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={summary.posture_trends} margin={{ top: 8, right: 16, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2c48" vertical={false} />
                <XAxis dataKey="date" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ background: '#0d1424', border: '1px solid #1e2c48', borderRadius: 8, color: '#e2e8f0' }}
                />
                <Area type="monotone" dataKey="score" stroke="#38bdf8" strokeWidth={2} fill="url(#scoreGrad)" name="Score" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card p-5 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-200">Recent Audit History</h3>
            <button onClick={() => onNavigate('history')} className="text-xs text-cyber hover:underline flex items-center gap-1">
              All <ArrowRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2 flex-1">
            {(summary.recent_scans || []).map((scan) => (
              <button
                key={scan.id}
                onClick={() => onSelectScan(scan.id)}
                className="w-full text-left p-2.5 rounded-lg bg-panelElevated/60 hover:bg-panelElevated border border-borderSubtle transition flex items-center justify-between gap-2"
              >
                <div className="min-w-0">
                  <div className="font-mono text-xs text-slate-200 truncate">{scan.id}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{scan.total_findings} findings · {scan.resources_scanned} res</div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-sm font-bold text-cyber">{Math.round(scan.security_score)}</div>
                  <ScanStatusBadge status={scan.status} />
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Top Findings Table */}
      <div className="cyber-card overflow-hidden">
        <div className="px-5 py-4 border-b border-borderSubtle flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-200">Highest Priority Findings</h3>
          <button onClick={() => onNavigate('findings')} className="text-xs text-cyber hover:underline flex items-center gap-1">
            View all findings <ArrowRight className="w-3 h-3" />
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-panelElevated/70 text-slate-400 uppercase tracking-wider text-[10px]">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Check</th>
                <th className="px-4 py-3">Issue</th>
                <th className="px-4 py-3">Service</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/70">
              {(summary.top_findings || []).map((f) => (
                <tr
                  key={f.finding_id}
                  onClick={() => onSelectFinding(f)}
                  className="hover:bg-panelElevated/60 cursor-pointer transition"
                >
                  <td className="px-4 py-3"><SeverityBadge severity={f.severity} /></td>
                  <td className="px-4 py-3 font-mono text-slate-300">{f.check_id}</td>
                  <td className="px-4 py-3 text-slate-100 font-medium max-w-sm truncate">{f.title}</td>
                  <td className="px-4 py-3 text-slate-300">{f.service}</td>
                  <td className="px-4 py-3 font-mono text-slate-400 max-w-xs truncate">{f.resource_name}</td>
                  <td className="px-4 py-3 font-mono font-semibold text-cyber">{f.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Coverage warnings */}
      {summary.coverage_warnings?.length > 0 && (
        <div className="cyber-card p-4 border-purple-500/35 bg-purple-500/5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-purple-300 mb-2">
            Coverage Warnings ({summary.coverage_warnings.length})
          </h3>
          <div className="space-y-1 text-xs text-slate-300 font-mono">
            {summary.coverage_warnings.slice(0, 6).map((w, i) => (
              <div key={i}>[{w.service} / {w.region}] {w.operation}: {w.error_code} — {w.message}</div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
