import React, { useEffect, useState } from 'react'
import { Search, ChevronLeft, ChevronRight, RefreshCw } from 'lucide-react'
import { api } from '../api'
import { SeverityBadge, OutcomeBadge, SimulatedBadge } from '../components/Badges'

export function FindingsPage({ scanId, lockedService = null, title = 'Security Findings', subtitle = '', onSelectFinding, refreshToken = 0 }) {
  const [data, setData] = useState({ items: [], total: 0, page: 1, total_pages: 1 })
  const [loading, setLoading] = useState(false)
  const [filters, setFilters] = useState({
    service: lockedService || 'all',
    severity: 'all',
    outcome: lockedService ? 'all' : 'FAIL',
    region: 'all',
    search: '',
    page: 1,
    page_size: 20,
  })

  useEffect(() => {
    setFilters((prev) => ({ ...prev, service: lockedService || 'all', page: 1 }))
  }, [lockedService])

  const load = async () => {
    setLoading(true)
    try {
      const res = await api.listFindings({
        scan_id: scanId || undefined,
        service: lockedService || filters.service,
        severity: filters.severity,
        outcome: filters.outcome,
        region: filters.region,
        search: filters.search,
        page: filters.page,
        page_size: filters.page_size,
      })
      setData(res)
    } catch {
      setData({ items: [], total: 0, page: 1, total_pages: 1 })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [scanId, lockedService, filters.service, filters.severity, filters.outcome, filters.region, filters.page, refreshToken])

  const failCount = data.items.filter((f) => f.outcome === 'FAIL').length
  const passCount = data.items.filter((f) => f.outcome === 'PASS').length
  const critCount = data.items.filter((f) => f.outcome === 'FAIL' && f.severity === 'Critical').length
  const highCount = data.items.filter((f) => f.outcome === 'FAIL' && f.severity === 'High').length

  return (
    <div className="space-y-5">
      {lockedService && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="cyber-card p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">{lockedService} Checks (Page)</div>
            <div className="text-2xl font-bold text-slate-100 mt-1">{data.total}</div>
          </div>
          <div className="cyber-card p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Failing</div>
            <div className="text-2xl font-bold text-red-400 mt-1">{failCount}</div>
          </div>
          <div className="cyber-card p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Critical / High</div>
            <div className="text-2xl font-bold text-orange-400 mt-1">{critCount + highCount}</div>
          </div>
          <div className="cyber-card p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Passing</div>
            <div className="text-2xl font-bold text-emerald-400 mt-1">{passCount}</div>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="cyber-card p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={filters.search}
            onChange={(e) => setFilters({ ...filters, search: e.target.value })}
            onKeyDown={(e) => e.key === 'Enter' && load()}
            placeholder="Search resource, check ID, ARN, or issue..."
            className="w-full bg-obsidian border border-borderSubtle rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-400"
          />
        </div>

        {!lockedService && (
          <select
            value={filters.service}
            onChange={(e) => setFilters({ ...filters, service: e.target.value, page: 1 })}
            className="bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="all">All Services</option>
            {['S3', 'EC2', 'IAM', 'CloudTrail', 'GuardDuty', 'Config', 'SecurityHub', 'RDS', 'KMS'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        )}

        <select
          value={filters.severity}
          onChange={(e) => setFilters({ ...filters, severity: e.target.value, page: 1 })}
          className="bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Severities</option>
          {['Critical', 'High', 'Medium', 'Low', 'Informational'].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>

        <select
          value={filters.outcome}
          onChange={(e) => setFilters({ ...filters, outcome: e.target.value, page: 1 })}
          className="bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="all">All Outcomes</option>
          <option value="FAIL">FAIL</option>
          <option value="PASS">PASS</option>
          <option value="UNKNOWN">UNKNOWN</option>
          <option value="ERROR">ERROR</option>
        </select>

        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-sky-500/15 border border-sky-500/35 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Apply
        </button>
      </div>

      {/* Table */}
      <div className="cyber-card overflow-hidden">
        <div className="px-5 py-3 border-b border-borderSubtle flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
            {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
          </div>
          <span className="text-xs text-slate-400">{data.total} result(s)</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-panelElevated/70 text-slate-400 uppercase tracking-wider text-[10px]">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Outcome</th>
                <th className="px-4 py-3">Check</th>
                <th className="px-4 py-3">Issue</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">Region</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-borderSubtle/70">
              {data.items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-400">
                    {loading ? 'Loading findings...' : 'No findings match the current filters.'}
                  </td>
                </tr>
              ) : (
                data.items.map((f) => (
                  <tr
                    key={f.finding_id}
                    onClick={() => onSelectFinding(f)}
                    className="hover:bg-panelElevated/60 cursor-pointer transition"
                  >
                    <td className="px-4 py-3"><SeverityBadge severity={f.severity} /></td>
                    <td className="px-4 py-3"><OutcomeBadge outcome={f.outcome} /></td>
                    <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">{f.check_id}</td>
                    <td className="px-4 py-3 text-slate-100 font-medium max-w-md">
                      <div className="truncate">{f.title}</div>
                      {f.is_simulated && <span className="text-[10px] text-amber-400/90 font-mono">simulated</span>}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400 max-w-[200px] truncate">{f.resource_name}</td>
                    <td className="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">{f.region}</td>
                    <td className="px-4 py-3 font-mono font-bold text-cyber">{f.risk_score}</td>
                    <td className="px-4 py-3 text-slate-300 whitespace-nowrap">{f.status}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-5 py-3 border-t border-borderSubtle flex items-center justify-between text-xs text-slate-400">
          <span>Page {data.page} of {data.total_pages}</span>
          <div className="flex items-center gap-2">
            <button
              disabled={data.page <= 1}
              onClick={() => setFilters({ ...filters, page: filters.page - 1 })}
              className="p-1.5 rounded border border-borderSubtle disabled:opacity-40 hover:bg-panelElevated"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              disabled={data.page >= data.total_pages}
              onClick={() => setFilters({ ...filters, page: filters.page + 1 })}
              className="p-1.5 rounded border border-borderSubtle disabled:opacity-40 hover:bg-panelElevated"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
