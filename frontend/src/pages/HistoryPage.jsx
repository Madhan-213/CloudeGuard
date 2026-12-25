import React, { useEffect, useState } from 'react'
import { FileJson, FileText, Eye } from 'lucide-react'
import { api } from '../api'
import { ScanStatusBadge, SimulatedBadge } from '../components/Badges'

export function HistoryPage({ onSelectScan, refreshToken = 0 }) {
  const [data, setData] = useState({ items: [], total: 0, page: 1, total_pages: 1 })
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    setLoading(true)
    api
      .listScans({ page: 1, page_size: 30 })
      .then(setData)
      .catch(() => setData({ items: [], total: 0, page: 1, total_pages: 1 }))
      .finally(() => setLoading(false))
  }, [refreshToken])

  return (
    <div className="cyber-card overflow-hidden">
      <div className="px-5 py-4 border-b border-borderSubtle flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Audit Scan History</h2>
          <p className="text-xs text-slate-400">Select any snapshot to inspect its findings or export reports.</p>
        </div>
        <span className="text-xs text-slate-400">{data.total} scan(s)</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-panelElevated/70 text-slate-400 uppercase tracking-wider text-[10px]">
            <tr>
              <th className="px-4 py-3">Scan ID</th>
              <th className="px-4 py-3">Mode</th>
              <th className="px-4 py-3">Account</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Score</th>
              <th className="px-4 py-3">Resources</th>
              <th className="px-4 py-3">Findings (C/H)</th>
              <th className="px-4 py-3">Duration</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderSubtle/70">
            {data.items.length === 0 ? (
              <tr>
                <td colSpan={9} className="px-4 py-10 text-center text-slate-400">
                  {loading ? 'Loading scan history...' : 'No audits recorded yet.'}
                </td>
              </tr>
            ) : (
              data.items.map((scan) => (
                <tr key={scan.id} className="hover:bg-panelElevated/50 transition">
                  <td className="px-4 py-3 font-mono text-slate-200">{scan.id}</td>
                  <td className="px-4 py-3"><SimulatedBadge isSimulated={scan.is_simulated} /></td>
                  <td className="px-4 py-3 font-mono text-slate-300">{scan.aws_account_id}</td>
                  <td className="px-4 py-3"><ScanStatusBadge status={scan.status} /></td>
                  <td className="px-4 py-3 font-bold text-cyber font-mono">{Math.round(scan.security_score)}</td>
                  <td className="px-4 py-3 text-slate-300">{scan.resources_scanned}</td>
                  <td className="px-4 py-3">
                    <span className="font-semibold text-slate-100">{scan.total_findings}</span>{' '}
                    <span className="text-slate-400">
                      (<span className="text-red-400">{scan.critical_count}</span>/<span className="text-orange-400">{scan.high_count}</span>)
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400">{scan.duration_seconds ?? '—'}s</td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1.5">
                      <button
                        onClick={() => onSelectScan(scan.id)}
                        className="p-1.5 rounded bg-panelElevated border border-borderSubtle hover:border-sky-400 text-slate-200"
                        title="Open in dashboard"
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => api.downloadReport(scan.id, 'json')}
                        className="p-1.5 rounded bg-panelElevated border border-borderSubtle hover:border-sky-400 text-sky-300"
                        title="Download JSON"
                      >
                        <FileJson className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => api.downloadReport(scan.id, 'html')}
                        className="p-1.5 rounded bg-panelElevated border border-borderSubtle hover:border-sky-400 text-emerald-300"
                        title="Download printable HTML"
                      >
                        <FileText className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
