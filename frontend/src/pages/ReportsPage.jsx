import React, { useEffect, useState } from 'react'
import { FileJson, FileText, Download, Scale } from 'lucide-react'
import { api } from '../api'
import { SimulatedBadge, ScanStatusBadge } from '../components/Badges'

export function ReportsPage({ summary }) {
  const [scans, setScans] = useState([])
  const [downloading, setDownloading] = useState('')

  useEffect(() => {
    api.listScans({ page: 1, page_size: 20 }).then((r) => setScans(r.items || [])).catch(() => {})
  }, [])

  const handleDownload = async (scanId, fmt) => {
    setDownloading(`${scanId}-${fmt}`)
    try {
      await api.downloadReport(scanId, fmt)
    } finally {
      setDownloading('')
    }
  }

  return (
    <div className="space-y-6">
      <div className="cyber-card p-5">
        <h2 className="text-base font-semibold text-slate-100">Audit Reports &amp; Compliance Alignment</h2>
        <p className="text-xs text-slate-400 mt-1">
          Reports include executive summary, audit scope, account metadata, score breakdown, severity distribution, resource inventory, masked technical evidence, prioritized remediation, compliance alignment, limitations, and printable PDF-ready CSS.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {scans.filter((s) => s.status.startsWith('completed')).map((scan) => (
          <div key={scan.id} className="cyber-card p-5 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="font-mono text-sm font-semibold text-slate-100">{scan.id}</div>
                <div className="text-xs text-slate-400 mt-0.5">
                  Account {scan.aws_account_id} · Score <strong className="text-cyber">{Math.round(scan.security_score)}/100</strong>
                </div>
              </div>
              <SimulatedBadge isSimulated={scan.is_simulated} />
            </div>
            <div className="flex items-center gap-3 text-xs text-slate-300">
              <ScanStatusBadge status={scan.status} />
              <span>{scan.resources_scanned} resources</span>
              <span>{scan.total_findings} findings</span>
            </div>
            <div className="flex items-center gap-2 pt-2 border-t border-borderSubtle">
              <button
                onClick={() => handleDownload(scan.id, 'html')}
                disabled={downloading === `${scan.id}-html`}
                className="flex-1 inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-sky-500/15 border border-sky-500/40 hover:bg-sky-500/25 text-xs font-semibold text-sky-200 transition"
              >
                <FileText className="w-4 h-4" /> Printable HTML
              </button>
              <button
                onClick={() => handleDownload(scan.id, 'json')}
                disabled={downloading === `${scan.id}-json`}
                className="flex-1 inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-panelElevated border border-borderSubtle hover:border-slate-500 text-xs font-semibold text-slate-200 transition"
              >
                <FileJson className="w-4 h-4 text-cyber" /> JSON Export
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Compliance alignment summary from active scan */}
      {summary?.compliance_summary?.length > 0 && (
        <div className="cyber-card overflow-hidden">
          <div className="px-5 py-4 border-b border-borderSubtle flex items-center gap-2">
            <Scale className="w-4 h-4 text-cyber" />
            <h3 className="text-sm font-semibold text-slate-100">Compliance Alignment Overview (Active Scan)</h3>
          </div>
          <p className="px-5 py-2 text-[11px] text-slate-400 bg-obsidian/60 border-b border-borderSubtle">
            Informational alignment references only (CIS AWS Foundations Benchmark v3.0, AWS Well-Architected Security Pillar, NIST CSF v2.0, ISO/IEC 27001:2022 Annex A). Not a formal certification.
          </p>
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs">
              <thead className="bg-panelElevated/70 text-slate-400 text-[10px] uppercase">
                <tr>
                  <th className="px-4 py-2.5">Framework</th>
                  <th className="px-4 py-2.5">Control</th>
                  <th className="px-4 py-2.5">Title</th>
                  <th className="px-4 py-2.5">Pass</th>
                  <th className="px-4 py-2.5">Fail</th>
                  <th className="px-4 py-2.5">Unk/Err</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-borderSubtle/60">
                {summary.compliance_summary.map((c, i) => (
                  <tr key={i}>
                    <td className="px-4 py-2 text-slate-300">{c.framework}</td>
                    <td className="px-4 py-2 font-mono text-sky-300">{c.control}</td>
                    <td className="px-4 py-2 text-slate-200">{c.title}</td>
                    <td className="px-4 py-2 text-emerald-400 font-mono">{c.pass_count}</td>
                    <td className="px-4 py-2 text-red-400 font-mono">{c.fail_count}</td>
                    <td className="px-4 py-2 text-purple-300 font-mono">{c.unknown_count + c.error_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
