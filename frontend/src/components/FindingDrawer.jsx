import React, { useState } from 'react'
import { X, ShieldAlert, CheckCircle2, FileCode2, Scale } from 'lucide-react'
import { SeverityBadge, OutcomeBadge, SimulatedBadge } from './Badges'
import { api } from '../api'

export function FindingDrawer({ finding, onClose, onUpdated }) {
  const [updating, setUpdating] = useState(false)
  const [error, setError] = useState('')

  if (!finding) return null

  const handleStatusChange = async (newStatus) => {
    setUpdating(true)
    setError('')
    try {
      const updated = await api.updateFindingStatus(finding.finding_id, newStatus)
      onUpdated?.(updated)
    } catch (err) {
      setError(err.message)
    } finally {
      setUpdating(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="w-full max-w-2xl h-full bg-panel border-l border-borderSubtle overflow-y-auto flex flex-col">
        <div className="sticky top-0 z-10 bg-panel/95 backdrop-blur border-b border-borderSubtle px-6 py-4 flex items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center gap-2 flex-wrap">
              <SeverityBadge severity={finding.severity} />
              <OutcomeBadge outcome={finding.outcome} />
              <SimulatedBadge isSimulated={finding.is_simulated} />
              <span className="text-xs font-mono text-slate-400">{finding.check_id}</span>
            </div>
            <h2 className="text-lg font-semibold text-slate-100 leading-snug">{finding.title}</h2>
          </div>
          <button onClick={onClose} className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-panelElevated">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6 flex-1">
          {/* Key Metadata */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="cyber-card p-3">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Risk Score</div>
              <div className="text-xl font-bold text-cyber mt-0.5">{finding.risk_score}<span className="text-xs text-slate-400">/100</span></div>
            </div>
            <div className="cyber-card p-3">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Service</div>
              <div className="text-sm font-semibold text-slate-100 mt-1">{finding.service}</div>
            </div>
            <div className="cyber-card p-3">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Region</div>
              <div className="text-sm font-mono text-slate-200 mt-1">{finding.region}</div>
            </div>
            <div className="cyber-card p-3">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Confidence</div>
              <div className="text-sm capitalize text-slate-200 mt-1">{finding.confidence}</div>
            </div>
          </div>

          {/* Triage Status */}
          <div className="cyber-card p-4 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">Finding Triage Status</span>
              <span className="text-xs text-slate-400 font-mono">{finding.finding_id}</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {['Open', 'Acknowledged', 'Resolved', 'Suppressed'].map((st) => (
                <button
                  key={st}
                  disabled={updating}
                  onClick={() => handleStatusChange(st)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
                    finding.status === st
                      ? 'bg-sky-500/20 border-sky-400 text-sky-200'
                      : 'bg-panelElevated border-borderSubtle text-slate-300 hover:border-slate-500'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
            {error && <p className="text-xs text-red-400">{error}</p>}
          </div>

          {/* Resource */}
          <div className="space-y-1.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Affected Resource</h3>
            <div className="cyber-card p-3 font-mono text-xs text-slate-200 break-all space-y-1">
              <div><span className="text-slate-500">Name:</span> {finding.resource_name}</div>
              <div><span className="text-slate-500">ID:</span> {finding.resource_id}</div>
              <div><span className="text-slate-500">ARN:</span> {finding.resource_arn || 'N/A'}</div>
              <div><span className="text-slate-500">Exposure:</span> {finding.exposure_type}</div>
            </div>
          </div>

          {/* Description & Impact */}
          <div className="space-y-3">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-orange-400" /> Technical Analysis &amp; Impact
              </h3>
              <p className="text-sm text-slate-200 leading-relaxed">{finding.description}</p>
              <p className="text-sm text-amber-200/90 mt-2 bg-amber-500/10 border border-amber-500/25 rounded-lg p-3">
                <strong>Business Impact:</strong> {finding.business_impact}
              </p>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Remediation Recommendation
              </h3>
              <p className="text-sm text-emerald-100/90 bg-emerald-500/10 border border-emerald-500/25 rounded-lg p-3 leading-relaxed">
                {finding.remediation}
              </p>
            </div>
          </div>

          {/* Risk Score Formula */}
          {finding.risk_factors?.formula && (
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1">Risk Score Calculation</h3>
              <div className="bg-obsidian border border-borderSubtle rounded-lg p-3 font-mono text-xs text-sky-300">
                {finding.risk_factors.formula}
              </div>
            </div>
          )}

          {/* Compliance Refs */}
          {finding.compliance_refs?.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                <Scale className="w-3.5 h-3.5 text-cyber" /> Compliance Alignment (Informational)
              </h3>
              <div className="space-y-1.5">
                {finding.compliance_refs.map((ref, idx) => (
                  <div key={idx} className="cyber-card px-3 py-2 flex items-center justify-between gap-3 text-xs">
                    <span className="text-slate-300">{ref.framework}</span>
                    <span className="font-mono text-sky-300 font-semibold">{ref.control}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Technical Evidence */}
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
              <FileCode2 className="w-3.5 h-3.5 text-slate-400" /> Technical Evidence (Masked)
            </h3>
            <pre className="bg-obsidian border border-borderSubtle rounded-lg p-3 font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
              {JSON.stringify(finding.evidence, null, 2)}
            </pre>
          </div>
        </div>
      </div>
    </div>
  )
}
