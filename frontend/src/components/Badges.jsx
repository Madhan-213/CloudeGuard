import React from 'react'

const SEV_STYLES = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/35',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/35',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  Low: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/35',
  Informational: 'bg-slate-500/15 text-slate-300 border-slate-500/35',
}

const OUTCOME_STYLES = {
  PASS: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  FAIL: 'bg-red-500/15 text-red-400 border-red-500/30',
  UNKNOWN: 'bg-purple-500/15 text-purple-300 border-purple-500/35',
  ERROR: 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/35',
  NOT_APPLICABLE: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
}

const STATUS_STYLES = {
  completed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  completed_with_warnings: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  running: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  queued: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  failed: 'bg-red-500/15 text-red-400 border-red-500/30',
}

export function SeverityBadge({ severity }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border ${SEV_STYLES[severity] || SEV_STYLES.Informational}`}>
      {severity}
    </span>
  )
}

export function OutcomeBadge({ outcome }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border font-mono ${OUTCOME_STYLES[outcome] || OUTCOME_STYLES.UNKNOWN}`}>
      {outcome}
    </span>
  )
}

export function ScanStatusBadge({ status }) {
  const label = (status || '').replaceAll('_', ' ')
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-medium capitalize border ${STATUS_STYLES[status] || STATUS_STYLES.queued}`}>
      {label}
    </span>
  )
}

export function SimulatedBadge({ isSimulated }) {
  if (!isSimulated) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
        LIVE AWS
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/35">
      <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
      SIMULATED DEMO
    </span>
  )
}

export function ScoreRing({ score = 0, grade = 'N/A', size = 128 }) {
  const radius = (size - 16) / 2
  const circumference = 2 * Math.PI * radius
  const clamped = Math.max(0, Math.min(100, Number(score) || 0))
  const offset = circumference - (clamped / 100) * circumference
  const color = clamped >= 80 ? '#22c55e' : clamped >= 60 ? '#eab308' : clamped >= 40 ? '#f97316' : '#ef4444'

  return (
    <div className="relative flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} stroke="#1e2c48" strokeWidth="10" fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={color}
          strokeWidth="10"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.6s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold text-slate-50 leading-none">{Math.round(clamped)}</span>
        <span className="text-[11px] text-slate-400 mt-1 font-medium">Grade {grade}</span>
      </div>
    </div>
  )
}
