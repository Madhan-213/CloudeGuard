import React, { useState } from 'react'
import { Play, Radar, CheckSquare, Square, Loader2, ShieldAlert } from 'lucide-react'
import { api } from '../api'

const ALL_REGIONS = ['us-east-1', 'us-west-2', 'eu-west-1', 'eu-central-1', 'ap-south-1', 'ap-southeast-1']
const ALL_SERVICES = ['S3', 'EC2', 'IAM', 'CloudTrail', 'GuardDuty', 'Config', 'SecurityHub', 'RDS', 'KMS']

export function ScannerPage({ activeScan, onScanStarted }) {
  const [mode, setMode] = useState('demo')
  const [regions, setRegions] = useState(['us-east-1', 'us-west-2', 'ap-south-1'])
  const [services, setServices] = useState([...ALL_SERVICES])
  const [profileName, setProfileName] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  const toggle = (list, setList, value) => {
    setList(list.includes(value) ? list.filter((x) => x !== value) : [...list, value])
  }

  const handleLaunch = async (e) => {
    e.preventDefault()
    if (regions.length === 0 || services.length === 0) {
      setError('Select at least one region and one AWS service.')
      return
    }
    setSubmitting(true)
    setError('')
    try {
      const payload = { mode, regions, services }
      if (mode === 'live') {
        payload.aws_config = {
          auth_method: profileName ? 'profile' : 'default_chain',
          profile_name: profileName || undefined,
          region: regions[0],
        }
      }
      const scan = await api.startScan(payload)
      onScanStarted?.(scan)
    } catch (err) {
      setError(err.message)
    } finally {
      setSubmitting(false)
    }
  }

  const isRunning = activeScan && (activeScan.status === 'queued' || activeScan.status === 'running')

  return (
    <div className="max-w-4xl space-y-6">
      {isRunning && (
        <div className="cyber-card cyber-card-glow p-5 space-y-3 border-sky-400/40">
          <div className="flex items-center justify-between text-sm">
            <span className="flex items-center gap-2 text-sky-300 font-semibold">
              <Loader2 className="w-4 h-4 animate-spin" /> Scan in progress: <code className="font-mono">{activeScan.id}</code>
            </span>
            <span className="font-mono text-cyber font-bold">{activeScan.progress}%</span>
          </div>
          <div className="w-full h-2.5 bg-obsidian rounded-full overflow-hidden border border-borderSubtle">
            <div
              className="h-full bg-gradient-to-r from-sky-500 to-cyan-300 transition-all duration-300"
              style={{ width: `${activeScan.progress}%` }}
            />
          </div>
          <div className="text-xs text-slate-400">{activeScan.current_step}</div>
        </div>
      )}

      <form onSubmit={handleLaunch} className="cyber-card p-6 space-y-6">
        <div className="flex items-center gap-2.5">
          <Radar className="w-5 h-5 text-cyber" />
          <h2 className="text-lg font-semibold text-slate-100">Launch Security Audit Scan</h2>
        </div>

        {/* Mode Selection */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={() => setMode('demo')}
            className={`text-left p-4 rounded-xl border transition ${
              mode === 'demo'
                ? 'bg-amber-500/10 border-amber-400/60 text-slate-100'
                : 'bg-panelElevated border-borderSubtle text-slate-400 hover:border-slate-500'
            }`}
          >
            <div className="font-semibold text-sm flex items-center justify-between">
              <span>Simulated Demo Environment</span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/20 text-amber-300">OFFLINE</span>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Runs the real CloudGuard evaluation engine over fictional AWS inventory (123456789012). Clearly labelled as simulated.
            </p>
          </button>

          <button
            type="button"
            onClick={() => setMode('live')}
            className={`text-left p-4 rounded-xl border transition ${
              mode === 'live'
                ? 'bg-emerald-500/10 border-emerald-400/60 text-slate-100'
                : 'bg-panelElevated border-borderSubtle text-slate-400 hover:border-slate-500'
            }`}
          >
            <div className="font-semibold text-sm flex items-center justify-between">
              <span>Live AWS Account</span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300">READ-ONLY</span>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Uses paginated Boto3 read-only calls via your configured AWS profile, IAM role, or credential chain.
            </p>
          </button>
        </div>

        {mode === 'live' && (
          <label className="block space-y-1.5 text-xs">
            <span className="text-slate-400 font-medium">AWS CLI Profile Name (leave empty to use default credential chain / IAM role)</span>
            <input
              type="text"
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              placeholder="audit-profile"
              className="w-full max-w-md bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-400"
            />
          </label>
        )}

        {/* Regions */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">Target AWS Regions</span>
            <button type="button" onClick={() => setRegions([...ALL_REGIONS])} className="text-xs text-cyber hover:underline">Select all</button>
          </div>
          <div className="flex flex-wrap gap-2">
            {ALL_REGIONS.map((r) => {
              const selected = regions.includes(r)
              return (
                <button
                  key={r}
                  type="button"
                  onClick={() => toggle(regions, setRegions, r)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition flex items-center gap-1.5 ${
                    selected
                      ? 'bg-sky-500/15 border-sky-400/60 text-sky-200'
                      : 'bg-panelElevated border-borderSubtle text-slate-400 hover:border-slate-500'
                  }`}
                >
                  {selected ? <CheckSquare className="w-3.5 h-3.5" /> : <Square className="w-3.5 h-3.5" />}
                  {r}
                </button>
              )
            })}
          </div>
        </div>

        {/* Services */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">Security Audit Modules</span>
            <button type="button" onClick={() => setServices([...ALL_SERVICES])} className="text-xs text-cyber hover:underline">Select all</button>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-2">
            {ALL_SERVICES.map((svc) => {
              const selected = services.includes(svc)
              return (
                <button
                  key={svc}
                  type="button"
                  onClick={() => toggle(services, setServices, svc)}
                  className={`px-3 py-2 rounded-lg text-xs font-medium border transition flex items-center gap-2 ${
                    selected
                      ? 'bg-sky-500/15 border-sky-400/60 text-sky-200'
                      : 'bg-panelElevated border-borderSubtle text-slate-400 hover:border-slate-500'
                  }`}
                >
                  {selected ? <CheckSquare className="w-3.5 h-3.5 shrink-0" /> : <Square className="w-3.5 h-3.5 shrink-0" />}
                  {svc}
                </button>
              )
            })}
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 text-xs text-red-300 bg-red-500/10 border border-red-500/35 rounded-lg p-3">
            <ShieldAlert className="w-4 h-4 shrink-0" /> {error}
          </div>
        )}

        <div className="flex items-center justify-between pt-2 border-t border-borderSubtle">
          <span className="text-xs text-slate-400">
            Scans run asynchronously with duplicate-execution protection.
          </span>
          <button
            type="submit"
            disabled={submitting || isRunning}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition"
          >
            <Play className="w-4 h-4 fill-current" />
            {submitting ? 'Starting...' : `Start ${mode === 'demo' ? 'Demo' : 'Live AWS'} Scan`}
          </button>
        </div>
      </form>
    </div>
  )
}
