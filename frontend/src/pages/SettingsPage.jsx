import React, { useEffect, useState } from 'react'
import { KeyRound, ShieldCheck, Save } from 'lucide-react'
import { api, getStoredApiKey, setStoredApiKey } from '../api'

export function SettingsPage({ onAuthUpdated }) {
  const [apiKeyInput, setApiKeyInput] = useState(getStoredApiKey())
  const [savedMsg, setSavedMsg] = useState('')
  const [settings, setSettings] = useState(null)

  useEffect(() => {
    api.getSettings().then(setSettings).catch(() => setSettings(null))
  }, [])

  const handleSaveKey = (e) => {
    e.preventDefault()
    setStoredApiKey(apiKeyInput)
    setSavedMsg('API key saved for this browser session (sessionStorage).')
    api.getSettings().then(setSettings).catch(() => setSettings(null))
    onAuthUpdated?.()
    setTimeout(() => setSavedMsg(''), 3000)
  }

  return (
    <div className="max-w-3xl space-y-6">
      <form onSubmit={handleSaveKey} className="cyber-card p-6 space-y-4">
        <div className="flex items-center gap-2 font-semibold text-slate-100">
          <KeyRound className="w-4 h-4 text-cyber" /> CloudGuard API Authentication
        </div>
        <p className="text-xs text-slate-400">
          Enter your <code className="font-mono text-sky-300">CLOUDGUARD_API_KEY</code> to authenticate requests against the FastAPI backend. Stored strictly in browser <code className="font-mono">sessionStorage</code>.
        </p>
        <div className="flex gap-2">
          <input
            type="password"
            value={apiKeyInput}
            onChange={(e) => setApiKeyInput(e.target.value)}
            placeholder="Enter X-API-Key..."
            className="flex-1 bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-sky-400"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-sm transition"
          >
            <Save className="w-4 h-4" /> Save
          </button>
        </div>
        {savedMsg && <p className="text-xs text-emerald-400">{savedMsg}</p>}
      </form>

      {settings && (
        <div className="cyber-card p-6 space-y-4">
          <div className="flex items-center gap-2 font-semibold text-slate-100">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> Runtime Configuration (Read-Only)
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle">
              <div className="text-slate-500">Environment</div>
              <div className="font-mono text-slate-200 mt-0.5">{settings.environment}</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle">
              <div className="text-slate-500">API Authentication</div>
              <div className="font-mono text-emerald-400 mt-0.5">{settings.auth_enabled ? 'Enabled' : 'Disabled'}</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle">
              <div className="text-slate-500">Rate Limit (Default / Scan)</div>
              <div className="font-mono text-slate-200 mt-0.5">{settings.rate_limit_default} / {settings.rate_limit_scan}</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle">
              <div className="text-slate-500">Max Concurrent Scans</div>
              <div className="font-mono text-slate-200 mt-0.5">{settings.max_concurrent_scans}</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle">
              <div className="text-slate-500">Access Key Rotation Threshold</div>
              <div className="font-mono text-slate-200 mt-0.5">{settings.access_key_max_age_days} days</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle">
              <div className="text-slate-500">Inactive User Threshold</div>
              <div className="font-mono text-slate-200 mt-0.5">{settings.inactive_user_days} days</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle sm:col-span-2">
              <div className="text-slate-500">Allowed CORS Origins</div>
              <div className="font-mono text-slate-300 mt-0.5 break-all">{settings.cors_origins.join(', ')}</div>
            </div>
            <div className="bg-obsidian rounded-lg p-3 border border-borderSubtle sm:col-span-2">
              <div className="text-slate-500">AWS CLI Profiles Detected</div>
              <div className="font-mono text-slate-300 mt-0.5">
                {settings.available_profiles.length > 0 ? settings.available_profiles.join(', ') : 'None detected locally'}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
