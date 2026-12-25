import React, { useEffect, useState } from 'react'
import { CheckCircle2, XCircle, ShieldCheck, KeyRound, RefreshCw } from 'lucide-react'
import { api } from '../api'

const AUTH_METHODS = [
  { id: 'default_chain', label: 'Default Credential Chain (Recommended)' },
  { id: 'profile', label: 'AWS CLI Profile' },
  { id: 'iam_role', label: 'Attached IAM Role (EC2 / ECS / IRSA)' },
  { id: 'env', label: 'Environment Variables' },
  { id: 'sts_assume_role', label: 'STS AssumeRole' },
  { id: 'sts_session', label: 'Temporary STS Session Credentials' },
]

export function ConnectionPage({ onConnected }) {
  const [form, setForm] = useState({
    auth_method: 'default_chain',
    profile_name: '',
    region: 'us-east-1',
    role_arn: '',
    external_id: '',
    aws_access_key_id: '',
    aws_secret_access_key: '',
    aws_session_token: '',
  })
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)

  const checkCurrentIdentity = async () => {
    setLoading(true)
    try {
      const res = await api.getAwsIdentity({ region: form.region })
      setResult(res)
      if (res.connected) onConnected?.(res)
    } catch (err) {
      setResult({ connected: false, error: err.message, available_profiles: [] })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    checkCurrentIdentity()
  }, [])

  const handleValidate = async (e) => {
    e.preventDefault()
    setLoading(true)
    try {
      const payload = { ...form }
      if (!payload.profile_name) delete payload.profile_name
      if (!payload.role_arn) delete payload.role_arn
      if (!payload.external_id) delete payload.external_id
      if (!payload.aws_access_key_id) delete payload.aws_access_key_id
      if (!payload.aws_secret_access_key) delete payload.aws_secret_access_key
      if (!payload.aws_session_token) delete payload.aws_session_token
      const res = await api.validateAws(payload)
      setResult(res)
      // Never retain transient secret keys in React state after validation
      setForm((prev) => ({
        ...prev,
        aws_secret_access_key: '',
        aws_session_token: '',
      }))
      if (res.connected) onConnected?.(res)
    } catch (err) {
      setResult({ connected: false, error: err.message })
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div className="cyber-card p-5 border-sky-500/25 flex items-start gap-3">
        <ShieldCheck className="w-5 h-5 text-cyber shrink-0 mt-0.5" />
        <div className="text-sm text-slate-300 leading-relaxed">
          CloudGuard performs <strong>read-only STS GetCallerIdentity validation</strong> and never stores AWS access keys, secret keys, or session tokens in the database or logs. Attach <code className="font-mono text-sky-300">policies/cloudguard-readonly.json</code> for least-privilege auditing.
        </div>
      </div>

      {/* Current status */}
      {result && (
        <div className={`cyber-card p-5 border ${result.connected ? 'border-emerald-500/40 bg-emerald-500/5' : 'border-amber-500/35 bg-amber-500/5'}`}>
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              {result.connected ? (
                <CheckCircle2 className="w-6 h-6 text-emerald-400 shrink-0" />
              ) : (
                <XCircle className="w-6 h-6 text-amber-400 shrink-0" />
              )}
              <div>
                <h3 className="font-semibold text-slate-100">
                  {result.connected ? 'AWS Connection Validated' : 'No Live AWS Connection Active'}
                </h3>
                {result.connected ? (
                  <div className="text-xs font-mono text-slate-300 mt-1.5 space-y-1">
                    <div>Account ID: <span className="text-emerald-300">{result.account_id}</span></div>
                    <div>Caller ARN: {result.arn}</div>
                    <div>Partition: {result.partition} · Region: {result.region} · Method: {result.auth_method}</div>
                  </div>
                ) : (
                  <p className="text-xs text-amber-200/90 mt-1">
                    {result.error || 'Demo mode remains available without an AWS account.'}
                  </p>
                )}
              </div>
            </div>
            <button
              onClick={checkCurrentIdentity}
              disabled={loading}
              className="p-2 rounded-lg bg-panelElevated border border-borderSubtle text-slate-300 hover:text-white"
              title="Refresh identity"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>
      )}

      {/* Auth Form */}
      <form onSubmit={handleValidate} className="cyber-card p-6 space-y-4">
        <div className="flex items-center gap-2 text-slate-100 font-semibold">
          <KeyRound className="w-4 h-4 text-cyber" /> Configure AWS Authentication
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <label className="space-y-1.5 text-xs">
            <span className="text-slate-400 font-medium">Authentication Method</span>
            <select
              value={form.auth_method}
              onChange={(e) => setForm({ ...form, auth_method: e.target.value })}
              className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 text-sm focus:outline-none focus:border-sky-400"
            >
              {AUTH_METHODS.map((m) => (
                <option key={m.id} value={m.id}>{m.label}</option>
              ))}
            </select>
          </label>

          <label className="space-y-1.5 text-xs">
            <span className="text-slate-400 font-medium">Default AWS Region</span>
            <input
              type="text"
              value={form.region}
              onChange={(e) => setForm({ ...form, region: e.target.value })}
              placeholder="us-east-1"
              className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-400"
            />
          </label>
        </div>

        {form.auth_method === 'profile' && (
          <label className="block space-y-1.5 text-xs">
            <span className="text-slate-400 font-medium">AWS CLI Profile Name</span>
            <input
              list="aws-profiles"
              value={form.profile_name}
              onChange={(e) => setForm({ ...form, profile_name: e.target.value })}
              placeholder="audit-profile"
              className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-400"
            />
            <datalist id="aws-profiles">
              {(result?.available_profiles || []).map((p) => (
                <option key={p} value={p} />
              ))}
            </datalist>
          </label>
        )}

        {form.auth_method === 'sts_assume_role' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="space-y-1.5 text-xs sm:col-span-2">
              <span className="text-slate-400 font-medium">IAM Role ARN</span>
              <input
                type="text"
                value={form.role_arn}
                onChange={(e) => setForm({ ...form, role_arn: e.target.value })}
                placeholder="arn:aws:iam::123456789012:role/CloudGuardReadOnlyRole"
                className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-400"
              />
            </label>
            <label className="space-y-1.5 text-xs">
              <span className="text-slate-400 font-medium">External ID (optional)</span>
              <input
                type="text"
                value={form.external_id}
                onChange={(e) => setForm({ ...form, external_id: e.target.value })}
                className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-400"
              />
            </label>
            <label className="space-y-1.5 text-xs">
              <span className="text-slate-400 font-medium">Base Profile (optional)</span>
              <input
                type="text"
                value={form.profile_name}
                onChange={(e) => setForm({ ...form, profile_name: e.target.value })}
                className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-sm focus:outline-none focus:border-sky-400"
              />
            </label>
          </div>
        )}

        {form.auth_method === 'sts_session' && (
          <div className="space-y-3">
            <div className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-lg p-3">
              Temporary session keys are sent in-memory solely to validate STS GetCallerIdentity and cleared immediately from the form. They are never saved to disk or SQLite.
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input
                type="text"
                placeholder="ASIA... Access Key ID"
                value={form.aws_access_key_id}
                onChange={(e) => setForm({ ...form, aws_access_key_id: e.target.value })}
                className="bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-xs"
              />
              <input
                type="password"
                placeholder="Secret Access Key"
                value={form.aws_secret_access_key}
                onChange={(e) => setForm({ ...form, aws_secret_access_key: e.target.value })}
                className="bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-xs"
              />
            </div>
            <input
              type="password"
              placeholder="Session Token"
              value={form.aws_session_token}
              onChange={(e) => setForm({ ...form, aws_session_token: e.target.value })}
              className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2 text-slate-100 font-mono text-xs"
            />
          </div>
        )}

        <div className="flex justify-end pt-2">
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition"
          >
            {loading ? 'Validating...' : 'Validate Connection'}
          </button>
        </div>
      </form>
    </div>
  )
}
