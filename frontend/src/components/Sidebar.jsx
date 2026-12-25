import React from 'react'
import {
  LayoutDashboard,
  PlugZap,
  Radar,
  Database,
  Server,
  KeyRound,
  AlertTriangle,
  History,
  FileBarChart2,
  Settings,
  ShieldCheck,
} from 'lucide-react'

export const NAV_ITEMS = [
  { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard },
  { id: 'connection', label: 'AWS Connection', icon: PlugZap },
  { id: 'scanner', label: 'Security Scanner', icon: Radar },
  { id: 's3', label: 'S3 Security', icon: Database },
  { id: 'ec2', label: 'EC2 Security', icon: Server },
  { id: 'iam', label: 'IAM Security', icon: KeyRound },
  { id: 'findings', label: 'Security Findings', icon: AlertTriangle },
  { id: 'history', label: 'Audit History', icon: History },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'settings', label: 'Settings', icon: Settings },
]

export function Sidebar({ activePage, onNavigate, open, onClose }) {
  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={onClose}
        />
      )}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-panel border-r border-borderSubtle flex flex-col transition-transform duration-200 ${
          open ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="px-5 py-5 border-b border-borderSubtle flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-400/40 flex items-center justify-center text-sky-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="font-bold text-slate-100 tracking-tight leading-none">CloudGuard</div>
            <div className="text-[11px] text-slate-400 mt-1">AWS Security Auditor</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = activePage === id
            return (
              <button
                key={id}
                onClick={() => {
                  onNavigate(id)
                  onClose()
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  active
                    ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-panelElevated border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{label}</span>
              </button>
            )
          })}
        </nav>

        <div className="p-4 border-t border-borderSubtle text-[11px] text-slate-500 space-y-1">
          <div className="flex items-center justify-between">
            <span>Mode</span>
            <span className="text-slate-300 font-medium">Read-Only Auditor</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Version</span>
            <span className="font-mono text-slate-300">v1.0.0</span>
          </div>
        </div>
      </aside>
    </>
  )
}
