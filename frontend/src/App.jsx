import React, { useCallback, useEffect, useState } from 'react'
import { Menu, KeyRound, Loader2, RefreshCw } from 'lucide-react'
import { api, getStoredApiKey, setStoredApiKey } from './api'
import { Sidebar, NAV_ITEMS } from './components/Sidebar'
import { FindingDrawer } from './components/FindingDrawer'
import { OverviewPage } from './pages/OverviewPage'
import { ConnectionPage } from './pages/ConnectionPage'
import { ScannerPage } from './pages/ScannerPage'
import { FindingsPage } from './pages/FindingsPage'
import { HistoryPage } from './pages/HistoryPage'
import { ReportsPage } from './pages/ReportsPage'
import { SettingsPage } from './pages/SettingsPage'

export default function App() {
  const [activePage, setActivePage] = useState('overview')
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [summary, setSummary] = useState(null)
  const [selectedScanId, setSelectedScanId] = useState('')
  const [selectedAccount, setSelectedAccount] = useState('')
  const [selectedRegion, setSelectedRegion] = useState('all')
  const [selectedFinding, setSelectedFinding] = useState(null)
  const [activeScan, setActiveScan] = useState(null)
  const [refreshToken, setRefreshToken] = useState(0)
  const [authRequired, setAuthRequired] = useState(false)
  const [keyDraft, setKeyDraft] = useState(getStoredApiKey() || '')
  const [authError, setAuthError] = useState('')

  const loadSummary = useCallback(async () => {
    try {
      const data = await api.getDashboardSummary({
        scan_id: selectedScanId || undefined,
        account_id: selectedAccount || undefined,
        region: selectedRegion,
      })
      setSummary(data)
      setAuthRequired(false)
      setAuthError('')
    } catch (err) {
      if (err.status === 401) {
        setAuthRequired(true)
        setAuthError(err.message)
      }
    }
  }, [selectedScanId, selectedAccount, selectedRegion])

  useEffect(() => {
    loadSummary()
  }, [loadSummary, refreshToken])

  // Poll active background scan until terminal state
  useEffect(() => {
    if (!activeScan) return
    if (!['queued', 'running'].includes(activeScan.status)) return

    const timer = setInterval(async () => {
      try {
        const st = await api.getScanStatus(activeScan.id)
        setActiveScan(st)
        if (!['queued', 'running'].includes(st.status)) {
          setSelectedScanId(st.id)
          setRefreshToken((n) => n + 1)
        }
      } catch {
        clearInterval(timer)
      }
    }, 1000)

    return () => clearInterval(timer)
  }, [activeScan])

  const handleUnlock = (e) => {
    e.preventDefault()
    setStoredApiKey(keyDraft)
    setRefreshToken((n) => n + 1)
  }

  const handleSelectScan = (scanId) => {
    setSelectedScanId(scanId)
    setActivePage('overview')
    setRefreshToken((n) => n + 1)
  }

  const handleFindingUpdated = (updated) => {
    setSelectedFinding(updated)
    setRefreshToken((n) => n + 1)
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activePage)

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return (
          <OverviewPage
            summary={summary}
            onSelectFinding={setSelectedFinding}
            onNavigate={setActivePage}
            onSelectScan={handleSelectScan}
          />
        )
      case 'connection':
        return <ConnectionPage onConnected={() => setRefreshToken((n) => n + 1)} />
      case 'scanner':
        return (
          <ScannerPage
            activeScan={activeScan}
            onScanStarted={(scan) => {
              setActiveScan(scan)
            }}
          />
        )
      case 's3':
        return (
          <FindingsPage
            scanId={summary?.active_scan_id || selectedScanId}
            lockedService="S3"
            title="AWS S3 Security Checks"
            subtitle="Public access, Block Public Access, policies, ACLs, encryption, versioning, logging, HTTPS, and cross-account exposure."
            onSelectFinding={setSelectedFinding}
            refreshToken={refreshToken}
          />
        )
      case 'ec2':
        return (
          <FindingsPage
            scanId={summary?.active_scan_id || selectedScanId}
            lockedService="EC2"
            title="AWS EC2 Security Checks"
            subtitle="IPv4/IPv6 security group exposure, SSH/RDP/database ports, EBS volume & snapshot encryption, public snapshots, public IPs, and IMDSv1."
            onSelectFinding={setSelectedFinding}
            refreshToken={refreshToken}
          />
        )
      case 'iam':
        return (
          <FindingsPage
            scanId={summary?.active_scan_id || selectedScanId}
            lockedService="IAM"
            title="AWS IAM Security Checks"
            subtitle="Root & user MFA, root keys, key age & inactivity, password policy, wildcard permissions, role trust policies, and privilege escalation."
            onSelectFinding={setSelectedFinding}
            refreshToken={refreshToken}
          />
        )
      case 'findings':
        return (
          <FindingsPage
            scanId={summary?.active_scan_id || selectedScanId}
            title="All Security Findings"
            subtitle="Search, filter, inspect technical evidence, and triage findings across all audited AWS services."
            onSelectFinding={setSelectedFinding}
            refreshToken={refreshToken}
          />
        )
      case 'history':
        return <HistoryPage onSelectScan={handleSelectScan} refreshToken={refreshToken} />
      case 'reports':
        return <ReportsPage summary={summary} />
      case 'settings':
        return <SettingsPage onAuthUpdated={() => setRefreshToken((n) => n + 1)} />
      default:
        return null
    }
  }

  return (
    <div className="min-h-screen flex bg-obsidian text-slate-100">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        open={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="sticky top-0 z-20 bg-panel/90 backdrop-blur border-b border-borderSubtle px-4 lg:px-6 py-3 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-panelElevated"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-base lg:text-lg font-semibold text-slate-100 truncate">
              {currentNav?.label || 'CloudGuard'}
            </h1>
            {activeScan && ['queued', 'running'].includes(activeScan.status) && (
              <span className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-sky-500/15 border border-sky-500/35 text-[11px] text-sky-300 font-medium">
                <Loader2 className="w-3 h-3 animate-spin" /> Scanning {activeScan.progress}%
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {summary?.available_accounts?.length > 0 && (
              <select
                value={selectedAccount}
                onChange={(e) => {
                  setSelectedAccount(e.target.value)
                  setSelectedScanId('')
                }}
                className="hidden sm:block bg-obsidian border border-borderSubtle rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200"
              >
                <option value="">All Accounts</option>
                {summary.available_accounts.map((acc) => (
                  <option key={acc} value={acc}>{acc}</option>
                ))}
              </select>
            )}

            {summary?.available_regions?.length > 0 && (
              <select
                value={selectedRegion}
                onChange={(e) => setSelectedRegion(e.target.value)}
                className="hidden md:block bg-obsidian border border-borderSubtle rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200"
              >
                <option value="all">All Regions</option>
                {summary.available_regions.map((reg) => (
                  <option key={reg} value={reg}>{reg}</option>
                ))}
              </select>
            )}

            <button
              onClick={() => setRefreshToken((n) => n + 1)}
              className="p-2 rounded-lg bg-panelElevated border border-borderSubtle text-slate-300 hover:text-white"
              title="Refresh data"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </header>

        {/* Main Content */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          {renderPage()}
        </main>
      </div>

      {/* Finding Slide-Over */}
      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onUpdated={handleFindingUpdated}
      />

      {/* API Key Unlock Modal */}
      {authRequired && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <form onSubmit={handleUnlock} className="cyber-card cyber-card-glow max-w-md w-full p-6 space-y-4">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-400/40 flex items-center justify-center text-sky-400">
                <KeyRound className="w-5 h-5" />
              </div>
              <div>
                <h2 className="font-semibold text-slate-100">CloudGuard API Authentication</h2>
                <p className="text-xs text-slate-400">Enter your configured API key to access the dashboard.</p>
              </div>
            </div>
            {authError && <p className="text-xs text-red-400">{authError}</p>}
            <input
              type="password"
              value={keyDraft}
              onChange={(e) => setKeyDraft(e.target.value)}
              placeholder="CLOUDGUARD_API_KEY (default dev: cloudguard-dev-key-change-me)"
              className="w-full bg-obsidian border border-borderSubtle rounded-lg px-3 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-sky-400"
              autoFocus
            />
            <button
              type="submit"
              className="w-full py-2.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-sm transition"
            >
              Authenticate &amp; Open Dashboard
            </button>
          </form>
        </div>
      )}
    </div>
  )
}
