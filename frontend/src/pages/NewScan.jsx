import { useState } from 'react'
import axios from 'axios'
import ScanResultsDashboard from '../components/scan/ScanResultsDashboard'
import { API_BASE_URL } from '../utils/apiBase.js'

function LanguagePill({ lang }) {
  return (
    <span className="inline-block rounded-full border border-cyan-500/20 bg-cyan-500/10 px-2 py-0.5 text-xs text-cyan-300">
      {lang}
    </span>
  )
}

function ErrorAlert({ message }) {
  return (
    <div className="mt-4 flex gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4">
      <span className="text-lg leading-none text-red-400">⚠</span>
      <p className="whitespace-pre-wrap text-sm text-red-300">{message}</p>
    </div>
  )
}

export default function NewScan() {
  const [url, setUrl] = useState('')
  const [runtimeUrl, setRuntimeUrl] = useState('')
  const [preparing, setPreparing] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [prepareError, setPrepareError] = useState(null)
  const [scanError, setScanError] = useState(null)
  const [preparedRepo, setPreparedRepo] = useState(null)
  const [scanResult, setScanResult] = useState(null)

  const handlePrepareSubmit = async (e) => {
    e.preventDefault()
    setPrepareError(null)
    setScanError(null)
    setPreparedRepo(null)
    setScanResult(null)
    setPreparing(true)

    try {
      const { data } = await axios.post(
        `${API_BASE_URL}/api/repositories/prepare`,
        { repository_url: url.trim() },
        { timeout: 90_000 }
      )
      setPreparedRepo(data)
    } catch (err) {
      const detail =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        'Failed to prepare repository.'
      if (Array.isArray(detail)) {
        setPrepareError(detail.map((d) => d.msg).join(' '))
      } else {
        setPrepareError(String(detail))
      }
    } finally {
      setPreparing(false)
    }
  }

  const handleRunScan = async () => {
    if (!preparedRepo || scanning) return
    setScanError(null)
    setScanResult(null)
    setScanning(true)

    try {
      const targetUrl = preparedRepo.repository?.url || url.trim()
      const { data } = await axios.post(
        `${API_BASE_URL}/api/scans/semgrep`,
        { repository_url: targetUrl, runtime_url: runtimeUrl.trim() || null },
        { timeout: 600_000 }
      )
      setScanResult(data)
    } catch (err) {
      const detail =
        err.response?.data?.detail ||
        err.response?.data?.message ||
        err.message ||
        'Semgrep security scan failed.'
      if (Array.isArray(detail)) {
        setScanError(detail.map((d) => d.msg).join(' '))
      } else {
        setScanError(String(detail))
      }
    } finally {
      setScanning(false)
    }
  }

  return (
    <div className="mx-auto w-full max-w-7xl pb-16">
      <div className="max-w-3xl">
        <div className="mb-8">
          <h2 className="text-3xl font-bold tracking-tight text-white">New Scan</h2>
          <p className="mt-1 text-sm text-gray-400">
            Prepare a public GitHub repository and run the available security scanners.
          </p>
        </div>

        <form
          onSubmit={handlePrepareSubmit}
          className="space-y-4 rounded-xl border border-gray-700 bg-gray-900 p-6"
        >
          <div>
            <label htmlFor="repo-url" className="mb-2 block text-sm font-medium text-gray-300">
              GitHub Repository URL
            </label>
            <input
              id="repo-url"
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://github.com/owner/repository"
              required
              disabled={preparing || scanning}
              className="w-full rounded-lg border border-gray-600 bg-gray-800 px-4 py-2.5 text-sm text-white
                         placeholder-gray-500 transition-colors focus:border-cyan-500 focus:outline-none
                         focus:ring-1 focus:ring-cyan-500 disabled:opacity-50"
            />
            <p className="mt-1.5 text-xs text-gray-500">
              Enter a public GitHub repository URL (e.g., https://github.com/owner/repo).
            </p>
          </div>

          <div>
            <label htmlFor="runtime-url" className="mb-2 block text-sm font-medium text-gray-300">
              Runtime URL <span className="font-normal text-gray-500">(optional)</span>
            </label>
            <input
              id="runtime-url"
              type="url"
              value={runtimeUrl}
              onChange={(e) => setRuntimeUrl(e.target.value)}
              placeholder="http://localhost:5050"
              disabled={preparing || scanning}
              className="w-full rounded-lg border border-gray-600 bg-gray-800 px-4 py-2.5 text-sm text-white
                         placeholder-gray-500 transition-colors focus:border-cyan-500 focus:outline-none
                         focus:ring-1 focus:ring-cyan-500 disabled:opacity-50"
            />
            <p className="mt-1.5 text-xs text-gray-500">
              Optional passive ZAP Baseline scan. Only scan systems you are authorized to assess.
            </p>
          </div>

          <button
            type="submit"
            disabled={preparing || scanning || !url.trim()}
            className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5
                       text-sm font-medium text-white transition-colors hover:bg-cyan-500 disabled:cursor-not-allowed
                       disabled:bg-gray-700 disabled:text-gray-500"
          >
            {preparing ? (
              <>
                <span className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                Preparing repository…
              </>
            ) : (
              'Prepare Repository'
            )}
          </button>
        </form>

        {prepareError && <ErrorAlert message={prepareError} />}

        {preparedRepo && (
          <div className="mt-6 space-y-5 rounded-xl border border-green-500/30 bg-gray-900 p-6">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-green-400" />
                <span className="text-sm font-semibold text-green-400">Repository Ready</span>
              </div>
              <span className="text-xs text-gray-500">Phase 2 Verified</span>
            </div>

            <div className="grid grid-cols-2 gap-4 rounded-lg border border-gray-800 bg-gray-800/40 p-4 text-sm sm:grid-cols-4">
              <div>
                <p className="mb-1 text-xs uppercase tracking-wider text-gray-500">Owner</p>
                <p className="truncate font-medium text-white">{preparedRepo.repository.owner}</p>
              </div>
              <div>
                <p className="mb-1 text-xs uppercase tracking-wider text-gray-500">Repository</p>
                <p className="truncate font-medium text-white">{preparedRepo.repository.name}</p>
              </div>
              <div>
                <p className="mb-1 text-xs uppercase tracking-wider text-gray-500">Total Files</p>
                <p className="font-medium text-white">{preparedRepo.total_files.toLocaleString()}</p>
              </div>
              <div>
                <p className="mb-1 text-xs uppercase tracking-wider text-gray-500">URL</p>
                <a
                  href={preparedRepo.repository.url}
                  target="_blank"
                  rel="noreferrer"
                  className="block truncate text-xs text-cyan-400 underline hover:text-cyan-300"
                >
                  View on GitHub
                </a>
              </div>
            </div>

            {preparedRepo.detected_languages?.length > 0 && (
              <div>
                <p className="mb-2 text-xs uppercase tracking-wider text-gray-500">Detected Languages</p>
                <div className="flex flex-wrap gap-1.5">
                  {preparedRepo.detected_languages.map((lang) => (
                    <LanguagePill key={lang} lang={lang} />
                  ))}
                </div>
              </div>
            )}

            <div className="border-t border-gray-800 pt-2">
              <button
                onClick={handleRunScan}
                disabled={scanning}
                className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg bg-emerald-600
                           px-4 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-950/40 transition-colors
                           hover:bg-emerald-500 disabled:cursor-not-allowed disabled:bg-gray-700 disabled:text-gray-400"
              >
                {scanning ? (
                  <>
                    <span className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" />
                    Running Security Scanners… (please wait)
                  </>
                ) : (
                  <>
                    <span>🛡️</span>
                    Run Security Scan
                  </>
                )}
              </button>
            </div>
          </div>
        )}

        {scanError && <ErrorAlert message={scanError} />}
      </div>

      {scanResult && <ScanResultsDashboard scanData={scanResult} />}
    </div>
  )
}
