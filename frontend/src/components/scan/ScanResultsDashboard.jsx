import { useMemo, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  Code2,
  FileCode2,
  Filter,
  GitMerge,
  Package,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { calculateRiskScore } from '../../utils/riskScore'

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const EMPTY_FINDINGS = []
const SEVERITY_COLORS = {
  CRITICAL: '#fb7185',
  HIGH: '#fb923c',
  MEDIUM: '#facc15',
  LOW: '#38bdf8',
  INFO: '#94a3b8',
}
const SCANNER_COLORS = ['#22d3ee', '#818cf8', '#34d399', '#f472b6', '#fbbf24', '#a78bfa']
const PRIORITY_STYLES = {
  P1: 'border-rose-400/25 bg-rose-400/10 text-rose-200',
  P2: 'border-orange-400/25 bg-orange-400/10 text-orange-200',
  P3: 'border-yellow-400/25 bg-yellow-400/10 text-yellow-200',
  P4: 'border-sky-400/25 bg-sky-400/10 text-sky-200',
  P5: 'border-slate-500/25 bg-slate-500/10 text-slate-300',
}
const TOOLTIP_STYLE = {
  backgroundColor: '#0b1220',
  border: '1px solid #263244',
  borderRadius: '10px',
  color: '#e2e8f0',
  fontSize: '12px',
}

function normalizeSeverity(severity) {
  return typeof severity === 'string' ? severity.toUpperCase() : ''
}

function getScanner(finding) {
  return typeof finding.scanner === 'string' && finding.scanner.trim()
    ? finding.scanner.trim()
    : 'Unknown scanner'
}

function getStringList(value) {
  if (!Array.isArray(value)) return []
  return value.filter((item) => typeof item === 'string' && item.trim())
}

function getLocation(finding) {
  const location = [
    finding.file_path,
    finding.location,
    finding.resource,
    finding.path,
  ].find((value) => typeof value === 'string' && value.trim())

  if (!location) return ''

  const start = Number.isFinite(finding.start_line) ? finding.start_line : null
  const end = Number.isFinite(finding.end_line) ? finding.end_line : null
  if (start === null) return location
  return end !== null && end !== start
    ? `${location}:${start}-${end}`
    : `${location}:${start}`
}

function SeverityBadge({ severity }) {
  const normalized = normalizeSeverity(severity) || 'UNKNOWN'
  const color = SEVERITY_COLORS[normalized] || '#94a3b8'

  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10px] font-bold tracking-[0.12em]"
      style={{ color, borderColor: `${color}55`, backgroundColor: `${color}12` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: color }} />
      {normalized}
    </span>
  )
}

function KpiCard({ label, value, note, icon: Icon, tone }) {
  const tones = {
    cyan: 'text-cyan-300 bg-cyan-400/10 border-cyan-400/15',
    rose: 'text-rose-300 bg-rose-400/10 border-rose-400/15',
    orange: 'text-orange-300 bg-orange-400/10 border-orange-400/15',
    yellow: 'text-yellow-200 bg-yellow-400/10 border-yellow-400/15',
    violet: 'text-violet-300 bg-violet-400/10 border-violet-400/15',
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 shadow-sm shadow-black/10">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-slate-400">{label}</p>
          <p className="mt-2 text-2xl font-semibold tracking-tight text-slate-100">{value}</p>
          <p className="mt-1 text-[11px] text-slate-500">{note}</p>
        </div>
        <span className={`rounded-lg border p-2 ${tones[tone]}`}>
          <Icon size={17} strokeWidth={1.8} />
        </span>
      </div>
    </div>
  )
}

function ChartPanel({ title, description, icon: Icon, children }) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 shadow-sm shadow-black/10">
      <div className="mb-4 flex items-start gap-3">
        <span className="rounded-lg border border-slate-700 bg-slate-800/80 p-2 text-cyan-300">
          <Icon size={16} />
        </span>
        <div>
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          <p className="mt-1 text-xs text-slate-500">{description}</p>
        </div>
      </div>
      {children}
    </section>
  )
}

function SeverityChart({ counts, total }) {
  const data = SEVERITIES.map((name) => ({ name, count: counts[name] }))
    .filter((item) => item.count > 0)

  return (
    <div className="grid items-center gap-4 sm:grid-cols-[minmax(150px,1fr)_minmax(130px,0.8fr)]">
      <div className="relative h-52 min-w-0">
        {data.length > 0 ? (
          <>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data}
                  dataKey="count"
                  nameKey="name"
                  innerRadius={62}
                  outerRadius={86}
                  paddingAngle={3}
                  stroke="none"
                >
                  {data.map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-3xl font-semibold tracking-tight text-white">{total}</span>
              <span className="mt-1 text-[10px] font-medium uppercase tracking-[0.16em] text-slate-500">
                findings
              </span>
            </div>
          </>
        ) : (
          <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
            No severity data
          </div>
        )}
      </div>
      <div className="grid grid-cols-2 gap-x-4 gap-y-3">
        {SEVERITIES.map((severity) => (
          <div key={severity} className="flex items-center gap-2">
            <span
              className="h-2 w-2 shrink-0 rounded-full"
              style={{ backgroundColor: SEVERITY_COLORS[severity] }}
            />
            <span className="min-w-0 text-[11px] text-slate-400">{severity}</span>
            <span className="ml-auto text-xs font-semibold tabular-nums text-slate-200">
              {counts[severity]}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

function ScannerChart({ scannerRows }) {
  const chartHeight = Math.max(150, scannerRows.length * 38)

  if (scannerRows.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
        Scanner data will appear with findings
      </div>
    )
  }

  return (
    <div style={{ height: chartHeight }} className="min-w-0">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={scannerRows}
          layout="vertical"
          margin={{ top: 4, right: 12, bottom: 4, left: 0 }}
          barCategoryGap={12}
        >
          <CartesianGrid horizontal={false} stroke="#253044" />
          <XAxis
            type="number"
            allowDecimals={false}
            axisLine={false}
            tickLine={false}
            tick={{ fill: '#64748b', fontSize: 10 }}
          />
          <YAxis
            type="category"
            dataKey="name"
            width={96}
            axisLine={false}
            tickLine={false}
            tick={{ fill: '#cbd5e1', fontSize: 10 }}
          />
          <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: '#172033' }} />
          <Bar dataKey="count" name="Findings" radius={[0, 5, 5, 0]} maxBarSize={18}>
            {scannerRows.map((entry, index) => (
              <Cell key={entry.name} fill={SCANNER_COLORS[index % SCANNER_COLORS.length]} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

function AnalysisField({ label, value }) {
  if (typeof value !== 'string' || !value.trim()) return null

  return (
    <div>
      <p className="mb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-cyan-200/70">
        {label}
      </p>
      <p className="whitespace-pre-line text-sm leading-relaxed text-slate-200">{value}</p>
    </div>
  )
}

function AIAnalysisPanel({ analysis }) {
  if (!analysis || typeof analysis !== 'object') return null

  return (
    <section className="rounded-lg border border-cyan-400/20 bg-gradient-to-br from-cyan-950/35 to-slate-950/50 p-4">
      <div className="mb-4 flex items-center gap-2">
        <span className="rounded-md border border-cyan-400/20 bg-cyan-400/10 p-1.5 text-cyan-300">
          <Sparkles size={15} />
        </span>
        <div>
          <h5 className="text-xs font-semibold text-cyan-100">AI Security Analysis</h5>
          <p className="mt-0.5 text-[10px] text-cyan-100/50">Suggested review guidance</p>
        </div>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <AnalysisField label="Explanation" value={analysis.explanation} />
        <AnalysisField label="Risk" value={analysis.risk} />
        <AnalysisField label="Recommendation" value={analysis.recommendation} />
      </div>
      {typeof analysis.secure_code === 'string' && analysis.secure_code.trim() && (
        <div className="mt-3 overflow-hidden rounded-md border border-slate-700/80 bg-slate-950/80">
          <div className="flex items-center gap-2 border-b border-slate-800 px-3 py-2 text-[10px] text-slate-500">
            <Code2 size={12} />
            Suggested Fix · Secure code
          </div>
          <pre className="overflow-x-auto whitespace-pre-wrap break-words p-3 font-mono text-xs leading-relaxed text-emerald-200">
            {analysis.secure_code}
          </pre>
        </div>
      )}
    </section>
  )
}

function FindingCard({ finding, index }) {
  const [expanded, setExpanded] = useState(false)
  const location = getLocation(finding)
  const scanner = getScanner(finding)
  const cwe = getStringList(finding.cwe)
  const owasp = getStringList(finding.owasp)
  const packageDetails = [
    finding.package_version ? `Version ${finding.package_version}` : null,
    finding.ecosystem,
    finding.fixed_version ? `Fix ${finding.fixed_version}` : null,
  ].filter((value) => typeof value === 'string' && value.trim())
  const analysis =
    finding.ai_analysis && typeof finding.ai_analysis === 'object'
      ? finding.ai_analysis
      : null
  const hasDetails =
    Boolean(
      finding.description ||
      location ||
      finding.rule_id ||
      finding.resource ||
      finding.guideline ||
      cwe.length ||
      owasp.length ||
      analysis
    )

  return (
    <article className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/80 transition-colors hover:border-slate-700">
      <div className="p-4 sm:p-5">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-slate-700 bg-slate-800 text-[11px] font-semibold tabular-nums text-slate-400">
            {String(index + 1).padStart(2, '0')}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <span className="inline-flex items-center gap-1 rounded-md border border-slate-700/80 bg-slate-800/60 px-2 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-300">
                <Shield size={11} />
                {scanner}
              </span>
              {analysis && (
                <span className="inline-flex items-center gap-1 rounded-md border border-cyan-400/15 bg-cyan-400/5 px-2 py-1 text-[10px] font-medium text-cyan-200">
                  <Sparkles size={11} />
                  AI analyzed
                </span>
              )}
            </div>
            <h4 className="mt-2.5 break-words text-sm font-semibold leading-snug text-slate-100">
              {typeof finding.title === 'string' && finding.title.trim()
                ? finding.title
                : 'Untitled security finding'}
            </h4>
            <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-400">
              {(finding.package_name || location) && (
                <span className="inline-flex min-w-0 items-center gap-1.5 break-all">
                  {finding.package_name || finding.package ? (
                    <Package size={13} className="shrink-0 text-slate-500" />
                  ) : (
                    <FileCode2 size={13} className="shrink-0 text-slate-500" />
                  )}
                  {finding.package_name || finding.package ? (
                    <span>
                      {finding.package_name || finding.package}
                      {finding.package_version ? `@${finding.package_version}` : ''}
                      {location ? ` · ${location}` : ''}
                    </span>
                  ) : location}
                </span>
              )}
              {typeof finding.rule_id === 'string' && finding.rule_id && (
                <span className="inline-flex min-w-0 items-center gap-1.5 break-all font-mono text-[11px] text-cyan-300/80">
                  <span className="text-slate-600">Rule</span>
                  {finding.rule_id}
                </span>
              )}
            </div>
            {packageDetails.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {packageDetails.map((detail) => (
                  <span
                    key={detail}
                    className="rounded-md border border-cyan-400/15 bg-cyan-400/5 px-2 py-1 text-[10px] text-cyan-100/80"
                  >
                    {detail}
                  </span>
                ))}
              </div>
            )}
            {(cwe.length > 0 || owasp.length > 0) && (
              <div className="mt-3 flex flex-wrap gap-1.5">
                {cwe.map((item, itemIndex) => (
                  <span
                    key={`cwe-${item}-${itemIndex}`}
                    className="rounded-md border border-violet-400/15 bg-violet-400/5 px-2 py-1 text-[10px] text-violet-200/90"
                  >
                    {item}
                  </span>
                ))}
                {owasp.map((item, itemIndex) => (
                  <span
                    key={`owasp-${item}-${itemIndex}`}
                    className="rounded-md border border-indigo-400/15 bg-indigo-400/5 px-2 py-1 text-[10px] text-indigo-200/90"
                  >
                    {item}
                  </span>
                ))}
              </div>
            )}
          </div>
          {hasDetails && (
            <button
              type="button"
              onClick={() => setExpanded((current) => !current)}
              aria-expanded={expanded}
              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/70 px-2.5 py-2 text-[11px] font-medium text-slate-300 transition-colors hover:border-cyan-400/30 hover:text-cyan-200"
            >
              <span className="hidden sm:inline">{expanded ? 'Hide details' : 'Details'}</span>
              <ChevronDown
                size={14}
                className={`transition-transform ${expanded ? 'rotate-180' : ''}`}
              />
            </button>
          )}
        </div>
      </div>
      {expanded && (
        <div className="space-y-4 border-t border-slate-800 bg-slate-950/30 p-4 sm:p-5">
          {typeof finding.description === 'string' && finding.description.trim() && (
            <div>
              <h5 className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                Finding details
              </h5>
              <p className="whitespace-pre-line text-sm leading-relaxed text-slate-300">
                {finding.description}
              </p>
            </div>
          )}
          {(finding.resource || finding.guideline) && (
            <div className="grid gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3 sm:grid-cols-2">
              {finding.resource && (
                <div className="min-w-0">
                  <h5 className="mb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                    Resource
                  </h5>
                  <p className="break-all font-mono text-xs text-slate-300">{finding.resource}</p>
                </div>
              )}
              {finding.guideline && (
                <div className="min-w-0">
                  <h5 className="mb-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                    Guideline
                  </h5>
                  <p className="break-words text-xs leading-relaxed text-cyan-200/80">
                    {finding.guideline}
                  </p>
                </div>
              )}
            </div>
          )}
          <AIAnalysisPanel analysis={analysis} />
        </div>
      )}
    </article>
  )
}

function FindingsToolbar({
  search,
  setSearch,
  severity,
  setSeverity,
  scanner,
  setScanner,
  scanners,
  aiOnly,
  setAiOnly,
}) {
  const filters = [
    { label: 'All', value: 'ALL' },
    { label: 'Critical', value: 'CRITICAL' },
    { label: 'High', value: 'HIGH' },
    { label: 'Medium', value: 'MEDIUM' },
    { label: 'Low', value: 'LOW' },
  ]

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
      <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
        <label className="relative min-w-0 flex-1">
          <Search size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search title, rule, file, CWE, OWASP…"
            aria-label="Search findings"
            className="w-full rounded-lg border border-slate-700 bg-slate-950/70 py-2.5 pl-9 pr-3 text-xs text-slate-200 outline-none transition-colors placeholder:text-slate-600 focus:border-cyan-400/50 focus:ring-2 focus:ring-cyan-400/10"
          />
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            <Filter size={13} />
            Severity
          </div>
          <div className="flex flex-wrap gap-1 rounded-lg border border-slate-800 bg-slate-950/60 p-1">
            {filters.map((filter) => (
              <button
                key={filter.value}
                type="button"
                onClick={() => setSeverity(filter.value)}
                aria-pressed={severity === filter.value}
                className={`rounded-md px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
                  severity === filter.value
                    ? 'bg-cyan-400/10 text-cyan-200 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {filter.label}
              </button>
            ))}
          </div>
        </div>
        <label className="relative min-w-40">
          <span className="sr-only">Filter by scanner</span>
          <select
            value={scanner}
            onChange={(event) => setScanner(event.target.value)}
            className="w-full appearance-none rounded-lg border border-slate-700 bg-slate-950/70 py-2.5 pl-3 pr-9 text-xs text-slate-300 outline-none focus:border-cyan-400/50"
          >
            <option value="ALL">All scanners</option>
            {scanners.map((name) => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
          <ChevronDown size={14} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-slate-500" />
        </label>
        <button
          type="button"
          role="switch"
          aria-checked={aiOnly}
          onClick={() => setAiOnly((current) => !current)}
          className={`inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border px-3 py-2.5 text-xs font-medium transition-colors ${
            aiOnly
              ? 'border-cyan-400/30 bg-cyan-400/10 text-cyan-100'
              : 'border-slate-700 bg-slate-950/70 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Sparkles size={14} />
          AI analyzed only
          <span className={`h-3.5 w-6 rounded-full p-0.5 transition-colors ${aiOnly ? 'bg-cyan-400/60' : 'bg-slate-700'}`}>
            <span className={`block h-2.5 w-2.5 rounded-full bg-white transition-transform ${aiOnly ? 'translate-x-2.5' : ''}`} />
          </span>
        </button>
      </div>
    </section>
  )
}

export default function ScanResultsDashboard({ scanData }) {
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('ALL')
  const [scannerFilter, setScannerFilter] = useState('ALL')
  const [aiOnly, setAiOnly] = useState(false)

  const findings = Array.isArray(scanData.findings) ? scanData.findings : EMPTY_FINDINGS
  const correlationGroups = Array.isArray(scanData.correlation_groups)
    ? scanData.correlation_groups
    : []
  const { counts, scannerRows, scannerNames, aiAnalyzed, riskScore, riskLevel } = useMemo(() => {
    const severityCounts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0]))
    const scannerCounts = new Map()
    let analyzedCount = 0

    findings.forEach((finding) => {
      const currentSeverity = normalizeSeverity(finding.severity)
      if (Object.prototype.hasOwnProperty.call(severityCounts, currentSeverity)) {
        severityCounts[currentSeverity] += 1
      }
      const currentScanner = getScanner(finding)
      scannerCounts.set(currentScanner, (scannerCounts.get(currentScanner) || 0) + 1)
      if (finding.ai_analysis && typeof finding.ai_analysis === 'object') analyzedCount += 1
    })

    const score = calculateRiskScore(severityCounts)
    const level = score >= 85 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 20 ? 'MEDIUM' : 'LOW'
    const rows = [...scannerCounts.entries()]
      .map(([name, count]) => ({ name, count }))
      .sort((left, right) => right.count - left.count || left.name.localeCompare(right.name))

    return {
      counts: severityCounts,
      scannerRows: rows,
      scannerNames: rows.map((row) => row.name),
      aiAnalyzed: analyzedCount,
      riskScore: score,
      riskLevel: level,
    }
  }, [findings])

  const filteredFindings = useMemo(() => {
    const query = search.trim().toLowerCase()
    return findings.filter((finding) => {
      if (severityFilter !== 'ALL' && normalizeSeverity(finding.severity) !== severityFilter) return false
      if (scannerFilter !== 'ALL' && getScanner(finding) !== scannerFilter) return false
      if (aiOnly && (!finding.ai_analysis || typeof finding.ai_analysis !== 'object')) return false
      if (!query) return true

      const searchable = [
        finding.title,
        finding.rule_id,
        finding.file_path,
        finding.package_name,
        finding.package,
        finding.location,
        finding.resource,
        finding.path,
        finding.description,
        ...getStringList(finding.cwe),
        ...getStringList(finding.owasp),
      ]
      return searchable.some(
        (value) => typeof value === 'string' && value.toLowerCase().includes(query),
      )
    })
  }, [findings, search, severityFilter, scannerFilter, aiOnly])

  const repository = scanData.repository || {}
  const repositoryName = [repository.owner, repository.name].filter(Boolean).join('/')
  const reportContext = scannerNames.length
    ? `${scannerNames.join(' · ')} ${scannerNames.length === 1 ? 'report' : 'reports'}`
    : `${scanData.scanner || 'Security'} report`
  const riskStyles = {
    CRITICAL: { text: 'text-rose-300', ring: '#fb7185' },
    HIGH: { text: 'text-orange-300', ring: '#fb923c' },
    MEDIUM: { text: 'text-yellow-200', ring: '#facc15' },
    LOW: { text: 'text-emerald-300', ring: '#34d399' },
  }
  const hasActiveFilters = Boolean(search || severityFilter !== 'ALL' || scannerFilter !== 'ALL' || aiOnly)

  const clearFilters = () => {
    setSearch('')
    setSeverityFilter('ALL')
    setScannerFilter('ALL')
    setAiOnly(false)
  }

  return (
    <div className="mt-8 space-y-5">
      <section className="relative overflow-hidden rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900 via-slate-900 to-cyan-950/30 p-5 shadow-lg shadow-black/10 sm:p-7">
        <div className="pointer-events-none absolute -right-20 -top-28 h-72 w-72 rounded-full bg-cyan-400/[0.06] blur-3xl" />
        <div className="relative flex flex-col justify-between gap-6 lg:flex-row lg:items-center">
          <div className="min-w-0">
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-400/20 bg-cyan-400/5 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-[0.15em] text-cyan-200">
                <ShieldCheck size={12} />
                Security report
              </span>
              <span className="rounded-full border border-slate-700 bg-slate-950/50 px-2.5 py-1 text-[10px] font-medium text-slate-400">
                {reportContext}
              </span>
            </div>
            <h2 className="break-all text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              {repositoryName || 'Repository scan'}
            </h2>
            <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-400">
              Security findings and remediation context for this repository scan.
            </p>
            {repository.url && (
              <a
                href={repository.url}
                target="_blank"
                rel="noreferrer"
                className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300 transition-colors hover:text-cyan-100"
              >
                View repository
                <ArrowUpRight size={13} />
              </a>
            )}
            {scanData.runtime_url && (
              <div className="mt-3 flex min-w-0 flex-col gap-1 text-xs sm:flex-row sm:items-center sm:gap-2">
                <span className="shrink-0 font-medium text-slate-500">Runtime target</span>
                <a
                  href={scanData.runtime_url}
                  target="_blank"
                  rel="noreferrer"
                  className="truncate text-cyan-300 transition-colors hover:text-cyan-100"
                  title={scanData.runtime_url}
                >
                  {scanData.runtime_url}
                </a>
              </div>
            )}
          </div>
          <div className="flex items-center gap-4 self-start rounded-xl border border-slate-700/80 bg-slate-950/40 p-4 lg:self-auto">
            <div
              className="rounded-full p-1"
              style={{
                background: `conic-gradient(${riskStyles[riskLevel].ring} ${riskScore}%, #263244 ${riskScore}% 100%)`,
              }}
            >
              <div className="flex h-[76px] w-[76px] flex-col items-center justify-center rounded-full bg-slate-950">
                <span className="text-2xl font-semibold leading-none text-white">{riskScore}</span>
                <span className="mt-1 text-[9px] uppercase tracking-[0.12em] text-slate-500">score</span>
              </div>
            </div>
            <div className="min-w-24">
              <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">
                Overall risk
              </p>
              <p className={`mt-1 text-lg font-semibold ${riskStyles[riskLevel].text}`}>{riskLevel}</p>
              <p className="mt-1 text-[10px] text-slate-500">Severity-weighted profile</p>
            </div>
          </div>
        </div>
      </section>

      <section aria-label="Finding metrics" className="grid grid-cols-2 gap-3 xl:grid-cols-5">
        <KpiCard label="Total findings" value={findings.length} note="Across all scanners" icon={ShieldAlert} tone="cyan" />
        <KpiCard label="Critical" value={counts.CRITICAL} note="Immediate attention" icon={AlertTriangle} tone="rose" />
        <KpiCard label="High" value={counts.HIGH} note="Elevated risk" icon={ShieldAlert} tone="orange" />
        <KpiCard label="Medium" value={counts.MEDIUM} note="Review and remediate" icon={Shield} tone="yellow" />
        <KpiCard label="AI analyzed" value={aiAnalyzed} note="With AI guidance" icon={Sparkles} tone="violet" />
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <ChartPanel
          title="Severity distribution"
          description="Breakdown of findings by severity"
          icon={ShieldAlert}
        >
          <SeverityChart counts={counts} total={findings.length} />
        </ChartPanel>
        <ChartPanel
          title="Findings by scanner"
          description="Scanner contribution from this report"
          icon={Filter}
        >
          <ScannerChart scannerRows={scannerRows} />
        </ChartPanel>
      </section>

      {correlationGroups.length > 0 && (
        <section aria-label="Correlated findings" className="space-y-3">
          <div>
            <h3 className="flex items-center gap-2 text-base font-semibold text-white">
              <GitMerge size={16} className="text-cyan-300" />
              Correlated findings
            </h3>
            <p className="mt-1 text-xs text-slate-500">
              Deterministic cross-scanner matches. Original findings and severities remain unchanged.
            </p>
          </div>
          <div className="grid gap-3 lg:grid-cols-2">
            {correlationGroups.map((group, index) => {
              const relatedFindings = (group.finding_indices || [])
                .map((findingIndex) => findings[findingIndex])
                .filter(Boolean)
              return (
                <article
                  key={group.id || `correlation-${index}`}
                  className="rounded-xl border border-cyan-400/15 bg-slate-900/80 p-4"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <h4 className="min-w-0 flex-1 text-sm font-semibold text-slate-100">
                      {group.title || 'Related scanner findings'}
                    </h4>
                    <span className={`rounded-md border px-2 py-1 text-[10px] font-bold ${PRIORITY_STYLES[group.priority] || PRIORITY_STYLES.P5}`}>
                      {group.priority || 'P5'}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5 text-[10px]">
                    <span className="rounded border border-cyan-400/20 bg-cyan-400/5 px-2 py-1 text-cyan-200">
                      {group.correlation_level || 'HIGH'} confidence · evidence score {group.correlation_score ?? '—'}
                    </span>
                    {(group.scanners || []).map((name) => (
                      <span key={name} className="rounded border border-slate-700 px-2 py-1 text-slate-400">
                        {name}
                      </span>
                    ))}
                    {group.runtime_confirmed && (
                      <span className="rounded border border-emerald-400/20 bg-emerald-400/5 px-2 py-1 text-emerald-200">
                        Runtime confirmed
                      </span>
                    )}
                  </div>
                  {relatedFindings.length > 0 && (
                    <ul className="mt-3 space-y-1.5 border-t border-slate-800 pt-3">
                      {relatedFindings.map((finding, findingIndex) => (
                        <li key={`${finding.scanner}-${finding.rule_id}-${findingIndex}`} className="text-xs text-slate-300">
                          <span className="mr-1.5 text-slate-500">{finding.scanner}</span>
                          {finding.title}
                          <span className="ml-1.5 text-slate-500">{normalizeSeverity(finding.severity)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {group.evidence?.length > 0 && (
                    <ul className="mt-3 list-disc space-y-1 pl-4 text-[11px] leading-relaxed text-slate-400">
                      {group.evidence.map((reason, reasonIndex) => (
                        <li key={`${reasonIndex}-${reason}`}>{reason}</li>
                      ))}
                    </ul>
                  )}
                </article>
              )
            })}
          </div>
        </section>
      )}

      <section className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold text-white">Findings</h3>
            <p className="mt-1 text-xs text-slate-500">
              Search, filter, and expand a finding for remediation details.
            </p>
          </div>
          <span className="text-xs tabular-nums text-slate-400">
            Showing <span className="font-semibold text-slate-200">{filteredFindings.length}</span> of {findings.length}
          </span>
        </div>
        <FindingsToolbar
          search={search}
          setSearch={setSearch}
          severity={severityFilter}
          setSeverity={setSeverityFilter}
          scanner={scannerFilter}
          setScanner={setScannerFilter}
          scanners={scannerNames}
          aiOnly={aiOnly}
          setAiOnly={setAiOnly}
        />

        {findings.length === 0 ? (
          <div className="rounded-xl border border-emerald-400/15 bg-emerald-400/[0.03] px-5 py-12 text-center">
            <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-full border border-emerald-400/20 bg-emerald-400/5 text-emerald-300">
              <CheckCircle2 size={22} />
            </span>
            <h4 className="mt-4 text-sm font-semibold text-slate-100">No security findings detected</h4>
            <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-slate-500">
              This scan completed without matching any security findings.
            </p>
          </div>
        ) : filteredFindings.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-5 py-12 text-center">
            <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-full border border-slate-700 bg-slate-800 text-slate-400">
              <Search size={20} />
            </span>
            <h4 className="mt-4 text-sm font-semibold text-slate-100">No findings match these filters</h4>
            <p className="mt-1.5 text-xs text-slate-500">Try another search or clear the selected filters.</p>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={clearFilters}
                className="mt-4 rounded-lg border border-cyan-400/20 bg-cyan-400/5 px-3 py-2 text-xs font-medium text-cyan-200 transition-colors hover:bg-cyan-400/10"
              >
                Clear filters
              </button>
            )}
          </div>
        ) : (
          <div className="space-y-2.5">
            {filteredFindings.map((finding, index) => (
              <FindingCard
                key={`${getScanner(finding)}-${finding.rule_id || finding.title || 'finding'}-${getLocation(finding)}-${index}`}
                finding={finding}
                index={index}
              />
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
