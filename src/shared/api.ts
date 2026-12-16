import {
  analyzeMessageLocally,
  analyzeUrlLocally,
  domainMatchesList,
  isReputablePlatform,
  normalizeDomain,
  normalizePageUrl,
} from './local-analyzer.ts'
import { severityRank } from './severity.ts'
import { saveUserVerdictOverride } from './storage.ts'
import type { NovaSettings, ScanFinding, ScanReport, Severity } from './types.ts'

const API_BASE_URL = 'https://nova-scanner.onrender.com'
const MAX_MESSAGE_CHARS = 20_000
const CLOUD_TIMEOUT_MS = 8_000

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function isSeverity(value: unknown): value is Severity {
  return value === 'safe' || value === 'suspicious' || value === 'threat' || value === 'unknown'
}

function hasOnlyHostLevelUrlhausArtifact(
  value: Record<string, unknown>,
  findings: ScanFinding[],
  targetUrl?: string,
): boolean {
  const engine = isRecord(value.engine) ? value.engine : null
  const intel = engine && isRecord(engine.intel) ? engine.intel : null
  const intelResults = intel && Array.isArray(intel.results) ? intel.results : []

  // Check if URL-level URLhaus hit exists, or if Cloudflare Security DNS / OpenPhish / Phishing.Database flagged it.
  const hasExactUrlHit = intelResults.some(
    (r) => isRecord(r) && r.target === 'url' && (r.status === 'malicious' || r.status === 'suspicious' || Number(r.detections) > 0),
  )
  const hasOtherProviderHit = intelResults.some(
    (r) =>
      isRecord(r) &&
      typeof r.provider === 'string' &&
      r.provider !== 'URLhaus' &&
      (r.status === 'malicious' || r.status === 'suspicious'),
  )

  if (hasExactUrlHit || hasOtherProviderHit) return false

  // Check static layers from NOVA engine: if URL & Brand, Domain & DNS, Transport & TLS, and Page & Scripts are not threat/suspicious
  const layers = engine && Array.isArray(engine.layers) ? engine.layers : []
  const hasNonIntelDanger = layers.some(
    (l) =>
      isRecord(l) &&
      typeof l.name === 'string' &&
      l.name !== 'Threat Intel' &&
      (l.status === 'threat' || l.status === 'suspicious'),
  )
  if (hasNonIntelDanger) return false

  // Confirm findings only consist of host-level URLhaus noise + benign HTTP 404/unknown status
  const meaningfulFindings = findings.filter(
    (f) =>
      !f.title.startsWith('URLhaus reputation:') &&
      !f.title.startsWith('Website returned HTTP'),
  )
  if (meaningfulFindings.length > 0) return false

  const hasHostUrlhaus =
    findings.some((f) => f.title.startsWith('URLhaus reputation:')) ||
    intelResults.some((r) => isRecord(r) && r.provider === 'URLhaus' && r.target === 'domain')

  if (!hasHostUrlhaus) return false

  if (targetUrl) {
    try {
      const host = normalizeDomain(new URL(targetUrl).hostname)
      if (isReputablePlatform(host)) return true
    } catch {
      // Ignore parse error
    }
  }

  return true
}

export function parseReport(value: unknown, targetUrl?: string): ScanReport {
  if (
    !isRecord(value) ||
    !isSeverity(value.severity) ||
    typeof value.verdict !== 'string' ||
    typeof value.summary !== 'string' ||
    !Array.isArray(value.findings)
  ) {
    throw new Error('NOVA returned an invalid scan report.')
  }

  const findings = value.findings.map((finding) => {
    if (
      !isRecord(finding) ||
      typeof finding.title !== 'string' ||
      typeof finding.explanation !== 'string' ||
      typeof finding.severity !== 'string'
    ) {
      throw new Error('NOVA returned a malformed finding.')
    }

    return {
      title: finding.title,
      explanation: finding.explanation,
      severity: finding.severity,
    }
  })

  const engineObj = isRecord(value.engine) ? value.engine : null
  const intel = engineObj && isRecord(engineObj.intel) ? engineObj.intel : null
  const confirmedThreat = Boolean(intel && Array.isArray(intel.results) && intel.results.some(
    (result) => isRecord(result) && result.target === 'url' &&
      (result.status === 'malicious' || Number(result.detections) > 0),
  ))
  const rawRiskScore =
    typeof engineObj?.riskScore === 'number'
      ? engineObj.riskScore
      : typeof value.riskScore === 'number'
        ? value.riskScore
        : undefined

  let severity: Severity = value.severity
  let verdict = value.verdict
  let summary = value.summary
  let filteredFindings = findings
  let riskScore = rawRiskScore

  // Prevent false-positive Red blocks on GitHub, Google, Vercel, etc. caused by domain-wide URLhaus host history.
  if (hasOnlyHostLevelUrlhausArtifact(value, findings, targetUrl)) {
    let isTrustedPlatform = false
    if (targetUrl) {
      try {
        isTrustedPlatform = isReputablePlatform(new URL(targetUrl).hostname)
      } catch {
        isTrustedPlatform = false
      }
    }

    if (isTrustedPlatform) {
      severity = 'safe'
      verdict = 'Safe — Reputable platform'
      summary = 'This specific URL is clean (ignored historical host-level URLhaus noise on a shared platform).'
      filteredFindings = []
      riskScore = 5
    } else if (severity === 'threat') {
      severity = 'suspicious'
      verdict = 'Historical host warning (URL itself is clean)'
      summary = 'This exact URL has 0 detections, though the root host has historical reports.'
      riskScore = 35
    }
  }

  return {
    severity,
    verdict,
    summary,
    findings: filteredFindings,
    ...(confirmedThreat ? { confirmedThreat: true } : {}),
    ...(typeof riskScore === 'number' ? { riskScore } : {}),
    engine: 'cloud',
    timestamp: typeof value.timestamp === 'string' ? value.timestamp : new Date().toISOString(),
  }
}

async function requestReport(path: string, init: RequestInit, targetUrl?: string): Promise<ScanReport> {
  const signal = typeof AbortSignal !== 'undefined' && 'timeout' in AbortSignal ? AbortSignal.timeout(CLOUD_TIMEOUT_MS) : undefined
  const response = await fetch(`${API_BASE_URL}${path}`, signal ? { ...init, signal } : init)
  const payload: unknown = await response.json()

  if (!response.ok) {
    const error = isRecord(payload) && isRecord(payload.error) ? payload.error.message : null
    throw new Error(
      typeof error === 'string' ? error : `NOVA scanner returned HTTP ${response.status}.`,
    )
  }

  return parseReport(payload, targetUrl)
}

export async function scanUrl(rawUrl: string): Promise<ScanReport> {
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    throw new Error('The current page address is invalid.')
  }

  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new Error('NOVA can only scan public HTTP or HTTPS page addresses.')
  }

  const report = await requestReport(
    '/api/scan/link',
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: url.href }),
    },
    url.href,
  )
  return { ...report, source: 'page', target: url.href }
}

export async function scanMessage(text: string): Promise<ScanReport> {
  if (!text.trim()) throw new Error('Select some message text before scanning.')
  if (text.length > MAX_MESSAGE_CHARS) {
    throw new Error(`Selected text is too long. Maximum is ${MAX_MESSAGE_CHARS} characters.`)
  }

  const body = new FormData()
  body.set('message', text)

  const report = await requestReport('/api/scan/message', { method: 'POST', body })
  return { ...report, source: 'selection', target: text.slice(0, 120) }
}

function mergeReports(localReport: ScanReport, cloudReport: ScanReport): ScanReport {
  const takeCloud = severityRank(cloudReport.severity) >= severityRank(localReport.severity)
  const primary = takeCloud ? cloudReport : localReport
  const secondary = takeCloud ? localReport : cloudReport

  const seenTitles = new Set<string>()
  const mergedFindings = [...primary.findings, ...secondary.findings].filter((f) => {
    if (seenTitles.has(f.title)) return false
    seenTitles.add(f.title)
    return true
  })

  return {
    ...primary,
    findings: mergedFindings,
    riskScore:
      primary.severity === 'safe'
        ? Math.min(20, Math.max(localReport.riskScore ?? 0, cloudReport.riskScore ?? 0))
        : Math.max(localReport.riskScore ?? 0, cloudReport.riskScore ?? 0),
    ...(localReport.source ? { source: localReport.source } : {}),
    ...(localReport.target ? { target: localReport.target } : {}),
    engine: 'hybrid',
  }
}

function isLocalhost(hostname: string): boolean {
  const host = normalizeDomain(hostname)
  return host === 'localhost' || host === '127.0.0.1' || host === '::1'
}

function isGenericCloudNoise(title: string): boolean {
  return (
    /^URLhaus reputation:/i.test(title) ||
    /^One-time code field present/i.test(title) ||
    /^Dynamic code evaluation/i.test(title) ||
    /^Redirect chain:/i.test(title) ||
    /^External reputation not verified/i.test(title) ||
    /^No full external reputation API key/i.test(title) ||
    /^Domain has no address records/i.test(title) ||
    /brand impersonation/i.test(title) ||
    /name used in the hostname/i.test(title)
  )
}

function isReputableNoiseReport(report: ScanReport): boolean {
  return report.findings.length > 0 && report.findings.every((finding) => isGenericCloudNoise(finding.title))
}

export async function scanUrlHybrid(rawUrl: string, settings: NovaSettings): Promise<ScanReport> {
  const localReport = analyzeUrlLocally(rawUrl, settings)

  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    return localReport
  }

  const host = normalizeDomain(url.hostname)
  const cleanUrl = normalizePageUrl(url.href)

  if (
    !settings.cloudEnrichment ||
    isLocalhost(host) ||
    url.searchParams.has('nova_test') ||
    settings.userOverrides?.[cleanUrl] ||
    settings.allowedUrls?.includes(cleanUrl) ||
    domainMatchesList(host, settings.allowlist) ||
    domainMatchesList(host, settings.blocklist) ||
    localReport.severity === 'threat'
  ) {
    return localReport
  }

  try {
    const cloudReport = await scanUrl(rawUrl)
    const merged = mergeReports(localReport, cloudReport)
    // Well-known platforms should not turn yellow/red from cloud-only
    // heuristics (shared-host URLhaus history, brand matching, OTP fields,
    // generic eval notices, missing third-party API keys).
    if (isReputablePlatform(host) && !merged.confirmedThreat && localReport.severity === 'safe' && isReputableNoiseReport(merged)) {
      return {
        ...merged,
        severity: 'safe',
        verdict: localReport.verdict,
        summary: localReport.summary,
        riskScore: 5,
      }
    }
    return merged
  } catch {
    return localReport
  }
}

export async function scanMessageHybrid(text: string, settings: NovaSettings): Promise<ScanReport> {
  const localReport = analyzeMessageLocally(text, { source: 'selection', settings })
  if (!settings.cloudEnrichment) {
    return localReport
  }
  try {
    const cloudReport = await scanMessage(text)
    return mergeReports(localReport, cloudReport)
  } catch {
    return localReport
  }
}

export async function submitWrongVerdictReport(
  rawUrl: string,
  correctedSeverity: Severity,
  reason: string,
): Promise<NovaSettings> {
  const updatedSettings = await saveUserVerdictOverride(rawUrl, correctedSeverity, reason)

  try {
    const signal = typeof AbortSignal !== 'undefined' && 'timeout' in AbortSignal ? AbortSignal.timeout(3000) : undefined
    await fetch(`${API_BASE_URL}/api/feedback`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        url: rawUrl,
        correctedSeverity,
        reason,
        source: 'nova-edge-extension',
      }),
      ...(signal ? { signal } : {}),
    })
  } catch {
    // Local override is already saved on this PC even if feedback endpoint is offline.
  }

  return updatedSettings
}
