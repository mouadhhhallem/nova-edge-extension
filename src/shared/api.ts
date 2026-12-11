import type { ScanReport, Severity } from './types.ts'

const API_BASE_URL = 'https://nova-scanner.onrender.com'
const MAX_MESSAGE_CHARS = 20_000
const SCAN_TIMEOUT_MS = 30_000

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function isSeverity(value: unknown): value is Severity {
  return value === 'safe' || value === 'suspicious' || value === 'threat' || value === 'unknown'
}

function parseReport(value: unknown): ScanReport {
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

  return {
    severity: value.severity,
    verdict: value.verdict,
    summary: value.summary,
    findings,
  }
}

async function requestReport(path: string, init: RequestInit): Promise<ScanReport> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    signal: AbortSignal.timeout(SCAN_TIMEOUT_MS),
  })
  const payload: unknown = await response.json()

  if (!response.ok) {
    const error = isRecord(payload) && isRecord(payload.error) ? payload.error.message : null
    throw new Error(
      typeof error === 'string' ? error : `NOVA scanner returned HTTP ${response.status}.`,
    )
  }

  return parseReport(payload)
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

  return requestReport('/api/scan/link', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ url: url.href }),
  })
}

export async function scanMessage(text: string): Promise<ScanReport> {
  if (!text.trim()) throw new Error('Select some message text before scanning.')
  if (text.length > MAX_MESSAGE_CHARS) {
    throw new Error(`Selected text is too long. Maximum is ${MAX_MESSAGE_CHARS} characters.`)
  }

  const body = new FormData()
  body.set('message', text)

  return requestReport('/api/scan/message', { method: 'POST', body })
}
