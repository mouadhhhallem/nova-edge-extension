export type Severity = 'safe' | 'suspicious' | 'threat' | 'unknown'

export type ScanFinding = {
  title: string
  explanation: string
  severity: string
}

export type ScanReport = {
  severity: Severity
  verdict: string
  summary: string
  findings: ScanFinding[]
}

export type ScanReply =
  | { ok: true; report: ScanReport; warning?: string }
  | { ok: false; error: string }

export type RuntimeRequest =
  | { type: 'SCAN_ACTIVE_TAB' }
  | { type: 'SCAN_PAGE'; url: string }

export type ExtensionEvent =
  | { type: 'SHOW_REPORT'; report: ScanReport }
  | { type: 'SHOW_ERROR'; error: string }
