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

export type ImageVerdict = 'likely-ai' | 'likely-real' | 'inconclusive'

export type ImageScanResult = {
  verdict: ImageVerdict
  aiScore: number
}

export type ImageScanReply =
  | { ok: true; result: ImageScanResult }
  | { ok: false; error: string }

export type LinkPreflightReply =
  | { ok: true; report: ScanReport; blocked: boolean; needsConfirmation: boolean; warning?: string }
  | { ok: true; locallyAllowed: true }
  | { ok: false; error: string }

export type RuntimeRequest =
  | { type: 'SCAN_ACTIVE_TAB' }
  | { type: 'SCAN_PAGE'; url: string }
  | { type: 'SCAN_IMAGE'; dataUrl: string }
  | { type: 'PREFLIGHT_LINK'; url: string }
  | { type: 'ALLOW_LOCAL_LINK'; url: string }

export type ExtensionEvent =
  | { type: 'SHOW_REPORT'; report: ScanReport }
  | { type: 'SHOW_IMAGE_RESULT'; result: ImageScanResult }
  | { type: 'SHOW_ERROR'; error: string }
