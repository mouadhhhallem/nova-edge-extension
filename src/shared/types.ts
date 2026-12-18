export type Severity = 'safe' | 'suspicious' | 'threat' | 'unknown'

export type ScanSource = 'page' | 'selection' | 'email' | 'link' | 'image'

export type ScanEngineMode = 'local' | 'cloud' | 'hybrid'

export type ScanFinding = {
  title: string
  explanation: string
  severity: string
}

export type AiImageMetrics = {
  neuralScore?: number
  metadataScore: number
  spectrumScore: number
  noiseScore: number
  textureColorScore: number
}

export type AiImageReport = {
  aiProbability: number
  classification: 'real' | 'uncertain' | 'ai'
  label: string
  detectedGenerator?: string
  sourceType: 'image' | 'youtube-thumbnail' | 'video-frame'
  previewUrl?: string
  dimensions?: string
  summary: string
  signals: string[]
  metrics: AiImageMetrics
}

export type ScanReport = {
  severity: Severity
  verdict: string
  summary: string
  findings: ScanFinding[]
  riskScore?: number
  source?: ScanSource
  target?: string
  engine?: ScanEngineMode
  timestamp?: string
  aiImage?: AiImageReport
  confirmedThreat?: boolean
}

export type DomScanSignals = {
  url: string
  hasPasswordInput: boolean
  isHttpNonLocal: boolean
  scarewareMatches: string[]
  clickjackOverlayCount: number
  suspiciousIframeCount: number
  externalScriptDomains: number
  deceptiveDownloadCount: number
  walletDrainerMatches: string[]
  scamActionContext?: boolean
  walletSecretInput?: boolean
}

export type UserVerdictOverride = {
  target: string
  severity: Severity
  reason?: string
  timestamp: string
}

export type NovaSettings = {
  autoScanPages: boolean
  blockSuspicious: boolean
  blockThreat: boolean
  webmailDots: boolean
  linkHoverPeek: boolean
  downloadGuard: boolean
  adTrackerBlocking: boolean
  popupBlocking: boolean
  minerBlocking: boolean
  cookieConsentControl: boolean
  blockAutoDownloads: boolean
  scanDownloads: boolean
  blockThirdPartyCookies: boolean
  antiAdblockBypass: boolean
  strictPrivacyMode: boolean
  aiImageCheck: boolean
  cloudEnrichment: boolean
  allowlist: string[]
  allowedUrls: string[]
  blocklist: string[]
  userOverrides: Record<string, UserVerdictOverride>
}

export const DEFAULT_SETTINGS: NovaSettings = {
  autoScanPages: true,
  blockSuspicious: true,
  blockThreat: true,
  webmailDots: true,
  linkHoverPeek: true,
  downloadGuard: true,
  adTrackerBlocking: true,
  popupBlocking: true,
  minerBlocking: true,
  cookieConsentControl: true,
  blockAutoDownloads: true,
  scanDownloads: true,
  blockThirdPartyCookies: true,
  antiAdblockBypass: true,
  strictPrivacyMode: false,
  aiImageCheck: true,
  cloudEnrichment: true,
  allowlist: [],
  allowedUrls: [],
  blocklist: [],
  userOverrides: {},
}

export type ScanReply =
  | { ok: true; report: ScanReport; warning?: string }
  | { ok: false; error: string }

export type SettingsReply =
  | { ok: true; settings: NovaSettings }
  | { ok: false; error: string }

export type RightClickMediaContext = {
  kind: 'image' | 'video-frame' | 'youtube-thumbnail'
  imageUrl?: string
  frameDataUrl?: string
  pageUrl: string
  width?: number
  height?: number
  capturedAt: number
}

export type ImageVerdict = 'likely-ai' | 'likely-real' | 'inconclusive'

export type ImageScanResult = {
  verdict: ImageVerdict
  aiScore: number
}

export type RuntimeRequest =
  | { type: 'SCAN_ACTIVE_TAB'; force?: boolean }
  | { type: 'SCAN_PAGE'; url: string; force?: boolean }
  | { type: 'SCAN_SELECTION'; text: string; deep?: boolean }
  | { type: 'SCAN_DOM_SIGNALS'; signals: DomScanSignals }
  | { type: 'SET_RIGHT_CLICK_MEDIA'; media: RightClickMediaContext }
  | { type: 'SCAN_IMAGE'; media: RightClickMediaContext }
  | { type: 'GET_TAB_REPORT' }
  | { type: 'BYPASS_CAUTION'; url: string }
  | { type: 'TRUST_PAGE_URL'; url: string }
  | { type: 'TRUST_DOMAIN'; hostname: string }
  | { type: 'UNTRUST_DOMAIN'; hostname: string }
  | { type: 'REPORT_WRONG_VERDICT'; url: string; correctedSeverity: Severity; reason: string }
  | { type: 'GET_SETTINGS' }
  | { type: 'UPDATE_SETTINGS'; patch: Partial<NovaSettings> }
  | { type: 'OPEN_OPTIONS' }
  | { type: 'USER_GESTURE'; url?: string }

export type ExtensionEvent =
  | { type: 'SHOW_REPORT'; report: ScanReport; pageReport?: ScanReport; bypassed?: boolean }
  | { type: 'SHOW_ERROR'; error: string }
  | { type: 'SCANNING'; source: ScanSource }
  | { type: 'SETTINGS_UPDATED'; settings: NovaSettings }
