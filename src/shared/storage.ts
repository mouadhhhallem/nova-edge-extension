import { normalizeDomain } from './local-analyzer.ts'
import { DEFAULT_SETTINGS, type NovaSettings, type Severity, type UserVerdictOverride } from './types.ts'

const SETTINGS_KEY = 'nova_settings_v1'
const BYPASS_KEY = 'nova_session_bypass_v1'

export function normalizeUrlKey(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl)
    parsed.hash = ''
    return parsed.href
  } catch {
    return rawUrl.trim()
  }
}

function sanitizeDomainList(input: unknown): string[] {
  if (!Array.isArray(input)) return []
  const seen = new Set<string>()
  for (const item of input) {
    if (typeof item !== 'string') continue
    const clean = normalizeDomain(item)
    if (clean) seen.add(clean)
  }
  return [...seen]
}

function sanitizeUrlList(input: unknown): string[] {
  if (!Array.isArray(input)) return []
  const seen = new Set<string>()
  for (const item of input) {
    if (typeof item !== 'string') continue
    const clean = normalizeUrlKey(item)
    if (clean.startsWith('http://') || clean.startsWith('https://')) {
      seen.add(clean)
    }
  }
  return [...seen]
}

function sanitizeOverrides(input: unknown): Record<string, UserVerdictOverride> {
  if (typeof input !== 'object' || input === null) return {}
  const out: Record<string, UserVerdictOverride> = {}
  for (const [key, val] of Object.entries(input as Record<string, unknown>)) {
    if (typeof val !== 'object' || val === null) continue
    const item = val as Partial<UserVerdictOverride>
    if (
      item.severity === 'safe' ||
      item.severity === 'suspicious' ||
      item.severity === 'threat' ||
      item.severity === 'unknown'
    ) {
      out[normalizeUrlKey(key)] = {
        target: normalizeUrlKey(key),
        severity: item.severity,
        ...(typeof item.reason === 'string' && item.reason.trim() ? { reason: item.reason.trim() } : {}),
        timestamp: typeof item.timestamp === 'string' ? item.timestamp : new Date().toISOString(),
      }
    }
  }
  return out
}

export function normalizeSettings(raw: unknown): NovaSettings {
  if (typeof raw !== 'object' || raw === null) return { ...DEFAULT_SETTINGS }
  const data = raw as Partial<NovaSettings>
  return {
    autoScanPages: typeof data.autoScanPages === 'boolean' ? data.autoScanPages : DEFAULT_SETTINGS.autoScanPages,
    blockSuspicious: typeof data.blockSuspicious === 'boolean' ? data.blockSuspicious : DEFAULT_SETTINGS.blockSuspicious,
    blockThreat: typeof data.blockThreat === 'boolean' ? data.blockThreat : DEFAULT_SETTINGS.blockThreat,
    webmailDots: typeof data.webmailDots === 'boolean' ? data.webmailDots : DEFAULT_SETTINGS.webmailDots,
    linkHoverPeek: typeof data.linkHoverPeek === 'boolean' ? data.linkHoverPeek : DEFAULT_SETTINGS.linkHoverPeek,
    downloadGuard: typeof data.downloadGuard === 'boolean' ? data.downloadGuard : DEFAULT_SETTINGS.downloadGuard,
    adTrackerBlocking:
      typeof data.adTrackerBlocking === 'boolean' ? data.adTrackerBlocking : DEFAULT_SETTINGS.adTrackerBlocking,
    popupBlocking: typeof data.popupBlocking === 'boolean' ? data.popupBlocking : DEFAULT_SETTINGS.popupBlocking,
    minerBlocking: typeof data.minerBlocking === 'boolean' ? data.minerBlocking : DEFAULT_SETTINGS.minerBlocking,
    cookieConsentControl:
      typeof data.cookieConsentControl === 'boolean'
        ? data.cookieConsentControl
        : DEFAULT_SETTINGS.cookieConsentControl,
    blockAutoDownloads:
      typeof data.blockAutoDownloads === 'boolean' ? data.blockAutoDownloads : DEFAULT_SETTINGS.blockAutoDownloads,
    scanDownloads: typeof data.scanDownloads === 'boolean' ? data.scanDownloads : DEFAULT_SETTINGS.scanDownloads,
    blockThirdPartyCookies:
      typeof data.blockThirdPartyCookies === 'boolean'
        ? data.blockThirdPartyCookies
        : DEFAULT_SETTINGS.blockThirdPartyCookies,
    antiAdblockBypass:
      typeof data.antiAdblockBypass === 'boolean' ? data.antiAdblockBypass : DEFAULT_SETTINGS.antiAdblockBypass,
    strictPrivacyMode:
      typeof data.strictPrivacyMode === 'boolean' ? data.strictPrivacyMode : DEFAULT_SETTINGS.strictPrivacyMode,
    aiImageCheck: typeof data.aiImageCheck === 'boolean' ? data.aiImageCheck : DEFAULT_SETTINGS.aiImageCheck,
    cloudEnrichment: typeof data.cloudEnrichment === 'boolean' ? data.cloudEnrichment : DEFAULT_SETTINGS.cloudEnrichment,
    allowlist: sanitizeDomainList(data.allowlist),
    allowedUrls: sanitizeUrlList(data.allowedUrls),
    blocklist: sanitizeDomainList(data.blocklist),
    userOverrides: sanitizeOverrides(data.userOverrides),
  }
}

function isContextInvalidated(error: unknown): boolean {
  return error instanceof Error && /extension context invalidated|message port closed/i.test(error.message)
}

export async function loadSettings(): Promise<NovaSettings> {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return { ...DEFAULT_SETTINGS }
  try {
    const stored = await chrome.storage.local.get(SETTINGS_KEY)
    return normalizeSettings(stored[SETTINGS_KEY])
  } catch {
    // The extension was reloaded while this page kept an old content script.
    return { ...DEFAULT_SETTINGS }
  }
}

export async function saveSettings(patch: Partial<NovaSettings>): Promise<NovaSettings> {
  const current = await loadSettings()
  const next = normalizeSettings({ ...current, ...patch })
  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    try {
      await chrome.storage.local.set({ [SETTINGS_KEY]: next })
    } catch (error) {
      if (!isContextInvalidated(error)) throw error
    }
  }
  return next
}

export async function addUrlToLocalAllowlist(rawUrl: string): Promise<NovaSettings> {
  const key = normalizeUrlKey(rawUrl)
  if (!key) return loadSettings()
  const current = await loadSettings()
  const allowedUrls = [...new Set([...current.allowedUrls, key])]
  return saveSettings({ allowedUrls })
}

export async function addDomainToAllowlist(hostname: string): Promise<NovaSettings> {
  const clean = normalizeDomain(hostname)
  if (!clean) return loadSettings()
  const current = await loadSettings()
  const allowlist = [...new Set([...current.allowlist, clean])]
  const blocklist = current.blocklist.filter((d) => d !== clean)
  return saveSettings({ allowlist, blocklist })
}

export async function removeDomainFromAllowlist(hostname: string): Promise<NovaSettings> {
  const clean = normalizeDomain(hostname)
  const current = await loadSettings()
  return saveSettings({ allowlist: current.allowlist.filter((d) => d !== clean) })
}

export async function saveUserVerdictOverride(
  rawUrl: string,
  severity: Severity,
  reason?: string,
): Promise<NovaSettings> {
  const key = normalizeUrlKey(rawUrl)
  const current = await loadSettings()
  const nextOverrides: Record<string, UserVerdictOverride> = {
    ...current.userOverrides,
    [key]: {
      target: key,
      severity,
      ...(reason?.trim() ? { reason: reason.trim() } : {}),
      timestamp: new Date().toISOString(),
    },
  }
  return saveSettings({ userOverrides: nextOverrides })
}

export async function getBypassedUrls(): Promise<string[]> {
  if (typeof chrome === 'undefined' || !chrome.storage?.session) return []
  try {
    const stored = await chrome.storage.session.get(BYPASS_KEY)
    return sanitizeUrlList(stored[BYPASS_KEY])
  } catch {
    return []
  }
}

export async function addBypassedUrl(rawUrl: string): Promise<void> {
  const key = normalizeUrlKey(rawUrl)
  if (!key || typeof chrome === 'undefined' || !chrome.storage?.session) return
  const current = await getBypassedUrls()
  if (!current.includes(key)) {
    try {
      await chrome.storage.session.set({ [BYPASS_KEY]: [...current, key] })
    } catch (error) {
      if (!isContextInvalidated(error)) throw error
    }
  }
}
