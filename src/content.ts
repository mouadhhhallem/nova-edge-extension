import { analyzeUrlLocally, domainMatchesList, isReputablePlatform, normalizePageUrl } from './shared/local-analyzer.ts'
import { labelForSeverity, toneForSeverity } from './shared/severity.ts'
import { loadSettings } from './shared/storage.ts'
import { getScamActionContext, isAdblockWall, observeCookieConsent } from './shared/page-safety.ts'
import { observeYoutubeAds } from './shared/youtube-dom.ts'
import { observeDeceptiveAds } from './shared/deceptive-ads.ts'
import type {
  DomScanSignals,
  ExtensionEvent,
  NovaSettings,
  RightClickMediaContext,
  ScanReport,
  Severity,
} from './shared/types.ts'

const HOST_ID = 'nova-risk-indicator'
const SHORTENER_HOSTS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'ow.ly', 'is.gd', 'cutt.ly', 'shorturl.at'])
const PILL_DWELL_MS = 1500

function extensionAvailable(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id)
}

function friendlyRuntimeError(error: unknown): Error {
  const message = error instanceof Error ? error.message : ''
  if (/extension context invalidated|message port closed|receiving end does not exist/i.test(message)) {
    return new Error('NOVA was updated or reloaded. Refresh this page to reconnect.')
  }
  return error instanceof Error ? error : new Error('NOVA could not reach the extension background.')
}

async function sendRuntimeMessage(message: unknown): Promise<unknown> {
  if (!extensionAvailable()) {
    throw new Error('NOVA is not available on this page. Refresh the page or reload the extension.')
  }
  try {
    return await chrome.runtime.sendMessage(message)
  } catch (error) {
    throw friendlyRuntimeError(error)
  }
}

function onRuntimeMessage(listener: (message: unknown) => void): void {
  if (!extensionAvailable() || !chrome.runtime.onMessage) return
  chrome.runtime.onMessage.addListener(listener)
}

const SCAREWARE_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Fake virus / infection warning', regex: /\b(your (?:pc|computer|device|windows) is infected|trojan detected|virus alert|call microsoft support)\b/i },
  { label: 'ClickFix / Win+R paste lure', regex: /\b(press win\s*\+\s*r|windows key\s*\+\s*r|ctrl\s*\+\s*v.*powershell|paste and run)\b/i },
  { label: 'Fake browser update lure', regex: /\b(urgent chrome update|browser is out of date|critical security patch download)\b/i },
  { label: 'Fake robot / allow notifications trap', regex: /\b(click allow to prove you are not a robot|press allow to continue watching)\b/i },
  { label: 'Fake CAPTCHA redirect lure', regex: /\bconfirm you are not a robot\b[\s\S]{0,80}\bclick the button\b/i },
  { label: 'Tech support scam popup', regex: /\b(microsoft|apple|windows) (support|technician|security)\b[^.]{0,80}\b(call|toll[- ]free|1[- ]?8\d{2})\b/i },
]

const WALLET_DRAINER_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'Seed phrase / private key prompt', regex: /\b(enter your (?:12|24)[- ]word (?:seed|recovery) phrase|import private key)\b/i },
  { label: 'Urgent airdrop / wallet claim', regex: /\b(claim urgent airdrop|connect wallet to verify ownership|wallet compromised migrate)\b/i },
]

if (!document.getElementById(HOST_ID)) {
  void initNovaContentShield()
}

function extractBackgroundImageUrl(el: Element): string | undefined {
  const bg = window.getComputedStyle(el).backgroundImage
  if (!bg || bg === 'none') return undefined
  const match = bg.match(/url\(["']?(https?:\/\/[^"')]+|data:image\/[^"')]+)["']?\)/i)
  return match?.[1]
}

function extractYoutubeThumbFromHref(href: string): string | undefined {
  try {
    const parsed = new URL(href, window.location.href)
    if (parsed.hostname.includes('youtube.com')) {
      const v = parsed.searchParams.get('v')
      if (v) return `https://i.ytimg.com/vi/${v}/hqdefault.jpg`
      const parts = parsed.pathname.split('/').filter(Boolean)
      if ((parts[0] === 'shorts' || parts[0] === 'embed' || parts[0] === 'live') && parts[1]) {
        return `https://i.ytimg.com/vi/${parts[1]}/hqdefault.jpg`
      }
    }
    if (parsed.hostname === 'youtu.be') {
      const id = parsed.pathname.split('/').filter(Boolean)[0]
      if (id) return `https://i.ytimg.com/vi/${id}/hqdefault.jpg`
    }
  } catch {
    // Ignore
  }
  return undefined
}

function captureVideoFrame(video: HTMLVideoElement): string | undefined {
  if (video.readyState < 2 || video.videoWidth < 16 || video.videoHeight < 16) return undefined
  try {
    const maxW = 512
    const scale = Math.min(1, maxW / video.videoWidth)
    const w = Math.max(16, Math.round(video.videoWidth * scale))
    const h = Math.max(16, Math.round(video.videoHeight * scale))
    const canvas = document.createElement('canvas')
    canvas.width = w
    canvas.height = h
    const ctx = canvas.getContext('2d')
    if (!ctx) return undefined
    ctx.drawImage(video, 0, 0, w, h)
    return canvas.toDataURL('image/png')
  } catch {
    return undefined // Cross-origin video without CORS headers
  }
}

function detectRightClickMedia(x: number, y: number): RightClickMediaContext | null {
  const elements = document.elementsFromPoint(x, y)

  for (const el of elements) {
    if (el.id === HOST_ID) continue

    if (el instanceof HTMLVideoElement) {
      const frameDataUrl = captureVideoFrame(el)
      if (frameDataUrl) {
        return {
          kind: 'video-frame',
          frameDataUrl,
          pageUrl: window.location.href,
          width: el.videoWidth,
          height: el.videoHeight,
          capturedAt: Date.now(),
        }
      }
      if (el.poster) {
        return {
          kind: 'video-frame',
          imageUrl: el.poster,
          pageUrl: window.location.href,
          capturedAt: Date.now(),
        }
      }
      const ytPageThumb = extractYoutubeThumbFromHref(window.location.href)
      if (ytPageThumb) {
        return {
          kind: 'youtube-thumbnail',
          imageUrl: ytPageThumb,
          pageUrl: window.location.href,
          capturedAt: Date.now(),
        }
      }
    }

    if (el instanceof HTMLCanvasElement && el.width >= 32 && el.height >= 32) {
      try {
        return {
          kind: 'image',
          frameDataUrl: el.toDataURL('image/png'),
          pageUrl: window.location.href,
          width: el.width,
          height: el.height,
          capturedAt: Date.now(),
        }
      } catch {
        // Ignore tainted canvas
      }
    }

    if (el instanceof HTMLImageElement && (el.currentSrc || el.src)) {
      const src = el.currentSrc || el.src
      return {
        kind: src.includes('ytimg.com') ? 'youtube-thumbnail' : 'image',
        imageUrl: src,
        pageUrl: window.location.href,
        width: el.naturalWidth,
        height: el.naturalHeight,
        capturedAt: Date.now(),
      }
    }

    // YouTube thumbnail overlay containers often put <a> or <ytd-thumbnail> over the <img>
    const nestedImg = el.querySelector?.('img')
    if (nestedImg instanceof HTMLImageElement && (nestedImg.currentSrc || nestedImg.src)) {
      const rect = nestedImg.getBoundingClientRect()
      if (x >= rect.left - 8 && x <= rect.right + 8 && y >= rect.top - 8 && y <= rect.bottom + 8) {
        const src = nestedImg.currentSrc || nestedImg.src
        return {
          kind: src.includes('ytimg.com') ? 'youtube-thumbnail' : 'image',
          imageUrl: src,
          pageUrl: window.location.href,
          width: nestedImg.naturalWidth,
          height: nestedImg.naturalHeight,
          capturedAt: Date.now(),
        }
      }
    }

    const bgUrl = extractBackgroundImageUrl(el)
    if (bgUrl) {
      return {
        kind: bgUrl.includes('ytimg.com') ? 'youtube-thumbnail' : 'image',
        imageUrl: bgUrl,
        pageUrl: window.location.href,
        capturedAt: Date.now(),
      }
    }

    const anchor = el.closest?.('a[href]')
    if (anchor instanceof HTMLAnchorElement) {
      const ytThumb = extractYoutubeThumbFromHref(anchor.href)
      if (ytThumb) {
        return {
          kind: 'youtube-thumbnail',
          imageUrl: ytThumb,
          pageUrl: window.location.href,
          capturedAt: Date.now(),
        }
      }
    }
  }

  return null
}

function collectDomSignals(): DomScanSignals {
  const hostName = window.location.hostname.toLowerCase()
  const isLocal = hostName === 'localhost' || hostName === '127.0.0.1'
  const isHttpNonLocal = window.location.protocol === 'http:' && !isLocal
  const hasPasswordInput = Boolean(document.querySelector('input[type="password"]'))

  const bodyText = (document.body?.innerText || '').slice(0, 8000)
  const scarewareMatches = SCAREWARE_PATTERNS.filter((p) => p.regex.test(bodyText)).map((p) => p.label)
  const walletDrainerMatches = WALLET_DRAINER_PATTERNS.filter((p) => p.regex.test(bodyText)).map((p) => p.label)

  let clickjackOverlayCount = 0
  const vw = window.innerWidth || 1280
  const vh = window.innerHeight || 720
  const largeOverlays = document.querySelectorAll('a, div, iframe')
  for (let i = 0; i < Math.min(largeOverlays.length, 160); i++) {
    const el = largeOverlays[i]!
    if (el.id === HOST_ID) continue
    const style = window.getComputedStyle(el)
    if (style.position !== 'fixed' && style.position !== 'absolute') continue
    const rect = el.getBoundingClientRect()
    const coversMost = rect.width >= vw * 0.78 && rect.height >= vh * 0.78
    const transparent = parseFloat(style.opacity || '1') <= 0.05 || style.backgroundColor === 'rgba(0, 0, 0, 0)'
    if (coversMost && transparent && style.pointerEvents !== 'none' && Number(style.zIndex || 0) >= 100) {
      if (el.tagName === 'A' || el.tagName === 'IFRAME') clickjackOverlayCount++
    }
  }

  let suspiciousIframeCount = 0
  document.querySelectorAll('iframe[src]').forEach((frame) => {
    const src = frame.getAttribute('src') || ''
    try {
      const fHost = new URL(src, window.location.href).hostname.toLowerCase()
      if (fHost && fHost !== hostName && /\.(xyz|top|click|cfd|sbs|buzz|icu|tk|ml)$/i.test(fHost)) {
        suspiciousIframeCount++
      }
    } catch {
      // Ignore
    }
  })

  const extHosts = new Set<string>()
  document.querySelectorAll('script[src]').forEach((scr) => {
    const src = scr.getAttribute('src') || ''
    try {
      const sHost = new URL(src, window.location.href).hostname.toLowerCase()
      if (sHost && sHost !== hostName) extHosts.add(sHost)
    } catch {
      // Ignore
    }
  })

  let deceptiveDownloadCount = 0
  document.querySelectorAll('a[href]').forEach((a) => {
    const href = (a.getAttribute('href') || '').toLowerCase()
    const label = (a.textContent || '').trim()
    if (/\.(exe|scr|msi|bat|vbs|hta)(\?|$)/.test(href) &&
        (/\.(?:pdf|docx?|jpe?g|png|mp4)\.(?:exe|scr|bat|vbs|hta)(\?|$)/.test(href) ||
         /\b(?:play video|watch now|verify.*human|open (?:invoice|document))\b/i.test(label))) deceptiveDownloadCount++
  })

  return {
    url: window.location.href,
    hasPasswordInput,
    isHttpNonLocal,
    scarewareMatches,
    clickjackOverlayCount,
    suspiciousIframeCount,
    externalScriptDomains: extHosts.size,
    deceptiveDownloadCount,
    walletDrainerMatches,
    ...getScamActionContext(document),
  }
}

function applyCosmeticAdHiding(): void {
  if (document.getElementById('nova-cosmetic-ads')) return
  const style = document.createElement('style')
  style.id = 'nova-cosmetic-ads'
  style.textContent = `
    :is(
      .adsbox, .adbox, .banner_ads, .banner-ads, .textads, .ad-unit, .afs_ads, .ad-zone, .ad-space,
      .adsbygoogle, ins.adsbygoogle, .ad-container, .demo-ad, .banner-ad, .sidebar-ad,
      .google-ad, .ad-banner-top,
      .mobile-ad-banner, .ad-box, .ad-wrap, .ad-wrapper,
      .expandable-ad, .native-content-ad-container, .rich-media-ad-container,
      .OUTBRAIN, .TRC_RelatedList,
      .sponsored-container, .sponsored-content, .inline-ad-container, .inline-ad-content, .inline-ad-wrapper,
      .dynamic-ad, .floating-ad, .interactive-ad, .video-overlay-ad,
      .video-ad-container, .player-ad-wrapper, .ad-video-slot, .ima-ad-container,
      .interstitial-ad, .fullscreen-ad, .ad-overlay, .popup-ad, .modal-ad,
      .social-feed-ad, .sponsored-post, .feed-ad,
      .sticky-ad-container, .anchor-ad, .sticky-footer-ad, .bottom-ad-unit,
      .text-ad, .textAd, .text-advertisement, .google-text-ad,
      .affiliate-ad,
      .ad-slot, .ad-banner, .ad-placement, .banner_ad, .sponsored_ad,
      .deceptive-ad,
      [id^="div-gpt-ad"], [id^="google_ads_"], #ad_ctd,
      iframe[src*="doubleclick.net"], iframe[src*="googlesyndication.com"],
      object[type="application/x-shockwave-flash"], embed[type="application/x-shockwave-flash"],
      object[data*=".swf"], embed[src*=".swf"],
      [class^="ad-banner"], [class*=" ad-banner"]
    ) {
      display: none !important;
    }
  `
  document.documentElement.append(style)
}

// Do not auto-dismiss diagnostic pages' own anti-block overlays. Their ad baits
// still need the same cosmetic filters as ads on regular pages.
const AD_TEST_HOST_RE =
  /(^|\.)(?:tryblock\.org|adblock\.turtlecute\.org|superadblocktest\.com|obfusgated\.com|adblockbench\.com)$/i

function isAdTestPage(): boolean {
  return AD_TEST_HOST_RE.test(window.location.hostname)
}

function looksLikeAdblockWall(el: HTMLElement): boolean {
  return isAdblockWall(el)
}

function ensureBaitShield(active: boolean): void {
  const existing = document.getElementById('nova-bait-shield')
  if (!active) {
    existing?.remove()
    return
  }
  if (existing) return
  const style = document.createElement('style')
  style.id = 'nova-bait-shield'
  // Keeps classic ad-bait elements measurable (so detectors think ads load)
  // while they stay invisible and out of the way.
  style.textContent = `
    html body .adsbox, html body .adbox, html body .adsbygoogle, html body ins.adsbygoogle,
    html body .ad-placement, html body .banner_ad, html body .sponsored_ad, html body [id^="div-gpt-ad"] {
      display: block !important; visibility: hidden !important; opacity: 0 !important;
      position: absolute !important; left: -9999px !important; top: 0 !important;
      width: 300px !important; height: 250px !important; pointer-events: none !important;
    }
  `
  document.documentElement.append(style)
}

const hiddenAdblockWalls = new Map<HTMLElement, { value: string; priority: string }>()

function dismissAdblockWalls(enableBait = false): number {
  let removed = 0
  const candidates = document.querySelectorAll<HTMLElement>(
    'div, section, dialog, [role="dialog"], [class*="modal" i], [class*="overlay" i], [class*="adblock" i], [id*="adblock" i]',
  )
  for (const el of candidates) {
    if (!looksLikeAdblockWall(el)) continue
    const hasMatchingChild = [...el.children].some(
      (child) => child instanceof HTMLElement && looksLikeAdblockWall(child),
    )
    if (hasMatchingChild) continue

    hiddenAdblockWalls.set(el, { value: el.style.getPropertyValue('display'), priority: el.style.getPropertyPriority('display') })
    el.style.setProperty('display', 'none', 'important')
    removed++
  }

  if (removed > 0) {
    document.documentElement.style.removeProperty('overflow')
    document.documentElement.style.removeProperty('visibility')
    if (document.body) {
      document.body.style.removeProperty('overflow')
      document.body.style.removeProperty('position')
    }
  }
  if (enableBait) ensureBaitShield(true)
  return removed
}

function setupAntiAdblockObserver(): () => void {
  let timer: number | undefined
  const schedule = (): void => {
    if (timer !== undefined) return
    timer = window.setTimeout(() => {
      timer = undefined
      dismissAdblockWalls(false)
    }, 700)
  }
  const observer = new MutationObserver(schedule)
  observer.observe(document.documentElement, { childList: true, subtree: true })
  schedule()
  return () => {
    observer.disconnect()
    window.clearTimeout(timer)
    for (const [el, original] of hiddenAdblockWalls) {
      if (original.value) el.style.setProperty('display', original.value, original.priority)
      else el.style.removeProperty('display')
    }
    hiddenAdblockWalls.clear()
  }
}

async function initNovaContentShield(): Promise<void> {
  let settings: NovaSettings = await loadSettings()
  let protectionKey = ''
  let stopPageProtections = (): void => {}
  const syncPageProtections = (): void => {
    const key = JSON.stringify([settings.adTrackerBlocking, settings.cookieConsentControl, settings.antiAdblockBypass, settings.strictPrivacyMode])
    if (key === protectionKey) return
    protectionKey = key
    stopPageProtections()
    const cleanups: Array<() => void> = []
    if (settings.adTrackerBlocking) {
      applyCosmeticAdHiding()
      cleanups.push(observeDeceptiveAds(document))
      cleanups.push(() => document.getElementById('nova-cosmetic-ads')?.remove())
      if (/(^|\.)(?:youtube\.com|youtube-nocookie\.com)$/i.test(window.location.hostname)) cleanups.push(observeYoutubeAds(document))
    }
    if (settings.cookieConsentControl) cleanups.push(observeCookieConsent(document))
    if (settings.adTrackerBlocking && settings.antiAdblockBypass && !isAdTestPage()) cleanups.push(setupAntiAdblockObserver())
    stopPageProtections = () => cleanups.forEach((cleanup) => cleanup())
  }
  let currentReport: ScanReport = analyzeUrlLocally(window.location.href, settings)
  let pageReport: ScanReport = currentReport
  let bypassedSession = false
  let pillArmed = false
  let dwellTimer: number | undefined

  if (settings.autoScanPages && settings.blockThreat && currentReport.severity === 'threat') {
    document.documentElement.style.setProperty('visibility', 'hidden', 'important')
  }

  const host = document.createElement('div')
  host.id = HOST_ID
  host.style.all = 'initial'
  host.style.position = 'fixed'
  host.style.top = '0'
  host.style.left = '0'
  host.style.width = '100%'
  host.style.height = '0'
  host.style.overflow = 'visible'
  host.style.zIndex = '2147483647'
  host.style.pointerEvents = 'none'

  const shadow = host.attachShadow({ mode: 'closed' })
  shadow.innerHTML = `
    <style>
      :host { all: initial; color-scheme: light; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }
      * { box-sizing: border-box; }
      .pill-anchor {
        position: fixed;
        top: 10px;
        left: 50%;
        transform: translateX(-50%);
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 10px;
        z-index: 2147483647;
        pointer-events: none;
      }
      .pill {
        pointer-events: none;
        position: relative;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        height: 32px;
        padding: 0 14px;
        border-radius: 999px;
        border: 1px solid rgba(255, 255, 255, 0.55);
        background: rgba(214, 218, 224, 0.60);
        backdrop-filter: blur(12px) saturate(140%);
        -webkit-backdrop-filter: blur(12px) saturate(140%);
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.45);
        cursor: default;
        user-select: none;
        transition: transform 140ms ease, background 140ms ease, opacity 220ms ease, box-shadow 140ms ease;
      }
      .pill[data-armed="true"] {
        pointer-events: auto;
        cursor: pointer;
        box-shadow: 0 0 0 2px rgba(34, 177, 76, 0.45), 0 6px 20px rgba(0, 0, 0, 0.28),
          inset 0 1px 0 rgba(255, 255, 255, 0.45);
      }
      .pill[data-armed="true"]:hover {
        transform: translateY(-1px) scale(1.03);
        background: rgba(224, 228, 234, 0.78);
      }
      .pill[data-dwelling="true"] {
        animation: novaDwell 1.5s ease-out;
      }
      @keyframes novaDwell {
        0% { box-shadow: 0 0 0 0 rgba(34, 177, 76, 0.4), 0 4px 16px rgba(0, 0, 0, 0.24); }
        100% { box-shadow: 0 0 0 7px rgba(34, 177, 76, 0), 0 4px 16px rgba(0, 0, 0, 0.24); }
      }
      @media (pointer: coarse) {
        .pill { pointer-events: auto; }
      }
      .pill[data-scanning="true"] .dot {
        animation: novaPulse 900ms infinite ease-in-out;
      }
      @keyframes novaPulse {
        0%, 100% { opacity: 0.45; transform: scale(0.92); }
        50% { opacity: 1; transform: scale(1.06); }
      }
      .dot {
        width: 15px;
        height: 15px;
        border-radius: 50%;
        border: 1.5px solid rgba(20, 24, 30, 0.72);
        background: #ffffff;
        transition: background 180ms ease, box-shadow 180ms ease;
      }
      .dot[data-active="true"][data-tone="safe"] {
        background: #22b14c;
        box-shadow: 0 0 8px rgba(34, 177, 76, 0.65);
      }
      .dot[data-active="true"][data-tone="caution"] {
        background: #ebd015;
        box-shadow: 0 0 8px rgba(235, 208, 21, 0.75);
      }
      .dot[data-active="true"][data-tone="danger"] {
        background: #d62828;
        box-shadow: 0 0 9px rgba(214, 40, 40, 0.75);
      }
      .dot[data-active="true"][data-tone="unknown"] {
        background: #8b949e;
      }

      .details {
        pointer-events: auto;
        width: min(380px, calc(100vw - 24px));
        max-height: calc(100vh - 70px);
        overflow-y: auto;
        padding: 14px 16px;
        border-radius: 16px;
        border: 1px solid rgba(255, 255, 255, 0.55);
        background: rgba(248, 250, 252, 0.96);
        backdrop-filter: blur(18px);
        -webkit-backdrop-filter: blur(18px);
        box-shadow: 0 14px 36px rgba(10, 14, 22, 0.28);
        color: #161b22;
        font-size: 13px;
      }
      .details[hidden] { display: none; }
      .details-header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 10px;
      }
      .badge-row {
        display: flex;
        align-items: center;
        gap: 6px;
        flex-wrap: wrap;
        margin-bottom: 4px;
      }
      .chip {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 999px;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        background: #e5e9f0;
        color: #2f3844;
      }
      .chip[data-tone="safe"] { background: #daf5e4; color: #146c35; }
      .chip[data-tone="caution"] { background: #fef3c7; color: #92400e; }
      .chip[data-tone="danger"] { background: #fee2e2; color: #991b1b; }
      .status { font-size: 14px; font-weight: 700; display: block; }
      .close-btn {
        border: 0;
        background: transparent;
        color: #57606a;
        cursor: pointer;
        font-size: 12px;
        font-weight: 600;
        padding: 3px 6px;
        border-radius: 6px;
      }
      .close-btn:hover { background: rgba(0, 0, 0, 0.06); }
      .summary { margin: 8px 0; line-height: 1.45; color: #363e48; }
      .target-preview {
        margin: 6px 0;
        padding: 6px 8px;
        border-radius: 8px;
        background: rgba(15, 23, 42, 0.05);
        font-size: 11px;
        color: #4b5563;
        word-break: break-word;
      }
      .findings {
        margin: 8px 0 0;
        padding-left: 18px;
        color: #24292f;
      }
      .findings li { margin-top: 5px; line-height: 1.38; }
      .ai-box {
        margin: 10px 0;
        padding: 10px;
        border-radius: 12px;
        background: #ffffff;
        border: 1px solid #e2e8f0;
      }
      .ai-box[hidden] { display: none; }
      .ai-top {
        display: flex;
        gap: 10px;
        align-items: center;
        margin-bottom: 8px;
      }
      .ai-thumb {
        width: 58px;
        height: 58px;
        object-fit: cover;
        border-radius: 8px;
        border: 1px solid #cbd5e1;
        background: #0f172a;
        flex-shrink: 0;
      }
      .ai-bars { display: grid; gap: 6px; }
      .bar-row { font-size: 11px; color: #334155; }
      .bar-head { display: flex; justify-content: space-between; margin-bottom: 2px; font-weight: 600; }
      .bar-track { height: 6px; border-radius: 999px; background: #e2e8f0; overflow: hidden; }
      .bar-fill { height: 100%; border-radius: 999px; background: #2563eb; }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 7px;
        margin-top: 12px;
      }
      .btn {
        border: 1px solid #d0d7de;
        background: #ffffff;
        color: #1f2328;
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .btn:hover { background: #f3f4f6; }
      .btn-primary {
        border-color: #1f2328;
        background: #1f2328;
        color: #ffffff;
      }
      .btn-primary:hover { background: #32383f; }
      .report-box {
        margin-top: 10px;
        padding: 10px;
        border-radius: 10px;
        background: #f1f5f9;
        border: 1px solid #cbd5e1;
        display: grid;
        gap: 6px;
      }
      .report-box[hidden] { display: none; }
      .report-box select, .report-box input {
        width: 100%;
        padding: 6px 8px;
        border-radius: 6px;
        border: 1px solid #cbd5e1;
        font-size: 12px;
        background: #ffffff;
        color: #161b22;
      }
      .hint-text { font-size: 11px; color: #64748b; margin: 6px 0 0; }
      .quick-settings {
        margin-top: 12px;
        padding-top: 10px;
        border-top: 1px solid #e2e8f0;
        display: grid;
        gap: 8px;
      }
      .qs-head { display: flex; align-items: center; justify-content: space-between; font-size: 12px; }
      .qs-hint { color: #64748b; font-size: 10px; }
      .qs-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
      .qs-mode { display: grid; grid-template-columns: 1fr 1fr; gap: 4px; padding: 3px; border: 1px solid #d0d7de; border-radius: 10px; background: #f1f5f9; }
      .qs-mode-btn {
        border: 0;
        border-radius: 7px;
        padding: 6px 8px;
        background: transparent;
        color: #475569;
        font-size: 11px;
        font-weight: 700;
        cursor: pointer;
      }
      .qs-mode-btn[aria-pressed="true"] { background: #ffffff; color: #0f172a; box-shadow: 0 1px 3px rgba(15, 23, 42, 0.16); }
      .qs-mode-btn[data-mode="strict"][aria-pressed="true"] { background: #1f2328; color: #ffffff; }
      .qs-desc { margin: 0; color: #475569; font-size: 11px; line-height: 1.4; }
      .qs-actions { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
      .qs-toggle {
        display: flex;
        align-items: center;
        gap: 6px;
        padding: 7px 8px;
        border: 1px solid #d0d7de;
        border-radius: 8px;
        background: #ffffff;
        color: #1f2328;
        font-size: 11px;
        font-weight: 600;
        cursor: pointer;
      }
      .qs-led { width: 8px; height: 8px; border-radius: 50%; background: #9ca3af; flex-shrink: 0; }
      .qs-toggle[aria-pressed="true"] { border-color: #86efac; background: #f0fdf4; color: #166534; }
      .qs-toggle[aria-pressed="true"] .qs-led { background: #22c55e; box-shadow: 0 0 6px rgba(34, 197, 94, 0.7); }

      .gate {
        pointer-events: auto;
        position: fixed;
        inset: 0;
        z-index: 2147483645;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 64px 20px 24px;
        background: rgba(15, 19, 28, 0.86);
        backdrop-filter: blur(18px);
        -webkit-backdrop-filter: blur(18px);
      }
      .gate[hidden] { display: none; }
      .gate[data-mode="threat"] { background: rgba(24, 8, 10, 0.96); }
      .gate-card {
        width: min(510px, 100%);
        border-radius: 20px;
        padding: 26px;
        background: #ffffff;
        color: #161b22;
        box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
        border: 2px solid #f0cf18;
      }
      .gate[data-mode="threat"] .gate-card { border-color: #d62828; }
      .gate-eyebrow {
        margin: 0 0 6px;
        font-size: 11px;
        font-weight: 800;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #9a6700;
      }
      .gate[data-mode="threat"] .gate-eyebrow { color: #cf222e; }
      .gate-title { margin: 0 0 8px; font-size: 22px; line-height: 1.25; }
      .gate-url {
        margin: 0 0 12px;
        padding: 8px 10px;
        border-radius: 8px;
        background: #f6f8fa;
        font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
        font-size: 12px;
        color: #4b5563;
        word-break: break-all;
      }
      .gate-summary { margin: 0 0 12px; line-height: 1.5; color: #363e48; font-size: 14px; }
      .gate-findings { margin: 0 0 18px; padding-left: 18px; font-size: 13px; color: #24292f; }
      .gate-findings li + li { margin-top: 6px; }
      .gate-actions { display: flex; flex-wrap: wrap; gap: 10px; }
      .gate-btn-safe {
        border: 0;
        border-radius: 10px;
        padding: 10px 16px;
        font-size: 14px;
        font-weight: 700;
        cursor: pointer;
        background: #1f2328;
        color: #ffffff;
      }
      .gate-btn-proceed {
        border: 1px solid #d0d7de;
        border-radius: 10px;
        padding: 10px 14px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        background: #ffffff;
        color: #57606a;
      }
      .gate[data-mode="threat"] .gate-btn-proceed { display: none; }

      .hover-peek {
        pointer-events: none;
        position: fixed;
        z-index: 2147483646;
        display: inline-flex;
        align-items: center;
        gap: 7px;
        max-width: 320px;
        padding: 5px 10px;
        border-radius: 999px;
        border: 1px solid rgba(255, 255, 255, 0.35);
        background: rgba(20, 24, 32, 0.90);
        color: #f8fafc;
        font-size: 11px;
        font-weight: 600;
        box-shadow: 0 6px 18px rgba(0, 0, 0, 0.3);
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .hover-peek[hidden] { display: none; }
      .peek-dot { width: 9px; height: 9px; border-radius: 50%; flex-shrink: 0; }
      .peek-dot[data-tone="caution"] { background: #ebd015; }
      .peek-dot[data-tone="danger"] { background: #d62828; }
      .peek-dot[data-tone="safe"] { background: #22b14c; }
    </style>

    <div class="gate" hidden data-mode="suspicious" role="dialog" aria-modal="true" aria-labelledby="nova-gate-title">
      <div class="gate-card">
        <p class="gate-eyebrow" id="nova-gate-eyebrow">NOVA Caution Shield</p>
        <h2 class="gate-title" id="nova-gate-title">Suspicious page blocked</h2>
        <p class="gate-url" id="nova-gate-url"></p>
        <p class="gate-summary" id="nova-gate-summary"></p>
        <ul class="gate-findings" id="nova-gate-findings"></ul>
        <div class="gate-actions">
          <button class="gate-btn-safe" id="nova-gate-back" type="button">Go back to safety</button>
          <button class="gate-btn-proceed" id="nova-gate-proceed" type="button">Allow this page on my PC</button>
          <button class="gate-btn-proceed" id="nova-gate-report" type="button">Report wrong verdict</button>
        </div>
      </div>
    </div>

    <div class="pill-anchor">
      <button class="pill" type="button" title="NOVA Shield (click-through; rest cursor here 1.5s to make it clickable)" aria-label="NOVA Threat Shield status">
        <span class="dot" data-tone="safe"></span>
        <span class="dot" data-tone="caution"></span>
        <span class="dot" data-tone="danger"></span>
      </button>
      <section class="details" hidden aria-live="polite">
        <div class="details-header">
          <div>
            <div class="badge-row">
              <span class="chip" id="nova-source-chip">Page</span>
              <span class="chip" id="nova-score-chip">Risk 0/100</span>
            </div>
            <strong class="status" id="nova-status">NOVA — Scanning</strong>
          </div>
          <button class="close-btn" id="nova-close" type="button">Close</button>
        </div>

        <div class="target-preview" id="nova-target" hidden></div>

        <div class="ai-box" id="nova-ai-box" hidden>
          <div class="ai-top">
            <img class="ai-thumb" id="nova-ai-thumb" alt="Scanned media preview" />
            <div>
              <strong id="nova-ai-label">AI Forensics</strong>
              <div class="hint-text" id="nova-ai-meta"></div>
            </div>
          </div>
          <div class="ai-bars" id="nova-ai-bars"></div>
        </div>

        <p class="summary" id="nova-summary">Checking page safety…</p>
        <ul class="findings" id="nova-findings"></ul>

        <div class="actions">
          <button class="btn btn-primary" id="nova-rescan" type="button">Rescan page</button>
          <button class="btn" id="nova-trust-page" type="button">Allow this link (my PC)</button>
          <button class="btn" id="nova-report-btn" type="button">Report wrong</button>
          <button class="btn" id="nova-back-to-page" type="button" hidden>Back to page status</button>
        </div>

        <div class="quick-settings">
          <div class="qs-head"><strong>Protection mode</strong><span class="qs-hint" id="nova-mode-hint">Standard</span></div>
          <div class="qs-mode" role="group" aria-label="Protection mode">
            <button class="qs-mode-btn" type="button" data-mode="standard" aria-pressed="true">Standard</button>
            <button class="qs-mode-btn" type="button" data-mode="strict" aria-pressed="false">Strict</button>
          </div>
          <p class="qs-desc" id="nova-mode-desc">Blocks ads, trackers and third-party cookies; declines cookie banners.</p>
          <div class="qs-grid">
            <button class="qs-toggle" type="button" data-setting="adTrackerBlocking" aria-pressed="true"><span class="qs-led"></span>Ads &amp; trackers</button>
            <button class="qs-toggle" type="button" data-setting="cookieConsentControl" aria-pressed="true"><span class="qs-led"></span>Cookie consent</button>
          </div>
          <div class="qs-actions">
            <button class="btn" id="nova-open-settings" type="button">All settings</button>
            <button class="btn" id="nova-bypass-now" type="button">Bypass ad-block wall</button>
          </div>
        </div>

        <div class="report-box" id="nova-report-box" hidden>
          <strong>Report wrong NOVA verdict (saved to your PC):</strong>
          <select id="nova-report-severity">
            <option value="safe">Should be Safe (Green)</option>
            <option value="suspicious">Should be Suspicious (Yellow)</option>
            <option value="threat">Should be Dangerous (Red)</option>
          </select>
          <input id="nova-report-reason" type="text" placeholder="Optional note (e.g., official portfolio or scam site)" />
          <div class="actions" style="margin-top:2px;">
            <button class="btn btn-primary" id="nova-report-submit" type="button">Submit correction</button>
            <button class="btn" id="nova-report-cancel" type="button">Cancel</button>
          </div>
        </div>

        <p class="hint-text">Tip: The pill is click-through by default. Rest your cursor on it for 1.5s to make it clickable.</p>
      </section>
    </div>

    <div class="hover-peek" id="nova-hover-peek" hidden>
      <span class="peek-dot" id="nova-peek-dot"></span>
      <span id="nova-peek-text"></span>
    </div>
  `

  const pill = shadow.querySelector<HTMLButtonElement>('.pill')
  const dots = [...shadow.querySelectorAll<HTMLElement>('.dot')]
  const details = shadow.querySelector<HTMLElement>('.details')
  const sourceChip = shadow.querySelector<HTMLElement>('#nova-source-chip')
  const scoreChip = shadow.querySelector<HTMLElement>('#nova-score-chip')
  const statusEl = shadow.querySelector<HTMLElement>('#nova-status')
  const targetEl = shadow.querySelector<HTMLElement>('#nova-target')
  const summaryEl = shadow.querySelector<HTMLElement>('#nova-summary')
  const findingsEl = shadow.querySelector<HTMLUListElement>('#nova-findings')
  const closeBtn = shadow.querySelector<HTMLButtonElement>('#nova-close')
  const rescanBtn = shadow.querySelector<HTMLButtonElement>('#nova-rescan')
  const trustPageBtn = shadow.querySelector<HTMLButtonElement>('#nova-trust-page')
  const reportBtn = shadow.querySelector<HTMLButtonElement>('#nova-report-btn')
  const backToPageBtn = shadow.querySelector<HTMLButtonElement>('#nova-back-to-page')

  const aiBox = shadow.querySelector<HTMLElement>('#nova-ai-box')
  const aiThumb = shadow.querySelector<HTMLImageElement>('#nova-ai-thumb')
  const aiLabel = shadow.querySelector<HTMLElement>('#nova-ai-label')
  const aiMeta = shadow.querySelector<HTMLElement>('#nova-ai-meta')
  const aiBars = shadow.querySelector<HTMLElement>('#nova-ai-bars')

  const reportBox = shadow.querySelector<HTMLElement>('#nova-report-box')
  const reportSeverity = shadow.querySelector<HTMLSelectElement>('#nova-report-severity')
  const reportReason = shadow.querySelector<HTMLInputElement>('#nova-report-reason')
  const reportSubmit = shadow.querySelector<HTMLButtonElement>('#nova-report-submit')
  const reportCancel = shadow.querySelector<HTMLButtonElement>('#nova-report-cancel')

  const gate = shadow.querySelector<HTMLElement>('.gate')
  const gateEyebrow = shadow.querySelector<HTMLElement>('#nova-gate-eyebrow')
  const gateTitle = shadow.querySelector<HTMLElement>('#nova-gate-title')
  const gateUrl = shadow.querySelector<HTMLElement>('#nova-gate-url')
  const gateSummary = shadow.querySelector<HTMLElement>('#nova-gate-summary')
  const gateFindings = shadow.querySelector<HTMLUListElement>('#nova-gate-findings')
  const gateBackBtn = shadow.querySelector<HTMLButtonElement>('#nova-gate-back')
  const gateProceedBtn = shadow.querySelector<HTMLButtonElement>('#nova-gate-proceed')
  const gateReportBtn = shadow.querySelector<HTMLButtonElement>('#nova-gate-report')

  const hoverPeek = shadow.querySelector<HTMLElement>('#nova-hover-peek')
  const peekDot = shadow.querySelector<HTMLElement>('#nova-peek-dot')
  const peekText = shadow.querySelector<HTMLElement>('#nova-peek-text')

  // The pill is click-through by default so page controls underneath stay usable.
  // Resting the cursor inside it for 1.5s makes it clickable; leaving disarms it.
  function clearPillDwell(): void {
    if (dwellTimer !== undefined) {
      window.clearTimeout(dwellTimer)
      dwellTimer = undefined
    }
    if (pill) delete pill.dataset.dwelling
  }

  function setPillArmed(armed: boolean): void {
    if (pillArmed === armed || !pill) return
    pillArmed = armed
    if (armed) pill.dataset.armed = 'true'
    else delete pill.dataset.armed
  }

  document.addEventListener(
    'pointermove',
    (event: PointerEvent) => {
      if (!pill || event.pointerType === 'touch') return
      const rect = pill.getBoundingClientRect()
      const inside =
        event.clientX >= rect.left &&
        event.clientX <= rect.right &&
        event.clientY >= rect.top &&
        event.clientY <= rect.bottom
      if (inside) {
        if (pillArmed || dwellTimer !== undefined) return
        pill.dataset.dwelling = 'true'
        dwellTimer = window.setTimeout(() => {
          dwellTimer = undefined
          if (pill) delete pill.dataset.dwelling
          setPillArmed(true)
        }, PILL_DWELL_MS)
      } else {
        clearPillDwell()
        setPillArmed(false)
      }
    },
    { passive: true, capture: true },
  )

  window.addEventListener('blur', () => {
    clearPillDwell()
    setPillArmed(false)
  })

  // Tell the background about real user gestures so it can tell a user-started
  // download apart from one triggered automatically by a page script.
  let lastGestureSentAt = 0
  const reportUserGesture = (event: Event): void => {
    if (!settings.blockAutoDownloads && !settings.scanDownloads) return
    const now = Date.now()
    if (now - lastGestureSentAt < 400) return
    lastGestureSentAt = now
    const anchor = event.target instanceof Element ? event.target.closest('a[href]') : null
    const url = anchor instanceof HTMLAnchorElement ? anchor.href : undefined
    void sendRuntimeMessage({ type: 'USER_GESTURE', ...(url ? { url } : {}) }).catch(() => {})
  }
  document.addEventListener('pointerdown', reportUserGesture, { capture: true, passive: true })
  document.addEventListener(
    'keydown',
    (event) => {
      if (event.key === 'Enter') reportUserGesture(event)
    },
    { capture: true, passive: true },
  )

  // Right-click media & video frame capture before context menu opens
  document.addEventListener(
    'contextmenu',
    (event) => {
      const media = detectRightClickMedia(event.clientX, event.clientY)
      if (media) {
        void sendRuntimeMessage({ type: 'SET_RIGHT_CLICK_MEDIA', media }).catch(() => {})
      }
    },
    { capture: true, passive: true },
  )

  function setDots(severity: Severity, scanning = false): void {
    if (pill) pill.dataset.scanning = String(scanning)
    const activeTone = toneForSeverity(severity)
    dots.forEach((dot) => {
      dot.dataset.active = String(!scanning && dot.dataset.tone === activeTone)
    })
    pill?.setAttribute('aria-label', scanning ? 'NOVA scanning…' : `NOVA: ${labelForSeverity(severity)}`)
  }

  function updateGate(report: ScanReport): void {
    if (!gate || !gateEyebrow || !gateTitle || !gateUrl || !gateSummary || !gateFindings) return

    if (report.source && report.source !== 'page') {
      gate.hidden = true
      document.documentElement.style.removeProperty('visibility')
      return
    }

    // Never gate a well-known platform on a cloud-only heuristic.
    try {
      const host = new URL(window.location.href).hostname
      const explicitlyBlocked = domainMatchesList(host, settings.blocklist) ||
        settings.userOverrides[normalizePageUrl(window.location.href)]?.severity === 'threat'
      if (isReputablePlatform(host) && !explicitlyBlocked && !report.confirmedThreat) {
        gate.hidden = true
        document.documentElement.style.removeProperty('visibility')
        return
      }
    } catch {
      // Ignore malformed page URLs.
    }

    const shouldHardBlock = settings.autoScanPages && settings.blockThreat && report.severity === 'threat'
    const shouldWarnBlock =
      settings.autoScanPages && settings.blockSuspicious && report.severity === 'suspicious' && !bypassedSession

    if (!shouldHardBlock && !shouldWarnBlock) {
      gate.hidden = true
      document.documentElement.style.removeProperty('visibility')
      return
    }

    gate.dataset.mode = shouldHardBlock ? 'threat' : 'suspicious'
    gateEyebrow.textContent = shouldHardBlock ? 'NOVA Threat Shield · Access Denied' : 'NOVA Caution Shield'
    gateTitle.textContent = shouldHardBlock
      ? 'Dangerous website blocked'
      : 'Suspicious website — caution advised'
    gateUrl.textContent = window.location.href
    gateSummary.textContent = report.summary
    gateFindings.replaceChildren()

    const items =
      report.findings.length > 0
        ? report.findings
        : [{ title: report.verdict, explanation: report.summary, severity: report.severity }]
    for (const f of items.slice(0, 5)) {
      const li = document.createElement('li')
      li.textContent = f.explanation ? `${f.title}: ${f.explanation}` : f.title
      gateFindings.append(li)
    }

    gate.hidden = false
    document.documentElement.style.removeProperty('visibility')
  }

  function renderAiMetrics(report: ScanReport): void {
    if (!aiBox || !aiThumb || !aiLabel || !aiMeta || !aiBars) return
    if (!report.aiImage) {
      aiBox.hidden = true
      return
    }
    const ai = report.aiImage
    aiBox.hidden = false
    if (ai.previewUrl) {
      aiThumb.src = ai.previewUrl
      aiThumb.hidden = false
    } else {
      aiThumb.hidden = true
    }
    aiLabel.textContent = ai.label
    aiMeta.textContent = `${ai.sourceType.replace('-', ' ')}${ai.dimensions ? ` · ${ai.dimensions}` : ''}${ai.detectedGenerator ? ` · ${ai.detectedGenerator}` : ''}`

    aiBars.replaceChildren()
    const rows: Array<[string, number, string, boolean?]> = [
      ...(typeof ai.metrics.neuralScore === 'number'
        ? [['Neural model', ai.metrics.neuralScore, `${ai.metrics.neuralScore}% artificial`] as [string, number, string]]
        : []),
      ['Metadata / C2PA', ai.metrics.metadataScore, ai.metrics.metadataScore === 50 ? 'No AI signature' : `${ai.metrics.metadataScore}% AI signal`, ai.metrics.metadataScore === 50],
      ['Frequency Spectrum', ai.metrics.spectrumScore, `${ai.metrics.spectrumScore}% AI signal`],
      ['Sensor Noise Residual', ai.metrics.noiseScore, `${ai.metrics.noiseScore}% AI signal`],
      ['Texture & Color Profile', ai.metrics.textureColorScore, `${ai.metrics.textureColorScore}% AI signal`],
    ]
    for (const [name, value, valueLabel, neutral] of rows) {
      const row = document.createElement('div')
      row.className = 'bar-row'
      const color = neutral ? '#94a3b8' : value >= 62 ? '#d62828' : value < 40 ? '#16a34a' : '#d97706'
      row.innerHTML = `<div class="bar-head"><span></span><span></span></div><div class="bar-track"><div class="bar-fill"></div></div>`
      const spans = row.querySelectorAll('.bar-head span')
      spans[0]!.textContent = name
      spans[1]!.textContent = valueLabel
      const fill = row.querySelector<HTMLElement>('.bar-fill')!
      fill.style.width = `${value}%`
      fill.style.background = color
      aiBars.append(row)
    }
  }

  function renderReport(report: ScanReport, openDetails = false): void {
    currentReport = report
    if (report.source === 'page' || !report.source) {
      pageReport = report
    }

    setDots(report.severity, false)

    const tone = toneForSeverity(report.severity)
    if (sourceChip) {
      sourceChip.textContent =
        report.source === 'selection'
          ? 'Selected Message'
          : report.source === 'email'
            ? 'Email Scan'
            : report.source === 'image'
              ? 'AI Image Forensics'
              : 'Current Page'
    }
    if (scoreChip) {
      scoreChip.dataset.tone = tone
      scoreChip.textContent =
        report.source === 'image' && report.aiImage
          ? `AI ${report.aiImage.aiProbability}%`
          : typeof report.riskScore === 'number'
            ? `Risk ${report.riskScore}/100`
            : report.verdict
    }
    if (statusEl) {
      statusEl.textContent = report.source === 'image' && report.aiImage ? `NOVA — ${report.aiImage.label}` : `NOVA — ${labelForSeverity(report.severity)}`
    }
    if (targetEl) {
      if (report.source === 'selection' && report.target) {
        targetEl.textContent = `"${report.target}${report.target.length >= 120 ? '…' : ''}"`
        targetEl.hidden = false
      } else {
        targetEl.hidden = true
      }
    }

    renderAiMetrics(report)

    if (summaryEl) {
      summaryEl.textContent = report.summary
    }
    if (findingsEl) {
      findingsEl.replaceChildren()
      if (report.findings.length === 0) {
        const li = document.createElement('li')
        li.textContent = 'No threat indicators detected.'
        findingsEl.append(li)
      } else {
        for (const f of report.findings.slice(0, 5)) {
          const li = document.createElement('li')
          li.textContent = f.title
          findingsEl.append(li)
        }
      }
    }
    const isSubScan = report.source === 'selection' || report.source === 'email' || report.source === 'image'
    if (backToPageBtn) backToPageBtn.hidden = !isSubScan
    if (trustPageBtn) trustPageBtn.hidden = isSubScan
    if (reportBtn) reportBtn.hidden = isSubScan

    if (openDetails && details) {
      details.hidden = false
      clearPillDwell()
      setPillArmed(false)
    }

    if (report.source === 'page' || !report.source) {
      updateGate(report)
    }
  }

  function renderError(message: string): void {
    setDots('unknown', false)
    if (aiBox) aiBox.hidden = true
    if (statusEl) statusEl.textContent = 'NOVA — Scan unavailable'
    if (summaryEl) summaryEl.textContent = message
    if (findingsEl) findingsEl.replaceChildren()
    if (details) details.hidden = false
  }

  pill?.addEventListener('click', () => {
    clearPillDwell()
    setPillArmed(false)
    if (!details) return
    details.hidden = !details.hidden
  })

  closeBtn?.addEventListener('click', () => {
    if (details) details.hidden = true
    if (reportBox) reportBox.hidden = true
  })

  rescanBtn?.addEventListener('click', async () => {
    setDots(currentReport.severity, true)
    try {
      const reply = (await sendRuntimeMessage({
        type: 'SCAN_PAGE',
        url: window.location.href,
        force: true,
      })) as { ok: boolean; report?: ScanReport; error?: string }
      if (reply.ok && reply.report) renderReport(reply.report, true)
      else renderError(reply.error || 'Could not rescan page.')
    } catch (error) {
      renderError(error instanceof Error ? error.message : 'Could not rescan page.')
    }
  })

  trustPageBtn?.addEventListener('click', async () => {
    await sendRuntimeMessage({ type: 'TRUST_PAGE_URL', url: window.location.href })
    bypassedSession = true
    if (gate) gate.hidden = true
    renderReport({
      severity: 'safe',
      verdict: 'Allowed on this PC (page only)',
      summary: 'Allowed only this specific link/page on your PC.',
      findings: [],
      riskScore: 0,
      source: 'page',
    })
  })

  reportBtn?.addEventListener('click', () => {
    if (reportBox) reportBox.hidden = !reportBox.hidden
  })

  reportCancel?.addEventListener('click', () => {
    if (reportBox) reportBox.hidden = true
  })

  reportSubmit?.addEventListener('click', async () => {
    const correctedSeverity = (reportSeverity?.value || 'safe') as Severity
    const reason = reportReason?.value || ''
    await sendRuntimeMessage({
      type: 'REPORT_WRONG_VERDICT',
      url: window.location.href,
      correctedSeverity,
      reason,
    })
    if (reportBox) reportBox.hidden = true
    if (gate) gate.hidden = true
    bypassedSession = correctedSeverity === 'safe'
  })

  backToPageBtn?.addEventListener('click', () => {
    renderReport(pageReport, true)
  })

  const quickToggles = [...shadow.querySelectorAll<HTMLButtonElement>('.qs-toggle')]
  const modeButtons = [...shadow.querySelectorAll<HTMLButtonElement>('.qs-mode-btn')]
  const modeHint = shadow.querySelector<HTMLElement>('#nova-mode-hint')
  const modeDesc = shadow.querySelector<HTMLElement>('#nova-mode-desc')
  const openSettingsBtn = shadow.querySelector<HTMLButtonElement>('#nova-open-settings')
  const bypassNowBtn = shadow.querySelector<HTMLButtonElement>('#nova-bypass-now')
  const MODE_DESC = {
    standard: 'Blocks ads, trackers and third-party cookies; declines cookie banners.',
    strict: 'Standard + blocks consent scripts, social embeds, extra telemetry and strips tracking parameters from links.',
  }

  function syncQuickSettings(): void {
    for (const toggle of quickToggles) {
      const key = toggle.dataset.setting as keyof NovaSettings | undefined
      if (!key) continue
      toggle.setAttribute('aria-pressed', String(Boolean(settings[key])))
    }
    const strict = Boolean(settings.strictPrivacyMode)
    for (const button of modeButtons) {
      button.setAttribute('aria-pressed', String((button.dataset.mode === 'strict') === strict))
    }
    if (modeHint) modeHint.textContent = strict ? 'Strict mode' : 'Standard mode'
    if (modeDesc) modeDesc.textContent = strict ? MODE_DESC.strict : MODE_DESC.standard
  }
  syncQuickSettings()

  for (const button of modeButtons) {
    button.addEventListener('click', async () => {
      const next = button.dataset.mode === 'strict'
      button.disabled = true
      try {
        const reply = (await sendRuntimeMessage({
          type: 'UPDATE_SETTINGS',
          patch: { strictPrivacyMode: next },
        })) as { ok?: boolean; settings?: NovaSettings }
        if (reply?.ok && reply.settings) settings = reply.settings
        syncQuickSettings()
        syncPageProtections()
      } catch (error) {
        renderError(error instanceof Error ? error.message : 'NOVA could not change the protection mode.')
      } finally {
        button.disabled = false
      }
    })
  }

  openSettingsBtn?.addEventListener('click', () => {
    void sendRuntimeMessage({ type: 'OPEN_OPTIONS' }).catch(() => {})
  })

  for (const toggle of quickToggles) {
    toggle.addEventListener('click', async () => {
      const key = toggle.dataset.setting as keyof NovaSettings | undefined
      if (!key) return
      const next = !settings[key]
      toggle.disabled = true
      try {
        const reply = (await sendRuntimeMessage({
          type: 'UPDATE_SETTINGS',
          patch: { [key]: next },
        })) as { ok?: boolean; settings?: NovaSettings }
        if (reply?.ok && reply.settings) settings = reply.settings
        syncQuickSettings()
      } catch (error) {
        renderError(error instanceof Error ? error.message : 'NOVA could not change this setting.')
      } finally {
        toggle.disabled = false
      }
    })
  }

  bypassNowBtn?.addEventListener('click', () => {
    const removed = dismissAdblockWalls(true)
    if (statusEl) {
      statusEl.textContent =
        removed > 0 ? `NOVA — Bypassed ${removed} ad-block wall(s)` : 'NOVA — No ad-block wall found'
    }
  })

  gateBackBtn?.addEventListener('click', () => {
    if (window.history.length > 1) window.history.back()
    else window.location.href = 'about:blank'
  })

  gateProceedBtn?.addEventListener('click', async () => {
    bypassedSession = true
    if (gate) gate.hidden = true
    await sendRuntimeMessage({ type: 'BYPASS_CAUTION', url: window.location.href })
  })

  gateReportBtn?.addEventListener('click', async () => {
    await sendRuntimeMessage({
      type: 'REPORT_WRONG_VERDICT',
      url: window.location.href,
      correctedSeverity: 'safe',
      reason: 'User reported false-positive warning on caution gate.',
    })
    bypassedSession = true
    if (gate) gate.hidden = true
  })

  // Link Hover Peek
  let peekTimer: number | undefined
  document.addEventListener(
    'mouseover',
    (event) => {
      if (!settings.linkHoverPeek || !hoverPeek || !peekDot || !peekText) return
      const target = event.target instanceof Element ? event.target.closest('a[href]') : null
      if (!(target instanceof HTMLAnchorElement)) return

      const rawHref = target.href
      if (!rawHref.startsWith('http://') && !rawHref.startsWith('https://')) return

      window.clearTimeout(peekTimer)
      peekTimer = window.setTimeout(() => {
        let parsed: URL
        try {
          parsed = new URL(rawHref)
        } catch {
          return
        }
        const hostName = parsed.hostname.toLowerCase()
        const isShortener = SHORTENER_HOSTS.has(hostName)
        const linkReport = analyzeUrlLocally(rawHref, settings)

        if (linkReport.severity === 'safe' && !isShortener) {
          hoverPeek.hidden = true
          return
        }

        const tone = isShortener && linkReport.severity === 'safe' ? 'caution' : toneForSeverity(linkReport.severity)
        peekDot.dataset.tone = tone
        peekText.textContent = isShortener
          ? `Shortened link (${hostName}) — verify destination`
          : `${hostName} · ${linkReport.verdict}`

        const rect = target.getBoundingClientRect()
        hoverPeek.style.left = `${Math.min(window.innerWidth - 330, Math.max(10, rect.left))}px`
        hoverPeek.style.top = `${Math.max(48, rect.top - 30)}px`
        hoverPeek.hidden = false
      }, 180)
    },
    { passive: true },
  )

  document.addEventListener(
    'mouseout',
    (event) => {
      const target = event.target instanceof Element ? event.target.closest('a[href]') : null
      if (!target || !hoverPeek) return
      window.clearTimeout(peekTimer)
      hoverPeek.hidden = true
    },
    { passive: true },
  )

  // Live DOM inspection for junky/scareware/clickjack sites
  const runDomInspection = (): void => {
    if (!settings.autoScanPages) return
    const signals = collectDomSignals()
    void sendRuntimeMessage({ type: 'SCAN_DOM_SIGNALS', signals }).catch(() => {})
  }

  let domInspectionTimer: number | undefined
  const scheduleDomInspection = (): void => {
    if (!settings.autoScanPages || domInspectionTimer !== undefined) return
    domInspectionTimer = window.setTimeout(() => {
      domInspectionTimer = undefined
      runDomInspection()
    }, 500)
  }
  document.addEventListener('click', scheduleDomInspection, true)

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scheduleDomInspection, { once: true })
  } else {
    scheduleDomInspection()
  }

  onRuntimeMessage((message: unknown) => {
    if (typeof message !== 'object' || message === null || !('type' in message)) return
    const event = message as ExtensionEvent

    if (event.type === 'SCANNING') {
      setDots(currentReport.severity, true)
      return
    }
    if (event.type === 'SETTINGS_UPDATED') {
      settings = event.settings
      syncPageProtections()
      syncQuickSettings()
      updateGate(pageReport)
      return
    }
    if (event.type === 'SHOW_REPORT') {
      const pageMatches = (report: ScanReport): boolean => !report.target || normalizePageUrl(report.target) === normalizePageUrl(window.location.href)
      if (event.report.source === 'page' && !pageMatches(event.report)) return
      if (event.pageReport && pageMatches(event.pageReport)) pageReport = event.pageReport
      if (typeof event.bypassed === 'boolean') bypassedSession = event.bypassed
      const shouldOpen = event.report.source === 'selection' || event.report.source === 'image'
      renderReport(event.report, shouldOpen)
      return
    }
    if (event.type === 'SHOW_ERROR') {
      renderError(event.error)
    }
  })

  renderReport(currentReport, false)
  document.documentElement.append(host)
  syncPageProtections()
}


