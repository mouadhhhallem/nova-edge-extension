import { buildAiImageScanReport } from './shared/ai-image-detector.ts'
import { EXTRA_TRACKER_DOMAINS, STRICT_PRIVACY_DOMAINS, STRICT_TRACKING_QUERY_PARAMS } from './shared/ad-domains.ts'
import { AI_IMAGE_MODEL_LABEL } from './shared/image.ts'
import { scanMessageHybrid, scanUrlHybrid, submitWrongVerdictReport } from './shared/api.ts'
import {
  analyzeDomSignals,
  analyzeUrlLocally,
  domainMatchesList,
  isReputablePlatform,
  normalizeDomain,
  normalizePageUrl,
} from './shared/local-analyzer.ts'
import { severityRank } from './shared/severity.ts'
import { buildUrlThreatRule, threatRuleId } from './shared/url-rules.ts'
import {
  addBypassedUrl,
  addDomainToAllowlist,
  addUrlToLocalAllowlist,
  getBypassedUrls,
  loadSettings,
  removeDomainFromAllowlist,
  saveSettings,
} from './shared/storage.ts'
import type {
  DomScanSignals,
  ExtensionEvent,
  NovaSettings,
  RightClickMediaContext,
  RuntimeRequest,
  ScanReply,
  ScanReport,
  Severity,
  SettingsReply,
} from './shared/types.ts'

const MENU_TEXT_ID = 'nova-scan-selected-text'
const MENU_IMAGE_ID = 'nova-scan-image-ai'
const MENU_DOWNLOAD_ID = 'nova-scan-download'
const CACHE_TTL_MS = 5 * 60 * 1000
const DANGEROUS_DOWNLOAD_EXT_RE = /\.(exe|scr|bat|cmd|vbs|ps1|hta|msi|iso|lnk|pif|jar)$/i
const DOUBLE_EXT_RE = /\.[a-z0-9]{2,5}\.(exe|scr|bat|cmd|vbs|ps1|hta|msi|iso|lnk)$/i
const VIDEO_URL_RE = /\.(mp4|webm|m3u8|mpd|ts|mov|mkv)(\?|$)/i

// Dynamic DNR rule ranges used by NOVA's protection layers.
const PROTECTION_RULE_BASE = 1_000_000
const AD_RULE_BASE = PROTECTION_RULE_BASE
const MINER_RULE_BASE = 1_001_000
const BLOCKLIST_RULE_BASE = 1_002_000
const COOKIE_RULE_BASE = 1_002_700
const PING_RULE_ID = 1_002_710
const STRICT_RULE_BASE = 1_002_800
const PROTECTION_RULE_END = 1_003_000

// Conservative first-party ad/tracker endpoints (whole hosts, never main_frame).
const AD_TRACKER_DOMAINS = [
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'adservice.google.com',
  'amazon-adsystem.com',
  'scorecardresearch.com',
  'taboola.com',
  'outbrain.com',
  'criteo.com',
  'criteo.net',
  'adnxs.com',
  'rubiconproject.com',
  'pubmatic.com',
  'openx.net',
  'casalemedia.com',
  'quantserve.com',
  'quantcount.com',
  'hotjar.com',
  'mixpanel.com',
  'api.segment.io',
  'fullstory.com',
  'amplitude.com',
  'heap.io',
  'mouseflow.com',
  'clarity.ms',
  'bat.bing.com',
  'omtrdc.net',
  '2o7.net',
  'demdex.net',
  'krxd.net',
  'exelator.com',
  'bluekai.com',
  'addthis.com',
  'adsrvr.org',
  'bidswitch.net',
  'liadm.com',
  'rlcdn.com',
  'gumgum.com',
  'indexww.com',
  'sonobi.com',
  'sharethrough.com',
  'teads.tv',
  'yieldmo.com',
  '33across.com',
  'smartadserver.com',
  'optimizely.com',
] as const

// Additional ad/analytics/tracker endpoints (kept as subresources only).
const AD_TRACKER_EXTRA = [
  'ad.doubleclick.net',
  'adc3-launch.adcolony.com',
  'adfox.yandex.ru',
  'adfstat.yandex.ru',
  'adm.hotjar.com',
  'ads.linkedin.com',
  'ads.pinterest.com',
  'ads.tiktok.com',
  'ads.yahoo.com',
  'ads.youtube.com',
  'ads30.adcolony.com',
  'ads-api.tiktok.com',
  'ads-api.twitter.com',
  'adserver.unityads.unity3d.com',
  'adservice.google.com',
  'adsfs.oppomobile.com',
  'ads-sg.tiktok.com',
  'adtago.s3.amazonaws.com',
  'adtech.yahooinc.com',
  'advice-ads.s3.amazonaws.com',
  'adx.ads.oppomobile.com',
  'afs.googlesyndication.com',
  'an.facebook.com',
  'analytics.google.com',
  'analytics.pointdrive.linkedin.com',
  'analytics.query.yahoo.com',
  'analytics.s3.amazonaws.com',
  'analytics.tiktok.com',
  'analytics.yahoo.com',
  'analytics-api.samsunghealthcn.com',
  'analyticsengine.s3.amazonaws.com',
  'analytics-sg.tiktok.com',
  'api.ad.xiaomi.com',
  'api.bugsnag.com',
  'api.luckyorange.com',
  'api.mouseflow.com',
  'api-adservices.apple.com',
  'app.bugsnag.com',
  'app.getsentry.com',
  'appmetrica.yandex.ru',
  'auction.unityads.unity3d.com',
  'bdapi-ads.realmemobile.com',
  'bdapi-in-ads.realmemobile.com',
  'books-analytics-events.apple.com',
  'browser.sentry-cdn.com',
  'business-api.tiktok.com',
  'careers.hotjar.com',
  'cdn.luckyorange.com',
  'cdn.mouseflow.com',
  'cdn-test.mouseflow.com',
  'ck.ads.oppomobile.com',
  'claritybt.freshmarketer.com',
  'click.googleanalytics.com',
  'click.oneplus.cn',
  'config.unityads.unity3d.com',
  'cs.luckyorange.net',
  'data.ads.oppomobile.com',
  'data.mistat.india.xiaomi.com',
  'data.mistat.rus.xiaomi.com',
  'data.mistat.xiaomi.com',
  'events.reddit.com',
  'events.redditmedia.com',
  'events3alt.adcolony.com',
  'extmaps-api.yandex.net',
  'freshmarketer.com',
  'fwtracks.freshmarketer.com',
  'gemini.yahoo.com',
  'geo.yahoo.com',
  'google-analytics.com',
  'grs.hicloud.com',
  'gtm.mouseflow.com',
  'iadsdk.apple.com',
  'identify.hotjar.com',
  'insights.hotjar.com',
  'iot-eu-logser.realme.com',
  'iot-logser.realme.com',
  'log.byteoversea.com',
  'log.fc.yahoo.com',
  'log.pinterest.com',
  'logbak.hicloud.com',
  'logservice.hicloud.com',
  'logservice1.hicloud.com',
  'luckyorange.com',
  'm.doubleclick.net',
  'media.net',
  'mediavisor.doubleclick.net',
  'metrics.data.hicloud.com',
  'metrics.icloud.com',
  'metrics.mzstatic.com',
  'metrics2.data.hicloud.com',
  'metrika.yandex.ru',
  'mouseflow.com',
  'nmetrics.samsung.com',
  'notes-analytics-events.apple.com',
  'notify.bugsnag.com',
  'o2.mouseflow.com',
  'offerwall.yandex.net',
  'pagead2.googleadservices.com',
  'pagead2.googlesyndication.com',
  'partnerads.ysm.yahoo.com',
  'pixel.facebook.com',
  'realtime.luckyorange.com',
  'samsungads.com',
  'samsung-com.112.2o7.net',
  'script.hotjar.com',
  'sdkconfig.ad.intl.xiaomi.com',
  'sdkconfig.ad.xiaomi.com',
  'sessions.bugsnag.com',
  'settings.luckyorange.net',
  'smetrics.samsung.com',
  'ssl.google-analytics.com',
  'static.ads-twitter.com',
  'static.doubleclick.net',
  'static.media.net',
  'stats.g.doubleclick.net',
  'stats.wp.com',
  'surveys.hotjar.com',
  'tools.mouseflow.com',
  'tracking.rus.miui.com',
  'trk.pinterest.com',
  'udcm.yahoo.com',
  'upload.luckyorange.net',
  'w1.luckyorange.com',
  'wd.adcolony.com',
  'weather-analytics-events.apple.com',
  'webview.unityads.unity3d.com',
  'imasdk.googleapis.com',
  'openfpcdn.io',
  'dev.siliconsquire.com',
  'hotjar.com',
  'googletagservices.com',
  'tpc.googlesyndication.com',
  'googleads.g.doubleclick.net',
  'googleads4.g.doubleclick.net',
  'securepubads.g.doubleclick.net',
  'pubads.g.doubleclick.net',
  'pagead.l.doubleclick.net',
  'static.criteo.net',
  'bidder.criteo.com',
  'dis.criteo.com',
  'gum.criteo.com',
  'sslwidget.criteo.com',
  'indexexchange.com',
  'spotxchange.com',
  'search.spotxchange.com',
  'chartboost.com',
  'live.chartboost.com',
  'api.fyber.com',
  'ironsource.mobi',
  'inmobi.com',
  'liftoff.io',
  'pangleglobal.com',
  'stickyadstv.com',
  '3lift.com',
  'kargo.com',
  'adroll.com',
  'adroll.net',
  'fwmrm.net',
  'tremorhub.com',
  'innovid.com',
  'brightcove.com',
  'clientstream.launchdarkly.com',
  'statdynamic.com',
] as const

const AD_SCRIPT_PATH_FILTERS = ['/ads\\.js([?#]|$)', '/pagead\\.js([?#]|$)'] as const
const TRACKER_URL_FILTERS = [
  '||facebook.com/tr/',
  '||pinimg.com/ct/core.js',
  '||redditstatic.com/ads/pixel.js',
  '||youtube.com/api/stats/ads',
  '||youtube.com/pagead/',
  '||youtube.com/ptracking',
  '||vk.com/rtrg',
  '||d2wy8f7a9ursnm.cloudfront.net/',
  '/bugsnag.min.js',
  '/bugsnag.js',
] as const

// Generic banner-bait paths (e.g. /banners/pr_advertising_ads_banner.gif) served
// from the page's own origin. Kept generic instead of naming any test host.
const BANNER_BAIT_FILTERS = [
  '/(?:[^/?#]+/)*[^/?#]*(?:advertising[^/?#]*banner|ads?[_-]banner)[^/?#]*\\.(?:gif|png|jpe?g|webp|swf)(?:[?#]|$)',
  '/(?:[^/?#]+/)*ads?/[^?#]*banner[^?#]*\\.(?:gif|png|jpe?g|webp|swf)(?:[?#]|$)',
] as const
const MINER_DOMAINS = [
  'coin-hive.com',
  'coinhive.com',
  'authedmine.com',
  'coinimp.com',
  'cryptoloot.pro',
  'webminepool.com',
  'webmine.pro',
  'cnhv.co',
  'jsecoin.com',
  'monerominer.rocks',
  'minexmr.com',
  'supportxmr.com',
  'coinpot.co',
  'crypto-loot.com',
  'crypto-loot.org',
  'coin-have.com',
  'coinhive.ms',
  'coinhiveproxy.com',
  'deepminer.net',
  'deepminer.org',
  'webminerpool.com',
  'browsermine.com',
  'minero.cc',
  'coinnebula.com',
  'ppoi.org',
] as const

const AUTO_DOWNLOAD_GESTURE_MS = 5_000
const DOWNLOAD_GESTURE_MS = 60_000
const pendingDownloadAlerts = new Map<string, { url: string; filename: string }>()
const recentDownloadGestures = new Map<string, number>()
const allowOnceDownloadUrls = new Set<string>()
let lastUserGestureAt = 0

type CachedEntry = { report: ScanReport; expiresAt: number }

const urlCache = new Map<string, CachedEntry>()
const tabPageReports = new Map<number, ScanReport>()
const tabLatestReports = new Map<number, ScanReport>()
const tabRightClickMedia = new Map<number, RightClickMediaContext>()
const inFlightUrlScans = new Map<string, Promise<ScanReport>>()
const tabScanVersions = new Map<number, number>()
const tabScanUrls = new Map<number, string>()
let nextScanVersion = 0
const popupTargets = new Map<number, { expiresAt: number }>()
const blockedPopupTabs = new Set<number>()
const POPUP_SCAN_WINDOW_MS = 15_000

let offscreenCreating: Promise<void> | null = null

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'NOVA could not complete the scan.'
}

function isHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl)
    return parsed.protocol === 'http:' || parsed.protocol === 'https:'
  } catch {
    return false
  }
}

function hostnameOf(rawUrl: string): string {
  try {
    return normalizeDomain(new URL(rawUrl).hostname)
  } catch {
    return ''
  }
}

function hashToRuleId(input: string): number {
  let hash = 2166136261
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i)
    hash = Math.imul(hash, 16777619)
  }
  return (Math.abs(hash) % 900_000) + 10_000
}

function buildBlockedPageUrl(report: ScanReport, targetUrl: string): string {
  const params = new URLSearchParams({
    url: targetUrl,
    severity: report.severity,
    verdict: report.verdict,
    summary: report.summary,
    score: String(report.riskScore ?? 90),
    findings: JSON.stringify(report.findings.slice(0, 6)),
  })
  return `${chrome.runtime.getURL('blocked.html')}?${params.toString()}`
}

async function syncDnrBlockRule(url: string, report: ScanReport, settings: NovaSettings): Promise<void> {
  if (!chrome.declarativeNetRequest?.updateDynamicRules) return
  const host = hostnameOf(url)
  if (!host || host === 'localhost' || host === '127.0.0.1') return

  const ruleId = threatRuleId(url)
  const shouldBlock = settings.blockThreat && report.severity === 'threat' && !isUrlTrustedOnThisPc(url, settings)

  try {
    if (shouldBlock) {
      const blockedPath = `/blocked.html?url=${encodeURIComponent(url)}&severity=threat&verdict=${encodeURIComponent(report.verdict)}&summary=${encodeURIComponent(report.summary)}&score=${encodeURIComponent(String(report.riskScore ?? 92))}`
      const rule = buildUrlThreatRule(url, blockedPath)
      if (!rule) return
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [ruleId],
        addRules: [rule],
      })
    } else {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [ruleId] })
    }
  } catch {
    // Ignore DNR limits/errors on unsupported patterns.
  }
}

async function removeDnrRuleForUrl(url: string): Promise<void> {
  if (!chrome.declarativeNetRequest?.updateDynamicRules) return
  const host = hostnameOf(url)
  if (!host) return
  try {
    const ruleId = hashToRuleId(host)
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [...new Set([ruleId, ruleId + 1, threatRuleId(url)])] })
  } catch {
    // Ignore
  }
}

let protectionQueue: Promise<void> = Promise.resolve()

function refreshProtectionRules(): Promise<void> {
  const next = protectionQueue.then(applyProtectionRules)
  protectionQueue = next.catch(() => {})
  return next
}

async function applyProtectionRules(): Promise<void> {
  if (!chrome.declarativeNetRequest?.updateDynamicRules) return
  try {
    const settings = await loadSettings()
    await refreshMainWorldScripts(settings)
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: settings.adTrackerBlocking ? ['nova-community-ads'] : [],
      disableRulesetIds: settings.adTrackerBlocking ? [] : ['nova-community-ads'],
    })
    const existing = await chrome.declarativeNetRequest.getDynamicRules()
    const removeRuleIds = existing
      .filter((rule) => rule.id >= PROTECTION_RULE_BASE && rule.id < PROTECTION_RULE_END)
      .map((rule) => rule.id)

    // Retire old host-wide automatic blocks. Refresh learned URL rules against
    // current settings too, so disabling protection or trusting a page takes effect.
    for (const rule of existing) {
      if (rule.id >= PROTECTION_RULE_BASE) continue
      removeRuleIds.push(rule.id)
    }

    const addRules: chrome.declarativeNetRequest.Rule[] = []

    if (settings.adTrackerBlocking) {
      // The screenshot's fake CAPTCHA assets must also be blocked inside frames
      // served by the ad network itself, where a thirdParty-only rule misses them.
      addRules.push({
        id: AD_RULE_BASE + 550,
        priority: 2,
        action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
        condition: {
          requestDomains: ['cloudpiko.com'],
          excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        },
      })
      const adDomains = [...new Set<string>([...AD_TRACKER_DOMAINS, ...AD_TRACKER_EXTRA, ...EXTRA_TRACKER_DOMAINS])]
      adDomains.forEach((domain, index) => {
        addRules.push({
          id: AD_RULE_BASE + index,
          priority: 1,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            requestDomains: [domain],
            excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
            domainType: 'thirdParty' as chrome.declarativeNetRequest.DomainType,
          },
        })
      })
      AD_SCRIPT_PATH_FILTERS.forEach((regexFilter, index) => {
        addRules.push({
          id: AD_RULE_BASE + 500 + index,
          priority: 1,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            regexFilter,
            resourceTypes: [
              'script' as chrome.declarativeNetRequest.ResourceType,
              'xmlhttprequest' as chrome.declarativeNetRequest.ResourceType,
            ],
          },
        })
      })
      // Public diagnostic pages probe same-origin baits with fetch(), so these
      // path rules must include first-party XHR as well as script requests.
      addRules.push(
        ...['/widget/ads.', '/pagead.js', '/ads.js'].map((urlFilter, index) => ({
          id: AD_RULE_BASE + 520 + index,
          priority: 1,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            urlFilter,
            resourceTypes: [
              'script' as chrome.declarativeNetRequest.ResourceType,
              'xmlhttprequest' as chrome.declarativeNetRequest.ResourceType,
            ],
          },
        })),
      )
      TRACKER_URL_FILTERS.forEach((urlFilter, index) => {
        addRules.push({
          id: AD_RULE_BASE + 600 + index,
          priority: 1,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            urlFilter,
            excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
          },
        })
      })
      BANNER_BAIT_FILTERS.forEach((regexFilter, index) => {
        addRules.push({
          id: AD_RULE_BASE + 620 + index,
          priority: 2,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            regexFilter,
            resourceTypes: [
              'image', 'media', 'object', 'other', 'xmlhttprequest', 'script', 'sub_frame', 'ping',
            ] as chrome.declarativeNetRequest.ResourceType[],
          },
        })
      })
      // Drop third-party ping beacons (analytics / tracking fire-and-forget).
      addRules.push({
        id: PING_RULE_ID,
        priority: 1,
        action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
        condition: {
          resourceTypes: ['ping' as chrome.declarativeNetRequest.ResourceType],
          domainType: 'thirdParty' as chrome.declarativeNetRequest.DomainType,
        },
      })
    }

    if (settings.minerBlocking) {
      MINER_DOMAINS.forEach((domain, index) => {
        addRules.push({
          id: MINER_RULE_BASE + index,
          priority: 1,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            requestDomains: [domain],
            excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
          },
        })
      })
      // Also catch explicitly named miner loaders served from a site's own host.
      addRules.push({
        id: MINER_RULE_BASE + 500,
        priority: 1,
        action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
        condition: {
          regexFilter: '/(coinhive|coinimp|cryptoloot|webminepool|deepminer)([.-]min)?\\.js([?#]|$)',
          resourceTypes: ['script' as chrome.declarativeNetRequest.ResourceType],
        },
      })
    }

    const blockHosts = [
      ...new Set(settings.blocklist.map((entry) => normalizeDomain(entry)).filter(Boolean)),
    ].slice(0, 300)
    blockHosts.forEach((host, index) => {
      addRules.push({
        id: BLOCKLIST_RULE_BASE + index * 2,
        priority: 3,
        action: {
          type: 'redirect' as chrome.declarativeNetRequest.RuleActionType,
          redirect: { extensionPath: '/blocked.html' },
        },
        condition: {
          requestDomains: [host],
          resourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        },
      })
      addRules.push({
        id: BLOCKLIST_RULE_BASE + index * 2 + 1,
        priority: 3,
        action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
        condition: {
          requestDomains: [host],
          excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        },
      })
    })

    if (settings.strictPrivacyMode) {
      // Strict privacy mode: block the opt-in hosts as subresources and strip
      // tracking parameters from top-level links. Main-frame navigation stays
      // possible, so sites themselves still load.
      STRICT_PRIVACY_DOMAINS.forEach((domain, index) => {
        addRules.push({
          id: STRICT_RULE_BASE + index,
          priority: 2,
          action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
          condition: {
            requestDomains: [domain],
            excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
          },
        })
      })
      // One small regex per query key: a single long alternation exceeds the
      // Chromium 2KB compiled-regex memory limit and rejects the whole update.
      STRICT_TRACKING_QUERY_PARAMS.forEach((param, index) => {
        addRules.push({
          id: STRICT_RULE_BASE + 100 + index,
          priority: 1,
          action: {
            type: 'redirect' as chrome.declarativeNetRequest.RuleActionType,
            redirect: {
              transform: {
                queryTransform: {
                  removeParams: [...STRICT_TRACKING_QUERY_PARAMS],
                },
              },
            },
          },
          condition: {
            regexFilter: `[?&]${param}=`,
            resourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
          },
        })
      })
    }

    if (settings.blockThirdPartyCookies) {
      // Third-party cookies never reach the network, even after "Accept all".
      addRules.push({
        id: COOKIE_RULE_BASE,
        priority: 2,
        action: {
          type: 'modifyHeaders' as chrome.declarativeNetRequest.RuleActionType,
          requestHeaders: [
            { header: 'cookie', operation: 'remove' as chrome.declarativeNetRequest.HeaderOperation },
          ],
        },
        condition: {
          domainType: 'thirdParty' as chrome.declarativeNetRequest.DomainType,
          excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        },
      })
      addRules.push({
        id: COOKIE_RULE_BASE + 1,
        priority: 2,
        action: {
          type: 'modifyHeaders' as chrome.declarativeNetRequest.RuleActionType,
          responseHeaders: [
            { header: 'set-cookie', operation: 'remove' as chrome.declarativeNetRequest.HeaderOperation },
          ],
        },
        condition: {
          domainType: 'thirdParty' as chrome.declarativeNetRequest.DomainType,
          excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        },
      })
    }

    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules })
  } catch (error) {
    console.warn(`NOVA protection rules could not be updated: ${errorMessage(error)}`)
  }
}

async function refreshMainWorldScripts(settings: NovaSettings): Promise<void> {
  try {
    const ids = ['nova-popup-guard', 'nova-youtube-ads']
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids })
    const scripts: chrome.scripting.RegisteredContentScript[] = []
    if (settings.popupBlocking) scripts.push({
      id: ids[0]!, js: ['popup-guard.js'], matches: ['http://*/*', 'https://*/*'],
      runAt: 'document_start', world: 'MAIN', allFrames: true, matchOriginAsFallback: true,
      persistAcrossSessions: true,
    })
    if (settings.adTrackerBlocking) scripts.push({
      id: ids[1]!, js: ['youtube-main.js'],
      matches: ['*://*.youtube.com/*', '*://*.youtube-nocookie.com/*'],
      runAt: 'document_start', world: 'MAIN', allFrames: true, persistAcrossSessions: true,
    })
    const remove = existing.filter((script) => !scripts.some((desired) => desired.id === script.id)).map((script) => script.id)
    if (remove.length) await chrome.scripting.unregisterContentScripts({ ids: remove })
    const add = scripts.filter((script) => !existing.some((current) => current.id === script.id))
    if (add.length) await chrome.scripting.registerContentScripts(add)
  } catch (error) {
    console.warn(`NOVA page guards could not be registered: ${errorMessage(error)}`)
  }
}

function pruneDownloadGestures(now: number): void {
  for (const [url, at] of recentDownloadGestures) {
    if (now - at > DOWNLOAD_GESTURE_MS) recentDownloadGestures.delete(url)
  }
}

function downloadWasUserInitiated(item: chrome.downloads.DownloadItem): boolean {
  const now = Date.now()
  pruneDownloadGestures(now)
  if (now - lastUserGestureAt <= AUTO_DOWNLOAD_GESTURE_MS) return true
  for (const candidate of [item.url, item.finalUrl]) {
    if (!candidate) continue
    const at = recentDownloadGestures.get(normalizePageUrl(candidate))
    if (typeof at === 'number' && now - at <= DOWNLOAD_GESTURE_MS) return true
  }
  return false
}

function fileNameOf(item: chrome.downloads.DownloadItem): string {
  if (item.filename) return item.filename.split(/[\\/]/).pop() || item.filename
  try {
    return decodeURIComponent(new URL(item.finalUrl || item.url).pathname.split('/').pop() || 'download')
  } catch {
    return 'download'
  }
}

function showDownloadAlert(item: chrome.downloads.DownloadItem, reason: string): void {
  const notificationId = `nova-download-${item.id}-${Date.now()}`
  const url = item.finalUrl || item.url
  pendingDownloadAlerts.set(notificationId, { url, filename: item.filename || fileNameOf(item) })
  try {
    chrome.notifications.create(
      notificationId,
      {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon128.png'),
        title: 'NOVA blocked a download',
        message: `${reason} ${fileNameOf(item)}`,
        buttons: [{ title: 'Allow once' }, { title: 'Keep blocked' }],
        priority: 2,
      },
      () => {
        void chrome.runtime.lastError
      },
    )
  } catch {
    // Notifications can be unavailable; the download was still stopped.
  }
}

async function cancelDownload(item: chrome.downloads.DownloadItem): Promise<void> {
  try {
    await chrome.downloads.cancel(item.id)
  } catch {
    // The download may already be finished.
  }
}

async function handleDownloadCreated(item: chrome.downloads.DownloadItem): Promise<void> {
  const settings = await loadSettings()
  if (!settings.downloadGuard && !settings.scanDownloads && !settings.blockAutoDownloads) return

  const url = item.finalUrl || item.url
  const normalized = normalizePageUrl(url)
  if (allowOnceDownloadUrls.delete(normalized)) return

  const userInitiated = downloadWasUserInitiated(item)
  const riskyFile = DANGEROUS_DOWNLOAD_EXT_RE.test(item.filename) || DOUBLE_EXT_RE.test(item.filename)

  if (settings.blockAutoDownloads && !userInitiated) {
    await cancelDownload(item)
    showDownloadAlert(item, 'Automatic download stopped because you did not start it.')
    return
  }

  if (settings.downloadGuard && riskyFile) {
    await cancelDownload(item)
    showDownloadAlert(item, 'Download stopped because the file type is dangerous.')
    return
  }

  if (settings.scanDownloads && isHttpUrl(url)) {
    try {
      const report = await scanUrlHybrid(url, settings)
      if (report.severity === 'threat') {
        await cancelDownload(item)
        showDownloadAlert(item, `Download stopped: NOVA flagged the source (${report.verdict}).`)
      }
    } catch {
      // Keep the download when the scanner is unavailable.
    }
  }
}

async function scanDownloadLink(tabId: number, linkUrl: string): Promise<void> {
  const settings = await loadSettings()
  const report = await scanUrlHybrid(linkUrl, settings)
  tabLatestReports.set(tabId, report)
  await updateActionBadge(tabId, report.severity)
  const pageReport = tabPageReports.get(tabId)
  await sendToTab(tabId, { type: 'SHOW_REPORT', report, ...(pageReport ? { pageReport } : {}) })
}

function parseRequest(value: unknown): RuntimeRequest | null {
  if (typeof value !== 'object' || value === null || !('type' in value)) return null
  const candidate = value as Record<string, unknown>

  switch (candidate.type) {
    case 'SCAN_ACTIVE_TAB':
      return { type: 'SCAN_ACTIVE_TAB', force: Boolean(candidate.force) }
    case 'SCAN_PAGE':
      return typeof candidate.url === 'string'
        ? { type: 'SCAN_PAGE', url: candidate.url, force: Boolean(candidate.force) }
        : null
    case 'SCAN_SELECTION':
      return typeof candidate.text === 'string'
        ? { type: 'SCAN_SELECTION', text: candidate.text, deep: Boolean(candidate.deep) }
        : null
    case 'SCAN_DOM_SIGNALS':
      return typeof candidate.signals === 'object' && candidate.signals !== null
        ? { type: 'SCAN_DOM_SIGNALS', signals: candidate.signals as DomScanSignals }
        : null
    case 'SET_RIGHT_CLICK_MEDIA':
      return typeof candidate.media === 'object' && candidate.media !== null
        ? { type: 'SET_RIGHT_CLICK_MEDIA', media: candidate.media as RightClickMediaContext }
        : null
    case 'SCAN_IMAGE':
      return typeof candidate.media === 'object' && candidate.media !== null
        ? { type: 'SCAN_IMAGE', media: candidate.media as RightClickMediaContext }
        : null
    case 'GET_TAB_REPORT':
      return { type: 'GET_TAB_REPORT' }
    case 'BYPASS_CAUTION':
      return typeof candidate.url === 'string' ? { type: 'BYPASS_CAUTION', url: candidate.url } : null
    case 'TRUST_PAGE_URL':
      return typeof candidate.url === 'string' ? { type: 'TRUST_PAGE_URL', url: candidate.url } : null
    case 'TRUST_DOMAIN':
      return typeof candidate.hostname === 'string' ? { type: 'TRUST_DOMAIN', hostname: candidate.hostname } : null
    case 'UNTRUST_DOMAIN':
      return typeof candidate.hostname === 'string' ? { type: 'UNTRUST_DOMAIN', hostname: candidate.hostname } : null
    case 'REPORT_WRONG_VERDICT':
      return typeof candidate.url === 'string' && typeof candidate.correctedSeverity === 'string'
        ? {
            type: 'REPORT_WRONG_VERDICT',
            url: candidate.url,
            correctedSeverity: candidate.correctedSeverity as Severity,
            reason: typeof candidate.reason === 'string' ? candidate.reason : '',
          }
        : null
    case 'GET_SETTINGS':
      return { type: 'GET_SETTINGS' }
    case 'UPDATE_SETTINGS':
      return typeof candidate.patch === 'object' && candidate.patch !== null
        ? { type: 'UPDATE_SETTINGS', patch: candidate.patch as Partial<NovaSettings> }
        : null
    case 'OPEN_OPTIONS':
      return { type: 'OPEN_OPTIONS' }
    case 'USER_GESTURE':
      return { type: 'USER_GESTURE', ...(typeof candidate.url === 'string' ? { url: candidate.url } : {}) }
    default:
      return null
  }
}

async function updateActionBadge(tabId: number, severity: Severity): Promise<void> {
  const badgeConfig: Record<Severity, { text: string; color: string }> = {
    safe: { text: 'OK', color: '#1b9c52' },
    suspicious: { text: '!', color: '#d49a00' },
    threat: { text: 'BLK', color: '#cf222e' },
    unknown: { text: '', color: '#6e7681' },
  }
  const cfg = badgeConfig[severity]
  try {
    await chrome.action.setBadgeText({ tabId, text: cfg.text })
    await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color })
  } catch {
    // Tab might already be closed.
  }
}

async function sendToTab(tabId: number, event: ExtensionEvent): Promise<void> {
  try {
    await chrome.tabs.sendMessage(tabId, event)
  } catch {
    try {
      await chrome.scripting.executeScript({ target: { tabId }, files: ['content.js'] })
      await chrome.tabs.sendMessage(tabId, event)
    } catch {
      // Ignore restricted pages.
    }
  }
}

async function activeHttpTab(): Promise<{ tabId: number; url: string }> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (typeof tab?.id !== 'number' || typeof tab.url !== 'string') {
    throw new Error('NOVA could not read the active tab. Try an ordinary web page.')
  }
  if (!isHttpUrl(tab.url)) {
    throw new Error('NOVA scans standard HTTP or HTTPS web pages.')
  }
  return { tabId: tab.id, url: tab.url }
}

function isUrlTrustedOnThisPc(url: string, settings: NovaSettings): boolean {
  const cleanUrl = normalizePageUrl(url)
  const host = hostnameOf(url)
  if (settings.allowedUrls.includes(cleanUrl)) return true
  if (host && domainMatchesList(host, settings.allowlist)) return true
  if (settings.userOverrides[cleanUrl]?.severity === 'safe') return true
  return false
}

async function redirectIfHardBlocked(tabId: number, url: string, report: ScanReport, settings: NovaSettings): Promise<boolean> {
  const version = tabScanVersions.get(tabId)
  if (blockedPopupTabs.has(tabId)) return true
  if (!settings.blockThreat || report.severity !== 'threat') return false
  if (isUrlTrustedOnThisPc(url, settings)) return false

  // Reputation feeds sometimes flag a whole shared host (e.g. github.com).
  // Do not hard-block well-known platforms unless the user blocklisted them.
  try {
    const host = normalizeDomain(new URL(url).hostname)
    const cleanUrl = normalizePageUrl(url)
    const userBlocked =
      domainMatchesList(host, settings.blocklist) ||
      settings.userOverrides[cleanUrl]?.severity === 'threat'
    if (isReputablePlatform(host) && !userBlocked && !report.confirmedThreat) return false
  } catch {
    // Fall through to the normal block path for malformed URLs.
  }

  const popup = popupTargets.get(tabId)
  if (popup && popup.expiresAt > Date.now()) {
    blockedPopupTabs.add(tabId)
    try {
      await chrome.tabs.remove(tabId)
    } catch {
      blockedPopupTabs.delete(tabId)
    }
    if (blockedPopupTabs.has(tabId)) {
      const notificationId = `nova-popup-${tabId}-${Date.now()}`
      try {
        chrome.notifications.create(
          notificationId,
          {
            type: 'basic',
            iconUrl: chrome.runtime.getURL('icons/icon128.png'),
            title: 'NOVA blocked a suspicious popup',
            message: `Stopped an unsafe redirect to ${hostnameOf(url) || 'a suspicious site'}.`,
            priority: 2,
          },
          () => {
            void chrome.runtime.lastError
          },
        )
      } catch {
        // The popup is already closed; notification failure does not undo the block.
      }
      return true
    }
  } else if (popup) {
    popupTargets.delete(tabId)
  }

  await syncDnrBlockRule(url, report, settings)
  if (tabScanVersions.get(tabId) !== version) return false
  const blockedUrl = buildBlockedPageUrl(report, url)
  try {
    await chrome.tabs.update(tabId, { url: blockedUrl })
    await updateActionBadge(tabId, 'threat')
    return true
  } catch {
    return false
  }
}

async function evaluateTabUrl(tabId: number, url: string, force = false, automatic = false): Promise<ScanReport> {
  const version = ++nextScanVersion
  tabScanVersions.set(tabId, version)
  tabScanUrls.set(tabId, normalizePageUrl(url))
  const current = (): boolean => tabScanVersions.get(tabId) === version
  const settings = await loadSettings()
  const cleanUrl = normalizePageUrl(url)

  const localReport = analyzeUrlLocally(url, settings)
  if (!current() || automatic && !settings.autoScanPages) return localReport
  tabPageReports.set(tabId, localReport)
  tabLatestReports.set(tabId, localReport)
  await updateActionBadge(tabId, localReport.severity)
  if (!current()) return localReport

  if (await redirectIfHardBlocked(tabId, url, localReport, settings)) {
    return localReport
  }

  const bypassedUrls = await getBypassedUrls()
  if (!current()) return localReport
  const bypassed = bypassedUrls.includes(cleanUrl)
  await sendToTab(tabId, { type: 'SHOW_REPORT', report: localReport, pageReport: localReport, bypassed })
  if (!current()) return localReport

  const cached = !force ? urlCache.get(cleanUrl) : undefined
  if (cached && cached.expiresAt > Date.now() && !isUrlTrustedOnThisPc(url, settings)) {
    tabPageReports.set(tabId, cached.report)
    tabLatestReports.set(tabId, cached.report)
    await updateActionBadge(tabId, cached.report.severity)
    if (!current()) return cached.report
    if (await redirectIfHardBlocked(tabId, url, cached.report, settings)) {
      return cached.report
    }
    if (!current()) return cached.report
    await sendToTab(tabId, { type: 'SHOW_REPORT', report: cached.report, pageReport: cached.report, bypassed })
    return cached.report
  }

  let pending = !force ? inFlightUrlScans.get(cleanUrl) : undefined
  if (!pending) {
    pending = scanUrlHybrid(url, settings).finally(() => {
      if (inFlightUrlScans.get(cleanUrl) === pending) inFlightUrlScans.delete(cleanUrl)
    })
    inFlightUrlScans.set(cleanUrl, pending)
  }

  const fullReport = await pending
  urlCache.set(cleanUrl, { report: fullReport, expiresAt: Date.now() + CACHE_TTL_MS })
  if (!current()) return fullReport
  tabPageReports.set(tabId, fullReport)
  tabLatestReports.set(tabId, fullReport)
  await updateActionBadge(tabId, fullReport.severity)
  if (!current()) return fullReport

  if (await redirectIfHardBlocked(tabId, url, fullReport, settings)) {
    return fullReport
  }
  if (!current()) return fullReport

  await sendToTab(tabId, { type: 'SHOW_REPORT', report: fullReport, pageReport: fullReport, bypassed })
  return fullReport
}

async function ensureOffscreenDocument(): Promise<void> {
  if (!chrome.offscreen?.createDocument) return
  const offscreenUrl = chrome.runtime.getURL('offscreen.html')
  if ('getContexts' in chrome.runtime) {
    const existing = await chrome.runtime.getContexts({
      contextTypes: ['OFFSCREEN_DOCUMENT' as chrome.runtime.ContextType],
      documentUrls: [offscreenUrl],
    })
    if (existing.length > 0) return
  }

  if (!offscreenCreating) {
    offscreenCreating = chrome.offscreen
      .createDocument({
        url: 'offscreen.html',
        reasons: ['WORKERS' as chrome.offscreen.Reason],
        justification: 'Run local ONNX Vision Transformer AI image detection',
      })
      .catch(async (error: unknown) => {
        if (!(error instanceof Error) || !/single offscreen document/i.test(error.message)) throw error
        if (!('getContexts' in chrome.runtime)) throw error
        const existing = await chrome.runtime.getContexts({
          contextTypes: ['OFFSCREEN_DOCUMENT' as chrome.runtime.ContextType],
          documentUrls: [offscreenUrl],
        })
        if (existing.length === 0) throw error
      })
      .finally(() => {
        offscreenCreating = null
      })
  }
  await offscreenCreating
}

async function blobToDataUrl(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer())
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  const mime = blob.type && blob.type.startsWith('image/') ? blob.type : 'image/png'
  return `data:${mime};base64,${btoa(binary)}`
}

async function classifyWithNeuralOffscreen(
  imageSource: string,
): Promise<{
  result?: { artificialScore: number; humanScore: number; modelName: string }
  error?: string
}> {
  try {
    await ensureOffscreenDocument()
    const reply = (await chrome.runtime.sendMessage({
      type: 'OFFSCREEN_CLASSIFY_IMAGE',
      imageSource,
    })) as
      | { ok?: boolean; artificialScore?: number; humanScore?: number; modelName?: string; error?: string }
      | undefined

    if (reply?.ok && typeof reply.artificialScore === 'number' && typeof reply.humanScore === 'number') {
      return {
        result: {
          artificialScore: reply.artificialScore,
          humanScore: reply.humanScore,
          modelName: reply.modelName || `${AI_IMAGE_MODEL_LABEL} (ONNX)`,
        },
      }
    }
    return { error: reply?.error || 'The local image model did not return a result.' }
  } catch (error) {
    return { error: error instanceof Error ? error.message : 'The local image model could not start.' }
  }
}

async function decodeAndAnalyzeMedia(media: RightClickMediaContext): Promise<ScanReport> {
  let blob: Blob
  let bytes: Uint8Array
  let previewUrl: string
  let offscreenSource: string

  if (media.frameDataUrl) {
    const res = await fetch(media.frameDataUrl)
    blob = await res.blob()
    bytes = new Uint8Array(await blob.arrayBuffer())
    previewUrl = media.frameDataUrl
    offscreenSource = media.frameDataUrl
  } else if (media.imageUrl) {
    if (media.imageUrl.startsWith('blob:') || VIDEO_URL_RE.test(media.imageUrl)) {
      throw new Error('Selected target is a streaming video URL rather than an image thumbnail or frame.')
    }
    const res = await fetch(media.imageUrl)
    if (!res.ok) {
      throw new Error(`Could not download image (HTTP ${res.status}).`)
    }
    const ct = (res.headers.get('content-type') || '').toLowerCase()
    if (ct && !ct.startsWith('image/') && !ct.includes('octet-stream')) {
      throw new Error(`Target is not an image (${ct}).`)
    }
    blob = await res.blob()
    bytes = new Uint8Array(await blob.arrayBuffer())
    previewUrl = media.imageUrl
    offscreenSource = await blobToDataUrl(blob)
  } else {
    throw new Error('No image, thumbnail, or video frame was found under the cursor.')
  }

  const [bitmap, neural] = await Promise.all([
    createImageBitmap(blob),
    classifyWithNeuralOffscreen(offscreenSource),
  ])

  try {
    const maxDim = 384
    const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height))
    const w = Math.max(16, Math.round(bitmap.width * scale))
    const h = Math.max(16, Math.round(bitmap.height * scale))

    const canvas = new OffscreenCanvas(w, h)
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new Error('Image pixel decoder unavailable.')
    ctx.drawImage(bitmap, 0, 0, w, h)
    const imageData = ctx.getImageData(0, 0, w, h)

    return buildAiImageScanReport({
      sourceType: media.kind,
      previewUrl,
      width: bitmap.width,
      height: bitmap.height,
      pixelWidth: w,
      pixelHeight: h,
      bytes,
      rgba: imageData.data,
      ...(neural.result ? { neuralResult: neural.result } : {}),
      ...(neural.error ? { neuralError: neural.error } : {}),
    })
  } finally {
    bitmap.close()
  }
}

async function handleRequest(
  request: RuntimeRequest,
  sender: chrome.runtime.MessageSender,
): Promise<ScanReply | SettingsReply> {
  switch (request.type) {
    case 'GET_SETTINGS': {
      return { ok: true, settings: await loadSettings() }
    }

    case 'UPDATE_SETTINGS': {
      const settings = await saveSettings(request.patch)
      urlCache.clear()
      await refreshProtectionRules()
      const tabs = await chrome.tabs.query({})
      for (const tab of tabs) {
        if (typeof tab.id === 'number' && typeof tab.url === 'string' && isHttpUrl(tab.url)) {
          void sendToTab(tab.id, { type: 'SETTINGS_UPDATED', settings })
        }
      }
      return { ok: true, settings }
    }

    case 'GET_TAB_REPORT': {
      const tabId = sender.tab?.id ?? (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id
      if (typeof tabId !== 'number') {
        return { ok: false, error: 'No active tab found.' }
      }
      const existing = tabLatestReports.get(tabId)
      if (existing) return { ok: true, report: existing }
      const tab = await chrome.tabs.get(tabId)
      if (typeof tab.url === 'string' && isHttpUrl(tab.url)) {
        const report = await evaluateTabUrl(tabId, tab.url)
        return { ok: true, report }
      }
      return { ok: false, error: 'This browser tab does not hold an HTTP/HTTPS page.' }
    }

    case 'SCAN_PAGE': {
      const version = sender.tab?.id === undefined ? undefined : tabScanVersions.get(sender.tab.id)
      const settings = await loadSettings()
      const senderTabId = sender.tab?.id
      if (typeof senderTabId === 'number') {
        const tab = await chrome.tabs.get(senderTabId)
        if (sender.frameId !== 0 || !sender.url || !tab.url ||
            normalizePageUrl(sender.url) !== normalizePageUrl(request.url) ||
            normalizePageUrl(tab.url) !== normalizePageUrl(request.url) ||
            tabScanVersions.get(senderTabId) !== version ||
            (tabScanUrls.has(senderTabId) && tabScanUrls.get(senderTabId) !== normalizePageUrl(request.url))) {
          return { ok: false, error: 'Ignored an inspection from a previous page.' }
        }
        const report = await evaluateTabUrl(senderTabId, request.url, Boolean(request.force))
        return { ok: true, report }
      }
      const report = await scanUrlHybrid(request.url, settings)
      return { ok: true, report }
    }

    case 'SCAN_ACTIVE_TAB': {
      const { tabId, url } = await activeHttpTab()
      const report = await evaluateTabUrl(tabId, url, Boolean(request.force))
      return { ok: true, report }
    }

    case 'SCAN_DOM_SIGNALS': {
      const tabId = sender.tab?.id
      if (typeof tabId !== 'number') return { ok: false, error: 'Missing tab ID.' }
      const version = tabScanVersions.get(tabId)
      const settings = await loadSettings()
      if (!settings.autoScanPages) return { ok: false, error: 'Auto-scan disabled.' }
      const tab = await chrome.tabs.get(tabId)
      if (sender.frameId !== 0 || !sender.url || !tab.url ||
          normalizePageUrl(sender.url) !== normalizePageUrl(request.signals.url) ||
          normalizePageUrl(tab.url) !== normalizePageUrl(request.signals.url) ||
          tabScanVersions.get(tabId) !== version ||
          (tabScanUrls.has(tabId) && tabScanUrls.get(tabId) !== normalizePageUrl(request.signals.url))) {
        return { ok: false, error: 'Ignored an inspection from a previous page.' }
      }

      const domReport = analyzeDomSignals(request.signals, settings)
      if (!domReport) {
        const current = tabPageReports.get(tabId)
        return current ? { ok: true, report: current } : { ok: false, error: 'No DOM risk signals.' }
      }

      const existing = tabPageReports.get(tabId)
      if (!existing || severityRank(domReport.severity) > severityRank(existing.severity)) {
        const merged: ScanReport = existing
          ? {
              ...domReport,
              findings: [...domReport.findings, ...existing.findings],
              riskScore: Math.max(domReport.riskScore ?? 0, existing.riskScore ?? 0),
            }
          : domReport

        tabPageReports.set(tabId, merged)
        tabLatestReports.set(tabId, merged)
        await updateActionBadge(tabId, merged.severity)
        if (tabScanVersions.get(tabId) !== version) return { ok: true, report: merged }

        if (await redirectIfHardBlocked(tabId, request.signals.url, merged, settings)) {
          return { ok: true, report: merged }
        }
        const bypassed = (await getBypassedUrls()).includes(normalizePageUrl(request.signals.url))
        if (tabScanVersions.get(tabId) !== version) return { ok: true, report: merged }
        await sendToTab(tabId, { type: 'SHOW_REPORT', report: merged, pageReport: merged, bypassed })
        return { ok: true, report: merged }
      }

      return { ok: true, report: existing }
    }

    case 'SET_RIGHT_CLICK_MEDIA': {
      const tabId = sender.tab?.id
      if (typeof tabId === 'number') {
        tabRightClickMedia.set(tabId, request.media)
      }
      return { ok: true, settings: await loadSettings() }
    }

    case 'SCAN_IMAGE': {
      const settings = await loadSettings()
      if (!settings.aiImageCheck) {
        return { ok: false, error: 'AI image checking is turned off in NOVA settings.' }
      }
      const tabId = sender.tab?.id ?? (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id
      if (typeof tabId === 'number') {
        void sendToTab(tabId, { type: 'SCANNING', source: 'image' })
      }
      const report = await decodeAndAnalyzeMedia(request.media)
      if (typeof tabId === 'number') {
        tabLatestReports.set(tabId, report)
        const pageReport = tabPageReports.get(tabId)
        await sendToTab(tabId, {
          type: 'SHOW_REPORT',
          report,
          ...(pageReport ? { pageReport } : {}),
        })
      }
      return { ok: true, report }
    }

    case 'SCAN_SELECTION': {
      const settings = await loadSettings()
      const tabId = sender.tab?.id ?? (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id
      if (typeof tabId === 'number') {
        void sendToTab(tabId, { type: 'SCANNING', source: 'selection' })
      }
      const report = await scanMessageHybrid(request.text, settings)
      if (typeof tabId === 'number') {
        tabLatestReports.set(tabId, report)
        await updateActionBadge(tabId, report.severity)
        const pageReport = tabPageReports.get(tabId)
        await sendToTab(tabId, {
          type: 'SHOW_REPORT',
          report,
          ...(pageReport ? { pageReport } : {}),
        })
      }
      return { ok: true, report }
    }

    case 'BYPASS_CAUTION': {
      await addBypassedUrl(request.url)
      const tabId = sender.tab?.id
      if (typeof tabId === 'number') {
        const current = tabPageReports.get(tabId)
        if (current) {
          await sendToTab(tabId, { type: 'SHOW_REPORT', report: current, pageReport: current, bypassed: true })
        }
      }
      return { ok: true, settings: await loadSettings() }
    }

    case 'TRUST_PAGE_URL': {
      const settings = await addUrlToLocalAllowlist(request.url)
      urlCache.delete(normalizePageUrl(request.url))
      await removeDnrRuleForUrl(request.url)
      const tabId = sender.tab?.id ?? (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id
      if (typeof tabId === 'number' && isHttpUrl(request.url)) {
        await evaluateTabUrl(tabId, request.url, true)
      }
      return { ok: true, settings }
    }

    case 'TRUST_DOMAIN': {
      const settings = await addDomainToAllowlist(request.hostname)
      urlCache.clear()
      await removeDnrRuleForUrl(`https://${request.hostname}/`)
      const tabId = sender.tab?.id ?? (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id
      if (typeof tabId === 'number') {
        const tab = await chrome.tabs.get(tabId)
        if (typeof tab.url === 'string' && isHttpUrl(tab.url)) {
          await evaluateTabUrl(tabId, tab.url, true)
        }
      }
      return { ok: true, settings }
    }

    case 'UNTRUST_DOMAIN': {
      const settings = await removeDomainFromAllowlist(request.hostname)
      urlCache.clear()
      return { ok: true, settings }
    }

    case 'REPORT_WRONG_VERDICT': {
      const settings = await submitWrongVerdictReport(request.url, request.correctedSeverity, request.reason)
      urlCache.delete(normalizePageUrl(request.url))
      if (request.correctedSeverity === 'safe') {
        await removeDnrRuleForUrl(request.url)
      }
      const tabId = sender.tab?.id ?? (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id
      if (typeof tabId === 'number' && isHttpUrl(request.url)) {
        await evaluateTabUrl(tabId, request.url, true)
      }
      return { ok: true, settings }
    }

    case 'OPEN_OPTIONS': {
      try {
        await chrome.runtime.openOptionsPage()
      } catch {
        // Ignore if the browser cannot open the options tab.
      }
      return { ok: true, settings: await loadSettings() }
    }

    case 'USER_GESTURE': {
      lastUserGestureAt = Date.now()
      if (request.url) recentDownloadGestures.set(normalizePageUrl(request.url), lastUserGestureAt)
      return { ok: true, settings: await loadSettings() }
    }
  }
}

function registerContextMenus(): void {
  chrome.contextMenus.removeAll(() => {
    if (chrome.runtime.lastError) {
      console.error(`NOVA context menu reset failed: ${chrome.runtime.lastError.message}`)
      return
    }
    chrome.contextMenus.create({
      id: MENU_TEXT_ID,
      title: 'Scan with NOVA',
      contexts: ['selection'],
    })
    chrome.contextMenus.create({
      id: MENU_IMAGE_ID,
      title: 'Scan Image / Frame with NOVA (AI Check)',
      contexts: ['image', 'video', 'link', 'page'],
    })
    chrome.contextMenus.create({
      id: MENU_DOWNLOAD_ID,
      title: 'Scan this download link with NOVA',
      contexts: ['link'],
    })
  })
}

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenus()
  void refreshProtectionRules()
  void loadSettings().then((s) => saveSettings(s))
})

chrome.runtime.onStartup.addListener(() => {
  registerContextMenus()
  void refreshProtectionRules()
})

chrome.webNavigation.onCreatedNavigationTarget.addListener((details) => {
  const expiresAt = Date.now() + POPUP_SCAN_WINDOW_MS
  popupTargets.set(details.tabId, { expiresAt })
  setTimeout(() => {
    if (popupTargets.get(details.tabId)?.expiresAt === expiresAt) popupTargets.delete(details.tabId)
  }, POPUP_SCAN_WINDOW_MS)
})

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return
  if (!isHttpUrl(details.url)) {
    tabScanVersions.set(details.tabId, ++nextScanVersion)
    tabScanUrls.delete(details.tabId)
    return
  }
  void evaluateTabUrl(details.tabId, details.url, false, true).catch(() => {})
})

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete') return
  const url = changeInfo.url ?? tab.url
  if (!url || !isHttpUrl(url)) return

  void evaluateTabUrl(tabId, url, false, true).catch(() => {})
})

chrome.tabs.onRemoved.addListener((tabId) => {
  tabScanVersions.delete(tabId)
  tabScanUrls.delete(tabId)
  tabPageReports.delete(tabId)
  tabLatestReports.delete(tabId)
  tabRightClickMedia.delete(tabId)
  popupTargets.delete(tabId)
  blockedPopupTabs.delete(tabId)
})

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0 || !isHttpUrl(details.url)) return
  void evaluateTabUrl(details.tabId, details.url, false, true).catch(() => {})
})

function extractYoutubeThumbFromUrl(rawUrl: string): string | undefined {
  try {
    const parsed = new URL(rawUrl)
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

chrome.contextMenus.onClicked.addListener((info, tab) => {
  const tabId = tab?.id
  if (typeof tabId !== 'number') return

  if (info.menuItemId === MENU_TEXT_ID) {
    const text = info.selectionText || ''
    void (async () => {
      try {
        await sendToTab(tabId, { type: 'SCANNING', source: 'selection' })
        const settings = await loadSettings()
        const report = await scanMessageHybrid(text, settings)
        tabLatestReports.set(tabId, report)
        await updateActionBadge(tabId, report.severity)
        const pageReport = tabPageReports.get(tabId)
        await sendToTab(tabId, {
          type: 'SHOW_REPORT',
          report,
          ...(pageReport ? { pageReport } : {}),
        })
      } catch (error) {
        await sendToTab(tabId, { type: 'SHOW_ERROR', error: errorMessage(error) })
      }
    })()
    return
  }

  if (info.menuItemId === MENU_DOWNLOAD_ID) {
    const linkUrl = info.linkUrl
    if (!linkUrl) return
    void scanDownloadLink(tabId, linkUrl).catch(async (error: unknown) => {
      await sendToTab(tabId, { type: 'SHOW_ERROR', error: errorMessage(error) })
    })
    return
  }

  if (info.menuItemId === MENU_IMAGE_ID) {
    const fallbackPageUrl = info.pageUrl || tab?.url || ''
    void (async () => {
      try {
        await sendToTab(tabId, { type: 'SCANNING', source: 'image' })
        const captured = tabRightClickMedia.get(tabId)
        const freshCaptured = captured && Date.now() - captured.capturedAt < 15_000 ? captured : undefined

        let media: RightClickMediaContext | undefined = freshCaptured

        if (info.mediaType === 'image' && info.srcUrl && !info.srcUrl.startsWith('blob:') && !VIDEO_URL_RE.test(info.srcUrl)) {
          media = {
            kind: info.srcUrl.includes('ytimg.com') ? 'youtube-thumbnail' : 'image',
            imageUrl: info.srcUrl,
            pageUrl: fallbackPageUrl,
            capturedAt: Date.now(),
          }
        } else if (freshCaptured?.kind === 'youtube-thumbnail') {
          media = freshCaptured
        } else if (!media && info.linkUrl) {
          const ytThumb = extractYoutubeThumbFromUrl(info.linkUrl)
          if (ytThumb) {
            media = {
              kind: 'youtube-thumbnail',
              imageUrl: ytThumb,
              pageUrl: fallbackPageUrl,
              capturedAt: Date.now(),
            }
          }
        } else if (!media && fallbackPageUrl) {
          const ytThumb = extractYoutubeThumbFromUrl(fallbackPageUrl)
          if (ytThumb) {
            media = {
              kind: 'youtube-thumbnail',
              imageUrl: ytThumb,
              pageUrl: fallbackPageUrl,
              capturedAt: Date.now(),
            }
          }
        }

        if (!media) {
          throw new Error('Right-click directly on an image, YouTube thumbnail, or video player to scan it.')
        }

        const report = await decodeAndAnalyzeMedia(media)
        tabLatestReports.set(tabId, report)
        const pageReport = tabPageReports.get(tabId)
        await sendToTab(tabId, {
          type: 'SHOW_REPORT',
          report,
          ...(pageReport ? { pageReport } : {}),
        })
      } catch (error) {
        await sendToTab(tabId, { type: 'SHOW_ERROR', error: errorMessage(error) })
      }
    })()
  }
})

chrome.downloads.onCreated.addListener((item) => {
  void handleDownloadCreated(item)
})

chrome.notifications.onButtonClicked.addListener((notificationId, buttonIndex) => {
  const pending = pendingDownloadAlerts.get(notificationId)
  if (!pending) return
  pendingDownloadAlerts.delete(notificationId)
  chrome.notifications.clear(notificationId)
  if (buttonIndex === 0) {
    allowOnceDownloadUrls.add(normalizePageUrl(pending.url))
    chrome.downloads.download({ url: pending.url }, () => {
      void chrome.runtime.lastError
    })
  }
})

chrome.notifications.onClosed.addListener((notificationId) => {
  pendingDownloadAlerts.delete(notificationId)
})

void refreshProtectionRules()

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  const request = parseRequest(message)
  if (!request) return

  void handleRequest(request, sender)
    .then(sendResponse)
    .catch((error: unknown) => sendResponse({ ok: false, error: errorMessage(error) }))

  return true
})
