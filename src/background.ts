import { scanMessage, scanUrl } from './shared/api.ts'
import { MAX_IMAGE_DATA_URL_LENGTH } from './shared/image.ts'
import type {
  ExtensionEvent,
  ImageScanReply,
  LinkPreflightReply,
  RuntimeRequest,
  ScanReply,
  ScanReport,
} from './shared/types.ts'

const MENU_TEXT_ID = 'nova-scan-selected-text'
const MENU_IMAGE_ID = 'nova-scan-image'
const MENU_VIDEO_ID = 'nova-scan-video-frame'
const BLOCK_RULE_ID_START = 20_000
const LOCAL_ALLOWED_URLS_KEY = 'novaAllowedUrls'
const MAX_SCREENSHOT_DATA_URL_LENGTH = 30 * 1024 * 1024
let offscreenCreation: Promise<void> | undefined
let legacyBlockCleanup: Promise<void> | undefined

type ContextMediaRect = {
  left: number
  top: number
  width: number
  height: number
  viewportWidth: number
  viewportHeight: number
  topLevel: boolean
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'NOVA could not complete the scan.'
}

function isImageScanReply(value: unknown): value is ImageScanReply {
  if (typeof value !== 'object' || value === null || !('ok' in value)) return false
  const reply = value as {
    ok?: unknown
    result?: { verdict?: unknown; aiScore?: unknown }
    error?: unknown
  }
  if (reply.ok === false) return typeof reply.error === 'string'
  return (
    reply.ok === true &&
    typeof reply.result?.verdict === 'string' &&
    ['likely-ai', 'likely-real', 'inconclusive'].includes(reply.result.verdict) &&
    typeof reply.result.aiScore === 'number' &&
    Number.isFinite(reply.result.aiScore) &&
    reply.result.aiScore >= 0 &&
    reply.result.aiScore <= 1
  )
}

function isContextMediaRect(value: unknown): value is ContextMediaRect {
  if (typeof value !== 'object' || value === null) return false
  const rect = value as Record<string, unknown>
  return (
    typeof rect.left === 'number' &&
    Number.isFinite(rect.left) &&
    typeof rect.top === 'number' &&
    Number.isFinite(rect.top) &&
    typeof rect.width === 'number' &&
    Number.isFinite(rect.width) &&
    rect.width > 0 &&
    typeof rect.height === 'number' &&
    Number.isFinite(rect.height) &&
    rect.height > 0 &&
    typeof rect.viewportWidth === 'number' &&
    Number.isFinite(rect.viewportWidth) &&
    rect.viewportWidth > 0 &&
    typeof rect.viewportHeight === 'number' &&
    Number.isFinite(rect.viewportHeight) &&
    rect.viewportHeight > 0 &&
    typeof rect.topLevel === 'boolean'
  )
}

function parseRequest(value: unknown): RuntimeRequest | null {
  if (typeof value !== 'object' || value === null || !('type' in value)) return null
  const candidate = value as { type?: unknown; url?: unknown; dataUrl?: unknown }

  if (candidate.type === 'SCAN_ACTIVE_TAB') return { type: 'SCAN_ACTIVE_TAB' }
  if (candidate.type === 'SCAN_PAGE' && typeof candidate.url === 'string') {
    return { type: 'SCAN_PAGE', url: candidate.url }
  }
  if (
    candidate.type === 'SCAN_IMAGE' &&
    typeof candidate.dataUrl === 'string' &&
    candidate.dataUrl.length <= MAX_IMAGE_DATA_URL_LENGTH
  ) {
    return { type: 'SCAN_IMAGE', dataUrl: candidate.dataUrl }
  }
  if (candidate.type === 'PREFLIGHT_LINK' && typeof candidate.url === 'string') {
    return { type: 'PREFLIGHT_LINK', url: candidate.url }
  }
  if (candidate.type === 'ALLOW_LOCAL_LINK' && typeof candidate.url === 'string') {
    return { type: 'ALLOW_LOCAL_LINK', url: candidate.url }
  }
  return null
}

async function ensureOffscreenDocument(): Promise<void> {
  if (await chrome.offscreen.hasDocument()) return
  if (!offscreenCreation) {
    offscreenCreation = chrome.offscreen
      .createDocument({
        url: 'offscreen.html',
        reasons: [chrome.offscreen.Reason.WORKERS],
        justification: 'Run local ONNX image classification without uploading image pixels.',
      })
      .finally(() => {
        offscreenCreation = undefined
      })
  }
  await offscreenCreation
}

async function scanImage(dataUrl: string): Promise<ImageScanReply> {
  await ensureOffscreenDocument()
  const response: unknown = await chrome.runtime.sendMessage({
    type: 'CLASSIFY_IMAGE',
    dataUrl,
  })
  if (!isImageScanReply(response)) {
    throw new Error('The local image detector returned an invalid response.')
  }
  return response
}

async function scanVisibleCrop(dataUrl: string, rect: ContextMediaRect): Promise<ImageScanReply> {
  if (dataUrl.length > MAX_SCREENSHOT_DATA_URL_LENGTH) {
    throw new Error('The visible tab screenshot is too large to analyze locally.')
  }
  await ensureOffscreenDocument()
  const response: unknown = await chrome.runtime.sendMessage({
    type: 'CLASSIFY_VISIBLE_CROP',
    dataUrl,
    rect,
  })
  if (!isImageScanReply(response)) {
    throw new Error('The local image detector returned an invalid response.')
  }
  return response
}

function normalizedUrlKey(rawUrl: string): string {
  const url = new URL(rawUrl)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new Error('NOVA can only allow or block ordinary HTTP or HTTPS addresses.')
  }
  url.hash = ''
  return url.href
}

function exactUrlRegex(rawUrl: string): string {
  const key = normalizedUrlKey(rawUrl)
  return `^${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`
}

async function localAllowedUrls(): Promise<string[]> {
  const stored = await chrome.storage.local.get(LOCAL_ALLOWED_URLS_KEY)
  const value: unknown = stored[LOCAL_ALLOWED_URLS_KEY]
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : []
}

async function removeBlockForUrl(rawUrl: string): Promise<void> {
  const regexFilter = exactUrlRegex(rawUrl)
  const rules = await chrome.declarativeNetRequest.getDynamicRules()
  const removeRuleIds = rules
    .filter((rule) => rule.id >= BLOCK_RULE_ID_START && rule.condition.regexFilter === regexFilter)
    .map((rule) => rule.id)
  if (removeRuleIds.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds })
  }
}

async function addLocalUrlAllow(rawUrl: string): Promise<void> {
  const key = normalizedUrlKey(rawUrl)
  const allowed = await localAllowedUrls()
  if (!allowed.includes(key)) {
    await chrome.storage.local.set({
      [LOCAL_ALLOWED_URLS_KEY]: [...allowed.slice(-499), key],
    })
  }
  await removeBlockForUrl(key)
}

async function blockUrl(rawUrl: string): Promise<void> {
  const regexFilter = exactUrlRegex(rawUrl)
  const rules = await chrome.declarativeNetRequest.getDynamicRules()
  if (rules.some((rule) => rule.condition.regexFilter === regexFilter)) return

  if (rules.length >= 5_000) {
    throw new Error('NOVA reached the browser limit for blocked links; this destination remains stopped for this click.')
  }

  const ruleId = Math.max(BLOCK_RULE_ID_START - 1, ...rules.map((rule) => rule.id)) + 1
  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [
      {
        id: ruleId,
        priority: 1,
        action: { type: 'block' },
        condition: { regexFilter },
      },
    ],
  })
}

async function preflightLink(rawUrl: string): Promise<LinkPreflightReply> {
  await ensureLegacyHostBlocksRemoved()
  const key = normalizedUrlKey(rawUrl)
  if ((await localAllowedUrls()).includes(key)) {
    await removeBlockForUrl(key)
    return { ok: true, locallyAllowed: true }
  }

  const report = await scanUrl(rawUrl)
  const blocked = report.severity === 'threat'
  let warning: string | undefined
  if (blocked) {
    try {
      await blockUrl(key)
    } catch (error) {
      warning = `This click is stopped, but NOVA could not save the exact-URL browser block: ${errorMessage(error)}`
      console.error(warning)
    }
  }
  return {
    ok: true,
    report,
    blocked,
    needsConfirmation: report.severity === 'suspicious' || report.severity === 'unknown',
    ...(warning ? { warning } : {}),
  }
}

async function sendToTab(tabId: number, event: ExtensionEvent): Promise<void> {
  const [indicator] = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => Boolean(document.getElementById('nova-risk-indicator')),
  })
  if (!indicator?.result) {
    await chrome.scripting.executeScript({ target: { tabId }, files: ['content.js'] })
  }
  await chrome.tabs.sendMessage(tabId, event)
}

async function scanContextMedia(tabId: number, frameId: number, windowId: number): Promise<void> {
  const response: unknown = await chrome.tabs.sendMessage(
    tabId,
    { type: 'GET_CONTEXT_MEDIA_RECT' },
    { frameId },
  )
  if (!isContextMediaRect(response)) {
    throw new Error('Right-click a visible image or video frame, then choose Scan with NOVA.')
  }
  if (!response.topLevel) {
    throw new Error('Images inside embedded frames cannot be cropped reliably yet. Try opening the image in the main page.')
  }

  const screenshot = await chrome.tabs.captureVisibleTab(windowId, { format: 'png' })
  const scan = await scanVisibleCrop(screenshot, response)
  if (!scan.ok) throw new Error(scan.error)
  await sendToTab(tabId, { type: 'SHOW_IMAGE_RESULT', result: scan.result })
}

async function activeHttpTab(): Promise<{ tabId: number; url: string }> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (typeof tab?.id !== 'number' || typeof tab.url !== 'string') {
    throw new Error('NOVA could not read the active tab. Try a regular web page.')
  }

  let url: URL
  try {
    url = new URL(tab.url)
  } catch {
    throw new Error('This browser page does not have a scannable address.')
  }

  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('NOVA can only scan ordinary HTTP or HTTPS web pages.')
  }

  return { tabId: tab.id, url: url.href }
}

async function handleRequest(
  request: RuntimeRequest,
): Promise<ScanReply | ImageScanReply | LinkPreflightReply | { ok: true }> {
  if (request.type === 'SCAN_PAGE') {
    return { ok: true, report: await scanUrl(request.url) }
  }
  if (request.type === 'SCAN_IMAGE') return scanImage(request.dataUrl)
  if (request.type === 'PREFLIGHT_LINK') return preflightLink(request.url)
  if (request.type === 'ALLOW_LOCAL_LINK') {
    await addLocalUrlAllow(request.url)
    return { ok: true }
  }

  const { tabId, url } = await activeHttpTab()
  const report = await scanUrl(url)
  let warning: string | undefined
  try {
    await sendToTab(tabId, { type: 'SHOW_REPORT', report })
  } catch (error) {
    warning = `The scan completed, but the page indicator could not be shown: ${errorMessage(error)}`
    console.error(warning)
  }

  return warning ? { ok: true, report, warning } : { ok: true, report }
}

async function removeLegacyHostBlocks(): Promise<void> {
  const rules = await chrome.declarativeNetRequest.getDynamicRules()
  const removeRuleIds = rules
    .filter((rule) => rule.id >= BLOCK_RULE_ID_START && rule.condition.urlFilter?.startsWith('||'))
    .map((rule) => rule.id)
  if (removeRuleIds.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds })
  }
}

async function ensureLegacyHostBlocksRemoved(): Promise<void> {
  if (!legacyBlockCleanup) legacyBlockCleanup = removeLegacyHostBlocks()
  try {
    await legacyBlockCleanup
  } catch (error) {
    legacyBlockCleanup = undefined
    throw error
  }
}

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'update') {
    void ensureLegacyHostBlocksRemoved().catch((error: unknown) => {
      console.error(`NOVA could not migrate old host-wide blocks: ${errorMessage(error)}`)
    })
  }

  chrome.contextMenus.removeAll(() => {
    if (chrome.runtime.lastError) {
      console.error(`NOVA context menu could not be reset: ${chrome.runtime.lastError.message}`)
      return
    }

    const menus: chrome.contextMenus.CreateProperties[] = [
      { id: MENU_TEXT_ID, title: 'Scan selected text with NOVA', contexts: ['selection'] },
      { id: MENU_IMAGE_ID, title: 'Scan image with NOVA', contexts: ['image'] },
      { id: MENU_VIDEO_ID, title: 'Scan video frame with NOVA', contexts: ['video'] },
    ]
    for (const menu of menus) {
      chrome.contextMenus.create(menu, () => {
        if (chrome.runtime.lastError) {
          console.error(`NOVA context menu "${menu.id}" could not be created: ${chrome.runtime.lastError.message}`)
        }
      })
    }
  })
})

chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  const request = parseRequest(message)
  if (!request) return

  void handleRequest(request)
    .then(sendResponse)
    .catch((error: unknown) => sendResponse({ ok: false, error: errorMessage(error) }))

  return true
})

chrome.contextMenus.onClicked.addListener((info, tab) => {
  const tabId = tab?.id
  if (typeof tabId !== 'number') return

  if (info.menuItemId === MENU_IMAGE_ID || info.menuItemId === MENU_VIDEO_ID) {
    const windowId = tab?.windowId
    if (typeof windowId !== 'number') return
    void scanContextMedia(tabId, info.frameId ?? 0, windowId).catch(async (error: unknown) => {
      const message = errorMessage(error)
      try {
        await sendToTab(tabId, { type: 'SHOW_ERROR', error: message })
      } catch (displayError) {
        console.error(`NOVA media scan failed: ${message}; the error could not be shown: ${errorMessage(displayError)}`)
      }
    })
    return
  }

  if (info.menuItemId !== MENU_TEXT_ID) return

  const text = info.selectionText || ''
  void scanMessage(text)
    .then(async (report: ScanReport) => {
      await sendToTab(tabId, { type: 'SHOW_REPORT', report })
    })
    .catch(async (error: unknown) => {
      const message = errorMessage(error)
      try {
        await sendToTab(tabId, { type: 'SHOW_ERROR', error: message })
      } catch (displayError) {
        console.error(`NOVA scan failed: ${message}; the error could not be shown: ${errorMessage(displayError)}`)
      }
    })
})
