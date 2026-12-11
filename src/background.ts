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

const MENU_ID = 'nova-scan-selected-text'
const BLOCK_RULE_ID_START = 20_000
let offscreenCreation: Promise<void> | undefined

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

async function blockHost(hostname: string): Promise<void> {
  const rules = await chrome.declarativeNetRequest.getDynamicRules()
  if (rules.some((rule) => rule.condition.urlFilter === `||${hostname}^`)) return

  const managedRules = rules.filter((rule) => rule.id >= BLOCK_RULE_ID_START)
  if (managedRules.length >= 5_000) {
    throw new Error('NOVA reached the browser limit for blocked sites; this link remains blocked for this click.')
  }

  const ruleId = Math.max(BLOCK_RULE_ID_START - 1, ...managedRules.map((rule) => rule.id)) + 1
  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [
      {
        id: ruleId,
        priority: 1,
        action: { type: 'block' },
        condition: { urlFilter: `||${hostname}^` },
      },
    ],
  })
}

async function preflightLink(rawUrl: string): Promise<LinkPreflightReply> {
  const report = await scanUrl(rawUrl)
  const url = new URL(rawUrl)
  if (report.severity === 'safe') return { ok: true, report, blocked: false }

  await blockHost(url.hostname)
  return { ok: true, report, blocked: true }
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
): Promise<ScanReply | ImageScanReply | LinkPreflightReply> {
  if (request.type === 'SCAN_PAGE') {
    return { ok: true, report: await scanUrl(request.url) }
  }
  if (request.type === 'SCAN_IMAGE') return scanImage(request.dataUrl)
  if (request.type === 'PREFLIGHT_LINK') return preflightLink(request.url)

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

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    if (chrome.runtime.lastError) {
      console.error(`NOVA context menu could not be reset: ${chrome.runtime.lastError.message}`)
      return
    }

    chrome.contextMenus.create(
      {
        id: MENU_ID,
        title: 'Scan selected text with NOVA',
        contexts: ['selection'],
      },
      () => {
        if (chrome.runtime.lastError) {
          console.error(`NOVA context menu could not be created: ${chrome.runtime.lastError.message}`)
        }
      },
    )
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
  if (info.menuItemId !== MENU_ID || typeof tabId !== 'number') return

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
