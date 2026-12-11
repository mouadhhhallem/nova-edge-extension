import { scanMessage, scanUrl } from './shared/api.ts'
import type { ExtensionEvent, RuntimeRequest, ScanReply, ScanReport } from './shared/types.ts'

const MENU_ID = 'nova-scan-selected-text'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'NOVA could not complete the scan.'
}

function parseRequest(value: unknown): RuntimeRequest | null {
  if (typeof value !== 'object' || value === null || !('type' in value)) return null
  const candidate = value as { type?: unknown; url?: unknown }

  if (candidate.type === 'SCAN_ACTIVE_TAB') return { type: 'SCAN_ACTIVE_TAB' }
  if (candidate.type === 'SCAN_PAGE' && typeof candidate.url === 'string') {
    return { type: 'SCAN_PAGE', url: candidate.url }
  }
  return null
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

async function handleRequest(request: RuntimeRequest): Promise<ScanReply> {
  if (request.type === 'SCAN_PAGE') {
    return { ok: true, report: await scanUrl(request.url) }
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
