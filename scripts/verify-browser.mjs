import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright-core'

const profile = await mkdtemp(path.join(process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir(), 'nova-edge-check-'))
const extension = path.resolve('dist')
let context
try {
  context = await chromium.launchPersistentContext(profile, {
    executablePath: process.env.EDGE_PATH || 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  await worker.evaluate(async () => {
    await chrome.storage.local.set({ nova_settings_v1: { cloudEnrichment: false, aiImageCheck: false } })
  })
  // Wait on actual registration rather than sleeping for extension initialization.
  const page = await context.newPage()
  await page.goto(`chrome-extension://${new URL(worker.url()).host}/options.html`)
  await page.waitForFunction(async () => (await chrome.scripting.getRegisteredContentScripts()).length === 2)
  const configuration = await worker.evaluate(async () => ({
    scripts: await chrome.scripting.getRegisteredContentScripts(),
    rules: await chrome.declarativeNetRequest.getDynamicRules(),
  }))
  assert(configuration.rules.length > 200)
  for (const urlFilter of ['/pagead.js', '/widget/ads.']) {
    assert(configuration.rules.some((rule) =>
      rule.condition.urlFilter === urlFilter &&
      ['script', 'xmlhttprequest'].every((type) => rule.condition.resourceTypes?.includes(type)),
    ), `missing first-party script and fetch blocking rule for ${urlFilter}`)
  }
  assert(configuration.scripts.some((script) => script.id === 'nova-popup-guard' && script.allFrames))
  assert(!configuration.rules.some((rule) => rule.condition.requestDomains?.includes('redirector.googlevideo.com')))
  assert(!configuration.rules.some((rule) => rule.condition.requestDomains?.includes('cdn.cookielaw.org')))
  let threatPageScriptRan = false
  await page.exposeFunction('reportThreatPageScript', () => { threatPageScriptRan = true })
  const threatTabId = await worker.evaluate(async () => (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id)
  assert.equal(typeof threatTabId, 'number')
  await context.route('https://nova-threat-test.invalid/**', (route) => route.fulfill({
    contentType: 'text/html',
    body: '<!doctype html><script>window.reportThreatPageScript()</script><p>Threat fixture</p>',
  }))
  try {
    await page.goto('https://nova-threat-test.invalid/?nova_test=red', { timeout: 10000 })
  } catch {
    // The background redirect can cancel Playwright's in-flight navigation.
  }
  await worker.evaluate((tabId) => new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      chrome.tabs.onUpdated.removeListener(onUpdated)
      reject(new Error('NOVA did not redirect the first-visit threat navigation.'))
    }, 15000)
    const finish = (tab) => {
      if (tab.url?.startsWith(chrome.runtime.getURL('blocked.html'))) {
        clearTimeout(timeout)
        chrome.tabs.onUpdated.removeListener(onUpdated)
        resolve(tab.url)
      }
    }
    const onUpdated = (updatedTabId, _changeInfo, tab) => {
      if (updatedTabId === tabId) finish(tab)
    }
    chrome.tabs.onUpdated.addListener(onUpdated)
    chrome.tabs.get(tabId, finish)
  }), threatTabId)
  assert.equal(threatPageScriptRan, false, 'first-visit threat page must be redirected before its inline script runs')
  const html = `<!doctype html><main><article class="markdown-body"><h1>NOVA extension</h1>
    <div id="readme">Adblock detected: instructions to disable your adblocker.</div></article></main>
    <div id="cookie-banner">We use cookies <button id="reject">Reject all</button></div>
    <div role="dialog">Project invitation <button id="invite">Decline</button></div>
    <script>window.invitesDeclined=0; document.querySelector('#invite').onclick=()=>window.invitesDeclined++;
    document.querySelector('#reject').onclick=()=>{document.querySelector('#cookie-banner').remove();window.rejected=true};</script>`
  await context.route('https://github.com/mouadhhhallem/nova-edge-extension', (route) => route.fulfill({ contentType: 'text/html', body: html }))
  await page.goto('https://github.com/mouadhhhallem/nova-edge-extension')
  await page.waitForSelector('#nova-risk-indicator', { state: 'attached' })
  await page.waitForFunction(() => window.rejected === true)
  assert(await page.locator('#readme').isVisible())
  assert.equal(await page.evaluate(() => window.invitesDeclined), 0)
  const staleInspection = await worker.evaluate(async () => {
    const [tab] = await chrome.tabs.query({ url: 'https://github.com/*' })
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => chrome.runtime.sendMessage({
        type: 'SCAN_DOM_SIGNALS',
        signals: {
          url: 'https://github.com/previous-document', hasPasswordInput: false, isHttpNonLocal: false,
          scarewareMatches: ['Your computer is infected'], clickjackOverlayCount: 1,
          suspiciousIframeCount: 0, externalScriptDomains: 0, deceptiveDownloadCount: 0,
          walletDrainerMatches: [], scamActionContext: true,
        },
      }),
    })
    return result.result
  })
  assert.equal(staleInspection.ok, false)
  assert.equal(staleInspection.error, 'Ignored an inspection from a previous page.')
  assert.equal(await page.evaluate(() => window.open('https://example.org/ad') === null), true)
  await page.evaluate(() => {
    document.body.insertAdjacentHTML('beforeend', '<iframe srcdoc="<script>window.blocked = window.open(\'https://example.org/ad\') === null<\/script>"></iframe>')
  })
  await page.waitForFunction(() => document.querySelector('iframe')?.contentWindow?.blocked === true)

  // Real YouTube origin with deterministic player payloads; no external ads/accounts.
  await context.route('https://www.youtube.com/watch?v=nova-fixture', (route) => route.fulfill({
    contentType: 'text/html', body: `<!doctype html><div id="movie_player"><video></video><button class="ytp-skip-ad-button">Skip</button></div>
    <script>window.skips=0;document.querySelector('button').onclick=()=>window.skips++;
    window.ytInitialPlayerResponse={adPlacements:[1],streamingData:{formats:[{itag:18}]},videoDetails:{videoId:'fixture'}};</script>`,
  }))
  await context.route('https://www.youtube.com/youtubei/v1/player', (route) => route.fulfill({
    contentType: 'application/json', body: JSON.stringify({ adPlacements: [1], videoDetails: { videoId: 'fetched' }, streamingData: { formats: [{ itag: 18 }] } }),
  }))
  await page.goto('https://www.youtube.com/watch?v=nova-fixture')
  await page.waitForSelector('#nova-youtube-ads', { state: 'attached' })
  const initial = await page.evaluate(() => window.ytInitialPlayerResponse)
  assert.equal(initial.adPlacements, undefined)
  assert.equal(initial.streamingData.formats[0].itag, 18)
  assert.equal(await page.evaluate(() => window.skips), 0)
  await page.evaluate(() => document.querySelector('#movie_player').classList.add('ad-showing'))
  await page.waitForFunction(() => window.skips === 1)
  await page.evaluate(() => {
    document.querySelector('#movie_player').outerHTML = '<div id="movie_player" class="ad-showing"><button class="ytp-skip-ad-button">Skip</button></div>'
    document.querySelector('button').onclick = () => window.skips++
  })
  await page.waitForFunction(() => window.skips === 2)
  const result = await page.evaluate(async () => {
    return fetch('/youtubei/v1/player', { method: 'POST' }).then((response) => response.json())
  })
  assert.equal(result.adPlacements, undefined)
  assert.equal(result.videoDetails.videoId, 'fetched')
  await page.goto(`chrome-extension://${new URL(worker.url()).host}/options.html`)
  const disabled = await page.evaluate(() => chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS', patch: { popupBlocking: false, adTrackerBlocking: false },
  }))
  assert.equal(disabled.ok, true)
  assert.equal(await worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).length), 0)
  await page.goto('https://www.youtube.com/watch?v=nova-fixture')
  assert.deepEqual(await page.evaluate(() => window.ytInitialPlayerResponse.adPlacements), [1])
  assert.equal(await page.evaluate(() => Boolean(window[Symbol.for('nova.popupGuard')])), false)
  console.log(`Edge integration passed: ${configuration.rules.length} network rules; GitHub content, consent, popup frames, stale inspections, YouTube response/player replacement, settings toggles.`)
} finally {
  await context?.close()
  await rm(profile, { recursive: true, force: true })
}
