// Live smoke checks complement deterministic fixtures; ads vary by region/account.
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright-core'

const temp = await mkdtemp(path.join(process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir(), 'nova-live-'))
let context
const report = { checkedAt: new Date().toISOString(), results: [] }
try {
  const extension = path.resolve('dist')
  context = await chromium.launchPersistentContext(temp, {
    executablePath: process.env.EDGE_PATH || (process.platform === 'win32' ? 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' : chromium.executablePath()),
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--autoplay-policy=no-user-gesture-required'],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  await worker.evaluate(() => chrome.storage.local.set({ nova_settings_v1: { cloudEnrichment: false, aiImageCheck: false } }))
  for (const url of [
    'https://flix2nite.org/watch/movie/1300968',
    'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
    'https://www.youtube.com/watch?v=jNQXAC9IVRw',
  ]) {
    const page = await context.newPage()
    const blocked = new Set()
    page.on('requestfailed', (request) => {
      if (/BLOCKED_BY_CLIENT/.test(request.failure()?.errorText || '')) blocked.add(new URL(request.url()).hostname)
    })
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45000 })
      if (url.includes('youtube.com')) {
        await page.locator('.ytp-large-play-button').click({ timeout: 5000 }).catch(() => {})
        await page.waitForFunction(() => {
          const video = document.querySelector('video')
          return video && video.currentTime > 8 && !document.querySelector('#movie_player.ad-showing, #movie_player.ad-interrupting')
        }, null, { timeout: 45000 }).catch(() => {})
      }
      const state = await page.evaluate(() => {
        const video = document.querySelector('video')
        const player = document.querySelector('#movie_player')
        return {
          title: document.title, url: location.href,
          video: video ? { currentTime: video.currentTime, duration: video.duration, paused: video.paused, muted: video.muted, rate: video.playbackRate, error: video.error?.message } : null,
          adShowing: Boolean(player?.matches('.ad-showing, .ad-interrupting')),
          initialAdPlacements: window.ytInitialPlayerResponse?.adPlacements?.length || 0,
          playbackFormats: (window.ytInitialPlayerResponse?.streamingData?.formats?.length || 0) + (window.ytInitialPlayerResponse?.streamingData?.adaptiveFormats?.length || 0),
          pageText: document.body?.innerText.slice(0, 800),
          visibleFakeCaptchas: [...document.querySelectorAll('[class*="pl-"]')].filter((el) => /CONFIRM YOU ARE NOT A ROBOT/i.test(el.textContent || '') && el.getClientRects().length && getComputedStyle(el).display !== 'none').length,
        }
      })
      report.results.push({ url, blockedHosts: [...blocked].sort(), state })
    } catch (error) {
      report.results.push({ url, error: error.message, blockedHosts: [...blocked].sort() })
    } finally { await page.close() }
  }
  const output = path.join(process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir(), 'nova-live-ad-report.json')
  await mkdir(path.dirname(output), { recursive: true })
  await writeFile(output, JSON.stringify(report, null, 2))
  console.log(JSON.stringify({ output, ...report }, null, 2))
} finally {
  await context?.close()
  await rm(temp, { recursive: true, force: true })
}
