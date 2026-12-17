import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright-core'

const profile = await mkdtemp(path.join(process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir(), 'nova-user-probe-'))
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
    const key = 'nova_settings_v1'
    const { [key]: old = {} } = await chrome.storage.local.get(key)
    await chrome.storage.local.set({ [key]: { ...old, cloudEnrichment: false, adTrackerBlocking: true, aiImageCheck: true } })
  })
  const page = await context.newPage()
  if (process.env.NOVA_IMAGE_ONLY !== '1') {
    await page.goto('https://superadblocktest.com/', { waitUntil: 'domcontentloaded', timeout: 45000 })
    await page.waitForSelector('button', { timeout: 30000 })
    const startButton = page.locator('button').filter({ hasText: /start test/i }).first()
    await startButton.click()
    await page.waitForFunction(() => /Completed: \d+ blocked and \d+ accessible from 482 checks\./.test(document.body.innerText), null, { timeout: 300000 })
    const benchmark = await page.evaluate(() => {
      const text = document.body.innerText
      const completed = text.match(/Completed: (\d+) blocked and (\d+) accessible from (\d+) checks\./)?.[0]
      const score = text.match(/OVERALL PROTECTION SCORE\s+(\d+)%/)?.[1]
      const weak = text.match(/Weakest module: ([^.]+)/)?.[1]
      const accessibleRows = [...document.querySelectorAll('.adblockHostDiv[data-status="accessible"]')]
        .map((row) => ({
          label: row.dataset.label,
          category: row.dataset.category,
          group: row.dataset.group,
          type: row.dataset.type,
        }))
      return { completed, score, weak, accessibleRows }
    })
    console.log('SUPERADBLOCKTEST', JSON.stringify(benchmark))
  }

  await page.goto('https://sightengine.com/which-image-is-ai', { waitUntil: 'domcontentloaded', timeout: 45000 })
  const pairs = [
    'https://s3.eu-west-1.amazonaws.com/static.sightengine.com/ai-or-not/ai3/79.webp',
    'https://s3.eu-west-1.amazonaws.com/static.sightengine.com/ai-or-not/real3/79.webp',
  ]
  const tabId = await worker.evaluate(async () => (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id)
  const results = []
  for (const imageUrl of pairs) {
    const media = { kind: 'image', imageUrl, pageUrl: page.url(), capturedAt: Date.now() }
    const [entry] = await worker.evaluate(async ({ tabId, media }) => chrome.scripting.executeScript({
      target: { tabId },
      func: async (payload) => chrome.runtime.sendMessage({ type: 'SCAN_IMAGE', media: payload }),
      args: [media],
    }), { tabId, media })
    results.push({ imageUrl, reply: entry?.result })
  }
  console.log('SIGHTENGINE', JSON.stringify(results))
} finally {
  await context?.close()
  await rm(profile, { recursive: true, force: true })
}
