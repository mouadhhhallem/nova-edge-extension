import assert from 'node:assert/strict'
import test from 'node:test'
import { analyzeDomSignals, analyzeMessageLocally, analyzeUrlLocally } from './local-analyzer.ts'
import { parseReport, scanUrlHybrid } from './api.ts'
import { DEFAULT_SETTINGS } from './types.ts'

test('allows official Microsoft, Google, and GitHub domains as safe', () => {
  for (const url of [
    'https://github.com/mouadhhhallem/nova/deployments/github-pages',
    'https://outlook.live.com/mail/0/',
    'https://mail.google.com/mail/u/0/#inbox',
    'https://drive.google.com/drive/my-drive',
  ]) {
    const report = analyzeUrlLocally(url, DEFAULT_SETTINGS)
    assert.equal(report.severity, 'safe', `Expected safe for ${url}`)
  }
})

test('ignores domain-wide URLhaus noise on GitHub and Google when exact URL has 0 detections', () => {
  const githubBackendResponse = {
    severity: 'threat',
    verdict: 'High-confidence threat detected',
    summary: 'Flagged by URLhaus.',
    findings: [
      {
        title: 'URLhaus reputation: malicious',
        explanation: 'URLhaus recorded 66552 malware URL(s) on this host (72 online).',
        severity: 'threat',
      },
      {
        title: 'Website returned HTTP 404',
        explanation: 'The server did not return a normal page.',
        severity: 'unknown',
      },
    ],
    engine: {
      riskScore: 100,
      intel: {
        results: [
          { provider: 'URLhaus', target: 'url', status: 'unknown', detections: 0 },
          { provider: 'URLhaus', target: 'domain', status: 'malicious', detections: 66552 },
        ],
      },
      layers: [
        { name: 'URL & Brand', status: 'safe' },
        { name: 'Domain & DNS', status: 'safe' },
        { name: 'Transport & TLS', status: 'safe' },
        { name: 'Page & Scripts', status: 'unknown' },
        { name: 'Threat Intel', status: 'threat' },
      ],
    },
  }

  const parsed = parseReport(githubBackendResponse, 'https://github.com/mouadhhhallem/nova/deployments/github-pages')
  assert.equal(parsed.severity, 'safe')
})

test('flags brand typosquats on risky TLDs as high-confidence threat', () => {
  const report = analyzeUrlLocally('https://paypa1-verify.xyz/login', DEFAULT_SETTINGS)
  assert.equal(report.severity, 'threat')
  assert.ok((report.riskScore ?? 0) >= 65)
  assert.ok(report.findings.some((f) => /paypal/i.test(f.title)))
})

test('flags junky scareware and clickjack DOM behavior on untrusted sites', () => {
  const domReport = analyzeDomSignals(
    {
      url: 'https://junk-stream-hub.org/watch',
      hasPasswordInput: false,
      isHttpNonLocal: false,
      scarewareMatches: ['Fake virus / infection warning'],
      clickjackOverlayCount: 1,
      suspiciousIframeCount: 4,
      externalScriptDomains: 25,
      deceptiveDownloadCount: 2,
      walletDrainerMatches: [],
    },
    DEFAULT_SETTINGS,
  )
  assert.ok(domReport !== null)
  assert.equal(domReport.severity, 'threat')
})

test('respects per-URL allowlist strictly without allowing whole domain', () => {
  const settings = {
    ...DEFAULT_SETTINGS,
    allowedUrls: ['https://paypa1-verify.xyz/safe-only'],
    blocklist: ['blocked-partner.org'],
  }
  assert.equal(analyzeUrlLocally('https://paypa1-verify.xyz/safe-only', settings).severity, 'safe')
  assert.equal(analyzeUrlLocally('https://paypa1-verify.xyz/login', settings).severity, 'threat')
  assert.equal(analyzeUrlLocally('https://blocked-partner.org/', settings).severity, 'threat')
})

test('flags promotional spam blasts in Gmail Spam folder as yellow instead of green', () => {
  const spamPromo = analyzeMessageLocally(
    'Cyber Monday: $9.90 a month - Start at $9.90 a month. 30% off for the next 48 hours only.',
    {
      senderText: 'George at Metasteps <hello@metasteps.com>',
      source: 'email',
      isSpamFolder: true,
    },
  )
  assert.equal(spamPromo.severity, 'suspicious')

  const blackFridayBlast = analyzeMessageLocally(
    '🔥 NOW LIVE | Save up to 65% and create more — Get 2 months of bonus credits!',
    {
      senderText: 'Tripo Black Friday <promo@tripo.ai>',
      source: 'email',
      isSpamFolder: true,
    },
  )
  assert.equal(blackFridayBlast.severity, 'suspicious')
})

test('analyzes phishing & spoofed emails as threat and normal work emails as safe', () => {
  const safeMail = analyzeMessageLocally('Weekly project sync notes and agenda for Tuesday.', {
    senderText: 'Teammate <alex@github.com>',
    source: 'email',
  })
  assert.equal(safeMail.severity, 'safe')

  const threatMail = analyzeMessageLocally(
    'Your account is suspended. Enter your 12-word seed phrase at https://metamask-airdrop.xyz/claim',
    {
      senderText: 'MetaMask Support <help@metamask-airdrop.xyz>',
      source: 'email',
    },
  )
  assert.equal(threatMail.severity, 'threat')
  assert.ok(threatMail.findings.some((f) => /spoofing|seed-phrase/i.test(f.title)))
})

test('scanUrlHybrid gracefully falls back to local analysis if cloud fails', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => {
    throw new Error('Offline')
  }
  try {
    const report = await scanUrlHybrid('https://xn--pple-43d.com/', DEFAULT_SETTINGS)
    assert.equal(report.severity, 'suspicious')
    assert.equal(report.engine, 'local')
  } finally {
    globalThis.fetch = originalFetch
  }
})
