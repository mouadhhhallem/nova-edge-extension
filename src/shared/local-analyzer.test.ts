import assert from 'node:assert/strict'
import test from 'node:test'
import { analyzeDomSignals, analyzeMessageLocally, analyzeUrlLocally } from './local-analyzer.ts'
import { parseReport, scanUrlHybrid } from './api.ts'
import { DEFAULT_SETTINGS } from './types.ts'

test('allows official Microsoft, Google, and GitHub domains as safe', () => {
  for (const url of [
    'https://github.com/mouadhhhallem/nova/deployments/github-pages',
    'https://github.com/mouadhhhallem/nova-edge-extension',
    'https://outlook.live.com/mail/0/',
    'https://onenote.cloud.microsoft/notebooks/',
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

test('exact malicious URLs retain confirmed evidence even on a reputable shared platform', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(JSON.stringify({
    severity: 'threat', verdict: 'Known malware URL', summary: 'An exact URL was reported.',
    findings: [{ title: 'URLhaus reputation: malicious', explanation: 'Exact URL match.', severity: 'threat' }],
    engine: { riskScore: 98, intel: { results: [{ provider: 'URLhaus', target: 'url', status: 'malicious', detections: 1 }] } },
  }))
  try {
    const report = await scanUrlHybrid('https://github.com/attacker/payload', DEFAULT_SETTINGS)
    assert.equal(report.severity, 'threat')
    assert.equal(report.confirmedThreat, true)
  } finally { globalThis.fetch = originalFetch }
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
      scarewareMatches: ['Fake virus / infection warning', 'Fake CAPTCHA redirect lure'],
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

test('email severity comes from NOVA message signals, not spam-folder placement', () => {
  const cleanSpamFolderMail = analyzeMessageLocally('A note about the agenda for next week.', {
    senderText: 'George at Metasteps <hello@metasteps.com>',
    source: 'email',
    isSpamFolder: true,
  })
  assert.equal(cleanSpamFolderMail.severity, 'safe')
  assert.equal(cleanSpamFolderMail.findings.length, 0)

  const spamPromo = analyzeMessageLocally(
    'Cyber Monday: $9.90 a month - Start at $9.90 a month. 30% off for the next 48 hours only.',
    {
      senderText: 'George at Metasteps <hello@metasteps.com>',
      source: 'email',
      isSpamFolder: true,
    },
  )
  assert.equal(spamPromo.severity, 'suspicious')
  assert.ok(spamPromo.findings.some((finding) => /promotion|discount|urgency/i.test(finding.title)))

  const blackFridayBlast = analyzeMessageLocally(
    '🔥 NOW LIVE | Save up to 65% and create more — Get 2 months of bonus credits!',
    {
      senderText: 'Tripo Black Friday <promo@tripo.ai>',
      source: 'email',
      isSpamFolder: true,
    },
  )
  assert.equal(blackFridayBlast.severity, 'suspicious')
  assert.ok(blackFridayBlast.findings.some((finding) => /promotional blast|bulk marketing/i.test(finding.title)))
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

test('email scan reads subject lines, unusual work requests and hidden link destinations', () => {
  const cleanInvoice = analyzeMessageLocally('Invoice 4821 from Acme Supplies is attached.', {
    senderText: 'Billing <billing@acmesupplies.com>',
    subjectText: 'Invoice 4821 from Acme Supplies',
    source: 'email',
  })
  assert.equal(cleanInvoice.severity, 'safe')
  assert.equal(cleanInvoice.findings.length, 0)

  const normalWork = analyzeMessageLocally(
    'Weekly project sync notes and agenda for Tuesday. Pull request: https://github.com/mouadhhhallem/nova-edge-extension/pull/12',
    {
      senderText: 'Teammate <alex@github.com>',
      subjectText: 'Weekly project sync notes and agenda for Tuesday',
      source: 'email',
    },
  )
  assert.equal(normalWork.severity, 'safe')
  assert.equal(normalWork.findings.length, 0)

  const suspiciousSubject = analyzeMessageLocally('Please review the attached project notes before Friday.', {
    senderText: 'IT Desk <it@acme-supplies.com>',
    subjectText: 'Your account has been suspended — action required',
    source: 'email',
  })
  assert.equal(suspiciousSubject.severity, 'suspicious')
  assert.ok(suspiciousSubject.findings.some((f) => /subject/i.test(f.explanation || f.title)))

  const giftCardBec = analyzeMessageLocally(
    'Hi, are you at your desk? I need you to purchase 5 gift cards for a client today and send me the codes.',
    {
      senderText: 'CEO <ceo@acme-supplies.com>',
      subjectText: 'Quick favor',
      source: 'email',
    },
  )
  assert.equal(giftCardBec.severity, 'threat')
  assert.ok(giftCardBec.findings.some((f) => /gift-card|business email/i.test(f.title)))

  const bankChange = analyzeMessageLocally(
    'Please use our updated bank details for the invoice. Wire the funds urgently.',
    {
      senderText: 'Accounts <accounts@acme-supplies.com>',
      subjectText: 'Urgent: updated bank details for payment',
      source: 'email',
    },
  )
  assert.equal(bankChange.severity, 'threat')
  assert.ok(bankChange.findings.some((f) => /payment-diversion|bank/i.test(f.title)))

  const disguisedLink = analyzeMessageLocally(
    'Please review the attached invoice in the portal.',
    {
      senderText: 'Billing <billing@acme-supplies.com>',
      subjectText: 'Invoice 4822 ready for review',
      links: [{ href: 'https://paypal-account-verify.xyz/login', text: 'https://paypal.com/billing' }],
      source: 'email',
    },
  )
  assert.equal(disguisedLink.severity, 'threat')
  assert.ok(disguisedLink.findings.some((f) => /disguises the real destination/i.test(f.title)))
  assert.ok(disguisedLink.findings.some((f) => /paypal/i.test(f.title)))

  const hiddenMaliciousLink = analyzeMessageLocally('Open the shared document to view the invoice.', {
    senderText: 'Billing <billing@acme-supplies.com>',
    subjectText: 'Shared document',
    links: [{ href: 'https://paypal-account-verify.xyz/login', text: 'Open document' }],
    source: 'email',
  })
  assert.equal(hiddenMaliciousLink.severity, 'threat')
  assert.ok(hiddenMaliciousLink.findings.some((f) => /paypal/i.test(f.title)))

  const promoSubject = analyzeMessageLocally('Save big on your next order.', {
    senderText: 'Deals <deals@shop.example>',
    subjectText: 'LAST CHANCE: 50% off everything — final notice',
    source: 'email',
  })
  assert.equal(promoSubject.severity, 'suspicious')
  assert.notEqual(promoSubject.severity, 'threat')
})

test('scanUrlHybrid gracefully falls back to local analysis if cloud fails', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => {
    throw new Error('Offline')
  }
  try {
    const report = await scanUrlHybrid('https://paypal-unofficial.net/', DEFAULT_SETTINGS)
    assert.equal(report.severity, 'suspicious')
    assert.equal(report.engine, 'local')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('weak domain signals and short brand substrings do not interrupt ordinary browsing', () => {
  for (const url of [
    'https://backups.com/', 'https://startups.com/login', 'https://example.xyz/',
    'https://example.xyz/login', 'https://xn--bcher-kva.de/', 'http://192.168.1.20/',
    'https://a.b.c.example.com/',
  ]) assert.equal(analyzeUrlLocally(url, DEFAULT_SETTINGS).severity, 'safe', url)
  assert.equal(analyzeUrlLocally('https://ups-verify-delivery.xyz/login', DEFAULT_SETTINGS).severity, 'threat')
})

test('does not caution on official OneNote when cloud returns only generic heuristics', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        severity: 'suspicious',
        verdict: 'Suspicious website — caution advised',
        summary: 'The page has generic heuristic signals.',
        findings: [
          { title: 'Microsoft name used in the hostname', explanation: 'Brand match.', severity: 'suspicious' },
          { title: 'Redirect chain: one redirect', explanation: 'The page redirected.', severity: 'unknown' },
          { title: 'Dynamic code evaluation (eval/new Function)', explanation: 'Found in a script.', severity: 'unknown' },
          { title: 'External reputation not verified', explanation: 'No reputation answer.', severity: 'unknown' },
          { title: 'Possible "microsoft" brand impersonation', explanation: 'Brand match.', severity: 'suspicious' },
        ],
        riskScore: 65,
      }),
      { status: 200 },
    )
  try {
    const report = await scanUrlHybrid('https://onenote.cloud.microsoft/notebooks/', DEFAULT_SETTINGS)
    assert.equal(report.severity, 'safe')
    assert.equal(report.riskScore, 5)
  } finally {
    globalThis.fetch = originalFetch
  }
})
