import assert from 'node:assert/strict'
import test from 'node:test'
import { JSDOM } from 'jsdom'
import { analyzeMessageLocally } from './local-analyzer.ts'
import { DEFAULT_SETTINGS } from './types.ts'
import {
  detectSpamOrJunkView,
  extractMailboxRows,
  extractOpenEmail,
  providerForHost,
} from './webmail-extract.ts'

test('extracts Gmail rows and scans the full opened email body plus hidden links', () => {
  const dom = new JSDOM(`<table><tr class="zA">
      <td><span class="yW"><span class="yP" email="billing@paypal-account-verify.xyz" name="PayPal Billing">PayPal Billing</span></span></td>
      <td><span class="bog">Account suspended</span><span class="y2">Verify your account now</span></td>
    </tr></table>
    <h2 class="hP">Invoice overdue — verify your account</h2>
    <span class="gD" email="billing@paypal-account-verify.xyz" name="PayPal Billing">PayPal Billing</span>
    <div class="a3s">
      <p>Short snippet visible in the inbox list.</p>
      <p>Full body marker: please confirm your password and send the verification code shown on your phone.</p>
      <a href="https://paypal-account-verify.xyz/login?token=1">Review invoice</a>
      <a href="https://github.com/mouadhhhallem/nova-edge-extension/pull/12">Pull request</a>
    </div>`, { url: 'https://mail.google.com/mail/u/0/#inbox' })
  try {
    const doc = dom.window.document
    const rows = extractMailboxRows(doc, dom.window.location.href)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.provider, 'gmail')
    assert.equal(rows[0]!.senderEmail, 'billing@paypal-account-verify.xyz')
    assert.equal(rows[0]!.senderName, 'PayPal Billing')
    assert.equal(rows[0]!.subject, 'Account suspended')
    assert.match(rows[0]!.snippet, /Verify your account now/)
    const firstKey = rows[0]!.key
    assert.equal(extractMailboxRows(doc, dom.window.location.href)[0]!.key, firstKey)

    const open = extractOpenEmail(doc, dom.window.location.href)
    assert.ok(open)
    assert.equal(open.provider, 'gmail')
    assert.equal(open.subject, 'Invoice overdue — verify your account')
    assert.equal(open.senderEmail, 'billing@paypal-account-verify.xyz')
    assert.match(open.body, /Full body marker/)
    assert.ok(open.body.length > rows[0]!.snippet.length)
    assert.equal(open.links.length, 2)
    assert.equal(open.links[0]!.href, 'https://paypal-account-verify.xyz/login?token=1')
    assert.equal(open.links[0]!.text, 'Review invoice')

    const report = analyzeMessageLocally(`${open.subject}\n${open.body}`, {
      senderText: open.sender,
      subjectText: open.subject,
      links: open.links,
      source: 'email',
      settings: DEFAULT_SETTINGS,
    })
    assert.equal(report.severity, 'threat')
    assert.ok(report.findings.some((f) => /one-time code|credential/i.test(f.title)))
    assert.ok(report.findings.some((f) => /paypal/i.test(f.title)))
    assert.ok(report.findings.some((f) => /subject/i.test(f.explanation)))

    // Body/snippet changes produce a new key so the scan refreshes.
    doc.querySelector('.a3s')!.append(' Updated content that changes the scan key.')
    assert.notEqual(extractOpenEmail(doc, dom.window.location.href)!.key, open.key)
    doc.querySelector('.y2')!.textContent = 'Different preview text'
    assert.notEqual(extractMailboxRows(doc, dom.window.location.href)[0]!.key, firstKey)
  } finally {
    dom.window.close()
  }
})

test('extracts Outlook rows and opened reading-pane body', () => {
  const dom = new JSDOM(`<div role="option" id="row1">Dana Client &lt;dana@client.example&gt;
    Updated bank details for invoice
    Please wire the funds urgently today</div>
    <div data-app-section="ReadingPane">
      <h1 data-testid="message-subject">Urgent: updated bank details for payment</h1>
      <div data-testid="message-sender" title="Accounts &lt;accounts@client.example&gt;">Accounts</div>
      <div role="document" id="reading-body">Please use our updated bank details for the invoice. Wire the funds urgently.
        <a href="https://client-portal-verify.xyz/login">Open portal</a></div>
    </div>`, { url: 'https://outlook.live.com/mail/0/' })
  try {
    const doc = dom.window.document
    const rows = extractMailboxRows(doc, dom.window.location.href)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.provider, 'outlook')
    assert.equal(rows[0]!.senderEmail, 'dana@client.example')
    assert.equal(rows[0]!.subject, 'Updated bank details for invoice')
    assert.match(rows[0]!.snippet, /wire the funds urgently/i)

    const open = extractOpenEmail(doc, dom.window.location.href)
    assert.ok(open)
    assert.equal(open.provider, 'outlook')
    assert.equal(open.subject, 'Urgent: updated bank details for payment')
    assert.equal(open.senderEmail, 'accounts@client.example')
    assert.match(open.body, /updated bank details/i)
    assert.equal(open.links[0]!.href, 'https://client-portal-verify.xyz/login')
  } finally {
    dom.window.close()
  }
})

test('extracts Yahoo and Proton rows and open messages', () => {
  const yahoo = new JSDOM(`<div data-test-id="message-list-item">
      <span data-testid="sender">Yahoo Sender &lt;ys@example.com&gt;</span>
      <span data-testid="subject">Yahoo subject</span>
      <span data-testid="snippet">Yahoo preview</span>
    </div>
    <div data-test-id="message-subject">Yahoo opened subject</div>
    <div data-test-id="message-from">Support &lt;support@example.com&gt;</div>
    <div data-test-id="message-view-body">Yahoo full body text.</div>`, { url: 'https://mail.yahoo.com/' })
  try {
    const doc = yahoo.window.document
    const rows = extractMailboxRows(doc, yahoo.window.location.href)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.provider, 'yahoo')
    assert.equal(rows[0]!.senderEmail, 'ys@example.com')
    assert.equal(rows[0]!.subject, 'Yahoo subject')
    assert.equal(rows[0]!.snippet, 'Yahoo preview')
    const open = extractOpenEmail(doc, yahoo.window.location.href)
    assert.ok(open)
    assert.equal(open.provider, 'yahoo')
    assert.equal(open.subject, 'Yahoo opened subject')
    assert.equal(open.body, 'Yahoo full body text.')
  } finally {
    yahoo.window.close()
  }

  const proton = new JSDOM(`<div data-testid="message-item-1">
      <span data-testid="sender">Proton Sender &lt;ps@example.com&gt;</span>
      <span data-testid="subject">Proton subject</span>
      <span data-testid="snippet">Proton preview</span>
    </div>
    <div data-testid="message-header-subject">Proton opened subject</div>
    <div data-testid="message-header-sender-address">Sender &lt;sender@proton.example&gt;</div>
    <div class="message-content">Proton full body <a href="https://example.org/verify">Verify</a></div>`, { url: 'https://mail.proton.me/u/0/inbox' })
  try {
    const doc = proton.window.document
    const rows = extractMailboxRows(doc, proton.window.location.href)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.provider, 'proton')
    assert.equal(rows[0]!.senderEmail, 'ps@example.com')
    assert.equal(rows[0]!.subject, 'Proton subject')
    const open = extractOpenEmail(doc, proton.window.location.href)
    assert.ok(open)
    assert.equal(open.provider, 'proton')
    assert.equal(open.subject, 'Proton opened subject')
    assert.match(open.body, /Proton full body/)
    assert.equal(open.links[0]!.href, 'https://example.org/verify')
  } finally {
    proton.window.close()
  }
})

test('demo fixtures support bodies, links, open emails, and exclude NOVA banners from rescans', () => {
  const dom = new JSDOM(`<div data-nova-mail-row data-sender="PayPal &lt;service@paypa1-verify.xyz&gt;"
      data-subject="Verify account" data-snippet="Short preview"
      data-body="Full body text asking you to verify your account at https://paypal-account-verify.xyz/login" data-spam="false"></div>
    <div data-nova-mail-open data-sender="Alex &lt;alex@github.com&gt;" data-subject="Weekly notes">
      <div class="nova-mail-banner">NOVA Mail: Safe (0/100)</div>
      <p>Hello team, weekly sync notes are attached.</p>
      <a href="https://github.com/mouadhhhallem/nova-edge-extension">Repo</a>
    </div>`, { url: 'http://localhost:8787/demo' })
  try {
    const doc = dom.window.document
    const rows = extractMailboxRows(doc, dom.window.location.href)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.provider, 'demo')
    assert.equal(rows[0]!.senderEmail, 'service@paypa1-verify.xyz')
    assert.match(rows[0]!.body, /Full body text/)
    assert.notEqual(rows[0]!.body, rows[0]!.snippet)

    const open = extractOpenEmail(doc, dom.window.location.href)
    assert.ok(open)
    assert.equal(open.provider, 'demo')
    assert.equal(open.subject, 'Weekly notes')
    assert.match(open.body, /weekly sync notes/)
    assert.doesNotMatch(open.body, /NOVA Mail/)
    assert.equal(open.links[0]!.href, 'https://github.com/mouadhhhallem/nova-edge-extension')

    // Adding the banner in the middle of the body must not change the key/body.
    doc.querySelector('[data-nova-mail-open]')!.insertAdjacentHTML('afterbegin', '<div class="nova-mail-banner">NOVA Mail</div>')
    const again = extractOpenEmail(doc, dom.window.location.href)
    assert.equal(again!.key, open.key)
    assert.doesNotMatch(again!.body, /NOVA Mail/)
  } finally {
    dom.window.close()
  }
})

test('detects providers and spam/junk folder views', () => {
  assert.equal(providerForHost('mail.google.com'), 'gmail')
  assert.equal(providerForHost('outlook.office365.com'), 'outlook')
  assert.equal(providerForHost('mail.yahoo.com'), 'yahoo')
  assert.equal(providerForHost('mail.proton.me'), 'proton')
  assert.equal(providerForHost('localhost'), 'demo')
  assert.equal(providerForHost('example.org'), 'other')

  const spamUrl = new JSDOM('<p>Spam folder</p>', { url: 'https://mail.google.com/mail/u/0/#spam' })
  assert.equal(detectSpamOrJunkView(spamUrl.window.document, spamUrl.window.location.href), true)
  spamUrl.window.close()
  const clean = new JSDOM('<p>Inbox</p>', { url: 'https://mail.google.com/mail/u/0/#inbox' })
  assert.equal(detectSpamOrJunkView(clean.window.document, clean.window.location.href), false)
  clean.window.close()
  const junkTitle = new JSDOM('<title>Junk Email - Outlook</title><p>Messages</p>', { url: 'https://outlook.live.com/mail/0/' })
  assert.equal(detectSpamOrJunkView(junkTitle.window.document, junkTitle.window.location.href), true)
  junkTitle.window.close()
})
