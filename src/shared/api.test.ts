import assert from 'node:assert/strict'
import test from 'node:test'
import { scanMessage, scanUrl } from './api.ts'

const originalFetch = globalThis.fetch

test('message scan sends only selected text as multipart data', async () => {
  let requestUrl = ''
  let messageText: FormDataEntryValue | null = null

  globalThis.fetch = async (input, init) => {
    requestUrl = String(input)
    if (!(init?.body instanceof FormData)) throw new Error('Expected multipart message data.')
    messageText = init.body.get('message')
    return new Response(
      JSON.stringify({
        severity: 'safe',
        verdict: 'No known threat detected',
        summary: 'No indicators found.',
        findings: [],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )
  }

  try {
    const report = await scanMessage('A message selected by the user.')
    assert.equal(requestUrl, 'https://nova-scanner.onrender.com/api/scan/message')
    assert.equal(messageText, 'A message selected by the user.')
    assert.equal(report.severity, 'safe')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('message scan rejects blank and oversized text before sending it', async () => {
  let requests = 0
  globalThis.fetch = async () => {
    requests += 1
    return new Response()
  }

  try {
    await assert.rejects(scanMessage('   '), /select some message text/i)
    await assert.rejects(scanMessage('x'.repeat(20_001)), /too long/i)
    assert.equal(requests, 0)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('page scan rejects unsafe URL schemes before making a request', async () => {
  let requests = 0
  globalThis.fetch = async () => {
    requests += 1
    return new Response()
  }

  try {
    await assert.rejects(scanUrl('file:///private.txt'), /public HTTP or HTTPS/i)
    await assert.rejects(scanUrl('javascript:alert(1)'), /public HTTP or HTTPS/i)
    await assert.rejects(scanUrl('https://user:password@example.com/'), /public HTTP or HTTPS/i)
    assert.equal(requests, 0)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('malformed scanner responses are rejected instead of mapped to a safe verdict', async () => {
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ severity: 'safe' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })

  try {
    await assert.rejects(scanMessage('Check this message.'), /invalid scan report/i)
  } finally {
    globalThis.fetch = originalFetch
  }
})
