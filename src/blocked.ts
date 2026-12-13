import type { ScanFinding } from './shared/types.ts'

const params = new URLSearchParams(window.location.search)
const blockedUrl = params.get('url') || 'Unknown address'
const verdict = params.get('verdict') || 'Dangerous website blocked'
const summary = params.get('summary') || 'NOVA detected high-confidence threat indicators and blocked access.'
const score = params.get('score')

const verdictEl = document.querySelector<HTMLElement>('#verdict')
const urlEl = document.querySelector<HTMLElement>('#blocked-url')
const summaryEl = document.querySelector<HTMLElement>('#summary')
const findingsEl = document.querySelector<HTMLUListElement>('#findings')
const goBackBtn = document.querySelector<HTMLButtonElement>('#go-back')
const allowLinkBtn = document.querySelector<HTMLButtonElement>('#allow-link')
const reportWrongBtn = document.querySelector<HTMLButtonElement>('#report-wrong')
const settingsBtn = document.querySelector<HTMLButtonElement>('#open-settings')

const reportForm = document.querySelector<HTMLElement>('#report-form')
const reportReason = document.querySelector<HTMLInputElement>('#report-reason')
const submitReportBtn = document.querySelector<HTMLButtonElement>('#submit-report')
const cancelReportBtn = document.querySelector<HTMLButtonElement>('#cancel-report')

if (verdictEl) verdictEl.textContent = score ? `${verdict} (Risk ${score}/100)` : verdict
if (urlEl) urlEl.textContent = blockedUrl
if (summaryEl) summaryEl.textContent = summary

if (findingsEl) {
  try {
    const raw = params.get('findings')
    const parsed: unknown = raw ? JSON.parse(raw) : []
    if (Array.isArray(parsed)) {
      for (const item of parsed as Partial<ScanFinding>[]) {
        if (typeof item?.title === 'string') {
          const li = document.createElement('li')
          li.textContent = item.explanation ? `${item.title}: ${item.explanation}` : item.title
          findingsEl.append(li)
        }
      }
    }
  } catch {
    // Ignore malformed query findings
  }
}

goBackBtn?.addEventListener('click', () => {
  if (window.history.length > 2) {
    window.history.go(-2)
  } else {
    window.location.href = 'about:blank'
  }
})

allowLinkBtn?.addEventListener('click', async () => {
  if (!blockedUrl.startsWith('http')) return
  await chrome.runtime.sendMessage({ type: 'TRUST_PAGE_URL', url: blockedUrl })
  window.location.href = blockedUrl
})

reportWrongBtn?.addEventListener('click', () => {
  if (reportForm) reportForm.hidden = !reportForm.hidden
})

cancelReportBtn?.addEventListener('click', () => {
  if (reportForm) reportForm.hidden = true
})

submitReportBtn?.addEventListener('click', async () => {
  if (!blockedUrl.startsWith('http')) return
  await chrome.runtime.sendMessage({
    type: 'REPORT_WRONG_VERDICT',
    url: blockedUrl,
    correctedSeverity: 'safe',
    reason: reportReason?.value || 'Reported false positive from blocked screen.',
  })
  window.location.href = blockedUrl
})

settingsBtn?.addEventListener('click', () => {
  void chrome.runtime.openOptionsPage()
})
