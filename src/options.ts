import type { NovaSettings, SettingsReply } from './shared/types.ts'

const CHECK_IDS: ReadonlyArray<keyof Pick<
  NovaSettings,
  | 'autoScanPages'
  | 'blockSuspicious'
  | 'blockThreat'
  | 'webmailDots'
  | 'linkHoverPeek'
  | 'downloadGuard'
  | 'adTrackerBlocking'
  | 'popupBlocking'
  | 'minerBlocking'
  | 'cookieConsentControl'
  | 'blockAutoDownloads'
  | 'scanDownloads'
  | 'blockThirdPartyCookies'
  | 'strictPrivacyMode'
  | 'antiAdblockBypass'
  | 'aiImageCheck'
  | 'cloudEnrichment'
>> = [
  'autoScanPages',
  'blockSuspicious',
  'blockThreat',
  'webmailDots',
  'linkHoverPeek',
  'downloadGuard',
  'adTrackerBlocking',
  'popupBlocking',
  'minerBlocking',
  'cookieConsentControl',
  'blockAutoDownloads',
  'scanDownloads',
  'blockThirdPartyCookies',
  'strictPrivacyMode',
  'antiAdblockBypass',
  'aiImageCheck',
  'cloudEnrichment',
]

const allowedUrlsEl = document.querySelector<HTMLTextAreaElement>('#allowedUrls')
const allowlistEl = document.querySelector<HTMLTextAreaElement>('#allowlist')
const blocklistEl = document.querySelector<HTMLTextAreaElement>('#blocklist')
const overridesList = document.querySelector<HTMLUListElement>('#overrides-list')
const clearOverridesBtn = document.querySelector<HTMLButtonElement>('#clear-overrides')
const saveBtn = document.querySelector<HTMLButtonElement>('#save-btn')
const savedMsg = document.querySelector<HTMLElement>('#saved-msg')

async function load(): Promise<void> {
  const reply = (await chrome.runtime.sendMessage({ type: 'GET_SETTINGS' })) as SettingsReply
  if (!reply?.ok) return

  for (const id of CHECK_IDS) {
    const input = document.querySelector<HTMLInputElement>(`#${id}`)
    if (input) input.checked = reply.settings[id]
  }
  if (allowedUrlsEl) allowedUrlsEl.value = reply.settings.allowedUrls.join('\n')
  if (allowlistEl) allowlistEl.value = reply.settings.allowlist.join('\n')
  if (blocklistEl) blocklistEl.value = reply.settings.blocklist.join('\n')

  if (overridesList) {
    overridesList.replaceChildren()
    const entries = Object.values(reply.settings.userOverrides)
    if (entries.length === 0) {
      const li = document.createElement('li')
      li.textContent = 'No verdict corrections saved yet.'
      overridesList.append(li)
    } else {
      for (const item of entries) {
        const li = document.createElement('li')
        li.textContent = `${item.target} → ${item.severity}${item.reason ? ` (${item.reason})` : ''}`
        overridesList.append(li)
      }
    }
  }
}

clearOverridesBtn?.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'UPDATE_SETTINGS', patch: { userOverrides: {} } })
  await load()
})

saveBtn?.addEventListener('click', async () => {
  const patch: Partial<NovaSettings> = {}
  for (const id of CHECK_IDS) {
    const input = document.querySelector<HTMLInputElement>(`#${id}`)
    if (input) patch[id] = input.checked
  }
  patch.allowedUrls = (allowedUrlsEl?.value || '')
    .split(/\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  patch.allowlist = (allowlistEl?.value || '')
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
  patch.blocklist = (blocklistEl?.value || '')
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)

  const reply = (await chrome.runtime.sendMessage({ type: 'UPDATE_SETTINGS', patch })) as SettingsReply
  if (reply?.ok && savedMsg) {
    savedMsg.hidden = false
    window.setTimeout(() => {
      savedMsg.hidden = true
    }, 2000)
  }
})

void load()
