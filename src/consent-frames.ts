import { observeCookieConsent } from './shared/page-safety.ts'
import { loadSettings } from './shared/storage.ts'
import { observeDeceptiveAds } from './shared/deceptive-ads.ts'

// The main shield handles the top page; CMP iframes need their own observer.
if (window.top !== window) {
  let stop: (() => void) | undefined
  let stopAds: (() => void) | undefined
  const sync = async (): Promise<void> => {
    const settings = await loadSettings()
    if (settings.adTrackerBlocking && !stopAds) stopAds = observeDeceptiveAds(document)
    if (!settings.adTrackerBlocking && stopAds) {
      stopAds()
      stopAds = undefined
    }
    if (settings.cookieConsentControl && !stop) stop = observeCookieConsent(document)
    if (!settings.cookieConsentControl && stop) {
      stop()
      stop = undefined
    }
  }
  void sync()
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.nova_settings_v1) void sync()
  })
}
