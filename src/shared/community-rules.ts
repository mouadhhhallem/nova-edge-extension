// HaGeZi Multi LIGHT is a domain-only list. Keep it in a separate static ruleset
// so Chromium applies the snapshot before requests leave the browser.
export const COMMUNITY_RULESET_ID = 'nova-community-ads'
export const COMMUNITY_EXCEPTIONS = [
  'cookielaw.org', 'cookiebot.com', 'consent.cookiebot.com', 'consentmanager.net',
  'consensu.org', 'onetrust.com', 'didomi.io', 'usercentrics.eu', 'usercentrics.com',
  'privacy-mgmt.com', 'quantcast.mgr.consensu.org',
  'youtube.com', 'youtube-nocookie.com', 'googlevideo.com', 'ytimg.com',
]

export function compileCommunityRules(source: string): chrome.declarativeNetRequest.Rule[] {
  const domains = new Set<string>()
  for (const raw of source.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('!') || line === '[Adblock Plus]') continue
    const match = /^\|\|([a-z0-9.-]+)\^$/.exec(line)
    if (!match || !match[1]!.includes('.') || match[1]!.split('.').some((label) => !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) {
      throw new Error('Community list contains unsupported syntax; review the source before updating.')
    }
    const domain = match[1]!
    if (COMMUNITY_EXCEPTIONS.some((safe) => domain === safe || domain.endsWith(`.${safe}`))) continue
    domains.add(domain)
  }
  const sorted = [...domains].sort()
  const rules: chrome.declarativeNetRequest.Rule[] = []
  for (let index = 0; index < sorted.length; index += 500) {
    rules.push({
      id: rules.length + 1,
      priority: 1,
      action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        requestDomains: sorted.slice(index, index + 500),
        excludedRequestDomains: COMMUNITY_EXCEPTIONS,
        excludedResourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        domainType: 'thirdParty' as chrome.declarativeNetRequest.DomainType,
      },
    })
  }
  return rules
}
