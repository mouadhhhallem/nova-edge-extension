import { normalizePageUrl } from './local-analyzer.ts'

export function threatRuleId(rawUrl: string): number {
  let hash = 2166136261
  for (const char of normalizePageUrl(rawUrl)) {
    hash ^= char.charCodeAt(0)
    hash = Math.imul(hash, 16777619)
  }
  return ((hash >>> 0) % 400_000) * 2 + 10_000
}

export function buildUrlThreatRule(rawUrl: string, extensionPath: string): chrome.declarativeNetRequest.Rule | null {
  const url = new URL(normalizePageUrl(rawUrl))
  if (!['https:', 'http:'].includes(url.protocol)) return null
  const regexFilter = `^${url.href.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`
  if (regexFilter.length > 1800) return null
  return {
    id: threatRuleId(url.href),
    priority: 1,
    action: { type: 'redirect' as chrome.declarativeNetRequest.RuleActionType, redirect: { extensionPath } },
    condition: { regexFilter, isUrlFilterCaseSensitive: true, resourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType] },
  }
}
