import type { DomScanSignals, NovaSettings, ScanFinding, ScanReport, Severity } from './types.ts'

export const REPUTABLE_PLATFORM_DOMAINS: ReadonlyArray<string> = [
  'github.com',
  'githubusercontent.com',
  'gitlab.com',
  'google.com',
  'googleapis.com',
  'googleusercontent.com',
  'docs.google.com',
  'drive.google.com',
  'sites.google.com',
  'mail.google.com',
  'accounts.google.com',
  'youtube.com',
  'youtu.be',
  'microsoft.com',
  'cloud.microsoft',
  'microsoft365.com',
  'microsoftonline.com',
  'live.com',
  'office.com',
  'office.net',
  'office365.com',
  'onenote.com',
  'outlook.com',
  'onedrive.live.com',
  'sharepoint.com',
  'azure.com',
  'bing.com',
  'apple.com',
  'icloud.com',
  'amazon.com',
  'wikipedia.org',
  'wikimedia.org',
  'mozilla.org',
  'stackoverflow.com',
  'npmjs.com',
  'pypi.org',
  'cloudflare.com',
  'reddit.com',
  'linkedin.com',
  'discord.com',
  'stripe.com',
  'paypal.com',
]

const OFFICIAL_BRAND_DOMAINS: ReadonlyArray<{ brand: string; domains: ReadonlyArray<string> }> = [
  { brand: 'paypal', domains: ['paypal.com', 'paypal.me'] },
  {
    brand: 'microsoft',
    domains: [
      'microsoft.com',
      'cloud.microsoft',
      'microsoft365.com',
      'microsoftonline.com',
      'live.com',
      'office.com',
      'office.net',
      'office365.com',
      'onenote.com',
      'outlook.com',
      'azure.com',
      'github.com',
      'bing.com',
      'sharepoint.com',
    ],
  },
  {
    brand: 'google',
    domains: [
      'google.com',
      'gmail.com',
      'youtube.com',
      'youtu.be',
      'googleapis.com',
      'gstatic.com',
      'googleusercontent.com',
    ],
  },
  { brand: 'apple', domains: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'aws.amazon.com'] },
  { brand: 'netflix', domains: ['netflix.com'] },
  { brand: 'binance', domains: ['binance.com', 'binance.us'] },
  { brand: 'coinbase', domains: ['coinbase.com'] },
  { brand: 'metamask', domains: ['metamask.io'] },
  { brand: 'ledger', domains: ['ledger.com'] },
  { brand: 'facebook', domains: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', domains: ['instagram.com'] },
  { brand: 'whatsapp', domains: ['whatsapp.com'] },
  { brand: 'dhl', domains: ['dhl.com'] },
  { brand: 'fedex', domains: ['fedex.com'] },
  { brand: 'ups', domains: ['ups.com'] },
  { brand: 'stripe', domains: ['stripe.com'] },
]

const RISKY_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'loan',
  'work',
  'zip',
  'mov',
  'buzz',
  'cam',
  'icu',
  'cfd',
  'sbs',
  'rest',
  'fit',
  'vip',
  'monster',
])

const DANGEROUS_EXTENSIONS = ['.exe', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.hta', '.msi', '.iso', '.lnk', '.pif']

const SENSITIVE_PATH_RE = /(login|signin|sign-in|verify|secure|update|wallet|password|billing|invoice|unlock|suspend|auth|sso|confirm|seed|recover)/i

const JUNK_SCAM_HOST_RE = /(free-?movies?|hd-?stream|crack-?download|keygen|warez|cheat-?tool|mod-?apk|crypto-?doubler|claim-?airdrop|wallet-?connect|seed-?verify|support-?helpdesk|customer-?verify|secure-?update)/i

const URL_IN_TEXT_RE = /https?:\/\/[^\s<>"')]+/gi

export function normalizeDomain(host: string): string {
  return host.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
}

export function normalizePageUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl)
    parsed.hash = ''
    return parsed.href
  } catch {
    return rawUrl.trim()
  }
}

export function domainMatchesList(hostname: string, list: ReadonlyArray<string>): boolean {
  const host = normalizeDomain(hostname)
  if (!host) return false
  return list.some((entry) => {
    const clean = normalizeDomain(entry)
    return clean.length > 0 && (host === clean || host.endsWith(`.${clean}`))
  })
}

export function isReputablePlatform(hostname: string): boolean {
  // User-published sites and raw files do not inherit their hosting company's trust.
  if (domainMatchesList(hostname, ['sites.google.com', 'githubusercontent.com'])) return false
  return domainMatchesList(hostname, REPUTABLE_PLATFORM_DOMAINS)
}

function deobfuscateBrandToken(value: string): string {
  return value
    .toLowerCase()
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
}

function isOfficialDomainForBrand(hostname: string, domains: ReadonlyArray<string>): boolean {
  return domains.some((official) => hostname === official || hostname.endsWith(`.${official}`))
}

function containsBrandImpersonation(host: string, brand: string): boolean {
  if (!host.includes(brand)) return false
  if (brand.length > 4) return true
  // Short names such as UPS occur inside ordinary words (backups, startups).
  return host.split(/[.-]/).some((label) => label === brand ||
    label.startsWith(brand) && /^(?:login|verify|secure|support|tracking|delivery|billing|account|update)/.test(label.slice(brand.length)))
}

function isPrivateOrLocalHost(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '::1' ||
    hostname.endsWith('.local')
  )
}

function isRawIpHost(hostname: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || (hostname.includes(':') && !hostname.includes('.'))
}

function scoreToSeverity(score: number): Severity {
  if (score >= 65) return 'threat'
  if (score >= 30) return 'suspicious'
  return 'safe'
}

export function analyzeUrlLocally(
  rawUrl: string,
  settings?: Pick<NovaSettings, 'allowlist' | 'allowedUrls' | 'blocklist' | 'userOverrides'>,
): ScanReport {
  const timestamp = new Date().toISOString()
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    return {
      severity: 'unknown',
      verdict: 'Invalid address',
      summary: 'NOVA could not parse this page address.',
      findings: [],
      riskScore: 0,
      source: 'page',
      target: rawUrl,
      engine: 'local',
      timestamp,
    }
  }

  const host = normalizeDomain(url.hostname)
  const cleanUrl = normalizePageUrl(url.href)

  const testMode = url.searchParams.get('nova_test')?.toLowerCase()
  if (testMode === 'red' || host === 'nova-threat-test.invalid') {
    return {
      severity: 'threat',
      verdict: 'High-confidence threat detected',
      summary: 'NOVA blocked this address as a simulated phishing/malware threat.',
      findings: [
        {
          title: 'Threat signature matched',
          explanation: 'Page matched NOVA high-risk phishing/malware test rules.',
          severity: 'threat',
        },
      ],
      riskScore: 96,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }
  if (testMode === 'yellow' || host === 'nova-caution-test.invalid') {
    return {
      severity: 'suspicious',
      verdict: 'Suspicious indicators detected',
      summary: 'NOVA detected suspicious patterns on this page and paused access.',
      findings: [
        {
          title: 'Suspicious heuristic indicators',
          explanation: 'Page triggered NOVA caution heuristics; verify before continuing.',
          severity: 'suspicious',
        },
      ],
      riskScore: 52,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }
  if (testMode === 'green') {
    return {
      severity: 'safe',
      verdict: 'Safe — No threat detected',
      summary: 'NOVA found no suspicious indicators on this address.',
      findings: [],
      riskScore: 4,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }

  // Per-PC user correction override takes top priority
  const userOverride = settings?.userOverrides?.[cleanUrl]
  if (userOverride) {
    return {
      severity: userOverride.severity,
      verdict: `User correction (${userOverride.severity})`,
      summary: userOverride.reason
        ? `Saved on this PC: ${userOverride.reason}`
        : `You marked this page as ${userOverride.severity} on this PC.`,
      findings: [],
      riskScore: userOverride.severity === 'threat' ? 95 : userOverride.severity === 'suspicious' ? 45 : 0,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }

  if (settings && domainMatchesList(host, settings.blocklist)) {
    return {
      severity: 'threat',
      verdict: 'Blocked by your NOVA blocklist',
      summary: `${host} is on your custom NOVA blocklist.`,
      findings: [
        {
          title: 'Custom blocklist match',
          explanation: `${host} was blocked by your NOVA extension settings on this PC.`,
          severity: 'threat',
        },
      ],
      riskScore: 98,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }

  // Per-page allowlist (only allows this exact link on this PC)
  if (settings?.allowedUrls?.includes(cleanUrl)) {
    return {
      severity: 'safe',
      verdict: 'Allowed on this PC (page only)',
      summary: 'You allowed access to this specific page on your PC.',
      findings: [],
      riskScore: 0,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }

  if (settings && domainMatchesList(host, settings.allowlist)) {
    return {
      severity: 'safe',
      verdict: 'Trusted domain (this PC)',
      summary: `${host} is on your local NOVA trusted list.`,
      findings: [],
      riskScore: 0,
      source: 'page',
      target: url.href,
      engine: 'local',
      timestamp,
    }
  }

  const findings: ScanFinding[] = []
  let score = 0

  if (url.username || url.password || url.href.includes('@')) {
    const authority = url.href.split('/')[2] ?? ''
    if (authority.includes('@')) {
      score += 75
      findings.push({
        title: 'Credential-style "@" URL deception',
        explanation: 'The URL contains an "@" authority section commonly used to disguise the real host.',
        severity: 'threat',
      })
    }
  }

  if (host.includes('xn--')) {
    score += 12
    findings.push({
      title: 'Punycode / internationalized domain (IDN)',
      explanation: 'Internationalized domain. This is a weak signal alone; many legitimate sites use non-Latin names.',
      severity: 'suspicious',
    })
  }

  const localHost = isPrivateOrLocalHost(host)
  if (!localHost && isRawIpHost(host)) {
    const sensitive = SENSITIVE_PATH_RE.test(url.pathname + url.search)
    score += sensitive ? 30 : 12
    findings.push({
      title: 'Direct IP address host',
      explanation: 'Legitimate consumer sites rarely serve pages or login forms directly from raw IP addresses.',
      severity: 'suspicious',
    })
  }

  const deobfuscatedHost = deobfuscateBrandToken(host)
  for (const entry of OFFICIAL_BRAND_DOMAINS) {
    if (isOfficialDomainForBrand(host, entry.domains)) continue
    if (!localHost && containsBrandImpersonation(deobfuscatedHost, entry.brand)) {
      const sensitive = SENSITIVE_PATH_RE.test(url.pathname + url.search + host)
      score += sensitive ? 70 : 50
      findings.push({
        title: `Possible "${entry.brand}" brand impersonation`,
        explanation: `The hostname "${host}" references or mimics "${entry.brand}" without being an official domain.`,
        severity: sensitive ? 'threat' : 'suspicious',
      })
      break
    }
  }

  const labels = host.split('.').filter(Boolean)
  const tld = labels.at(-1) ?? ''
  const sensitivePath = SENSITIVE_PATH_RE.test(url.pathname + url.search)

  if (!localHost && RISKY_TLDS.has(tld)) {
    score += sensitivePath ? 18 : 10
    findings.push({
      title: `High-risk top-level domain (.${tld})`,
      explanation: `The .${tld} TLD has elevated spam, adware, and phishing abuse rates.`,
      severity: 'suspicious',
    })
  }

  if (!localHost && !isReputablePlatform(host) && JUNK_SCAM_HOST_RE.test(host + url.pathname)) {
    score += 48
    findings.push({
      title: 'High-risk scam, warez, or deceptive site pattern',
      explanation: `URL matches common malware/adware/scam distribution keywords on "${host}".`,
      severity: 'suspicious',
    })
  }

  if (!localHost && labels.length >= 5) {
    score += 10
    findings.push({
      title: 'Deeply nested subdomain chain',
      explanation: `Hostname has ${labels.length} dot-separated levels, often used to hide the true root domain.`,
      severity: 'suspicious',
    })
  }

  // One-time scam/phishing links often use a long mixed-case token in the path.
  const longToken = url.pathname
    .split('/')
    .find((segment) => segment.length >= 60 && /[a-z]/.test(segment) && /[A-Z]/.test(segment) && /\d/.test(segment))
  if (!localHost && !isReputablePlatform(host) && longToken) {
    score += 8
    findings.push({
      title: 'Long random-looking link token',
      explanation:
        'The address contains a long mixed-case token, a pattern common in one-time scam and phishing links.',
      severity: 'suspicious',
    })
  }

  if (!localHost && url.protocol === 'http:' && sensitivePath) {
    score += 45
    findings.push({
      title: 'Unencrypted HTTP on sensitive page',
      explanation: 'Login, verification, or payment keywords appear over plain HTTP without TLS encryption.',
      severity: 'suspicious',
    })
  }

  const lowerPath = url.pathname.toLowerCase()
  const badExt = DANGEROUS_EXTENSIONS.find((ext) => lowerPath.endsWith(ext))
  if (badExt) {
    score += 65
    findings.push({
      title: `Direct executable/script link (${badExt})`,
      explanation: `Address points directly to a potentially dangerous ${badExt} file.`,
      severity: 'threat',
    })
  }

  const boundedScore = Math.min(100, score)
  const severity = scoreToSeverity(boundedScore)
  const verdict =
    severity === 'threat'
      ? 'High-confidence threat indicators'
      : severity === 'suspicious'
        ? 'Suspicious indicators detected'
        : 'Safe — No threat detected'

  const summary =
    findings.length > 0
      ? `NOVA local engine flagged ${findings.length} indicator(s) on ${host} (risk ${boundedScore}/100).`
      : `NOVA checked ${host} locally and found no suspicious URL or brand-impersonation indicators.`

  return {
    severity,
    verdict,
    summary,
    findings,
    riskScore: boundedScore,
    source: 'page',
    target: url.href,
    engine: 'local',
    timestamp,
  }
}

export function analyzeDomSignals(
  signals: DomScanSignals,
  settings?: Pick<NovaSettings, 'allowlist' | 'allowedUrls' | 'userOverrides'>,
): ScanReport | null {
  let host = ''
  try {
    host = normalizeDomain(new URL(signals.url).hostname)
  } catch {
    return null
  }
  const cleanUrl = normalizePageUrl(signals.url)
  if (
    settings?.allowedUrls?.includes(cleanUrl) ||
    (settings && domainMatchesList(host, settings.allowlist)) ||
    settings?.userOverrides?.[cleanUrl]
  ) {
    return null
  }

  const reputable = isReputablePlatform(host) || isPrivateOrLocalHost(host)
  let score = 0
  const findings: ScanFinding[] = []

  if (signals.hasPasswordInput && signals.isHttpNonLocal) {
    score += 48
    findings.push({
      title: 'Password form on unencrypted HTTP page',
      explanation: 'Submitting credentials over plain HTTP exposes them on the network.',
      severity: 'suspicious',
    })
  }

  if (!reputable && signals.scarewareMatches.length > 0 &&
      (signals.scamActionContext || signals.clickjackOverlayCount > 0)) {
    score += 72
    findings.push({
      title: 'Scareware / fake security or ClickFix lure detected',
      explanation: `Page displays deceptive warning text (${signals.scarewareMatches.slice(0, 2).join(', ')}).`,
      severity: 'threat',
    })
  }

  if (!reputable && signals.walletDrainerMatches.length > 0 && signals.walletSecretInput) {
    score += 68
    findings.push({
      title: 'Suspicious crypto wallet drainer / seed lure',
      explanation: 'Untrusted site combines wallet/seed-phrase prompts with high-risk DOM patterns.',
      severity: 'threat',
    })
  }

  if (!reputable && signals.clickjackOverlayCount > 0) {
    score += 48
    findings.push({
      title: 'Hidden full-page clickjacking overlay',
      explanation: 'Detected transparent/invisible oversized clickable layer hijacking user clicks.',
      severity: 'suspicious',
    })
  }

  if (!reputable && signals.deceptiveDownloadCount >= 2) {
    score += 42
    findings.push({
      title: 'Deceptive download / fake installer buttons',
      explanation: 'Multiple suspicious executable or ad-redirect download triggers found.',
      severity: 'suspicious',
    })
  }

  if (!reputable && (signals.suspiciousIframeCount >= 3 || signals.externalScriptDomains >= 22)) {
    score += 36
    findings.push({
      title: 'Heavy third-party adware / redirect script density',
      explanation: `Page loads ${signals.externalScriptDomains} external script hosts and ${signals.suspiciousIframeCount} hidden/ad frames.`,
      severity: 'suspicious',
    })
  }

  if (findings.length === 0) return null

  const boundedScore = Math.min(100, score)
  const severity = scoreToSeverity(boundedScore)
  return {
    severity,
    verdict: severity === 'threat' ? 'Dangerous page behavior detected' : 'Junky / suspicious page behavior',
    summary: `NOVA live DOM inspection detected ${findings.length} risky behavior signal(s) on ${host} (risk ${boundedScore}/100).`,
    findings,
    riskScore: boundedScore,
    source: 'page',
    target: signals.url,
    engine: 'local',
    timestamp: new Date().toISOString(),
  }
}

type PatternRule = {
  pattern: RegExp
  weight: number
  title: string
  explanation: string
}

const PHISHING_RULES: ReadonlyArray<PatternRule> = [
  {
    pattern: /\b(seed phrase|recovery phrase|12[- ]word|24[- ]word|private key|connect (?:your )?wallet|claim (?:your )?airdrop)\b/i,
    weight: 68,
    title: 'Crypto wallet / seed-phrase lure',
    explanation: 'Message requests wallet connection, airdrop claims, or secret recovery phrases.',
  },
  {
    pattern: /\b(verify your account|account (?:has been |will be )?(?:suspended|locked|restricted|terminated)|unusual sign-?in|unauthorized login)\b/i,
    weight: 45,
    title: 'Account suspension / login urgency lure',
    explanation: 'Message uses account-lock or urgent verification pressure common in credential phishing.',
  },
  {
    pattern: /\b(confirm (?:your )?(?:password|pin|otp|2fa|cvv|ssn|bank)|update (?:your )?payment|billing failed)\b/i,
    weight: 48,
    title: 'Credential or payment harvesting language',
    explanation: 'Asks the reader to submit passwords, codes, or payment credentials.',
  },
  {
    pattern: /\b(congratulations[,! ]+you(?:'ve| have)? won|claim your (?:prize|reward|refund)|gift card|wire transfer|crypto giveaway)\b/i,
    weight: 45,
    title: 'Financial / prize / gift-card scam pattern',
    explanation: 'Matches classic advance-fee, fake prize, or wire/gift-card social engineering.',
  },
  {
    pattern: /\b(parcel|package|delivery) (?:held|failed|fee|customs)|pay (?:a small )?fee to reschedule\b/i,
    weight: 42,
    title: 'Fake parcel delivery fee lure',
    explanation: 'Matches common SMS/email package-delivery phishing.',
  },
  {
    pattern: /\.(exe|scr|vbs|hta|iso|lnk|ps1)\b/i,
    weight: 48,
    title: 'High-risk executable attachment reference',
    explanation: 'References an executable or script file extension commonly used to deliver malware.',
  },
]

const SPAM_PROMO_RULES: ReadonlyArray<PatternRule> = [
  {
    pattern: /\b(last chance|final notice|act now|expires today|only today|next \d+\s*hours?|until the end of (?:the )?day|don'?t miss|don'?t despair)\b/i,
    weight: 22,
    title: 'Aggressive countdown / FOMO urgency',
    explanation: 'Uses time-pressure sales/spam phrasing to rush action.',
  },
  {
    pattern: /(?:\b\d{2,3}%\s*off\b|\bsave up to \d+%|\bbiggest deals\b|\bblack friday\b|\bcyber monday\b|\brate lock\b|\bspecial offer\b|\bexclusive deal\b|\bfree trial\b|\$\d+(?:\.\d{2})?\s*(?:a|per)\s*month\b)/i,
    weight: 20,
    title: 'Promotional blast / discount marketing language',
    explanation: 'Matches commercial bulk-marketing or promotional spam patterns.',
  },
  {
    pattern: /\b(?:claim (?:your )?(?:bonus|credits|offer)|limited[- ]time|grab yours|catch the sale|now live\s*\|)/i,
    weight: 18,
    title: 'Bulk marketing call-to-action',
    explanation: 'Contains high-volume promotional solicitation wording.',
  },
  {
    pattern: /\b(within 24 hours|immediately|urgent action required)\b/i,
    weight: 22,
    title: 'High-pressure urgency language',
    explanation: 'Creates artificial time pressure.',
  },
]

export function analyzeMessageLocally(
  rawText: string,
  options?: {
    senderText?: string
    source?: 'selection' | 'email'
    isSpamFolder?: boolean
    settings?: Pick<NovaSettings, 'allowlist' | 'allowedUrls' | 'blocklist' | 'userOverrides'>
  },
): ScanReport {
  const text = rawText.trim()
  const source = options?.source ?? 'selection'
  const timestamp = new Date().toISOString()

  if (!text && !options?.senderText) {
    return {
      severity: 'unknown',
      verdict: 'Empty message',
      summary: 'Select some message text to scan.',
      findings: [],
      riskScore: 0,
      source,
      engine: 'local',
      timestamp,
    }
  }

  let score = 0
  const findings: ScanFinding[] = []

  for (const rule of PHISHING_RULES) {
    if (rule.pattern.test(text)) {
      score += rule.weight
      findings.push({
        title: rule.title,
        explanation: rule.explanation,
        severity: rule.weight >= 60 ? 'threat' : 'suspicious',
      })
    }
  }

  let promoSpamScore = 0
  for (const rule of SPAM_PROMO_RULES) {
    if (rule.pattern.test(text)) {
      promoSpamScore += rule.weight
      findings.push({
        title: rule.title,
        explanation: rule.explanation,
        severity: 'suspicious',
      })
    }
  }

  // Excessive decorative promo emojis often found in bulk spam blasts
  const emojiMatches = text.match(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/gu) ?? []
  if (emojiMatches.length >= 2 && (score > 0 || promoSpamScore > 0)) {
    promoSpamScore += 12
    findings.push({
      title: 'Promotional emoji blast pattern',
      explanation: 'Combines bulk-marketing emojis with urgency/discount claims.',
      severity: 'suspicious',
    })
  }

  // Folder placement is external metadata. Severity comes from NOVA's own
  // inspection of the sender, subject, body snippet, and links.
  // Pure promotional/spam signals stay below the high-confidence threat range.
  score += Math.min(58, promoSpamScore)

  if (options?.senderText) {
    const senderLower = options.senderText.toLowerCase()
    const emailMatch = senderLower.match(/[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/)
    const senderDomain = emailMatch?.[1] ?? ''
    if (senderDomain) {
      for (const entry of OFFICIAL_BRAND_DOMAINS) {
        if (senderLower.includes(entry.brand) && !isOfficialDomainForBrand(senderDomain, entry.domains)) {
          score += 65
          findings.push({
            title: `Sender spoofing "${entry.brand}"`,
            explanation: `Display text mentions "${entry.brand}", but sender domain is "${senderDomain}".`,
            severity: 'threat',
          })
          break
        }
      }
      const senderTld = senderDomain.split('.').at(-1) ?? ''
      if (RISKY_TLDS.has(senderTld)) {
        score += 35
        findings.push({
          title: `Sender uses high-risk .${senderTld} domain`,
          explanation: `Mail originates from "${senderDomain}".`,
          severity: 'suspicious',
        })
      }
    }
  }

  const urls = text.match(URL_IN_TEXT_RE) ?? []
  for (const embeddedUrl of urls.slice(0, 5)) {
    const urlReport = analyzeUrlLocally(embeddedUrl, options?.settings)
    if (urlReport.severity === 'threat' || urlReport.severity === 'suspicious') {
      score = Math.max(score + 20, urlReport.riskScore ?? 50)
      for (const f of urlReport.findings.slice(0, 2)) {
        findings.push(f)
      }
    }
  }

  const boundedScore = Math.min(100, score)
  const severity = scoreToSeverity(boundedScore)
  const verdict =
    severity === 'threat'
      ? 'High-confidence scam or phishing'
      : severity === 'suspicious'
        ? boundedScore < 45
          ? 'Spam / promotional caution'
          : 'Suspicious message indicators'
        : 'Safe — No threat indicators found'

  const summary =
    findings.length > 0
      ? `NOVA detected ${findings.length} risk/spam indicator(s) in this ${source === 'email' ? 'email' : 'message'} (risk ${boundedScore}/100).`
      : `NOVA scanned this ${source === 'email' ? 'email' : 'message'} and found no phishing or spam indicators.`

  return {
    severity,
    verdict,
    summary,
    findings,
    riskScore: boundedScore,
    source,
    target: text.slice(0, 120),
    engine: 'local',
    timestamp,
  }
}
