# NOVA Edge Extension

A Microsoft Edge (Manifest V3) real-time security shield powered by NOVA's fast local heuristic engine (`src/shared/local-analyzer.ts`, mirrored in `rust-engine/src/lib.rs` for WASM) and NOVA's cloud scanner API.

## Features

- **Top-center 3-dot status pill:**
  - **Green (left dot):** Safe site or message.
  - **Yellow (middle dot):** Suspicious — pauses access with a caution overlay (allowable per session).
  - **Red (right dot):** High-confidence threat — hard-blocks entry before the page loads.
  - The pill is click-through by default so page controls underneath stay usable; rest the cursor on it for 1.5 seconds to make it clickable.
- **Right-click `"Scan with NOVA"`:** Select any text/message on a page and scan it directly; the 3-dot pill updates immediately with the message verdict and findings.
- **Webmail Inbox Dots & Open-Email Banner:** Displays Green / Yellow / Red dots next to email rows in **Outlook**, **Gmail**, **Yahoo Mail**, and **Proton Mail**, and adds an inline safety banner above an opened message that scans the **subject, full email body, and real link destinations** (not just the inbox preview). Click a dot or **Details** for the risk score, plain-language findings, and per-link host verdicts; **Deep scan** sends the opened message to NOVA. Dismissing the banner keeps it hidden for that message. Scanning stays on-device first and uses the same local engine as text selection.
- **Link Hover Peek, deceptive-popup, Password Form, and Download Guards:** Detects fake CAPTCHA redirect lures and closes newly opened tabs when NOVA confirms a high-risk destination; extra protection layers are configurable in **Settings**.
- **Ad & tracker blocking and CryptoMiner blocker:** Bundles a pinned HaGeZi Multi LIGHT domain snapshot as native Chromium rules, plus NOVA's request and cosmetic filters. Blocks Cloudpiko fake-CAPTCHA assets and recognizes their randomized overlay template in pages and frames. YouTube filters cover bootstrap data, nested player/feed responses, and ad renderers; the page observer also hides the “Experiencing interruptions?” snackbar/legacy toast and full-page ad-blocker enforcement dialog before playback while leaving normal notices (such as “Link copied”) visible. MAIN-world hooks additionally apply current uBlock Origin-style YouTube fixes enabled by default: they edit outbound attestation/client metadata, neutralize the anti-adblock abnormality callback, and recover fake-buffering startup (`0.00 s` / `0x0`) by retrying playback with the expected user-agent markers. An active-ad fallback mutes, hides and advances short seekable ad media, or accelerates it until Skip becomes available.
- **Cookie consent control:** Automatically declines cookie banners using CMP-specific adapters (OneTrust, Cookiebot, Didomi, Usercentrics, TrustArc, Osano, Sourcepoint, Funding Choices, Quantcast and more), including open-shadow CMP hosts, consent iframes and localized text fallbacks inside cookie contexts.
- **Standard vs Strict privacy mode:** Standard keeps consent-manager, social-widget and video hosts reachable so banners can be declined locally and embeds keep working. Opt-in **Strict privacy mode** additionally blocks CMP, social/telemetry and ad-redirect hosts as subresources and strips tracking parameters (`utm_*`, `fbclid`, `gclid`, `msclkid` and similar) from top-level links while still allowing pages themselves to open. The popup, options page and in-page quick panel explain the difference and switch modes instantly.
- **Popup & popunder guard:** Blocks scripted new windows in pages and frames, including click-hijacking popunders and synthetic new-tab links. Directly clicked links remain usable. Disable **Block website popups & popunders** for sites that require scripted login/payment windows, then reload that page.
- **Download protection:** Scans download links from the right-click menu, checks downloads with NOVA before they finish, and stops downloads you did not start yourself (with an "Allow once" notification).
- **AI image checks:** Uses a local ONNX image classifier with calibrated pixel forensics and expanded embedded-metadata detection (C2PA/IPTC provenance, ComfyUI, Automatic1111/Stable Diffusion, generation JSON). When the neural model is confident its score dominates; neutral metadata and natural pixel signals are not reported as suspicious findings. Mixed signals are reported as uncertain, and if the model cannot load or infer, NOVA reports the local-analysis fallback.

### Protection behavior

- Anti-adblock dismissal requires a visible floating/dialog instruction; README files, articles, and ordinary large containers are preserved. Learned threats block the exact URL rather than an entire shared host. Exact malicious-URL reputation hits remain enforceable on shared platforms.
- User-published hosting domains do not inherit platform trust. Scam text requires supporting action controls or clickjacking behavior, reducing false positives on educational pages.
- Cookie control clicks explicit rejection or necessary-only actions, supports several languages, late banners, common open-shadow CMPs, and iframe banners. Where a banner only offers preferences, NOVA opens them, turns off identified optional purposes and saves those choices. Required controls and unrelated dialogs are preserved. In Standard mode, consent-manager resources are allowed to load so that sites can save rejection; Strict mode blocks those hosts and relies on local handling.
- Generic same-origin banner-bait paths (advertising banner images and legacy Flash objects) are blocked without naming test hosts, and dead Flash `<object>`/`<embed>` placeholders are collapsed by the cosmetic filter.
- Webmail analysis attributes risk to the subject line separately (urgency, account-problem and prize/promo wording), scans full opened bodies, and checks where each anchor actually points, flagging disguised link text and requests for gift-card codes, bank-detail changes, or passwords/one-time codes. Link verdicts describe NOVA's local URL heuristics; inbox preview dots only see the list snippet until a message is opened (or a demo row supplies a body).
- YouTube filtering targets player/next responses and explicit ad fields, preserves playback/captions, and follows player replacements. The visible anti-adblock snackbar/toast and enforcement dialog are hidden by scoped DOM matching; MAIN-world hooks edit outbound attestation/client metadata, suppress anti-adblock abnormality callbacks and recover fake-buffering state with user-agent retries. YouTube can still change its anti-adblock protocol or apply account/server-side checks that no client-side fix can guarantee against; future markup or protocol changes may require updates, and universal blocking or superiority to another product has not been established.
- Ad and popup MAIN-world guards follow settings on subsequent page loads. Reload existing tabs after changing these settings or updating the extension. Other page observers and cosmetic styles update immediately.
- Community rules cover third-party subresources, preserving top-level navigation and playback/consent hosts. Turning off ad/tracker blocking disables that static ruleset too. `npm run filters:update` refreshes the pinned source; builds use the checked-in snapshot without downloading executable code. See `public/THIRD-PARTY-NOTICES.txt` for blocklist attribution and license.

### Verified results (benchmarks run on 0.3.11; network blocking unchanged through 0.3.13)

- **AdBlock Tester** (`adblock-tester.com`, 11 services / 22 checks): **100/100** points in a headless Edge run with the built extension.
- **SuperAdblockTest**: **Standard = 94%** (461 blocked / 21 accessible of 482; the 21 accessible hosts are intentionally kept reachable for CMP rejection, social embeds and video playback). **Strict = 100%** (482 blocked / 0 accessible). We did not change the default mode automatically because blocking CMP/social/embed hosts can break consent saving, sign-in widgets and playback on ordinary sites.
- **AI image sample pair** (Sightengine `ai-or-not/ai3/79.webp` vs `real3/79.webp`): NOVA scored the AI image **92% AI** (neural 94%) and the real photo **9% AI** (neural 5%), with no misleading suspicious pixel findings on the real photo. This is a single calibration pair, not a general accuracy guarantee.
- These benchmarks measure specific test pages, not every site. YouTube server-side ad changes, new CMPs and third-party filter-list coverage gaps remain possible; universal ad blocking and superiority over every competing blocker are not claimed.

## Build & Load in Microsoft Edge

### Install a release build (anyone)

1. Open the latest GitHub release and download `nova-edge-extension.zip`.
2. Unzip it to a folder you keep.
3. Open `edge://extensions`, enable **Developer mode**, click **Load unpacked** and choose the unzipped folder.
4. Pin NOVA from the toolbar. The first AI image scan downloads the pinned 43.9 MB model from Hugging Face, so keep an internet connection for that first run.

### Build it yourself

```bash
npm ci
npm run build
npm run package
```

1. Open `edge://extensions` in Microsoft Edge.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `dist/` folder (or upload `nova-edge-extension.zip` to Microsoft Edge Add-ons).

## Tests

```bash
npm test
```

Regression coverage includes GitHub README visibility, unrelated dialog buttons, late/shadow cookie banners, CMP-specific fixtures (OneTrust, Cookiebot, Didomi, Usercentrics, TrustArc, Osano, Sourcepoint iframe, Funding Choices, Quantcast shadow DOM), popup scripts, shared-host threat isolation, YouTube player replacement, YouTube outbound attestation edits and fake-buffering recovery, YouTube interruption snackbar/toast/enforcement suppression alongside untouched normal notices, Gmail/Outlook/Yahoo/Proton/demo mail-row and opened-email extraction, subject-line and business-email-compromise rules, hidden link-destination analysis, AI image metadata/pixel fallback, and Strict privacy mode DNR rules. `npm run test:browser` additionally checks the built extension in a temporary Edge profile (set `EDGE_PATH` for a nonstandard installation) and runs HTTPS network fixtures for tracker/CAPTCHA/banner blocking, cookie stripping, GPC, Strict-mode host blocking, tracking-parameter stripping, navigation safety, the popup/options mode UI, YouTube request edits and fake-buffering recovery, and a local webmail fixture covering row dots, the open-email banner, dismissal and the details popover. `scripts/verify-live-ads.mjs` and `scripts/probe-user-reports.mjs` are optional live benchmark probes (set `NOVA_STRICT=1` to probe Strict mode).
