# NOVA Edge Extension

A Microsoft Edge (Manifest V3) real-time security shield powered by NOVA's fast local heuristic engine (`src/shared/local-analyzer.ts`, mirrored in `rust-engine/src/lib.rs` for WASM) and NOVA's cloud scanner API.

## Features

- **Top-center 3-dot status pill:**
  - **Green (left dot):** Safe site or message.
  - **Yellow (middle dot):** Suspicious — pauses access with a caution overlay (allowable per session).
  - **Red (right dot):** High-confidence threat — hard-blocks entry before the page loads.
  - The pill is click-through by default so page controls underneath stay usable; rest the cursor on it for 1.5 seconds to make it clickable.
- **Right-click `"Scan with NOVA"`:** Select any text/message on a page and scan it directly; the 3-dot pill updates immediately with the message verdict and findings.
- **Webmail Inbox Dots:** Displays Green / Yellow / Red dots next to email rows in **Outlook**, **Gmail**, **Yahoo Mail**, and **Proton Mail** using fast on-device analysis, with click-to-inspect and deep-scan support.
- **Link Hover Peek, deceptive-popup, Password Form, and Download Guards:** Detects fake CAPTCHA redirect lures and closes newly opened tabs when NOVA confirms a high-risk destination; extra protection layers are configurable in **Settings**.
- **Ad & tracker blocking and CryptoMiner blocker:** Bundles a pinned HaGeZi Multi LIGHT domain snapshot as native Chromium rules, plus NOVA's request and cosmetic filters. Blocks Cloudpiko fake-CAPTCHA assets and recognizes their randomized overlay template in pages and frames. YouTube filters cover bootstrap data, nested player/feed responses, and ad renderers; an active-ad fallback mutes, hides and advances short seekable ad media, or accelerates it until Skip becomes available.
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
- YouTube filtering targets player/next responses and explicit ad fields, preserves playback/captions, and follows player replacements. Server-inserted ads and future YouTube changes may need new filters; universal blocking and superiority to another product have not been established.
- Ad and popup MAIN-world guards follow settings on subsequent page loads. Reload existing tabs after changing these settings or updating the extension. Other page observers and cosmetic styles update immediately.
- Community rules cover third-party subresources, preserving top-level navigation and playback/consent hosts. Turning off ad/tracker blocking disables that static ruleset too. `npm run filters:update` refreshes the pinned source; builds use the checked-in snapshot without downloading executable code. See `public/THIRD-PARTY-NOTICES.txt` for blocklist attribution and license.

### Verified results (0.3.11)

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

Regression coverage includes GitHub README visibility, unrelated dialog buttons, late/shadow cookie banners, CMP-specific fixtures (OneTrust, Cookiebot, Didomi, Usercentrics, TrustArc, Osano, Sourcepoint iframe, Funding Choices, Quantcast shadow DOM), popup scripts, shared-host threat isolation, YouTube player replacement, AI image metadata/pixel fallback, and Strict privacy mode DNR rules. `npm run test:browser` additionally checks the built extension in a temporary Edge profile (set `EDGE_PATH` for a nonstandard installation) and runs HTTPS network fixtures for tracker/CAPTCHA/banner blocking, cookie stripping, GPC, Strict-mode host blocking, tracking-parameter stripping, navigation safety and the popup/options mode UI. `scripts/verify-live-ads.mjs` and `scripts/probe-user-reports.mjs` are optional live benchmark probes (set `NOVA_STRICT=1` to probe Strict mode).
