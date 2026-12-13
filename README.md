# NOVA Edge Extension

A Microsoft Edge (Manifest V3) real-time security shield powered by NOVA's fast local heuristic engine (`src/shared/local-analyzer.ts`, mirrored in `rust-engine/src/lib.rs` for WASM) and NOVA's cloud scanner API.

## Features

- **Top-center 60% translucent 3-dot pill:**
  - **Green (left dot):** Safe site or message.
  - **Yellow (middle dot):** Suspicious — pauses access with a caution overlay (allowable per session).
  - **Red (right dot):** High-confidence threat — hard-blocks entry before the page loads.
  - The pill is click-through by default so page controls underneath stay usable; rest the cursor on it for 1.5 seconds to make it clickable.
- **Right-click `"Scan with NOVA"`:** Select any text/message on a page and scan it directly; the 3-dot pill updates immediately with the message verdict and findings.
- **Webmail Inbox Dots:** Displays Green / Yellow / Red dots next to email rows in **Outlook**, **Gmail**, **Yahoo Mail**, and **Proton Mail** using fast on-device analysis, with click-to-inspect and deep-scan support.
- **Link Hover Peek, Password Form Guard, and Download Guard:** Extra real-time protection layers configurable in **Settings**.
- **Ad & tracker blocking and CryptoMiner blocker:** Removes common third-party ad/tracker endpoints and known browser-mining scripts.
- **Cookie consent control:** Automatically declines cookie banners from common consent managers.
- **Download protection:** Scans download links from the right-click menu, checks downloads with NOVA before they finish, and stops downloads you did not start yourself (with an "Allow once" notification).

## Build & Load in Microsoft Edge

### Install a release build (anyone)

1. Open the latest GitHub release and download `nova-edge-extension.zip`.
2. Unzip it to a folder you keep.
3. Open `edge://extensions`, enable **Developer mode**, click **Load unpacked** and choose the unzipped folder.
4. Pin NOVA from the toolbar. The first AI image scan downloads the local model from Hugging Face, so keep an internet connection for that first run.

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
