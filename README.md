# NOVA Edge Extension

Microsoft Edge extension companion for NOVA. It provides:

- A floating, three-dot status pill and on-demand page-address scans.
- An explicit scan action for the current page URL.
- A right-click **Scan selected text with NOVA** command.
- A local AI-image classifier for selected JPEG, PNG, and WebP files (including saved video thumbnails).
- Preflight checks for clicked web links and cross-site form destinations.

## Link protection and permissions

When a user clicks an HTTP(S) link or submits a form to another site, NOVA pauses the navigation and sends only the destination URL to its hosted link scanner. Threat, suspicious, unknown, and unscannable destinations are not opened. A non-safe result also installs a persistent browser network rule for that hostname, covering its later navigations and subresources. A safe result resumes the navigation. Scan reports are not stored.

This requires Edge's **all websites** host permission so the extension can intercept link activations in pages and block previously flagged hosts. The extension does not read page text or video content automatically; selected text is sent only when the user explicitly invokes its context-menu command. Typed/pasted URLs, bookmarks, browser context-menu navigation, script-driven redirects or form submits, and pages opened before NOVA has checked their domain cannot all be paused by an ordinary MV3 extension; direct navigation is therefore not guaranteed to be pre-checked. Keep Edge SmartScreen enabled as an additional layer.

## AI image check

The popup accepts PNG, JPEG, or WebP still images up to 10 MB. Video files are rejected; to check a video's thumbnail, save or capture that thumbnail as an image and select that image. Classification runs locally in an offscreen extension page. The image pixels are not sent to NOVA or Hugging Face; first use downloads and caches about 57 MB of quantized ONNX model weights from Hugging Face.

The classifier is [onnx-community/ai-image-detection-ONNX](https://huggingface.co/onnx-community/ai-image-detection-ONNX), pinned to a repository revision and run with its 4-bit ONNX model. Its model card reports training on the CIFAKE dataset, primarily older AI generators, and warns that performance on newer generators can vary. Its score is not a calibrated probability or proof of authenticity; use the result as a clue, not as a moderation or high-stakes decision.

## Screenshots

![NOVA popup with page and image checks](./docs/screenshots/nova-image-check-popup.png)

![NOVA popup with a selected still-image thumbnail](./docs/screenshots/nova-thumbnail-selected.png)

## Build and load in Edge

```bash
npm ci
npm run build
```

1. Open `edge://extensions`.
2. Enable **Developer mode**.
3. Select **Load unpacked** and choose the generated `dist/` folder.
4. Review the requested website access and load the extension.
5. Open the toolbar popup to scan the current page or choose an image. Click a link to have NOVA pre-check its destination; right-click selected text to scan only that text.

## Status meanings

- **Green — No known threat detected:** the scan completed without indicators; this is not a guarantee of safety.
- **Yellow — Caution:** NOVA found suspicious signals.
- **Red — Threat:** NOVA found high-confidence threat indicators.
- **Gray — Not scanned / unknown:** NOVA could not complete a scan.

Color is always paired with readable status text.
