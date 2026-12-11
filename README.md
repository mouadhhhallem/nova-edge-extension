# NOVA Edge Extension

Microsoft Edge extension companion for NOVA. It provides:

- A floating, three-dot status pill and on-demand page-address scans.
- An explicit scan action for the current page URL.
- A right-click **Scan selected text with NOVA** command.
- A local AI-image classifier for selected files and right-clicked visible images/video frames.
- Preflight checks for clicked web links and cross-site form destinations.

## Link protection and permissions

When a user clicks an HTTP(S) link or submits a form to another site, NOVA pauses the action and sends only the destination URL to its hosted link scanner. High-confidence threats are stopped before navigation and get an exact-URL browser network rule; suspicious or unverified results ask before continuing instead of being silently treated as malicious. Safe results resume normally. The user can allow that exact URL on this device only. A report button is available for scanned page results, including safe results; it opens an unsent GitHub draft with only the site origin and finding titles. Local exceptions use `storage.local` and are not synced.

This requires Edge's **all websites** host permission so the extension can intercept link activations and apply exact-URL network rules. Old host-wide block rules are removed during the update migration to avoid carrying forward false positives on shared hosts. The extension does not read page text automatically. Selected text is sent only when explicitly scanned; right-click image/video scanning captures the visible tab locally, crops only the selected element, and runs the crop through the on-device model. It does not upload the screenshot or video. Typed/pasted URLs, bookmarks, script-driven redirects, and pages opened before NOVA checks them cannot all be paused by an ordinary MV3 extension; keep Edge SmartScreen enabled as an additional layer.

## AI image check

The popup accepts PNG, JPEG, or WebP still images up to 10 MB. On a webpage, right-click an image or video and choose **Scan image with NOVA** or **Scan video frame with NOVA**. For video, the scan uses only the currently visible frame; it does not scan or upload the whole video. Classification runs locally in an offscreen extension page. Image pixels are not sent to NOVA or Hugging Face; first use downloads and caches about 57 MB of quantized ONNX model weights from Hugging Face. Media inside embedded frames is not supported by the crop workflow yet.

The classifier is [onnx-community/ai-image-detection-ONNX](https://huggingface.co/onnx-community/ai-image-detection-ONNX), pinned to a repository revision and run with its 4-bit ONNX model. Its model card reports training on the CIFAKE dataset, primarily older AI generators, and warns that performance on newer generators can vary. In a check of Sightengine's public quiz pair 112, the model scored the labeled AI image 75.6% AI and the labeled real image 87.2% AI. Both now produce an inconclusive verdict; this test shows the model is not reliable enough for a decisive answer. Its score is not a calibrated probability or proof of authenticity; use the result as a clue, not as a moderation or high-stakes decision.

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
5. Open the toolbar popup to scan the current page or choose an image. Click a link to have NOVA pre-check its destination; right-click selected text, an image, or a video frame to scan it.

To update an already-loaded copy, run `npm run build`, then click that extension's **Reload** button on `edge://extensions` (reloading the Edge window alone does not rebuild the extension). Confirm the card's loaded path ends in `nova-edge-extension\dist`, then refresh open website tabs. Open NOVA from its toolbar icon; opening `dist\popup.html` as a file is only a visual preview and does not provide extension APIs.

For a visual-only preview, run `npm run preview` after building and open the local address it prints. Scanning actions require the extension to be loaded in Edge.

## Status meanings

- **Green — No known threat detected:** the scan completed without indicators; this is not a guarantee of safety.
- **Yellow — Caution:** NOVA found suspicious signals or could not verify the destination; the page stays paused until the user decides.
- **Red — Threat:** NOVA found high-confidence threat indicators.
- **Gray — Not scanned / unknown:** NOVA could not complete a scan.

Color is always paired with readable status text.
