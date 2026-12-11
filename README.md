# NOVA Edge Extension

An early Microsoft Edge extension companion for NOVA. The first prototype provides:

- A floating, three-dot status pill that appears after the user activates the extension.
- An explicit scan action for the current page URL.
- A right-click **Scan selected text with NOVA** command.
- A popup that explains findings from the latest scan in the current browser session.

The extension does not scan pages or inboxes automatically, does not store scan reports, and does not execute page scripts. A scan sends the selected text or current page URL to NOVA's hosted scanner API. Do not scan private or sensitive content unless you are comfortable sending it to that service.

## Build and load in Edge

```bash
npm ci
npm run build
```

1. Open `edge://extensions`.
2. Enable **Developer mode**.
3. Select **Load unpacked** and choose the generated `dist/` folder.
4. Open an ordinary web page, select the NOVA toolbar button, and choose **Scan this page**. Right-click selected text to scan that text.

This prototype does not automatically add indicators to Gmail or Outlook messages and does not block navigation. Those require separate, explicitly granted provider permissions and additional validation.

## Status meanings

- **Green — No known threat detected:** the scan completed without indicators; this is not a guarantee of safety.
- **Yellow — Caution:** NOVA found suspicious signals.
- **Red — Threat:** NOVA found high-confidence threat indicators.
- **Gray — Not scanned / unknown:** NOVA could not complete a scan.

Color is always paired with readable status text.
