# PhishGuard Browser Extension

A Chrome extension that detects phishing websites in real-time as you browse. It analyzes every page you visit using the PhishGuard ML backend and warns you about dangerous sites.

## Features

- **Real-time scanning** — Automatically analyzes every website you visit
- **Visual badge indicators** — Green ✓ (safe), Yellow ? (uncertain), Red ! (phishing)
- **Warning banners** — Injects a red warning banner on detected phishing pages
- **Desktop notifications** — Alerts you immediately when a phishing site is detected
- **Popup details** — Click the extension icon to see full scan results (confidence, domain age, redirects)
- **Result caching** — Avoids re-scanning the same URL within 5 minutes

## Requirements

- Google Chrome (or any Chromium-based browser like Edge, Brave)
- PhishGuard backend server running on `localhost:5000`

## Installation (Developer Mode)

1. **Start the backend server first:**
   ```bash
   cd phishing-detector
   python backend/app.py
   ```
   Make sure it's running at `http://localhost:5000`

2. **Load the extension in Chrome:**
   - Open Chrome and navigate to `chrome://extensions/`
   - Enable **Developer mode** (toggle in the top-right corner)
   - Click **"Load unpacked"**
   - Select the `extension/` folder from this project

3. **Pin the extension** (optional):
   - Click the puzzle piece icon in Chrome's toolbar
   - Click the pin icon next to "PhishGuard - Phishing Detector"

## How It Works

1. You navigate to a website
2. The extension's background service worker captures the URL
3. It sends the URL to the Flask backend (`/api/predict`)
4. The backend runs the full analysis pipeline:
   - Feature extraction (URL structure, content analysis)
   - ML model prediction (Random Forest)
   - WHOIS domain age lookup
   - Redirect chain analysis
5. Results come back to the extension
6. Extension updates:
   - Toolbar badge (color-coded)
   - Content script injects warning banner if dangerous
   - Desktop notification for high-confidence phishing detections

## File Structure

```
extension/
├── manifest.json        # Extension configuration (Manifest V3)
├── background.js        # Service worker - intercepts navigation, calls API
├── popup.html           # Popup UI layout
├── popup.css            # Popup styling (dark theme)
├── popup.js             # Popup logic - displays results
├── content.js           # Injected into pages - shows warning banners
├── content.css          # Warning banner styles
├── create_icons.py      # Script to regenerate icons
├── icons/
│   ├── icon16.png       # Toolbar icon
│   ├── icon48.png       # Extension management icon
│   └── icon128.png      # Chrome Web Store icon
└── README.md            # This file
```

## Configuration

The API endpoint is configured at the top of `background.js`:

```javascript
const API_BASE = "http://localhost:5000";
```

Change this if your backend is running elsewhere.

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Badge shows "×" | Backend server isn't running. Start it with `python backend/app.py` |
| No badge appears | The page might be an internal URL (chrome://, localhost, etc.) which is skipped |
| Banner doesn't show | Check that the content script is allowed on the site (some browser pages block extensions) |
| CORS errors in console | The backend already has CORS enabled via flask-cors. Ensure it's installed. |

## Privacy Note

Every URL you visit (except internal/local pages) is sent to your local backend server for analysis. No data leaves your machine — all processing happens on localhost.
