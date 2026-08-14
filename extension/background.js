/**
 * PhishGuard - Background Service Worker
 * Intercepts navigation events and scans URLs via the Flask backend API.
 */

const API_BASE = "http://localhost:5000";
const SCAN_ENDPOINT = `${API_BASE}/api/predict`;
const HEALTH_ENDPOINT = `${API_BASE}/health`;

// Cache scan results to avoid re-scanning the same URL
const scanCache = new Map();
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes

// Timeout for API requests (ms) — backend analysis can be slow for some sites
const FETCH_TIMEOUT = 45000; // 45 seconds

// Skip scanning for these patterns
const SKIP_PATTERNS = [
  /^chrome:\/\//,
  /^chrome-extension:\/\//,
  /^about:/,
  /^edge:\/\//,
  /^brave:\/\//,
  /^file:\/\//,
  /^devtools:\/\//,
  /^https?:\/\/localhost/,
  /^https?:\/\/127\.0\.0\.1/,
  /^https?:\/\/192\.168\./,
  /^https?:\/\/10\./,
  /^https?:\/\/0\.0\.0\.0/,
  /^https?:\/\/\[::1\]/,
];

/**
 * Check if a URL should be skipped (internal/local URLs)
 */
function shouldSkip(url) {
  if (!url) return true;
  for (const pattern of SKIP_PATTERNS) {
    if (pattern.test(url)) return true;
  }
  return false;
}

/**
 * Get cached result if still valid
 */
function getCached(url) {
  const cached = scanCache.get(url);
  if (cached && Date.now() - cached.timestamp < CACHE_TTL) {
    return cached.result;
  }
  scanCache.delete(url);
  return null;
}

/**
 * Set badge based on scan result
 */
function updateBadge(tabId, result) {
  if (!result) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  const prediction = result.prediction;
  if (prediction === "phishing") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#e74c3c" });
  } else if (prediction === "error") {
    chrome.action.setBadgeText({ tabId, text: "×" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#95a5a6" });
  } else if (result.confidence < 80) {
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#f39c12" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "✓" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#27ae60" });
  }
}

/**
 * Send scan result to content script for displaying warnings.
 * Retries once after a short delay in case content script isn't ready.
 */
function notifyContentScript(tabId, result) {
  chrome.tabs.sendMessage(tabId, {
    type: "PHISHGUARD_RESULT",
    data: result,
  }).catch(() => {
    // Content script not ready, retry once after 1.5s
    setTimeout(() => {
      chrome.tabs.sendMessage(tabId, {
        type: "PHISHGUARD_RESULT",
        data: result,
      }).catch(() => {});
    }, 1500);
  });
}

/**
 * Check if the backend server is reachable
 */
async function isServerRunning() {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    const response = await fetch(HEALTH_ENDPOINT, { signal: controller.signal });
    clearTimeout(timeout);
    return response.ok;
  } catch {
    return false;
  }
}

/**
 * Fetch with timeout using AbortController
 */
async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
    });
    clearTimeout(timeout);
    return response;
  } catch (error) {
    clearTimeout(timeout);
    if (error.name === "AbortError") {
      throw new Error("Request timed out — server is taking too long to respond");
    }
    throw error;
  }
}

/**
 * Scan a URL using the backend API
 */
async function scanUrl(url, tabId) {
  // Check cache first
  const cached = getCached(url);
  if (cached) {
    updateBadge(tabId, cached);
    notifyContentScript(tabId, cached);
    await chrome.storage.local.set({ [`tab_${tabId}`]: cached });
    return cached;
  }

  // Mark as scanning
  chrome.action.setBadgeText({ tabId, text: "..." });
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#3498db" });

  try {
    const response = await fetchWithTimeout(SCAN_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    if (!response.ok) {
      let errorMsg = `Server error (HTTP ${response.status})`;
      try {
        const errData = await response.json();
        if (errData.error) errorMsg = errData.error;
      } catch {}
      throw new Error(errorMsg);
    }

    const result = await response.json();
    result.scanned_at = new Date().toISOString();

    // Cache it
    scanCache.set(url, { result, timestamp: Date.now() });

    // Update badge
    updateBadge(tabId, result);

    // Notify content script
    notifyContentScript(tabId, result);

    // Store for popup access
    await chrome.storage.local.set({ [`tab_${tabId}`]: result });

    // Show notification for phishing sites
    if (result.prediction === "phishing" && result.confidence > 70) {
      chrome.notifications.create(`phish_${tabId}`, {
        type: "basic",
        iconUrl: "icons/icon48.png",
        title: "⚠️ Phishing Warning!",
        message: `This site (${new URL(url).hostname}) appears to be a phishing website (${result.confidence}% confidence).`,
        priority: 2,
      });
    }

    return result;
  } catch (error) {
    console.error("[PhishGuard] Scan failed:", error.message);

    // Determine a user-friendly error message
    let userMessage = error.message;
    if (error.message.includes("Failed to fetch") || error.message.includes("NetworkError")) {
      // Check if server is running
      const serverUp = await isServerRunning();
      if (!serverUp) {
        userMessage = "PhishGuard server is not running. Start it with: python backend/app.py";
      } else {
        userMessage = "Network error — could not reach the PhishGuard server";
      }
    } else if (error.message.includes("timed out")) {
      userMessage = "Analysis timed out — the target site may be slow or unreachable";
    }

    const errorResult = {
      url,
      prediction: "error",
      error: userMessage,
      scanned_at: new Date().toISOString(),
    };

    // Show error state on badge
    updateBadge(tabId, errorResult);

    await chrome.storage.local.set({ [`tab_${tabId}`]: errorResult });
    return errorResult;
  }
}

// === EVENT LISTENERS ===

/**
 * Scan when navigation completes (page has loaded)
 */
chrome.webNavigation.onCompleted.addListener((details) => {
  // Only scan main frame navigations
  if (details.frameId !== 0) return;
  if (shouldSkip(details.url)) return;

  scanUrl(details.url, details.tabId);
});

/**
 * Clear badge when tab is updated/loading
 */
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && tab.url) {
    if (shouldSkip(tab.url)) {
      chrome.action.setBadgeText({ tabId, text: "" });
    }
  }
});

/**
 * Clean up storage when tab is closed
 */
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});

/**
 * Handle messages from popup or content scripts
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SCAN_CURRENT_TAB") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0] && tabs[0].url && !shouldSkip(tabs[0].url)) {
        scanUrl(tabs[0].url, tabs[0].id).then(sendResponse);
      } else {
        sendResponse({ prediction: "skipped", reason: "Internal or local URL" });
      }
    });
    return true; // Keep channel open for async response
  }

  if (message.type === "GET_RESULT") {
    chrome.storage.local.get(`tab_${message.tabId}`, (data) => {
      sendResponse(data[`tab_${message.tabId}`] || null);
    });
    return true;
  }

  if (message.type === "RESCAN") {
    // Clear cache and rescan
    scanCache.delete(message.url);
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) {
        scanUrl(message.url, tabs[0].id).then(sendResponse);
      }
    });
    return true;
  }

  if (message.type === "CHECK_SERVER") {
    isServerRunning().then(sendResponse);
    return true;
  }
});

// Log startup
console.log("[PhishGuard] Service worker started. API:", API_BASE);
