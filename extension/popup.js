/**
 * PhishGuard - Popup Script
 * Displays scan results for the current tab.
 */

const statusSection = document.getElementById("statusSection");
const statusIcon = document.getElementById("statusIcon");
const statusText = document.getElementById("statusText");
const statusUrl = document.getElementById("statusUrl");
const resultDetails = document.getElementById("resultDetails");
const confidenceBar = document.getElementById("confidenceBar");
const confidenceText = document.getElementById("confidenceText");
const probSafe = document.getElementById("probSafe");
const probPhish = document.getElementById("probPhish");
const redirectSection = document.getElementById("redirectSection");
const redirectCount = document.getElementById("redirectCount");
const finalUrl = document.getElementById("finalUrl");
const dbSection = document.getElementById("dbSection");
const dbSource = document.getElementById("dbSource");

const errorSection = document.getElementById("errorSection");
const errorText = document.getElementById("errorText");
const retryBtn = document.getElementById("retryBtn");
const rescanBtn = document.getElementById("rescanBtn");

let currentUrl = "";
let scanInProgress = false;

/**
 * Truncate URL for display
 */
function truncateUrl(url, maxLen = 45) {
  if (!url) return "";
  if (url.length <= maxLen) return url;
  return url.substring(0, maxLen) + "...";
}

/**
 * Display the scan result in the popup UI
 */
function showResult(result) {
  scanInProgress = false;
  rescanBtn.disabled = false;

  // Hide error section
  errorSection.classList.add("hidden");

  if (!result) {
    showLoading();
    triggerScan();
    return;
  }

  if (result.prediction === "skipped") {
    showSkipped(result.reason || "This page cannot be scanned");
    return;
  }

  if (result.prediction === "error") {
    showError(result.error || "Scan failed. Is the PhishGuard server running?");
    return;
  }

  // Show URL
  statusUrl.textContent = truncateUrl(result.url || currentUrl);
  statusUrl.title = result.url || currentUrl;

  // Determine state
  const isPhishing = result.prediction === "phishing";
  const isUncertain = !isPhishing && result.confidence < 80;

  // Update status icon
  statusIcon.innerHTML = "";
  if (isPhishing) {
    statusIcon.className = "status-icon danger";
    statusIcon.textContent = "\u26A0";
    statusText.textContent = "Dangerous Site!";
    statusText.className = "status-text danger";
  } else if (isUncertain) {
    statusIcon.className = "status-icon warning";
    statusIcon.textContent = "?";
    statusText.textContent = "Uncertain";
    statusText.className = "status-text warning";
  } else {
    statusIcon.className = "status-icon safe";
    statusIcon.textContent = "\u2713";
    statusText.textContent = "Safe";
    statusText.className = "status-text safe";
  }

  // Show result details
  resultDetails.classList.remove("hidden");

  // Confidence bar
  const conf = result.confidence || 0;
  const barColor = isPhishing ? "#e74c3c" : isUncertain ? "#f39c12" : "#27ae60";
  confidenceBar.style.setProperty("--confidence", conf + "%");
  confidenceBar.style.setProperty("--bar-color", barColor);
  confidenceText.textContent = conf + "%";

  // Probabilities
  probSafe.textContent = (result.probability_legitimate || 0) + "%";
  probPhish.textContent = (result.probability_phishing || 0) + "%";

  // Redirect info
  if (result.redirect_info && result.redirect_info.total_redirects > 0) {
    redirectSection.classList.remove("hidden");
    redirectCount.textContent = result.redirect_info.total_redirects;
    if (result.redirect_info.final_url && result.redirect_info.final_url !== result.url) {
      finalUrl.classList.remove("hidden");
      finalUrl.textContent = "\u2192 " + truncateUrl(result.redirect_info.final_url, 40);
      finalUrl.title = result.redirect_info.final_url;
    }
  } else {
    redirectSection.classList.add("hidden");
  }

  // Database match (PhishTank/OpenPhish)
  if (result.database_check && result.database_check.is_known_phishing) {
    dbSection.classList.remove("hidden");
    dbSource.textContent = result.database_check.sources.join(", ");
  } else {
    dbSection.classList.add("hidden");
  }


}

/**
 * Show loading state
 */
function showLoading() {
  statusIcon.className = "status-icon loading";
  statusIcon.innerHTML = '<div class="spinner"></div>';
  statusText.textContent = "Scanning...";
  statusText.className = "status-text";
  resultDetails.classList.add("hidden");
  errorSection.classList.add("hidden");
  rescanBtn.disabled = true;
}

/**
 * Show skipped state (internal/local pages)
 */
function showSkipped(reason) {
  statusIcon.className = "status-icon skipped";
  statusIcon.textContent = "\u2014";
  statusText.textContent = "Not Scanned";
  statusText.className = "status-text";
  statusUrl.textContent = reason;
  resultDetails.classList.add("hidden");
}

/**
 * Show error state
 */
function showError(message) {
  statusIcon.className = "status-icon error";
  statusIcon.textContent = "\u00D7";
  statusText.textContent = "Scan Failed";
  statusText.className = "status-text";
  resultDetails.classList.add("hidden");
  errorSection.classList.remove("hidden");
  errorText.textContent = message;
}

/**
 * Trigger a new scan for the current tab
 */
function triggerScan() {
  if (scanInProgress) return;
  scanInProgress = true;
  showLoading();

  chrome.runtime.sendMessage({ type: "SCAN_CURRENT_TAB" }, (res) => {
    if (chrome.runtime.lastError) {
      showError("Extension error: " + chrome.runtime.lastError.message);
      scanInProgress = false;
      return;
    }
    if (res) showResult(res);
    else {
      showError("No response from background service");
      scanInProgress = false;
    }
  });
}

/**
 * Rescan current page (clears cache)
 */
function rescan() {
  if (scanInProgress) return;
  scanInProgress = true;
  showLoading();

  chrome.runtime.sendMessage({ type: "RESCAN", url: currentUrl }, (res) => {
    if (chrome.runtime.lastError) {
      showError("Extension error: " + chrome.runtime.lastError.message);
      scanInProgress = false;
      return;
    }
    if (res) showResult(res);
    else {
      showError("No response from background service");
      scanInProgress = false;
    }
  });
}

// === INIT ===

// Get current tab and check for existing result
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (!tabs[0]) {
    showSkipped("No active tab found");
    return;
  }

  const tab = tabs[0];
  currentUrl = tab.url || "";
  statusUrl.textContent = truncateUrl(currentUrl);
  statusUrl.title = currentUrl;

  // Check if this is a skippable URL
  const skipPatterns = [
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
  ];

  const isSkippable = skipPatterns.some((p) => p.test(currentUrl));
  if (isSkippable || !currentUrl) {
    showSkipped("Internal/local page — not scanned");
    return;
  }

  // Check if we already have a result stored
  chrome.runtime.sendMessage({ type: "GET_RESULT", tabId: tab.id }, (result) => {
    if (chrome.runtime.lastError) {
      triggerScan();
      return;
    }
    if (result) {
      showResult(result);
    } else {
      triggerScan();
    }
  });
});

// Event listeners
rescanBtn.addEventListener("click", rescan);
retryBtn.addEventListener("click", rescan);

// Check server status
chrome.runtime.sendMessage({ type: "CHECK_SERVER" }, (isOnline) => {
  const dot = document.getElementById("serverDot");
  const text = document.getElementById("serverText");
  if (chrome.runtime.lastError || !isOnline) {
    dot.className = "server-dot offline";
    text.textContent = "Server offline — start backend first";
    text.style.color = "#e74c3c";
  } else {
    dot.className = "server-dot online";
    text.textContent = "PhishGuard server running";
    text.style.color = "#27ae60";
  }
});
