/**
 * PhishGuard - Content Script
 * Injects a warning banner on pages detected as phishing.
 */

(function () {
  "use strict";

  // Guard: don't run if there's no document body (e.g. XML pages, PDFs)
  if (!document || !document.body) return;

  const BANNER_ID = "phishguard-warning-banner";

  /**
   * Create and inject a warning banner at the top of the page
   */
  function showWarningBanner(data) {
    // Don't add duplicate banners
    if (document.getElementById(BANNER_ID)) return;

    // Safety check
    if (!document.body) return;

    const confidence = data.confidence || 0;
    const isPhishing = data.prediction === "phishing";
    const isUncertain = !isPhishing && confidence < 80;

    // Only show banner for phishing or uncertain results
    if (!isPhishing && !isUncertain) return;

    const banner = document.createElement("div");
    banner.id = BANNER_ID;

    if (isPhishing) {
      banner.className = "phishguard-banner phishguard-danger";
      banner.innerHTML = `
        <div class="phishguard-banner-content">
          <span class="phishguard-banner-icon">\u26A0\uFE0F</span>
          <div class="phishguard-banner-text">
            <strong>PhishGuard Warning:</strong> This website has been detected as a potential phishing site 
            (${confidence}% confidence). Do not enter personal information.
          </div>
          <button class="phishguard-banner-close" aria-label="Close warning">✕</button>
        </div>
      `;
    } else {
      banner.className = "phishguard-banner phishguard-warning";
      banner.innerHTML = `
        <div class="phishguard-banner-content">
          <span class="phishguard-banner-icon">\u26A1</span>
          <div class="phishguard-banner-text">
            <strong>PhishGuard Notice:</strong> This website could not be fully verified 
            (${confidence}% confidence). Be cautious with sensitive information.
          </div>
          <button class="phishguard-banner-close" aria-label="Close notice">✕</button>
        </div>
      `;
    }

    // Insert at top of body
    try {
      document.body.insertBefore(banner, document.body.firstChild);
      // Push page content down using padding instead of margin (less disruptive)
      document.body.style.paddingTop = "56px";
    } catch (e) {
      // Some pages may block DOM manipulation
      console.warn("[PhishGuard] Could not inject warning banner:", e.message);
      return;
    }

    // Close button
    const closeBtn = banner.querySelector(".phishguard-banner-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", () => {
        banner.remove();
        document.body.style.paddingTop = "";
      });
    }
  }

  /**
   * Remove any existing warning banner
   */
  function removeWarningBanner() {
    const existing = document.getElementById(BANNER_ID);
    if (existing) {
      existing.remove();
      if (document.body) {
        document.body.style.paddingTop = "";
      }
    }
  }

  // Listen for scan results from the background script
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    try {
      if (message.type === "PHISHGUARD_RESULT" && message.data) {
        if (message.data.prediction === "legitimate" && message.data.confidence >= 80) {
          removeWarningBanner();
        } else if (message.data.prediction === "error") {
          // Don't show banner for errors
          return;
        } else {
          showWarningBanner(message.data);
        }
      }
    } catch (e) {
      // Silently fail — content script errors shouldn't break the page
      console.warn("[PhishGuard] Content script error:", e.message);
    }
  });
})();
