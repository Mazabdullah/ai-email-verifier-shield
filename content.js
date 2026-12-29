/**
 * AI Email Verifier & Phishing Shield - Content Script
 * Injects real-time security verification banners directly into Gmail & Outlook
 */

(() => {
  let lastScannedId = "";

  // Helper: Extract all links with text & destination
  function extractLinksFromContainer(container) {
    const anchors = container.querySelectorAll("a[href]");
    const links = [];
    anchors.forEach(a => {
      const href = a.getAttribute("href") || "";
      const text = (a.innerText || a.textContent || "").trim();
      if (href && !href.startsWith("mailto:") && !href.startsWith("javascript:")) {
        links.push({ href, text });
      }
    });
    return links;
  }

  // Helper: Extract email details from Gmail DOM
  function extractGmailDetails(messageContainer) {
    // Sender
    let senderName = "";
    let senderEmail = "";
    const senderElem = messageContainer.querySelector("span[email]") || messageContainer.querySelector(".gD");
    if (senderElem) {
      senderEmail = senderElem.getAttribute("email") || senderElem.innerText;
      senderName = senderElem.getAttribute("name") || senderElem.innerText;
    }

    // Subject
    const subjectElem = document.querySelector("h2.hP") || document.querySelector("h2[data-thread-perm-id]");
    const subject = subjectElem ? subjectElem.innerText : "";

    // Body
    const bodyElem = messageContainer.querySelector(".a3s.aiL") || messageContainer.querySelector(".a3s");
    const bodyText = bodyElem ? bodyElem.innerText : "";
    const links = bodyElem ? extractLinksFromContainer(bodyElem) : [];

    return { senderName, senderEmail, subject, body: bodyText, links, bodyElem };
  }

  // Helper: Extract email details from Outlook DOM
  function extractOutlookDetails(messageContainer) {
    let senderName = "";
    let senderEmail = "";
    const persona = messageContainer.querySelector("div[aria-label*='From']") || messageContainer.querySelector(".personaTitle");
    if (persona) {
      senderName = persona.innerText;
      const emailMatch = persona.innerText.match(/<([^>]+)>/) || persona.getAttribute("title")?.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
      senderEmail = emailMatch ? emailMatch[1] : senderName;
    }

    const subjectElem = document.querySelector("div[role='heading']") || document.querySelector(".allowTextSelection");
    const subject = subjectElem ? subjectElem.innerText : "";

    const bodyElem = messageContainer.querySelector("div[aria-label='Message body']") || messageContainer.querySelector(".ReadingPaneContents");
    const bodyText = bodyElem ? bodyElem.innerText : "";
    const links = bodyElem ? extractLinksFromContainer(bodyElem) : [];

    return { senderName, senderEmail, subject, body: bodyText, links, bodyElem };
  }

  // Create & Inject the Security Banner UI
  function injectSecurityBanner(targetElem, result, onRescan) {
    // Remove existing banner if present
    const existing = targetElem.parentElement.querySelector(".ai-shield-banner");
    if (existing) existing.remove();

    const banner = document.createElement("div");
    banner.className = `ai-shield-banner ai-shield-${result.badgeColor}`;

    const iconMap = {
      green: "🛡️",
      yellow: "⚠️",
      red: "🚨"
    };

    const statusBadgeText = {
      green: "VERIFIED SAFE",
      yellow: "SUSPICIOUS / CAUTION",
      red: "PHISHING SCAM DETECTED"
    };

    const reasonsListHtml = result.reasons
      .map(r => `<li><span>•</span> ${r}</li>`)
      .join("");

    banner.innerHTML = `
      <div class="ai-shield-header">
        <div class="ai-shield-left">
          <span class="ai-shield-icon">${iconMap[result.badgeColor] || "🛡️"}</span>
          <div class="ai-shield-titles">
            <div class="ai-shield-main-tag">
              <span class="ai-shield-badge ai-shield-badge-${result.badgeColor}">${statusBadgeText[result.badgeColor]}</span>
              <span class="ai-shield-score">Safety: ${result.safetyScore}%</span>
            </div>
            <div class="ai-shield-sub">Verified by AI & 3-Layer Security Engine (${result.aiSource})</div>
          </div>
        </div>
        <div class="ai-shield-actions">
          <button class="ai-shield-btn ai-shield-toggle-btn" title="View Security Details">Details ▾</button>
          <button class="ai-shield-btn ai-shield-rescan-btn" title="Re-scan Email">↻</button>
          <button class="ai-shield-close-btn" title="Dismiss">✕</button>
        </div>
      </div>
      <div class="ai-shield-details" style="display: none;">
        <div class="ai-shield-divider"></div>
        <div class="ai-shield-section-title">Security & Authenticity Report:</div>
        <ul class="ai-shield-reasons">
          ${reasonsListHtml}
        </ul>
        <div class="ai-shield-layer-grid">
          <div class="ai-shield-layer-card">
            <strong>Domain Check</strong>: ${result.breakdown.domain.score < 30 ? "✅ Legitimate" : "⚠️ High Risk (" + result.breakdown.domain.score + "%)"}
          </div>
          <div class="ai-shield-layer-card">
            <strong>Links Check</strong>: ${result.breakdown.links.score < 30 ? "✅ Safe" : "🚨 Malicious (" + result.breakdown.links.score + "%)"}
          </div>
          <div class="ai-shield-layer-card">
            <strong>AI Tone Scan</strong>: ${result.breakdown.ai.score < 40 ? "✅ Clean" : "⚠️ Suspicious (" + result.breakdown.ai.score + "%)"}
          </div>
        </div>
      </div>
    `;

    // Event Listeners
    const toggleBtn = banner.querySelector(".ai-shield-toggle-btn");
    const detailsSection = banner.querySelector(".ai-shield-details");
    toggleBtn.addEventListener("click", () => {
      const isHidden = detailsSection.style.display === "none";
      detailsSection.style.display = isHidden ? "block" : "none";
      toggleBtn.innerText = isHidden ? "Details ▴" : "Details ▾";
    });

    const rescanBtn = banner.querySelector(".ai-shield-rescan-btn");
    rescanBtn.addEventListener("click", () => {
      banner.classList.add("ai-shield-loading");
      banner.querySelector(".ai-shield-sub").innerText = "Re-analyzing email content...";
      if (onRescan) onRescan();
    });

    const closeBtn = banner.querySelector(".ai-shield-close-btn");
    closeBtn.addEventListener("click", () => {
      banner.style.transition = "all 0.3s ease";
      banner.style.opacity = "0";
      banner.style.transform = "translateY(-10px)";
      setTimeout(() => banner.remove(), 300);
    });

    targetElem.parentElement.insertBefore(banner, targetElem);
  }

  // Main Scan Function
  function scanCurrentEmail(container, isOutlook = false) {
    if (container.dataset.shieldScanned === "scanning") return;

    const emailData = isOutlook ? extractOutlookDetails(container) : extractGmailDetails(container);

    if (!emailData.body && !emailData.subject) return;

    const currentUniqueId = `${emailData.senderEmail}_${emailData.subject}_${emailData.body.slice(0, 50)}`;
    if (container.dataset.shieldScannedId === currentUniqueId) return;

    container.dataset.shieldScanned = "scanning";
    container.dataset.shieldScannedId = currentUniqueId;

    chrome.runtime.sendMessage(
      {
        action: "VERIFY_EMAIL",
        emailData: {
          senderName: emailData.senderName,
          senderEmail: emailData.senderEmail,
          subject: emailData.subject,
          body: emailData.body,
          links: emailData.links
        }
      },
      response => {
        container.dataset.shieldScanned = "done";
        if (response && response.success && response.result) {
          const target = emailData.bodyElem || container;
          injectSecurityBanner(target, response.result, () => {
            container.dataset.shieldScannedId = "";
            scanCurrentEmail(container, isOutlook);
          });
        }
      }
    );
  }

  // Observer for Gmail and Outlook changes
  function initObserver() {
    const isGmail = window.location.hostname.includes("mail.google.com");
    const isOutlook = window.location.hostname.includes("outlook.");

    const observer = new MutationObserver(() => {
      if (isGmail) {
        // Find Gmail open email containers
        const messageContainers = document.querySelectorAll(".adn.ads, div[role='main'] .gs");
        messageContainers.forEach(container => {
          if (!container.dataset.shieldScannedId) {
            scanCurrentEmail(container, false);
          }
        });
      } else if (isOutlook) {
        // Find Outlook Reading Pane containers
        const outlookContainers = document.querySelectorAll("div[role='main'], div.ReadingPaneContents");
        outlookContainers.forEach(container => {
          if (!container.dataset.shieldScannedId) {
            scanCurrentEmail(container, true);
          }
        });
      }
    });

    observer.observe(document.body, { childList: true, subtree: true });
  }

  // Start when page is loaded
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initObserver);
  } else {
    initObserver();
  }
})();
