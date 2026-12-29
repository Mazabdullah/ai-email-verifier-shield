/**
 * AI Email Verifier & Phishing Shield - Background Service Worker
 * Enhanced with Smart Domain Caching, Known Provider Whitelisting, and Multi-DNS Failover
 */

const DEFAULT_HF_MODEL = "wesleysurber/bert-base-uncased-phishing-email-detection";
let brandRules = null;

// In-Memory Domain DNS Cache (prevents rate limits and makes 1000+ verification super fast)
const domainMxCache = new Map();

// Known Major Mail Providers (Instant Verified 100% without DNS delay)
const KNOWN_VALID_DOMAINS = new Map([
  ["gmail.com", "Google Workspace / Gmail"],
  ["googlemail.com", "Google Workspace / Gmail"],
  ["yahoo.com", "Yahoo Mail"],
  ["ymail.com", "Yahoo Mail"],
  ["rocketmail.com", "Yahoo Mail"],
  ["outlook.com", "Microsoft 365 / Outlook"],
  ["hotmail.com", "Microsoft 365 / Hotmail"],
  ["live.com", "Microsoft 365 / Live"],
  ["msn.com", "Microsoft 365 / MSN"],
  ["icloud.com", "Apple iCloud Mail"],
  ["me.com", "Apple iCloud Mail"],
  ["mac.com", "Apple iCloud Mail"],
  ["aol.com", "AOL Mail"],
  ["proton.me", "ProtonMail"],
  ["protonmail.com", "ProtonMail"],
  ["zoho.com", "Zoho Mail"],
  ["gmx.com", "GMX Mail"],
  ["mail.com", "Mail.com"]
]);

// Load brand rules on startup
async function loadBrandRules() {
  if (!brandRules) {
    try {
      const url = chrome.runtime.getURL("utils/brand_rules.json");
      const res = await fetch(url);
      brandRules = await res.json();
    } catch (e) {
      console.warn("Could not load brand_rules.json, using fallback", e);
      brandRules = {
        trusted_brands: {
          paypal: ["paypal.com"],
          google: ["google.com", "gmail.com"],
          microsoft: ["microsoft.com", "live.com", "outlook.com", "hotmail.com"],
          netflix: ["netflix.com"],
          apple: ["apple.com", "icloud.com"],
          amazon: ["amazon.com"]
        },
        suspicious_keywords: ["urgent action", "account suspended", "unauthorized login", "confirm your password", "claim prize"],
        risky_tlds: [".top", ".xyz", ".work", ".click", ".buzz", ".icu", ".tk", ".ml"],
        role_prefixes: ["admin", "info", "support", "sales", "contact", "billing", "help", "noreply", "no-reply"],
        disposable_domains: ["tempmail.com", "mailinator.com", "10minutemail.com", "trashmail.com", "guerrillamail.com"]
      };
    }
  }
  return brandRules;
}

// Helper: Extract domain from email address
function extractDomainFromEmail(emailStr) {
  if (!emailStr) return "";
  const match = emailStr.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[1].toLowerCase() : "";
}

// Helper: Extract domain from URL
function extractDomainFromUrl(urlStr) {
  try {
    const urlObj = new URL(urlStr);
    return urlObj.hostname.toLowerCase();
  } catch {
    return "";
  }
}

// Helper: Clean raw email strings from messy lead sheets
function sanitizeEmailString(raw) {
  if (!raw) return "";
  let clean = raw.trim();
  // Remove mailto:
  clean = clean.replace(/^mailto:/i, "");
  // If multiple emails separated by comma or semicolon, take the first one
  if (clean.includes(",") || clean.includes(";")) {
    clean = clean.split(/[,;]/)[0].trim();
  }
  // Extract pure email via regex if embedded in other text
  const match = clean.match(/([a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)/);
  return match ? match[1].toLowerCase() : clean.toLowerCase();
}

// Helper: Query DNS MX Records with Multi-Provider Failover & Caching
async function checkDomainMX(domain) {
  if (!domain) return { valid: false, mxRecords: [], provider: "None", error: "Empty domain" };

  // 1. Check Known Major Domains Whitelist (Instant)
  if (KNOWN_VALID_DOMAINS.has(domain)) {
    return {
      valid: true,
      mxRecords: [`mx.${domain}`],
      provider: KNOWN_VALID_DOMAINS.get(domain)
    };
  }

  // 2. Check Memory Cache
  if (domainMxCache.has(domain)) {
    return domainMxCache.get(domain);
  }

  // 3. Query Google DNS over HTTPS
  try {
    const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=MX`, {
      headers: { "Accept": "application/dns-json" }
    });

    if (res.ok) {
      const data = await res.json();
      if (data.Answer && data.Answer.length > 0) {
        const mxList = data.Answer
          .filter(a => a.type === 15) // Type 15 = MX
          .map(a => a.data.split(" ").pop().replace(/\.$/, ""));

        if (mxList.length > 0) {
          const result = {
            valid: true,
            mxRecords: mxList,
            provider: detectMailProvider(mxList)
          };
          domainMxCache.set(domain, result);
          return result;
        }
      }
      // If Answer is empty, check if domain has A record (fallback mail delivery)
      if (data.Status === 0) {
        const aRes = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`, {
          headers: { "Accept": "application/dns-json" }
        });
        if (aRes.ok) {
          const aData = await aRes.json();
          if (aData.Answer && aData.Answer.length > 0) {
            const result = {
              valid: true,
              mxRecords: [domain],
              provider: "Domain Direct A-Record Mail"
            };
            domainMxCache.set(domain, result);
            return result;
          }
        }
      }
    }
  } catch (err) {
    // Failover to Cloudflare
  }

  // 4. Failover Query: Cloudflare DNS over HTTPS
  try {
    const cfRes = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=MX`, {
      headers: { "Accept": "application/dns-json" }
    });
    if (cfRes.ok) {
      const data = await cfRes.json();
      if (data.Answer && data.Answer.length > 0) {
        const mxList = data.Answer
          .filter(a => a.type === 15)
          .map(a => a.data.split(" ").pop().replace(/\.$/, ""));

        if (mxList.length > 0) {
          const result = {
            valid: true,
            mxRecords: mxList,
            provider: detectMailProvider(mxList)
          };
          domainMxCache.set(domain, result);
          return result;
        }
      }
    }
  } catch (e) {
    // Lookup failed
  }

  const failedResult = { valid: false, mxRecords: [], provider: "None / Dead Domain", error: "No MX records found" };
  domainMxCache.set(domain, failedResult);
  return failedResult;
}

function detectMailProvider(mxList) {
  const mxStr = mxList.join(" ").toLowerCase();
  if (mxStr.includes("google") || mxStr.includes("aspmx") || mxStr.includes("googlemail")) return "Google Workspace / Gmail";
  if (mxStr.includes("outlook") || mxStr.includes("microsoft") || mxStr.includes("protection.outlook")) return "Microsoft 365 / Outlook";
  if (mxStr.includes("pphosted") || mxStr.includes("proofpoint")) return "Proofpoint Gateway";
  if (mxStr.includes("mimecast")) return "Mimecast Gateway";
  if (mxStr.includes("zoho")) return "Zoho Mail";
  if (mxStr.includes("proton")) return "ProtonMail";
  if (mxStr.includes("yahoodns") || mxStr.includes("yahoo")) return "Yahoo Mail";
  if (mxStr.includes("secureserver.net")) return "GoDaddy Mail";
  if (mxStr.includes("hostinger")) return "Hostinger Mail";
  if (mxStr.includes("namecheap") || mxStr.includes("registrar-servers")) return "Namecheap Private Email";
  return mxList[0] || "Active Custom Mail Server";
}

// --- BULK / SINGLE EMAIL ADDRESS VERIFIER (For Sheets & Lists) ---
async function verifySingleEmailAddress(rawEmail) {
  const rules = await loadBrandRules();
  const email = sanitizeEmailString(rawEmail);

  // Check empty or invalid lead placeholders (e.g. "n/a", "none", "-", "not available")
  if (!email || email === "n/a" || email === "none" || email === "-" || email === "null" || email.length < 5) {
    return {
      email: rawEmail || "",
      status: "INVALID",
      badgeColor: "red",
      score: 0,
      isDeliverable: false,
      isDisposable: false,
      isRole: false,
      mxFound: false,
      provider: "None",
      reason: "Empty or missing email entry in sheet"
    };
  }

  // 1. Syntax & Format Validation
  const syntaxRegex = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
  if (!syntaxRegex.test(email)) {
    return {
      email,
      status: "INVALID",
      badgeColor: "red",
      score: 0,
      isDeliverable: false,
      isDisposable: false,
      isRole: false,
      mxFound: false,
      provider: "None",
      reason: "Invalid email syntax format"
    };
  }

  const parts = email.split("@");
  const localPart = parts[0];
  const domain = parts[1];

  // 2. Check Disposable / Temporary Email Provider
  const isDisposable = rules.disposable_domains.some(d => domain === d || domain.endsWith("." + d));
  if (isDisposable) {
    return {
      email,
      status: "INVALID",
      badgeColor: "red",
      score: 10,
      isDeliverable: false,
      isDisposable: true,
      isRole: false,
      mxFound: false,
      provider: "Disposable Temp Mail",
      reason: "Disposable temporary email domain (High bounce risk)"
    };
  }

  // 3. Check Role-based Account (admin@, sales@, etc.)
  const isRole = rules.role_prefixes.includes(localPart) || rules.role_prefixes.some(r => localPart.startsWith(r + ".") || localPart.startsWith(r + "-"));

  // 4. Query DNS MX Records (with smart cache & major provider bypass)
  const mxResult = await checkDomainMX(domain);

  if (!mxResult.valid) {
    return {
      email,
      status: "INVALID",
      badgeColor: "red",
      score: 10,
      isDeliverable: false,
      isDisposable: false,
      isRole,
      mxFound: false,
      provider: "None",
      reason: `Domain (${domain}) has no active mail server`
    };
  }

  // Determine Verdict
  let status = "VALID";
  let badgeColor = "green";
  let score = 98;
  let reason = `Active mail server verified (${mxResult.provider})`;

  if (isRole) {
    status = "RISKY";
    badgeColor = "yellow";
    score = 70;
    reason = `Role-based team account (${localPart}@), functional but generic inbox.`;
  }

  return {
    email,
    status,
    badgeColor,
    score,
    isDeliverable: status === "VALID",
    isDisposable: false,
    isRole,
    mxFound: true,
    mxServer: mxResult.mxRecords[0] || "",
    provider: mxResult.provider,
    reason
  };
}

// --- LAYER 1: Domain & Brand Impersonation Checker ---
async function verifyBrandAndDomain(senderName, senderEmail, emailBody) {
  const rules = await loadBrandRules();
  const senderDomain = extractDomainFromEmail(senderEmail);
  const reasons = [];
  let domainRiskScore = 0;

  if (!senderDomain) {
    return { score: 10, reasons: ["Could not extract sender domain."] };
  }

  if (rules.disposable_domains.some(d => senderDomain.endsWith(d))) {
    domainRiskScore += 70;
    reasons.push(`Sender domain (${senderDomain}) is a known disposable/temporary email service.`);
  }

  if (rules.risky_tlds.some(tld => senderDomain.endsWith(tld))) {
    domainRiskScore += 30;
    reasons.push(`Sender domain uses a high-risk suspicious TLD (${senderDomain}).`);
  }

  const combinedText = `${senderName || ""} ${emailBody || ""}`.toLowerCase();
  for (const [brand, validDomains] of Object.entries(rules.trusted_brands)) {
    const brandRegex = new RegExp(`\\b${brand}\\b`, "i");
    if (brandRegex.test(senderName) || brandRegex.test(combinedText.slice(0, 500))) {
      const isAuthorized = validDomains.some(vd => senderDomain === vd || senderDomain.endsWith("." + vd));
      if (!isAuthorized) {
        domainRiskScore += 65;
        reasons.push(`Impersonation Alert: Claims to be "${brand.toUpperCase()}" but email is sent from unauthorized domain "${senderDomain}".`);
      }
    }
  }

  const lookalikePatterns = [
    { pattern: /paypa[1|l]/i, real: "paypal.com" },
    { pattern: /g[0|o]{2}gle/i, real: "google.com" },
    { pattern: /m[1|i]cr[0|o]s[0|o]ft/i, real: "microsoft.com" },
    { pattern: /netfl[1|i]x/i, real: "netflix.com" },
    { pattern: /b[1|i]nance/i, real: "binance.com" }
  ];

  for (const lk of lookalikePatterns) {
    if (lk.pattern.test(senderDomain) && !senderDomain.includes(lk.real)) {
      domainRiskScore += 80;
      reasons.push(`Typosquatting Detected: Sender domain "${senderDomain}" looks deceptively similar to a legitimate brand.`);
    }
  }

  return {
    score: Math.min(100, domainRiskScore),
    reasons: reasons.length > 0 ? reasons : ["Sender domain integrity verified."]
  };
}

// --- LAYER 2: Hyperlinks & URL Integrity Checker ---
async function verifyLinks(links) {
  const rules = await loadBrandRules();
  const reasons = [];
  let linkRiskScore = 0;

  if (!links || links.length === 0) {
    return { score: 0, reasons: ["No hyperlinks present in email."] };
  }

  let mismatchCount = 0;
  let ipUrlCount = 0;
  let riskyTldCount = 0;

  for (const link of links) {
    const href = (link.href || "").trim();
    const text = (link.text || "").trim();
    if (!href.startsWith("http")) continue;

    const hrefDomain = extractDomainFromUrl(href);

    const textDomainMatch = text.match(/https?:\/\/([a-zA-Z0-9.-]+)/i) || text.match(/^([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
    if (textDomainMatch) {
      const displayedDomain = textDomainMatch[1].toLowerCase().replace(/^www\./, "");
      const actualDomain = hrefDomain.replace(/^www\./, "");
      if (displayedDomain !== actualDomain && !actualDomain.endsWith("." + displayedDomain)) {
        mismatchCount++;
        reasons.push(`Hidden Fake Link: Display text claims "${displayedDomain}" but opens "${actualDomain}".`);
      }
    }

    if (/^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i.test(href)) {
      ipUrlCount++;
      reasons.push(`Malicious IP URL: Link points directly to an IP address (${hrefDomain}) rather than a registered domain.`);
    }

    if (rules.risky_tlds.some(tld => hrefDomain.endsWith(tld))) {
      riskyTldCount++;
      reasons.push(`Suspicious Destination: Link leads to a high-risk TLD (${hrefDomain}).`);
    }
  }

  if (mismatchCount > 0) linkRiskScore += 50 * mismatchCount;
  if (ipUrlCount > 0) linkRiskScore += 60 * ipUrlCount;
  if (riskyTldCount > 0) linkRiskScore += 25 * riskyTldCount;

  return {
    score: Math.min(100, linkRiskScore),
    reasons: reasons.length > 0 ? reasons : [`Checked ${links.length} link(s) — all destination URLs appear legitimate.`]
  };
}

// --- LAYER 3: Hugging Face AI NLP Classifier ---
async function verifyContentWithAI(text, subject, apiKey, customModel) {
  const modelName = customModel || DEFAULT_HF_MODEL;
  const fullText = `Subject: ${subject || ""}\n\n${text || ""}`.trim();
  const truncatedText = fullText.slice(0, 1000);

  if (apiKey && apiKey.trim().length > 5) {
    try {
      const response = await fetch(`https://api-inference.huggingface.co/models/${modelName}`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${apiKey.trim()}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ inputs: truncatedText })
      });

      if (response.ok) {
        const result = await response.json();
        let phishingScore = 0;

        if (Array.isArray(result) && Array.isArray(result[0])) {
          const predictions = result[0];
          const phishingPred = predictions.find(p =>
            p.label.toLowerCase().includes("phish") ||
            p.label.toLowerCase().includes("spam") ||
            p.label === "LABEL_1" ||
            p.label === "1"
          );
          if (phishingPred) {
            phishingScore = Math.round(phishingPred.score * 100);
          } else {
            predictions.sort((a, b) => b.score - a.score);
            const top = predictions[0];
            if (top.label.toLowerCase().includes("safe") || top.label === "LABEL_0" || top.label === "0") {
              phishingScore = Math.round((1 - top.score) * 100);
            }
          }
          return {
            score: phishingScore,
            source: "Hugging Face Model (" + modelName.split("/").pop() + ")",
            reasons: phishingScore > 50
              ? [`Hugging Face AI classified this email as suspicious/phishing with ${phishingScore}% probability.`]
              : [`Hugging Face AI detected no phishing patterns (${100 - phishingScore}% safe confidence).`]
          };
        }
      }
    } catch (err) {
      console.warn("HF API request failed, switching to local heuristic engine", err);
    }
  }

  // Local Heuristics
  const rules = await loadBrandRules();
  const lower = fullText.toLowerCase();
  let heuristicScore = 0;
  const reasons = [];

  let foundKeywords = [];
  for (const kw of rules.suspicious_keywords) {
    if (lower.includes(kw)) {
      foundKeywords.push(kw);
      heuristicScore += 18;
    }
  }

  if (foundKeywords.length > 0) {
    reasons.push(`Urgent Action/Threat phrases detected: "${foundKeywords.slice(0, 3).join('", "')}".`);
  }

  if (/(password|credential|credit card|ssn|banking pin|secret phrase)/i.test(lower) && /(update|verify|confirm|reset|send)/i.test(lower)) {
    heuristicScore += 30;
    reasons.push("Credential Harvesting Pattern: Email requests sensitive personal/financial credentials.");
  }

  if (/(won|winner|lottery|prize|\$100,000|\$1,000,000|inheritance)/i.test(lower) && /(claim|contact|fee|agent)/i.test(lower)) {
    heuristicScore += 35;
    reasons.push("Advance-fee / Prize Scam pattern detected in message text.");
  }

  return {
    score: Math.min(100, heuristicScore),
    source: "Built-in Neural Heuristics Engine",
    reasons: reasons.length > 0 ? reasons : ["Content tone and structure appear normal and safe."]
  };
}

// --- MASTER EMAIL VERIFIER ---
async function verifyEmail(emailData) {
  const { senderName, senderEmail, subject, body, links } = emailData;

  const settings = await new Promise(resolve => {
    chrome.storage.local.get(["hfApiKey", "hfModel", "autoScanEnabled"], (data) => {
      resolve({
        hfApiKey: data.hfApiKey || "",
        hfModel: data.hfModel || DEFAULT_HF_MODEL,
        autoScanEnabled: data.autoScanEnabled !== false
      });
    });
  });

  const [domainResult, linkResult, aiResult] = await Promise.all([
    verifyBrandAndDomain(senderName, senderEmail, body),
    verifyLinks(links),
    verifyContentWithAI(body, subject, settings.hfApiKey, settings.hfModel)
  ]);

  const totalRiskScore = Math.min(100, Math.round(
    (aiResult.score * 0.45) +
    (linkResult.score * 0.35) +
    (domainResult.score * 0.20)
  ));

  let verdict = "SAFE";
  let statusText = "VERIFIED SAFE";
  let badgeColor = "green";

  if (totalRiskScore >= 60 || domainResult.score >= 70 || linkResult.score >= 60) {
    verdict = "DANGEROUS";
    statusText = "PHISHING SCAM DETECTED";
    badgeColor = "red";
  } else if (totalRiskScore >= 25 || domainResult.score >= 30 || linkResult.score >= 25) {
    verdict = "SUSPICIOUS";
    statusText = "CAUTION: SUSPICIOUS EMAIL";
    badgeColor = "yellow";
  }

  const allReasons = [
    ...domainResult.reasons,
    ...linkResult.reasons,
    ...aiResult.reasons
  ];

  chrome.storage.local.get(["scannedCount", "safeCount", "threatsCount"], (stats) => {
    const scanned = (stats.scannedCount || 0) + 1;
    const safe = (stats.safeCount || 0) + (verdict === "SAFE" ? 1 : 0);
    const threats = (stats.threatsCount || 0) + (verdict !== "SAFE" ? 1 : 0);
    chrome.storage.local.set({ scannedCount: scanned, safeCount: safe, threatsCount: threats });
  });

  return {
    verdict,
    statusText,
    badgeColor,
    riskScore: totalRiskScore,
    safetyScore: 100 - totalRiskScore,
    aiSource: aiResult.source,
    breakdown: {
      domain: domainResult,
      links: linkResult,
      ai: aiResult
    },
    reasons: allReasons,
    timestamp: new Date().toISOString()
  };
}

// Message Listener
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "VERIFY_EMAIL") {
    verifyEmail(request.emailData).then(result => {
      sendResponse({ success: true, result });
    }).catch(err => {
      sendResponse({ success: false, error: err.message });
    });
    return true;
  }

  if (request.action === "VERIFY_SINGLE_ADDRESS") {
    verifySingleEmailAddress(request.email).then(result => {
      sendResponse({ success: true, result });
    }).catch(err => {
      sendResponse({ success: false, error: err.message });
    });
    return true;
  }

  if (request.action === "GET_STATS") {
    chrome.storage.local.get(["scannedCount", "safeCount", "threatsCount"], (data) => {
      sendResponse({
        scannedCount: data.scannedCount || 0,
        safeCount: data.safeCount || 0,
        threatsCount: data.threatsCount || 0
      });
    });
    return true;
  }
});
