# 🛡️ AI Email Verifier & Phishing Shield (Chrome Extension)

An all-in-one email security & bulk list verification Chrome & Edge extension (Manifest V3) powered by **Hugging Face AI Transformers**, **DNS MX Lookups (DoH)**, and neural heuristics.

---

## ✨ Key Capabilities

1. **📂 Bulk Sheet & CSV List Cleaner (NEW)**:
   * Drag & drop any `.csv` or email list.
   * Auto-detects the email column.
   * Runs real-time DNS MX lookups, disposable email checks, role account filters, and deliverability scoring.
   * **1-Click Export**: Downloads clean, verified CSV with deliverability status, mail server, and risk reasons.
2. **🛡️ 3-Layer Phishing & Scam Shield**:
   * 🤖 **Hugging Face AI Model**: Intent, urgency, panic, and scam cues classifier (BERT/RoBERTa).
   * 🔗 **Fake Link & Hidden Destination Detector**: Identifies anchor text mismatches, direct IP URLs, and risky TLDs.
   * 🏢 **Brand Spoofing & Lookalike Verifier**: Detects typosquatting (`paypa1.com`, `g00gle.com`).
3. **⚡ Gmail & Outlook Auto-Scanner**:
   * Injects an interactive security badge directly into opened emails.
4. **🧪 Instant Single Tester**:
   * Test any single message or address directly inside the popup.

---

## 🚀 How to Install & Test

1. Open **Chrome** or **Edge** and visit `chrome://extensions/`.
2. Enable **"Developer mode"** (top-right toggle).
3. Click **"Load unpacked"** and select the cloned `ai-email-verifier-shield` project folder.
4. Open the extension popup from your toolbar:
   * Go to **"📂 Bulk Sheet"** tab.
   * Drag and drop the included `sample_leads.csv` file into the drop zone.
   * Click **"🚀 Start Bulk Verification"** to watch live verification with green, yellow, and red status tags!
   * Click **"📥 Download Clean CSV"** to export results.
