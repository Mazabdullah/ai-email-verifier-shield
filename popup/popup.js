/**
 * AI Email Verifier & Phishing Shield - Popup Logic
 * Enhanced: No column gaps, verification columns placed at the front for instant visibility in Excel/Sheets!
 */

document.addEventListener("DOMContentLoaded", () => {
  // Navigation
  const tabButtons = document.querySelectorAll(".tab-btn");
  const tabContents = document.querySelectorAll(".tab-content");

  // Global Stats
  const statScanned = document.getElementById("statScanned");
  const statSafe = document.getElementById("statSafe");
  const statThreats = document.getElementById("statThreats");

  // --- TAB 1: BULK SHEET VERIFIER ELEMENTS ---
  const csvDropZone = document.getElementById("csvDropZone");
  const csvFileInput = document.getElementById("csvFileInput");
  const fileLoadedArea = document.getElementById("fileLoadedArea");
  const loadedFileName = document.getElementById("loadedFileName");
  const loadedRowCount = document.getElementById("loadedRowCount");
  const columnsCheckboxList = document.getElementById("columnsCheckboxList");
  const btnToggleAllCols = document.getElementById("btnToggleAllCols");
  const btnStartBulkVerify = document.getElementById("btnStartBulkVerify");

  const bulkProgressSection = document.getElementById("bulkProgressSection");
  const progressStatusText = document.getElementById("progressStatusText");
  const progressCountText = document.getElementById("progressCountText");
  const bulkProgressBar = document.getElementById("bulkProgressBar");
  const bulkCountTotal = document.getElementById("bulkCountTotal");
  const bulkCountValid = document.getElementById("bulkCountValid");
  const bulkCountRisky = document.getElementById("bulkCountRisky");
  const bulkCountInvalid = document.getElementById("bulkCountInvalid");
  const filterPills = document.querySelectorAll(".filter-pill");

  const bulkResultSection = document.getElementById("bulkResultSection");
  const resultsTableBody = document.getElementById("resultsTableBody");
  const btnDownloadCleanCsv = document.getElementById("btnDownloadCleanCsv");

  // State
  let parsedCsvData = [];
  let csvHeaders = [];
  let selectedColumnIndices = [];
  let verifiedResults = [];
  let currentFilter = "ALL";
  let allColsSelected = true;

  // --- TAB 2: SINGLE TESTER ELEMENTS ---
  const testSender = document.getElementById("testSender");
  const testSubject = document.getElementById("testSubject");
  const testBody = document.getElementById("testBody");
  const btnRunTest = document.getElementById("btnRunTest");
  const testResultBox = document.getElementById("testResultBox");
  const resultIcon = document.getElementById("resultIcon");
  const resultVerdict = document.getElementById("resultVerdict");
  const resultSafetyScore = document.getElementById("resultSafetyScore");
  const resultProgressBar = document.getElementById("resultProgressBar");
  const resultModelSource = document.getElementById("resultModelSource");
  const resultReasonsList = document.getElementById("resultReasonsList");

  // --- TAB 3: SETTINGS ELEMENTS ---
  const hfApiKey = document.getElementById("hfApiKey");
  const hfModel = document.getElementById("hfModel");
  const autoScanToggle = document.getElementById("autoScanToggle");
  const btnSaveSettings = document.getElementById("btnSaveSettings");
  const saveNotification = document.getElementById("saveNotification");

  // 1. Tab Switching
  tabButtons.forEach(btn => {
    btn.addEventListener("click", () => {
      tabButtons.forEach(b => b.classList.remove("active"));
      tabContents.forEach(c => c.classList.remove("active"));
      btn.classList.add("active");
      const targetTab = btn.getAttribute("data-tab");
      document.getElementById(targetTab).classList.add("active");
    });
  });

  // 2. Load Stats & Settings
  function loadGlobalData() {
    chrome.runtime.sendMessage({ action: "GET_STATS" }, response => {
      if (response) {
        statScanned.innerText = response.scannedCount || 0;
        statSafe.innerText = response.safeCount || 0;
        statThreats.innerText = response.threatsCount || 0;
      }
    });

    chrome.storage.local.get(["hfApiKey", "hfModel", "autoScanEnabled"], data => {
      if (data.hfApiKey) hfApiKey.value = data.hfApiKey;
      if (data.hfModel) hfModel.value = data.hfModel;
      if (data.autoScanEnabled !== undefined) {
        autoScanToggle.checked = data.autoScanEnabled;
      }
    });
  }

  loadGlobalData();

  // 3. Settings Save
  btnSaveSettings.addEventListener("click", () => {
    chrome.storage.local.set({
      hfApiKey: hfApiKey.value.trim(),
      hfModel: hfModel.value.trim() || "wesleysurber/bert-base-uncased-phishing-email-detection",
      autoScanEnabled: autoScanToggle.checked
    }, () => {
      saveNotification.style.display = "block";
      setTimeout(() => { saveNotification.style.display = "none"; }, 2500);
    });
  });

  // --- 4. CSV BULK VERIFIER LOGIC ---

  csvDropZone.addEventListener("click", () => csvFileInput.click());

  csvDropZone.addEventListener("dragover", e => {
    e.preventDefault();
    csvDropZone.classList.add("dragover");
  });

  csvDropZone.addEventListener("dragleave", () => {
    csvDropZone.classList.remove("dragover");
  });

  csvDropZone.addEventListener("drop", e => {
    e.preventDefault();
    csvDropZone.classList.remove("dragover");
    if (e.dataTransfer.files.length > 0) {
      handleCsvFile(e.dataTransfer.files[0]);
    }
  });

  csvFileInput.addEventListener("change", e => {
    if (e.target.files.length > 0) {
      handleCsvFile(e.target.files[0]);
    }
  });

  // RFC 4180 CSV parser
  function parseCSV(text) {
    const lines = text.split(/\r\n|\n/).filter(line => line.trim().length > 0);
    const result = [];
    for (const line of lines) {
      const row = [];
      let inQuotes = false;
      let field = "";
      for (let i = 0; i < line.length; i++) {
        const char = line[i];
        if (char === '"') {
          inQuotes = !inQuotes;
        } else if (char === ',' && !inQuotes) {
          row.push(field.trim());
          field = "";
        } else {
          field += char;
        }
      }
      row.push(field.trim());
      result.push(row);
    }

    // Clean ghost trailing empty columns
    if (result.length > 0) {
      let maxCols = 0;
      result.forEach(r => {
        // find last non-empty column
        let lastNonEmpty = r.length - 1;
        while (lastNonEmpty >= 0 && (!r[lastNonEmpty] || r[lastNonEmpty].trim() === "")) {
          lastNonEmpty--;
        }
        if (lastNonEmpty + 1 > maxCols) maxCols = lastNonEmpty + 1;
      });

      return result.map(r => {
        const trimmedRow = r.slice(0, maxCols);
        while (trimmedRow.length < maxCols) trimmedRow.push("");
        return trimmedRow;
      });
    }

    return result;
  }

  function handleCsvFile(file) {
    const reader = new FileReader();
    reader.onload = e => {
      const rawText = e.target.result;
      const rows = parseCSV(rawText);
      if (rows.length < 2) {
        alert("The uploaded file does not contain enough data rows.");
        return;
      }

      csvHeaders = rows[0];
      parsedCsvData = rows.slice(1);

      loadedFileName.innerText = file.name;
      loadedRowCount.innerText = `${parsedCsvData.length} records loaded`;

      // Render Multiple Column Checkboxes
      columnsCheckboxList.innerHTML = "";
      selectedColumnIndices = [];

      csvHeaders.forEach((header, idx) => {
        const lowerH = (header || "").toLowerCase();
        const isLikelyEmail = lowerH.includes("email") || lowerH.includes("mail") ||
                              lowerH.includes("founder") || lowerH.includes("ceo") ||
                              lowerH.includes("contact") || lowerH.includes("owner");

        const itemDiv = document.createElement("label");
        itemDiv.className = `column-checkbox-item ${isLikelyEmail ? "recommended" : ""}`;

        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.value = idx;
        chk.checked = isLikelyEmail;

        if (isLikelyEmail) {
          selectedColumnIndices.push(idx);
        }

        chk.addEventListener("change", updateSelectedColumns);

        const span = document.createElement("span");
        span.innerText = `Col ${idx + 1}: ${header || "Untitled"} ${isLikelyEmail ? "★" : ""}`;

        itemDiv.appendChild(chk);
        itemDiv.appendChild(span);
        columnsCheckboxList.appendChild(itemDiv);
      });

      if (selectedColumnIndices.length === 0 && csvHeaders.length > 0) {
        const firstChk = columnsCheckboxList.querySelector("input[type='checkbox']");
        if (firstChk) {
          firstChk.checked = true;
          selectedColumnIndices.push(0);
        }
      }

      fileLoadedArea.style.display = "flex";
      bulkProgressSection.style.display = "none";
      bulkResultSection.style.display = "none";
    };
    reader.readAsText(file);
  }

  function updateSelectedColumns() {
    const chks = columnsCheckboxList.querySelectorAll("input[type='checkbox']:checked");
    selectedColumnIndices = Array.from(chks).map(c => parseInt(c.value, 10));
  }

  btnToggleAllCols.addEventListener("click", () => {
    const chks = columnsCheckboxList.querySelectorAll("input[type='checkbox']");
    allColsSelected = !allColsSelected;
    chks.forEach(c => c.checked = allColsSelected);
    updateSelectedColumns();
    btnToggleAllCols.innerText = allColsSelected ? "Deselect All" : "Select All";
  });

  // Filter Pills
  filterPills.forEach(pill => {
    pill.addEventListener("click", () => {
      filterPills.forEach(p => p.classList.remove("active"));
      pill.classList.add("active");
      currentFilter = pill.getAttribute("data-filter");
      applyTableFilter();
    });
  });

  function applyTableFilter() {
    const rows = resultsTableBody.querySelectorAll("tr");
    rows.forEach(r => {
      const st = r.getAttribute("data-status");
      if (currentFilter === "ALL" || st === currentFilter) {
        r.style.display = "";
      } else {
        r.style.display = "none";
      }
    });
  }

  function verifyEmailPromise(email) {
    return new Promise(resolve => {
      if (!email || email.trim() === "" || email.toLowerCase() === "n/a" || email.toLowerCase() === "none") {
        resolve({
          email: email || "",
          status: "INVALID",
          score: 0,
          provider: "None",
          reason: "Empty or missing email entry"
        });
        return;
      }
      chrome.runtime.sendMessage({ action: "VERIFY_SINGLE_ADDRESS", email }, response => {
        if (response && response.success && response.result) {
          resolve(response.result);
        } else {
          resolve({
            email,
            status: "INVALID",
            score: 0,
            provider: "None",
            reason: "Lookup error"
          });
        }
      });
    });
  }

  async function verifyRowMultipleColumns(row) {
    const colResults = [];

    for (const colIdx of selectedColumnIndices) {
      const rawVal = (row[colIdx] || "").trim();
      if (rawVal) {
        const res = await verifyEmailPromise(rawVal);
        colResults.push({ colIndex: colIdx, colName: csvHeaders[colIdx], result: res });
      }
    }

    if (colResults.length === 0) {
      return {
        row,
        overallStatus: "INVALID",
        bestEmail: "",
        bestScore: 0,
        bestProvider: "None",
        bestReason: "No email address found in selected columns",
        colResults: []
      };
    }

    const validMatch = colResults.find(c => c.result.status === "VALID");
    const riskyMatch = colResults.find(c => c.result.status === "RISKY");

    if (validMatch) {
      return {
        row,
        overallStatus: "VALID",
        bestEmail: validMatch.result.email,
        bestScore: validMatch.result.score || 98,
        bestProvider: validMatch.result.provider || "Active Mail Server",
        bestReason: `Verified valid via [${validMatch.colName}]: ${validMatch.result.reason}`,
        colResults
      };
    } else if (riskyMatch) {
      return {
        row,
        overallStatus: "RISKY",
        bestEmail: riskyMatch.result.email,
        bestScore: riskyMatch.result.score || 65,
        bestProvider: riskyMatch.result.provider || "Role / Generic Server",
        bestReason: `Risky inbox via [${riskyMatch.colName}]: ${riskyMatch.result.reason}`,
        colResults
      };
    } else {
      const firstInvalid = colResults[0];
      return {
        row,
        overallStatus: "INVALID",
        bestEmail: firstInvalid.result.email,
        bestScore: firstInvalid.result.score || 0,
        bestProvider: firstInvalid.result.provider || "None",
        bestReason: firstInvalid.result.reason || "Invalid email / dead domain",
        colResults
      };
    }
  }

  // Start Batch Verification Process
  btnStartBulkVerify.addEventListener("click", async () => {
    if (parsedCsvData.length === 0) return;
    if (selectedColumnIndices.length === 0) {
      alert("Please check at least one column to verify.");
      return;
    }

    btnStartBulkVerify.disabled = true;
    bulkProgressSection.style.display = "flex";
    bulkResultSection.style.display = "none";
    resultsTableBody.innerHTML = "";
    verifiedResults = [];

    let countValid = 0;
    let countRisky = 0;
    let countInvalid = 0;
    const total = parsedCsvData.length;

    progressStatusText.innerText = "Verifying selected email columns...";
    bulkProgressBar.style.width = "0%";

    const batchSize = 8;
    for (let i = 0; i < total; i += batchSize) {
      const batchRows = parsedCsvData.slice(i, i + batchSize);
      const batchPromises = batchRows.map(row => verifyRowMultipleColumns(row));
      const batchResults = await Promise.all(batchPromises);

      for (const item of batchResults) {
        verifiedResults.push(item);
        if (item.overallStatus === "VALID") countValid++;
        else if (item.overallStatus === "RISKY") countRisky++;
        else countInvalid++;
      }

      const currentDone = verifiedResults.length;
      const pct = Math.round((currentDone / total) * 100);
      bulkProgressBar.style.width = `${pct}%`;
      progressCountText.innerText = `${currentDone} / ${total}`;
      bulkCountTotal.innerText = currentDone;
      bulkCountValid.innerText = countValid;
      bulkCountRisky.innerText = countRisky;
      bulkCountInvalid.innerText = countInvalid;
    }

    // Sort: VALID -> RISKY -> INVALID
    verifiedResults.sort((a, b) => {
      const rank = { "VALID": 1, "RISKY": 2, "INVALID": 3 };
      const rankDiff = (rank[a.overallStatus] || 4) - (rank[b.overallStatus] || 4);
      if (rankDiff !== 0) return rankDiff;
      return b.bestScore - a.bestScore;
    });

    // Populate Sorted Table
    resultsTableBody.innerHTML = "";
    verifiedResults.forEach(item => appendTableRow(item));

    progressStatusText.innerText = "All emails verified & sorted by priority!";
    btnStartBulkVerify.disabled = false;
    bulkResultSection.style.display = "flex";
    applyTableFilter();
    loadGlobalData();
  });

  function appendTableRow(item) {
    const tr = document.createElement("tr");
    tr.setAttribute("data-status", item.overallStatus);

    let rowClass = "row-valid";
    let tagClass = "tag-valid";

    if (item.overallStatus === "RISKY") {
      rowClass = "row-risky";
      tagClass = "tag-risky";
    } else if (item.overallStatus === "INVALID") {
      rowClass = "row-invalid";
      tagClass = "tag-invalid";
    }

    tr.className = rowClass;

    tr.innerHTML = `
      <td title="${item.bestEmail}" style="max-width: 130px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500;">${item.bestEmail || "—"}</td>
      <td><span class="badge-tag ${tagClass}">${item.overallStatus}</span></td>
      <td title="${item.bestReason}" style="max-width: 120px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${item.bestProvider || "None"}</td>
      <td><b>${item.bestScore}%</b></td>
    `;
    resultsTableBody.appendChild(tr);

    if (currentFilter !== "ALL" && item.overallStatus !== currentFilter) {
      tr.style.display = "none";
    }
  }

  // --- SMART EXPORT (VERIFICATION COLUMNS AT THE FRONT / NO GAPS) ---
  btnDownloadCleanCsv.addEventListener("click", () => {
    if (verifiedResults.length === 0) return;

    // Place key verification columns at the very FRONT (Col A, B, C, D) so user sees them immediately!
    const frontHeaders = [
      "Verification_Status",
      "Verified_Email",
      "Deliverability_Score",
      "Mail_Server",
      "Verification_Details"
    ];

    const outputHeaders = [...frontHeaders, ...csvHeaders];
    const outputRows = [outputHeaders.map(escapeCsvField).join(",")];

    for (const item of verifiedResults) {
      const statusIcon = item.overallStatus === "VALID" ? "🟢 VALID" : (item.overallStatus === "RISKY" ? "🟡 RISKY" : "🔴 INVALID");
      
      const frontValues = [
        statusIcon,
        item.bestEmail || "",
        `${item.bestScore}%`,
        item.bestProvider || "None",
        item.bestReason || ""
      ];

      // Combine: [Front verification columns] + [Original row data]
      const fullRow = [...frontValues, ...item.row];
      outputRows.push(fullRow.map(escapeCsvField).join(","));
    }

    const csvContent = "data:text/csv;charset=utf-8," + encodeURIComponent(outputRows.join("\n"));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", csvContent);
    downloadAnchor.setAttribute("download", `clean_verified_${loadedFileName.innerText || "leads.csv"}`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  });

  function escapeCsvField(val) {
    const str = (val === null || val === undefined) ? "" : String(val);
    if (str.includes(",") || str.includes('"') || str.includes("\n")) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  }

  // --- 5. SINGLE EMAIL TESTER LOGIC ---
  btnRunTest.addEventListener("click", () => {
    const sender = testSender.value.trim();
    const subject = testSubject.value.trim();
    const body = testBody.value.trim();

    if (!body && !subject) {
      alert("Please enter some email content or a subject line to verify.");
      return;
    }

    let senderName = sender;
    let senderEmail = sender;
    const emailMatch = sender.match(/<([^>]+)>/) || sender.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    if (emailMatch) {
      senderEmail = emailMatch[1];
    }

    const urlRegex = /(https?:\/\/[^\s]+)/g;
    const extractedUrls = body.match(urlRegex) || [];
    const links = extractedUrls.map(url => ({ href: url, text: url }));

    btnRunTest.disabled = true;
    btnRunTest.innerHTML = `<span class="btn-text">Analyzing with AI...</span>`;

    chrome.runtime.sendMessage({
      action: "VERIFY_EMAIL",
      emailData: {
        senderName,
        senderEmail,
        subject,
        body,
        links
      }
    }, response => {
      btnRunTest.disabled = false;
      btnRunTest.innerHTML = `<span class="btn-text">Verify Email with AI</span>`;

      if (response && response.success && response.result) {
        const res = response.result;
        displayResult(res);
        loadGlobalData();
      } else {
        alert("Verification failed: " + (response ? response.error : "Unknown error"));
      }
    });
  });

  function displayResult(res) {
    testResultBox.style.display = "flex";
    const colorConfig = {
      green: { icon: "🛡️", color: "#10b981" },
      yellow: { icon: "⚠️", color: "#f59e0b" },
      red: { icon: "🚨", color: "#ef4444" }
    };
    const cfg = colorConfig[res.badgeColor] || colorConfig.green;

    resultIcon.innerText = cfg.icon;
    resultVerdict.innerText = res.statusText;
    resultVerdict.style.color = cfg.color;
    resultSafetyScore.innerText = `Safety Score: ${res.safetyScore}%`;
    resultProgressBar.style.width = `${res.safetyScore}%`;
    resultProgressBar.style.background = cfg.color;
    resultModelSource.innerText = `Source: ${res.aiSource}`;

    resultReasonsList.innerHTML = res.reasons.map(r => `<li>${r}</li>`).join("");
  }
});
