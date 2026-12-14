/**
 * FraudLink Detector — Frontend Controller
 *
 * Connects to the Python Flask backend (`GET /api/health`, `POST /api/analyze`)
 * using fetch(). Never runs local dummy detection and never opens URLs.
 */

(() => {
  "use strict";

  const DEFAULT_API_BASE = "https://fraudlinkdetector.onrender.com";
  const STORAGE_KEY = "fraudlink_api_base";
  const RING_CIRCUMFERENCE = 2 * Math.PI * 50; // matches r="50" in index.html

  // Demo sample inputs (analyzed by the real Flask backend when submitted)
  const DEMO_SAMPLES = {
    "bank-kyc": {
      url: "http://sbi-kyc-update-alert.xyz/verify-otp",
      message:
        "URGENT: Your bank account will be blocked within 24 hours! Verify your KYC and enter OTP immediately at http://sbi-kyc-update-alert.xyz/verify-otp",
    },
    "prize-shortlink": {
      url: "https://bit.ly/claim-reward-now",
      message:
        "Congratulations!! You have won a free gift voucher! Claim your prize before it expires today: https://bit.ly/claim-reward-now",
    },
    "fake-delivery": {
      url: "http://fedex-parcel-customs-fee.top/redelivery?track=9821",
      message:
        "Dear Customer, your package is held due to an unpaid customs fee. Pay $1.99 for redelivery here: http://fedex-parcel-customs-fee.top/redelivery?track=9821",
    },
    "safe-wiki": {
      url: "https://www.wikipedia.org/wiki/Phishing",
      message:
        "Here is the Wikipedia article on phishing awareness we discussed in class: https://www.wikipedia.org/wiki/Phishing",
    },
  };

  // DOM References
  const form = document.getElementById("analyze-form");
  const urlInput = document.getElementById("url-input");
  const messageInput = document.getElementById("message-input");
  const charCounter = document.getElementById("char-counter");
  const analyzeBtn = document.getElementById("analyze-btn");
  const btnSpinner = document.getElementById("btn-spinner");
  const btnLabel = document.getElementById("btn-label");
  const clearBtn = document.getElementById("clear-btn");

  const errorBanner = document.getElementById("error-banner");
  const errorMessageEl = document.getElementById("error-message");

  const apiStatusBadge = document.getElementById("api-status-badge");
  const apiStatusText = document.getElementById("api-status-text");
  const apiUrlInput = document.getElementById("api-url-input");
  const saveApiBtn = document.getElementById("save-api-btn");

  const emptyState = document.getElementById("empty-state");
  const loadingState = document.getElementById("loading-state");
  const resultsContent = document.getElementById("results-content");
  const analysisTypeTag = document.getElementById("analysis-type-tag");

  const verdictBanner = document.getElementById("verdict-banner");
  const riskBadge = document.getElementById("risk-badge");
  const verdictTitle = document.getElementById("verdict-title");
  const verdictExplanation = document.getElementById("verdict-explanation");
  const scoreRingProgress = document.getElementById("score-ring-progress");
  const scoreValue = document.getElementById("score-value");

  const urlsBlock = document.getElementById("urls-block");
  const analyzedUrlsList = document.getElementById("analyzed-urls-list");
  const indicatorCount = document.getElementById("indicator-count");
  const indicatorsList = document.getElementById("indicators-list");
  const recommendationsList = document.getElementById("recommendations-list");
  const disclaimerText = document.getElementById("disclaimer-text");

  const sampleButtons = document.querySelectorAll(".sample-chip");

  function getApiBase() {
    const saved = localStorage.getItem(STORAGE_KEY);
    const configured =
      typeof window.FRAUDLINK_API_BASE === "string" ? window.FRAUDLINK_API_BASE : "";
    return (saved || configured || DEFAULT_API_BASE).replace(/\/+$/, "");
  }

  function setApiBase(newUrl) {
    const cleaned = newUrl.trim().replace(/\/+$/, "");
    if (!cleaned) {
      localStorage.removeItem(STORAGE_KEY);
      const fallback =
        (typeof window.FRAUDLINK_API_BASE === "string" && window.FRAUDLINK_API_BASE) ||
        DEFAULT_API_BASE;
      apiUrlInput.value = fallback;
      hideError();
      return fallback;
    }

    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("Protocol must be http or https");
      }
    } catch (_err) {
      showError("Please enter a valid backend URL starting with http:// or https://");
      return null;
    }

    hideError();
    localStorage.setItem(STORAGE_KEY, cleaned);
    apiUrlInput.value = cleaned;
    return cleaned;
  }

  function showError(msg) {
    errorMessageEl.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function hideError() {
    errorBanner.classList.add("hidden");
    errorMessageEl.textContent = "";
  }

  function updateCharCounter() {
    const len = messageInput.value.length;
    charCounter.textContent = `${len.toLocaleString()} / 10,000 characters`;
  }

  function setLoadingState(isLoading) {
    analyzeBtn.disabled = isLoading;
    if (isLoading) {
      btnSpinner.classList.remove("hidden");
      btnLabel.textContent = "Analyzing...";
      emptyState.classList.add("hidden");
      resultsContent.classList.add("hidden");
      loadingState.classList.remove("hidden");
    } else {
      btnSpinner.classList.add("hidden");
      btnLabel.textContent = "Analyze Now";
      loadingState.classList.add("hidden");
    }
  }

  async function checkBackendHealth() {
    const apiBase = getApiBase();
    apiStatusBadge.className = "status-pill status-checking";
    apiStatusText.textContent = "Checking backend...";

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);

    try {
      const response = await fetch(`${apiBase}/api/health`, {
        method: "GET",
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      if (data && data.status === "ok") {
        apiStatusBadge.className = "status-pill status-online";
        apiStatusText.textContent = "Backend Connected";
      } else {
        throw new Error("Unexpected health response");
      }
    } catch (_err) {
      apiStatusBadge.className = "status-pill status-offline";
      apiStatusText.textContent = "Backend Offline";
    } finally {
      clearTimeout(timeoutId);
    }
  }

  function mapClassificationDisplay(data) {
    const classification = data.classification || "";
    if (classification === "potentially_fraudulent" || data.risk_level === "High Risk") {
      return {
        toneClass: "tone-high",
        badgeText: "High Risk",
        headline: "Potential Fraud Detected",
      };
    }
    if (classification === "suspicious" || data.risk_level === "Suspicious") {
      return {
        toneClass: "tone-medium",
        badgeText: "Suspicious",
        headline: "Suspicious Signals Found",
      };
    }
    return {
      toneClass: "tone-low",
      badgeText: "Low Risk",
      headline: "Appears Safe (No Obvious Fraud Indicators)",
    };
  }

  function renderResults(data) {
    const display = mapClassificationDisplay(data);
    const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));

    verdictBanner.className = `verdict-banner ${display.toneClass}`;
    riskBadge.textContent = display.badgeText;
    verdictTitle.textContent = display.headline;
    verdictExplanation.textContent = data.explanation || "";

    scoreValue.textContent = String(score);
    const offset = RING_CIRCUMFERENCE * (1 - score / 100);
    scoreRingProgress.style.strokeDasharray = String(RING_CIRCUMFERENCE);
    scoreRingProgress.style.strokeDashoffset = String(offset);

    analysisTypeTag.classList.remove("hidden");
    analysisTypeTag.textContent =
      data.analysis_type === "rule-based" ? "Rule-Based Engine" : "Backend Analysis";

    // Render inspected URLs safely as non-clickable plain text
    analyzedUrlsList.replaceChildren();
    const urls = Array.isArray(data.analyzed_urls) ? data.analyzed_urls : [];
    if (urls.length > 0) {
      urlsBlock.classList.remove("hidden");
      urls.forEach((u) => {
        const li = document.createElement("li");
        li.className = "url-item";
        li.textContent = u;
        analyzedUrlsList.appendChild(li);
      });
    } else {
      urlsBlock.classList.add("hidden");
    }

    // Render detected indicators safely using textContent
    indicatorsList.replaceChildren();
    const indicators = Array.isArray(data.indicators) ? data.indicators : [];
    indicatorCount.textContent = `${indicators.length} found`;

    if (indicators.length === 0) {
      const emptyLi = document.createElement("li");
      emptyLi.className = "indicator-empty";
      emptyLi.textContent =
        "No known phishing or scam indicators matched our built-in rules. Always verify unexpected links before trusting them.";
      indicatorsList.appendChild(emptyLi);
    } else {
      indicators.forEach((item) => {
        const severity = ["high", "medium", "low"].includes(item.severity)
          ? item.severity
          : "medium";

        const li = document.createElement("li");
        li.className = `indicator-item sev-${severity}`;

        const top = document.createElement("div");
        top.className = "indicator-top";

        const title = document.createElement("span");
        title.className = "indicator-title";
        title.textContent = item.title || "Suspicious Indicator";

        const meta = document.createElement("div");
        meta.className = "indicator-meta";

        const sevTag = document.createElement("span");
        sevTag.className = `sev-tag sev-${severity}`;
        sevTag.textContent = severity;

        const ptsTag = document.createElement("span");
        ptsTag.className = "pts-tag";
        ptsTag.textContent = `+${Number(item.points) || 0} pts`;

        meta.appendChild(sevTag);
        meta.appendChild(ptsTag);

        top.appendChild(title);
        top.appendChild(meta);

        const detail = document.createElement("p");
        detail.className = "indicator-detail";
        detail.textContent = item.detail || "";

        li.appendChild(top);
        li.appendChild(detail);
        indicatorsList.appendChild(li);
      });
    }

    // Render safety recommendations
    recommendationsList.replaceChildren();
    const recs = Array.isArray(data.recommendations) ? data.recommendations : [];
    recs.forEach((tip) => {
      const li = document.createElement("li");
      li.className = "rec-item";

      const bullet = document.createElement("span");
      bullet.className = "rec-bullet";
      bullet.textContent = "✓";

      const text = document.createElement("span");
      text.textContent = tip;

      li.appendChild(bullet);
      li.appendChild(text);
      recommendationsList.appendChild(li);
    });

    disclaimerText.textContent =
      data.disclaimer ||
      "This uses rule-based cybersecurity checks (not Machine Learning) and never guarantees that a link is 100% safe.";

    emptyState.classList.add("hidden");
    resultsContent.classList.remove("hidden");
  }

  async function runAnalysis() {
    hideError();

    const url = urlInput.value.trim();
    const message = messageInput.value.trim();

    if (!url && !message) {
      showError("Please enter a suspicious URL, paste a message, or click a Demo Sample.");
      return;
    }

    if (url && /\s/.test(url)) {
      showError("The URL field cannot contain spaces. Example: https://example.com");
      return;
    }

    setLoadingState(true);

    const apiBase = getApiBase();
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 12000);

    try {
      const response = await fetch(`${apiBase}/api/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          url: url || null,
          message: message || null,
        }),
        signal: controller.signal,
      });

      let payload = null;
      try {
        payload = await response.json();
      } catch (_parseErr) {
        payload = null;
      }

      if (!response.ok) {
        const serverError =
          (payload && payload.error) || `Backend returned error (HTTP ${response.status}).`;
        throw new Error(serverError);
      }

      if (!payload || typeof payload.risk_score === "undefined") {
        throw new Error("Received an unexpected response format from the backend.");
      }

      renderResults(payload);
      apiStatusBadge.className = "status-pill status-online";
      apiStatusText.textContent = "Backend Connected";
    } catch (err) {
      emptyState.classList.remove("hidden");
      resultsContent.classList.add("hidden");

      if (err.name === "AbortError") {
        showError("Request timed out. Make sure your Flask backend is running.");
      } else if (err instanceof TypeError) {
        apiStatusBadge.className = "status-pill status-offline";
        apiStatusText.textContent = "Backend Offline";
        showError(
          `Could not connect to the Flask backend at ${apiBase}. Make sure 'python app.py' is running.`
        );
      } else {
        showError(err.message || "Failed to analyze input.");
      }
    } finally {
      clearTimeout(timeoutId);
      setLoadingState(false);
    }
  }

  // Event Listeners
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runAnalysis();
  });

  messageInput.addEventListener("input", updateCharCounter);

  clearBtn.addEventListener("click", () => {
    urlInput.value = "";
    messageInput.value = "";
    updateCharCounter();
    hideError();
    resultsContent.classList.add("hidden");
    analysisTypeTag.classList.add("hidden");
    emptyState.classList.remove("hidden");
  });

  sampleButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (analyzeBtn.disabled) return;
      const key = btn.getAttribute("data-sample");
      const sample = DEMO_SAMPLES[key];
      if (!sample) return;

      urlInput.value = sample.url;
      messageInput.value = sample.message;
      updateCharCounter();
      hideError();
      runAnalysis();
    });
  });

  saveApiBtn.addEventListener("click", () => {
    const updated = setApiBase(apiUrlInput.value);
    if (updated) {
      checkBackendHealth();
    }
  });

  // Initialize on page load
  apiUrlInput.value = getApiBase();
  updateCharCounter();
  checkBackendHealth();
})();
