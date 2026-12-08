(() => {
  function analyzeAnchors(root) {
    const anchors = Array.from(root.querySelectorAll("a[href]"));
    const links = [];
    const flaggedLinks = [];

    for (const anchor of anchors) {
      const href = anchor.href;
      if (!href) continue;

      links.push(href);

      if (typeof analyzeUrl === "function") {
        const analysis = analyzeUrl(href);
        if (analysis.suspicious) {
          flaggedLinks.push(analysis);
          anchor.classList.add("scamiq-flagged");
        }
      }
    }

    return { links, flaggedLinks };
  }

  function showWarningBanner(flaggedLinks, risk, mlResult) {
    const hasRuleWarning = risk.score >= 30 || flaggedLinks.length > 0;
    const hasMlResult = mlResult && Object.prototype.hasOwnProperty.call(mlResult, "ml_score");
    if ((!hasRuleWarning && !hasMlResult) || !document.body) {
      return;
    }

    const existingBanner = document.getElementById("scamiq-warning-banner");
    if (existingBanner) {
      existingBanner.remove();
    }

    const banner = document.createElement("div");
    banner.id = "scamiq-warning-banner";
    banner.className = "scamiq-banner";
    banner.setAttribute("role", "alert");

    const content = document.createElement("div");
    content.className = "scamiq-banner-content";

    const headerRow = document.createElement("div");
    headerRow.className = "scamiq-banner-header";

    const message = document.createElement("span");
    message.className = "scamiq-banner-text";
    if (hasRuleWarning) {
      const count = flaggedLinks.length;
      message.textContent = `ScamIQ Warning: ${count} suspicious ${count === 1 ? "link" : "links"} detected`;
      headerRow.appendChild(message);

      const levelBadge = document.createElement("span");
      const levelClass = `scamiq-level-${risk.level.toLowerCase()}`;
      levelBadge.className = `scamiq-level-badge ${levelClass}`;
      levelBadge.textContent = `Risk: ${risk.score}/100 (${risk.level})`;
      headerRow.appendChild(levelBadge);
    } else {
      message.textContent = "ScamIQ Analysis";
      headerRow.appendChild(message);
    }
    content.appendChild(headerRow);

    if (hasRuleWarning && risk.reasons.length > 0) {
      const reasonsList = document.createElement("ul");
      reasonsList.className = "scamiq-reasons";
      for (const reason of risk.reasons.slice(0, 3)) {
        const item = document.createElement("li");
        item.textContent = reason;
        reasonsList.appendChild(item);
      }
      content.appendChild(reasonsList);
    }

    if (hasRuleWarning && risk.tips.length > 0) {
      const tipEl = document.createElement("div");
      tipEl.className = "scamiq-tip";
      tipEl.textContent = `Tip: ${risk.tips[0]}`;
      content.appendChild(tipEl);
    }

    if (hasMlResult) {
      const scoreEl = document.createElement("div");
      scoreEl.textContent = `ML spam probability: ${Math.round(Number(mlResult.ml_score) * 100)}%`;
      content.appendChild(scoreEl);

      if (Array.isArray(mlResult.top_terms) && mlResult.top_terms.length > 0) {
        const termsEl = document.createElement("div");
        termsEl.textContent = `Key terms: ${mlResult.top_terms.join(", ")}`;
        content.appendChild(termsEl);
      }
    }

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "scamiq-dismiss";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", () => {
      banner.remove();
    });

    banner.appendChild(content);
    banner.appendChild(dismissBtn);
    document.body.prepend(banner);
  }

  function sendPageData(payload) {
    chrome.runtime.sendMessage(
      {
        type: "PAGE_DATA",
        payload
      },
      (response) => {
        if (chrome.runtime.lastError) {
          console.error("Failed to send page payload:", chrome.runtime.lastError.message);
          return;
        }
        console.log("Page payload acknowledged by background:", response);
      }
    );
  }

  let latestAnalysisRequest = 0;

  function analyzeText(visibleText, flaggedLinks, risk) {
    const requestId = ++latestAnalysisRequest;
    chrome.runtime.sendMessage(
      {
        type: "ANALYZE_TEXT",
        text: visibleText
      },
      (response) => {
        if (chrome.runtime.lastError || requestId !== latestAnalysisRequest) {
          return;
        }
        if (response && !response.error && Object.prototype.hasOwnProperty.call(response, "ml_score")) {
          const existingBanner = document.getElementById("scamiq-warning-banner");
          if (existingBanner) {
            const content = existingBanner.querySelector(".scamiq-banner-content");
            if (content) {
              const scoreEl = document.createElement("div");
              scoreEl.textContent = `ML spam probability: ${Math.round(Number(response.ml_score) * 100)}%`;
              content.appendChild(scoreEl);

              if (Array.isArray(response.top_terms) && response.top_terms.length > 0) {
                const termsEl = document.createElement("div");
                termsEl.textContent = `Key terms: ${response.top_terms.join(", ")}`;
                content.appendChild(termsEl);
              }
            }
          } else {
            showWarningBanner(flaggedLinks, risk, response);
          }
        }
      }
    );
  }

  function runGenericExtraction() {
    const visibleText = document.body ? document.body.innerText.trim() : "";
    const { links, flaggedLinks } = analyzeAnchors(document);

    const risk = typeof assessRisk === "function"
      ? assessRisk(flaggedLinks, visibleText)
      : { score: 0, level: "Low", reasons: [], tips: [] };

    showWarningBanner(flaggedLinks, risk);
    analyzeText(visibleText, flaggedLinks, risk);

    sendPageData({
      url: window.location.href,
      title: document.title,
      visibleText,
      links,
      flaggedLinks,
      risk
    });
  }

  function setupGmailObserver() {
    if (!document.body) return;

    let debounceTimer = null;
    let lastMessageSignature = "";

    function inspectOpenGmailMessage() {
      const bodyCandidates = Array.from(document.querySelectorAll("div.a3s"));
      const bodyEl = bodyCandidates.find((el) => el.offsetParent !== null) || bodyCandidates[0];
      if (!bodyEl) return;

      const subjectEl = document.querySelector("h2.hP");
      const subject = subjectEl && subjectEl.textContent ? subjectEl.textContent.trim() : "";

      const senderEl = document.querySelector("span.gD");
      const sender = senderEl
        ? (senderEl.getAttribute("email") || (senderEl.textContent ? senderEl.textContent.trim() : ""))
        : "";

      const rawBodyText = bodyEl.innerText ? bodyEl.innerText.trim() : "";
      const visibleText = rawBodyText.slice(0, 5000);

      const signature = `${subject}\n${sender}\n${visibleText.slice(0, 200)}`;
      if (signature === lastMessageSignature) {
        return;
      }
      lastMessageSignature = signature;

      const { links, flaggedLinks } = analyzeAnchors(bodyEl);

      const risk = typeof assessRisk === "function"
        ? assessRisk(flaggedLinks, visibleText)
        : { score: 0, level: "Low", reasons: [], tips: [] };

      showWarningBanner(flaggedLinks, risk);
      analyzeText(visibleText, flaggedLinks, risk);

      sendPageData({
        url: window.location.href,
        title: document.title,
        visibleText,
        links,
        flaggedLinks,
        risk,
        source: "gmail",
        subject,
        sender
      });
    }

    function scheduleInspection() {
      if (debounceTimer !== null) {
        clearTimeout(debounceTimer);
      }
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        inspectOpenGmailMessage();
      }, 800);
    }

    const observer = new MutationObserver(() => {
      scheduleInspection();
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true
    });

    scheduleInspection();
  }

  if (window.location.hostname === "mail.google.com") {
    setupGmailObserver();
  } else {
    runGenericExtraction();
  }
})();
