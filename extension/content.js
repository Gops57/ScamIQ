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

  function appendMlDetails(content, mlResult) {
    const headerRow = content.querySelector(".scamiq-banner-header");
    const hasMlResult = mlResult && Object.prototype.hasOwnProperty.call(mlResult, "ml_score");
    if (!hasMlResult || !headerRow) {
      return;
    }

    const scoreEl = document.createElement("div");
    scoreEl.textContent = `ML spam probability: ${Math.round(Number(mlResult.ml_score) * 100)}%`;
    content.insertBefore(scoreEl, headerRow.nextSibling);

    let insertAfter = scoreEl;
    if (Array.isArray(mlResult.top_terms) && mlResult.top_terms.length > 0) {
      const termsEl = document.createElement("div");
      termsEl.className = "scamiq-key-terms";
      termsEl.textContent = `Key terms: ${mlResult.top_terms.join(", ")}`;
      content.insertBefore(termsEl, insertAfter.nextSibling);
      insertAfter = termsEl;
    }

    if (Array.isArray(mlResult.regional_hits)) {
      const matchedPhrases = mlResult.regional_hits.filter(
        (phrase) => typeof phrase === "string"
      );
      const regionalEl = document.createElement("div");
      regionalEl.className = "scamiq-regional";
      regionalEl.textContent = `Regional scam phrases: ${matchedPhrases.length}`;
      content.insertBefore(regionalEl, insertAfter.nextSibling);
      insertAfter = regionalEl;

      if (matchedPhrases.length > 0) {
        const phrasesEl = document.createElement("div");
        phrasesEl.className = "scamiq-regional-matches";
        phrasesEl.textContent = `Matched phrases: ${matchedPhrases.slice(0, 3).join(", ")}`;
        content.insertBefore(phrasesEl, insertAfter.nextSibling);
      }
    }
  }

  function appendThreatDetails(content, maliciousCount) {
    const existingThreatEl = content.querySelector(".scamiq-threat-intel");
    if (existingThreatEl) {
      existingThreatEl.remove();
    }
    if (maliciousCount <= 0) {
      return;
    }

    const threatEl = document.createElement("div");
    threatEl.className = "scamiq-threat-intel";
    threatEl.textContent = `Threat intel matches: ${maliciousCount}`;

    const regionalMatchesEl = content.querySelector(".scamiq-regional-matches");
    if (regionalMatchesEl) {
      content.insertBefore(threatEl, regionalMatchesEl.nextSibling);
      return;
    }

    const regionalEl = content.querySelector(".scamiq-regional");
    if (regionalEl) {
      content.insertBefore(threatEl, regionalEl.nextSibling);
      return;
    }

    const keyTermsEl = content.querySelector(".scamiq-key-terms");
    if (keyTermsEl) {
      content.insertBefore(threatEl, keyTermsEl.nextSibling);
      return;
    }

    const headerRow = content.querySelector(".scamiq-banner-header");
    content.insertBefore(threatEl, headerRow.nextSibling);
  }

  function showWarningBanner(flaggedLinks, risk, mlResult, ruleRisk = risk) {
    const hasRuleWarning = ruleRisk.score >= 30 || flaggedLinks.length > 0;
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
    } else {
      message.textContent = "ScamIQ Analysis";
      headerRow.appendChild(message);
    }

    if (hasRuleWarning || hasMlResult) {
      const levelBadge = document.createElement("span");
      const levelClass = `scamiq-level-${risk.level.toLowerCase()}`;
      levelBadge.className = `scamiq-level-badge ${levelClass}`;
      levelBadge.textContent = `Risk: ${risk.score}/100 (${risk.level})`;
      headerRow.appendChild(levelBadge);
    }
    content.appendChild(headerRow);

    if (hasMlResult) {
      appendMlDetails(content, mlResult);
    }

    if (hasRuleWarning && ruleRisk.reasons.length > 0) {
      const reasonsList = document.createElement("ul");
      reasonsList.className = "scamiq-reasons";
      for (const reason of ruleRisk.reasons.slice(0, 3)) {
        const item = document.createElement("li");
        item.textContent = reason;
        reasonsList.appendChild(item);
      }
      content.appendChild(reasonsList);
    }

    if (hasRuleWarning && ruleRisk.tips.length > 0) {
      const tipEl = document.createElement("div");
      tipEl.className = "scamiq-tip";
      tipEl.textContent = `Tip: ${ruleRisk.tips[0]}`;
      content.appendChild(tipEl);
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
          const regionalHits = Array.isArray(response.regional_hits)
            ? response.regional_hits.filter((phrase) => typeof phrase === "string")
            : [];
          const regionalPoints = Math.min(20, 10 * regionalHits.length);

          const updateFinalResult = (threatPoints, maliciousCount, updateDetails = true) => {
            const finalScore = Math.min(
              100,
              Math.round(
                risk.score * 0.6 +
                Number(response.ml_score) * 100 * 0.4 +
                regionalPoints +
                threatPoints
              )
            );
            const finalLevel = finalScore >= 60 ? "High" : finalScore >= 30 ? "Medium" : "Low";
            const finalRisk = { ...risk, score: finalScore, level: finalLevel };
            const existingBanner = document.getElementById("scamiq-warning-banner");
            if (existingBanner) {
              const content = existingBanner.querySelector(".scamiq-banner-content");
              if (content) {
                let levelBadge = content.querySelector(".scamiq-level-badge");
                if (!levelBadge) {
                  levelBadge = document.createElement("span");
                  levelBadge.className = "scamiq-level-badge";
                  content.querySelector(".scamiq-banner-header").appendChild(levelBadge);
                }
                levelBadge.className = `scamiq-level-badge scamiq-level-${finalLevel.toLowerCase()}`;
                levelBadge.textContent = `Risk: ${finalScore}/100 (${finalLevel})`;
                if (updateDetails) {
                  appendMlDetails(content, response);
                }
                appendThreatDetails(content, maliciousCount);
              }
            } else {
              showWarningBanner(flaggedLinks, finalRisk, response, risk);
              if (maliciousCount > 0) {
                const banner = document.getElementById("scamiq-warning-banner");
                const content = banner && banner.querySelector(".scamiq-banner-content");
                if (content) {
                  appendThreatDetails(content, maliciousCount);
                }
              }
            }
          };

          updateFinalResult(0, 0);

          const urls = flaggedLinks
            .map((link) => link && link.href)
            .filter((url) => typeof url === "string")
            .slice(0, 50);

          chrome.runtime.sendMessage(
            {
              type: "CHECK_THREATS",
              urls
            },
            (threatResponse) => {
              if (chrome.runtime.lastError || requestId !== latestAnalysisRequest) {
                return;
              }
              if (!threatResponse || threatResponse.error) {
                return;
              }

              const results = Array.isArray(threatResponse.results)
                ? threatResponse.results
                : [];
              const maliciousCount = results.filter((result) =>
                result && result.malicious === true
              ).length;
              const threatPoints = Math.min(30, 15 * maliciousCount);
              updateFinalResult(threatPoints, maliciousCount, false);
            }
          );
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
