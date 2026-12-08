chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === "PAGE_DATA") {
    console.log("Received page payload:", message.payload, "from tab:", sender.tab?.id);
    sendResponse({
      ok: true,
      textLength: message.payload?.visibleText?.length ?? 0,
      linkCount: message.payload?.links?.length ?? 0
    });
  } else if (message && message.type === "ANALYZE_TEXT") {
    if (typeof message.text !== "string") {
      sendResponse({ error: "backend_unavailable" });
      return;
    }

    fetch("http://127.0.0.1:8000/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ text: message.text.slice(0, 5000) })
    })
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed");
        }
        return response.json();
      })
      .then(sendResponse)
      .catch(() => {
        sendResponse({ error: "backend_unavailable" });
      });
    return true;
  } else if (message && message.type === "CHECK_THREATS") {
    if (!Array.isArray(message.urls)) {
      sendResponse({ error: "backend_unavailable" });
      return;
    }

    fetch("http://127.0.0.1:8000/threat-intel", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ urls: message.urls.slice(0, 50) })
    })
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed");
        }
        return response.json();
      })
      .then(sendResponse)
      .catch(() => {
        sendResponse({ error: "backend_unavailable" });
      });
    return true;
  }
});
