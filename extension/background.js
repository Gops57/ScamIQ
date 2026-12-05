chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && message.type === "PAGE_DATA") {
    console.log("Received page payload:", message.payload, "from tab:", sender.tab?.id);
    sendResponse({
      ok: true,
      textLength: message.payload?.visibleText?.length ?? 0,
      linkCount: message.payload?.links?.length ?? 0
    });
  }
});
