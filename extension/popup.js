const scanBtn = document.getElementById("scan-btn");
const statusEl = document.getElementById("status");

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.classList.toggle("error", isError);
}

scanBtn.addEventListener("click", async () => {
  scanBtn.disabled = true;
  setStatus("Scanning active tab...");

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    if (!tab || typeof tab.id !== "number") {
      setStatus("No active tab found.", true);
      return;
    }

    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ["content.js"]
    });

    setStatus("Payload sent to background service worker. Check the service worker console.");
  } catch (err) {
    setStatus(`Cannot scan this page: ${err.message}`, true);
  } finally {
    scanBtn.disabled = false;
  }
});
