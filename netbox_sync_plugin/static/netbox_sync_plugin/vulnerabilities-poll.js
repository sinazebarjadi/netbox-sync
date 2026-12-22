(() => {
  "use strict";

  const root = document.querySelector(".vuln-operations[data-status-url]");
  if (!root || root.dataset.hasActive !== "1") return;
  const statusUrl = root.dataset.statusUrl;
  if (!statusUrl) return;

  const metaEl = document.getElementById("vuln-live-summary");
  let stopped = false;

  const poll = async () => {
    if (stopped) return;
    try {
      const resp = await fetch(statusUrl, {
        headers: { Accept: "application/json" },
        credentials: "same-origin",
      });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.active_scan) {
        if (metaEl && data.active_scan.summary) {
          metaEl.textContent = data.active_scan.summary;
        }
        window.setTimeout(poll, 3000);
        return;
      }
      stopped = true;
      window.location.reload();
    } catch (_) {
      window.setTimeout(poll, 5000);
    }
  };

  window.setTimeout(poll, 2500);
})();
