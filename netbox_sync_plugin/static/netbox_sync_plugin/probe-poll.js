(() => {
  "use strict";

  const probeContainer = document.querySelector("[data-probe-status-url]");
  if (!probeContainer || probeContainer.dataset.hasActive !== "1") return;
  const url = probeContainer.dataset.probeStatusUrl;
  if (!url) return;

  const checkPoll = async () => {
    try {
      const resp = await fetch(url, { headers: { "Accept": "application/json" } });
      if (resp.ok) {
        const data = await resp.json();
        if (!data.has_active) {
          window.location.reload();
          return;
        }
      }
    } catch (_) {
      // Retry on next cycle
    }
    setTimeout(checkPoll, 2500);
  };
  setTimeout(checkPoll, 2500);
})();
