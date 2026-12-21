(() => {
  "use strict";

  const main = document.querySelector(".sync-operations");
  if (!main) return;
  const statusUrl = main.dataset.statusUrl;
  let hasActive = main.dataset.hasActive === "1";
  const selectedId = main.dataset.selectedRun || "";
  if (!statusUrl || !hasActive) return;

  const poll = async () => {
    try {
      const resp = await fetch(`${statusUrl}?run=${encodeURIComponent(selectedId)}`, {
        headers: { "Accept": "application/json" },
      });
      if (resp.ok) {
        const data = await resp.json();
        const titleEl = document.getElementById("live-banner-title");
        const metaEl = document.getElementById("live-banner-meta");
        if (data.active_run && titleEl) {
          titleEl.textContent = `Run #${data.active_run.id} — ${data.active_run.stage} (${data.active_run.status})`;
        }
        if (data.active_run && metaEl) {
          const pct = data.active_run.completion_percent ? `${data.active_run.completion_percent}% • ` : "";
          metaEl.textContent = `${pct}${data.active_run.summary || "Executing on background worker..."}`;
        }
        if (!data.has_active && hasActive) {
          hasActive = false;
          window.location.reload();
          return;
        }
      }
    } catch (_) {
      // Retry cleanly on next cycle
    }
    if (hasActive) setTimeout(poll, 3000);
  };
  setTimeout(poll, 3000);
})();
