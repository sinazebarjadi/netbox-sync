(() => {
  "use strict";

  const IDLE_POLL_MS = 10000;
  const ACTIVE_POLL_MS = 3000;
  const ERROR_RETRY_MS = 6000;

  const initOperationsPoll = () => {
    const main = document.querySelector(".sync-operations");
    if (!main) return;
    const statusUrl = main.dataset.statusUrl;
    if (!statusUrl) return;

    if (window.__nbxOpsPollTimer) {
      window.clearTimeout(window.__nbxOpsPollTimer);
      window.__nbxOpsPollTimer = null;
    }

    let wasActive = main.dataset.hasActive === "1";
    const selectedId = main.dataset.selectedRun || "";

    const schedule = (ms) => {
      if (!document.body.contains(main)) return;
      window.__nbxOpsPollTimer = window.setTimeout(poll, ms);
    };

    const poll = async () => {
      if (!document.body.contains(main)) return;
      try {
        const resp = await fetch(`${statusUrl}?run=${encodeURIComponent(selectedId)}`, {
          headers: { Accept: "application/json", "X-Requested-With": "XMLHttpRequest" },
          credentials: "same-origin",
        });
        if (!resp.ok) {
          schedule(ERROR_RETRY_MS);
          return;
        }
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
        const isActive = Boolean(data.has_active);
        if (isActive !== wasActive) {
          window.location.reload();
          return;
        }
        schedule(isActive ? ACTIVE_POLL_MS : IDLE_POLL_MS);
      } catch (_) {
        schedule(ERROR_RETRY_MS);
      }
    };

    schedule(wasActive ? ACTIVE_POLL_MS : IDLE_POLL_MS);
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOperationsPoll);
  } else {
    initOperationsPoll();
  }
  document.addEventListener("htmx:afterSettle", initOperationsPoll);
})();
