(() => {
  "use strict";

  const main = document.querySelector(".sync-operations");
  if (!main) return;

  // Health donut renderer using theme semantic variables
  const chart = document.querySelector("[data-health-chart]");
  if (chart) {
    const counts = {
      healthy: Number(chart.dataset.healthy || 0),
      attention: Number(chart.dataset.attention || 0),
      offline: Number(chart.dataset.offline || 0),
    };
    const total = counts.healthy + counts.attention + counts.offline;
    const radius = 38;
    const circumference = 2 * Math.PI * radius;
    const colors = {
      healthy: "var(--nbx-accent)",
      attention: "var(--nbx-warn)",
      offline: "var(--nbx-err)",
    };
    let offset = 0;
    const svg = chart.querySelector("svg");
    if (svg && total > 0) {
      for (const [key, value] of Object.entries(counts)) {
        if (!value) continue;
        const length = (value / total) * circumference;
        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        circle.setAttribute("cx", "48");
        circle.setAttribute("cy", "48");
        circle.setAttribute("r", String(radius));
        circle.setAttribute("stroke", colors[key]);
        circle.setAttribute("stroke-dasharray", `${length} ${circumference}`);
        circle.setAttribute("stroke-dashoffset", String(-offset));
        svg.appendChild(circle);
        offset += length;
      }
    }
  }

  // Inline confirmation bars (no window.confirm browser popups)
  document.addEventListener("click", (event) => {
    const trigger = event.target.closest("[data-inline-confirm-open]");
    if (trigger) {
      const wrap = trigger.closest("[data-inline-confirm-wrap]");
      const box = wrap?.querySelector("[data-inline-confirm-box]");
      if (box) {
        box.classList.remove("is-hidden");
        trigger.classList.add("is-hidden");
        box.querySelector('button[type="submit"]')?.focus();
      }
      return;
    }
    const cancel = event.target.closest("[data-inline-confirm-cancel]");
    if (cancel) {
      const wrap = cancel.closest("[data-inline-confirm-wrap]");
      wrap?.querySelector("[data-inline-confirm-box]")?.classList.add("is-hidden");
      wrap?.querySelector("[data-inline-confirm-open]")?.classList.remove("is-hidden");
      return;
    }

    // Inspector tabs (Logs / Issues / Families)
    const inspTab = event.target.closest("[data-insp-tab]");
    if (inspTab) {
      const target = inspTab.dataset.inspTab;
      document.querySelectorAll("[data-insp-tab]").forEach((btn) => {
        btn.classList.toggle("is-active", btn.dataset.inspTab === target);
      });
      document.querySelectorAll("[data-insp-pane]").forEach((pane) => {
        pane.classList.toggle("is-hidden", pane.dataset.inspPane !== target);
      });
      return;
    }

    // 1-click Re-sync from an Issue row
    const resyncBtn = event.target.closest("[data-resync-ip]");
    if (resyncBtn) {
      const ip = resyncBtn.dataset.resyncIp || "";
      const input = document.getElementById("sync-single-ip");
      const card = document.getElementById("single-device-card");
      if (input && ip) {
        input.value = ip;
        card?.scrollIntoView({ behavior: "smooth", block: "center" });
        input.focus();
      }
      return;
    }

    // Copy run logs
    const copyBtn = event.target.closest("[data-copy-logs]");
    if (copyBtn) {
      const pre = document.getElementById("sync-logs-pre");
      if (pre && navigator.clipboard) {
        navigator.clipboard.writeText(pre.textContent || "").then(() => {
          const orig = copyBtn.textContent;
          copyBtn.textContent = "Copied";
          setTimeout(() => { copyBtn.textContent = orig; }, 1600);
        });
      }
    }
  });

  // Live filter on log lines
  const logFilter = document.getElementById("sync-log-filter");
  const logPre = document.getElementById("sync-logs-pre");
  if (logFilter && logPre) {
    const rawText = logPre.textContent || "";
    logFilter.addEventListener("input", () => {
      const needle = logFilter.value.trim().toLowerCase();
      if (!needle) {
        logPre.textContent = rawText;
        return;
      }
      const matched = rawText.split("\n").filter((line) => line.toLowerCase().includes(needle));
      logPre.textContent = matched.length ? matched.join("\n") : "No matching log lines.";
    });
  }

  // Clickable run history rows
  document.querySelectorAll("[data-row-href]").forEach((row) => {
    row.addEventListener("click", (event) => {
      if (event.target.closest("a, button, form, input, select")) return;
      window.location.href = row.dataset.rowHref;
    });
  });
})();
