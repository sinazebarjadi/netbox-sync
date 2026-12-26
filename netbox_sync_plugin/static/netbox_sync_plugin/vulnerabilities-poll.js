(() => {
  "use strict";

  const IDLE_POLL_MS = 10000;
  const ACTIVE_POLL_MS = 3000;
  const ERROR_RETRY_MS = 6000;

  const initVulnerabilities = () => {
    const root = document.querySelector(".vuln-operations[data-status-url]");
    if (!root) return;

    // 1. Sub-tab navigation (Findings Explorer | Advisory Feeds & Schedule | Scan History)
    const switchVtab = (key) => {
      root.querySelectorAll("[data-vtab]").forEach((btn) => {
        btn.classList.toggle("is-active", btn.dataset.vtab === key);
      });
      root.querySelectorAll("[data-vpane]").forEach((pane) => {
        pane.classList.toggle("is-hidden", pane.dataset.vpane !== key);
      });
      root.dataset.activeVtab = key;
      try {
        const url = new URL(window.location.href);
        url.searchParams.set("vtab", key);
        window.history.replaceState({}, "", url.toString());
      } catch (_) {}
    };

    if (!root.dataset.vtabBound) {
      root.dataset.vtabBound = "1";
      root.addEventListener("click", (event) => {
        const tabBtn = event.target.closest("[data-vtab]");
        if (tabBtn) {
          switchVtab(tabBtn.dataset.vtab);
          return;
        }
        const row = event.target.closest("[data-vuln-row]");
        if (row && !event.target.closest("a, button, form, input, select")) {
          openDrawer(row);
        }
      });
    }

    // 2. Detail & Triage Drawer
    const backdrop = document.getElementById("vuln-drawer-backdrop");
    const closeBtn = document.getElementById("drawer-close-btn");
    const openDrawer = (row) => {
      if (!backdrop) return;
      document.getElementById("drawer-cve-title").textContent = row.dataset.cve || "CVE";
      document.getElementById("drawer-device-meta").textContent =
        `${row.dataset.device || ""} • ${row.dataset.version || "-"}`;
      document.getElementById("drawer-sev-pill").textContent = row.dataset.severity || "Unknown";
      document.getElementById("drawer-conf-pill").textContent = row.dataset.confidence || "";
      document.getElementById("drawer-status-pill").textContent = row.dataset.statusLabel || "";
      document.getElementById("drawer-kev-pill")?.classList.toggle("is-hidden", row.dataset.kev !== "1");
      document.getElementById("drawer-summary").textContent = row.dataset.summary || "";

      const devLink = document.getElementById("drawer-device-link");
      if (devLink) {
        devLink.textContent = row.dataset.device || "Device";
        devLink.href = row.dataset.deviceUrl || "#";
      }
      document.getElementById("drawer-platform").textContent =
        `${row.dataset.vendor || ""} ${row.dataset.model || ""}`.trim();
      document.getElementById("drawer-version").textContent = row.dataset.version || "-";

      const rem = row.dataset.remediation || "";
      const remRow = document.getElementById("drawer-remediation-row");
      if (remRow) {
        remRow.classList.toggle("is-hidden", !rem);
        document.getElementById("drawer-remediation").textContent = rem;
      }
      const ref = row.dataset.ref || "";
      const refRow = document.getElementById("drawer-ref-row");
      const refLink = document.getElementById("drawer-ref-link");
      if (refRow && refLink) {
        refRow.classList.toggle("is-hidden", !ref);
        refLink.href = ref || "#";
      }
      const form = document.getElementById("drawer-triage-form");
      if (form) {
        form.action = row.dataset.triageUrl || "#";
        const sel = document.getElementById("drawer-status-select");
        if (sel) sel.value = row.dataset.status || "open";
        const note = document.getElementById("drawer-note-input");
        if (note) note.value = row.dataset.note || "";
      }
      backdrop.classList.remove("is-hidden");
    };

    if (backdrop && closeBtn && !backdrop.dataset.bound) {
      backdrop.dataset.bound = "1";
      closeBtn.addEventListener("click", () => backdrop.classList.add("is-hidden"));
      backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) backdrop.classList.add("is-hidden");
      });
    }

    // 3. Continuous resilient polling (never permanently stops on idle or transient errors)
    const statusUrl = root.dataset.statusUrl;
    if (!statusUrl) return;
    if (window.__nbxVulnPollTimer) {
      window.clearTimeout(window.__nbxVulnPollTimer);
      window.__nbxVulnPollTimer = null;
    }

    let wasActive = root.dataset.hasActive === "1";
    let baselineLatestId = root.dataset.latestScanId || "";
    let baselineLatestStatus = root.dataset.latestScanStatus || "";

    const schedule = (ms) => {
      if (!document.body.contains(root)) return;
      window.__nbxVulnPollTimer = window.setTimeout(poll, ms);
    };

    const poll = async () => {
      if (!document.body.contains(root)) return;
      try {
        const resp = await fetch(statusUrl, {
          headers: { Accept: "application/json", "X-Requested-With": "XMLHttpRequest" },
          credentials: "same-origin",
        });
        if (!resp.ok) {
          schedule(ERROR_RETRY_MS);
          return;
        }
        const data = await resp.json();
        const isActive = Boolean(data.has_active || data.active_scan);
        const latestId = data.latest_scan ? String(data.latest_scan.id || "") : "";
        const latestStatus = data.latest_scan ? String(data.latest_scan.status || "") : "";

        // Update KPI numbers live cleanly
        const setTxt = (id, val) => {
          const el = document.getElementById(id);
          if (el && val !== undefined) el.textContent = String(val);
        };
        setTxt("kpi-critical", data.critical_count);
        setTxt("kpi-open", data.open_total);
        if (data.kev_count !== undefined) setTxt("kpi-kev", `${data.kev_count} KEV`);
        if (data.high_count !== undefined) setTxt("kpi-high", `${data.high_count} High`);

        const metaEl = document.getElementById("vuln-live-summary");
        if (metaEl && data.active_scan && data.active_scan.summary) {
          metaEl.textContent = data.active_scan.summary;
        }

        // Reload cleanly when a scan starts, finishes, or a new scan completes
        if (isActive !== wasActive || (latestId && latestId !== baselineLatestId) || (latestStatus && latestStatus !== baselineLatestStatus)) {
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
    document.addEventListener("DOMContentLoaded", initVulnerabilities);
  } else {
    initVulnerabilities();
  }
  document.addEventListener("htmx:afterSettle", initVulnerabilities);
})();
