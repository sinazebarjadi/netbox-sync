(() => {
  "use strict";

  const parseJsonScript = (id) => {
    const el = document.getElementById(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent || "{}"); } catch (_) { return null; }
  };

  // Clickable table rows (e.g. Credentials click-to-edit)
  document.querySelectorAll("[data-row-href]").forEach((row) => {
    row.addEventListener("click", (event) => {
      if (event.target.closest("a, button, form, input, select")) return;
      window.location.href = row.dataset.rowHref;
    });
  });

  // Inline confirmation boxes and dynamic mapping row fallback
  document.addEventListener("click", (event) => {
    const open = event.target.closest("[data-inline-confirm-open]");
    if (open) {
      const wrap = open.closest("[data-inline-confirm-wrap]");
      const box = wrap?.querySelector("[data-inline-confirm-box]");
      if (box) {
        box.classList.remove("is-hidden");
        open.classList.add("is-hidden");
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
    const addMapping = event.target.closest("[data-mapping-add]");
    if (addMapping) {
      const rows = addMapping.closest("fieldset")?.querySelector("[data-mapping-rows]");
      if (!rows) return;
      const row = document.createElement("div");
      row.className = "control-center-mapping-row";
      row.dataset.mappingRow = "";
      for (let i = 0; i < 2; i += 1) {
        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "form-control";
        row.appendChild(inp);
      }
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "nbx-btn nbx-btn--sm";
      remove.dataset.mappingRemove = "";
      remove.textContent = "Remove";
      row.appendChild(remove);
      rows.appendChild(row);
      return;
    }
    const removeMapping = event.target.closest("[data-mapping-remove]");
    if (removeMapping) {
      removeMapping.closest("[data-mapping-row]")?.remove();
    }
  });

  // Sources list family filter
  const sourceFilter = document.getElementById("source-family-filter");
  if (sourceFilter) {
    const applySourceFilter = () => {
      const val = sourceFilter.value;
      document.querySelectorAll("[data-source-family]").forEach((row) => {
        row.classList.toggle("is-hidden", val !== "all" && row.dataset.sourceFamily !== val);
      });
    };
    sourceFilter.addEventListener("change", applySourceFilter);
    applySourceFilter();
  }

  // Dynamic Collector / Source Form fields based on selected family
  const collectorForm = document.getElementById("collector-form");
  const familySchemas = parseJsonScript("family-schemas-data");
  if (collectorForm && familySchemas) {
    const familySelect = document.getElementById("id_family");
    const portInput = document.getElementById("id_primary_port");
    const editing = collectorForm.dataset.editing === "1";
    const addrTitle = document.getElementById("address-section-title");
    const addrHelp = document.getElementById("address-section-help");
    const chipPaste = document.getElementById("chip-paste-input");

    const applyFamilyFields = (updatePortDefault) => {
      if (!familySelect) return;
      const fam = familySelect.value;
      const meta = familySchemas[fam] || familySchemas.redfish;
      if (!meta) return;

      if (updatePortDefault && !editing && portInput && meta.default_port) {
        portInput.value = meta.default_port;
      }
      if (addrTitle) addrTitle.textContent = meta.address_label || "Targets";
      if (addrHelp) addrHelp.textContent = meta.address_help || "";
      if (chipPaste && meta.address_placeholder) {
        chipPaste.placeholder = meta.address_placeholder;
      }

      const activeExtras = new Set(meta.extra_fields || []);
      document.querySelectorAll("[data-family-field]").forEach((wrap) => {
        const fieldName = wrap.dataset.familyField;
        const active = activeExtras.has(fieldName);
        wrap.classList.toggle("is-hidden", !active);
        wrap.querySelectorAll("input, select, textarea").forEach((inp) => {
          inp.disabled = !active;
        });
      });
    };

    familySelect?.addEventListener("change", () => applyFamilyFields(true));
    applyFamilyFields(false);
  }

  // Instant zero-reload CIDR/Host Chip & Bulk Paste layered over Django AddressFormSet
  const chipManager = document.getElementById("address-chip-manager");
  if (chipManager) {
    const totalInput = document.getElementById("id_addresses-TOTAL_FORMS");
    const rowsWrap = document.getElementById("address-formset-rows");
    const pasteInput = document.getElementById("chip-paste-input");
    const addBtn = document.getElementById("chip-paste-add");
    const chipList = document.getElementById("address-chip-list");

    const syncChipsFromRows = () => {
      if (!rowsWrap || !chipList) return;
      chipList.innerHTML = "";
      const inputs = Array.from(rowsWrap.querySelectorAll('input[name^="addresses-"][name$="-address"]'));
      inputs.forEach((inp) => {
        const val = inp.value.trim();
        if (!val) return;
        const chip = document.createElement("span");
        chip.className = "nbx-chip";
        const text = document.createElement("span");
        text.textContent = val;
        const rem = document.createElement("button");
        rem.type = "button";
        rem.className = "nbx-chip-remove";
        rem.setAttribute("aria-label", `Remove ${val}`);
        rem.innerHTML = "&times;";
        rem.addEventListener("click", () => {
          inp.value = "";
          inp.closest("[data-address-row]")?.classList.add("is-hidden");
          syncChipsFromRows();
        });
        chip.append(text, rem);
        chipList.append(chip);
      });
    };

    const appendAddressValue = (val) => {
      const cleaned = val.trim();
      if (!cleaned || !rowsWrap || !totalInput) return;
      const existing = Array.from(rowsWrap.querySelectorAll('input[name^="addresses-"][name$="-address"]'));
      if (existing.some((inp) => inp.value.trim().toLowerCase() === cleaned.toLowerCase())) return;
      const blank = existing.find((inp) => !inp.value.trim());
      if (blank) {
        blank.value = cleaned;
        return;
      }
      const idx = Number(totalInput.value || existing.length);
      const row = document.createElement("div");
      row.className = "nbx-field is-hidden";
      row.dataset.addressRow = "";
      const input = document.createElement("input");
      input.type = "text";
      input.name = `addresses-${idx}-address`;
      input.id = `id_addresses-${idx}-address`;
      input.value = cleaned;
      row.appendChild(input);
      rowsWrap.appendChild(row);
      totalInput.value = String(idx + 1);
    };

    const processPaste = () => {
      if (!pasteInput) return;
      const raw = pasteInput.value.trim();
      if (!raw) return;
      raw.split(/[\s,;]+/).filter(Boolean).forEach(appendAddressValue);
      pasteInput.value = "";
      syncChipsFromRows();
    };

    addBtn?.addEventListener("click", processPaste);
    pasteInput?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        processPaste();
      }
    });
    rowsWrap?.addEventListener("input", syncChipsFromRows);
    syncChipsFromRows();
  }

  // Credential Form dynamic type fields (pair vs single secret)
  const credForm = document.getElementById("credential-form");
  if (credForm) {
    const kindSelect = document.getElementById("id_kind");
    const applyCredKind = () => {
      if (!kindSelect) return;
      const isPair = kindSelect.value !== "api_token" && kindSelect.value !== "api_key";
      document.querySelectorAll("[data-cred-group]").forEach((el) => {
        const show = el.dataset.credGroup === (isPair ? "pair" : "single");
        el.classList.toggle("is-hidden", !show);
      });
    };
    kindSelect?.addEventListener("change", applyCredKind);
    applyCredKind();
  }

  // Settings Left Sub-Tab Navigation
  const settingsNav = document.querySelector("[data-settings-nav]");
  if (settingsNav) {
    const buttons = Array.from(settingsNav.querySelectorAll("[data-settings-tab]"));
    const panes = Array.from(document.querySelectorAll("[data-settings-pane]"));
    const activatePane = (key) => {
      buttons.forEach((b) => b.classList.toggle("is-active", b.dataset.settingsTab === key));
      panes.forEach((p) => p.classList.toggle("is-hidden", p.dataset.settingsPane !== key));
    };
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => activatePane(btn.dataset.settingsTab));
    });
    const errorPane = panes.find((p) => p.querySelector(".nbx-field-error, .errorlist"));
    const sectionParam = (() => {
      try { return new URLSearchParams(window.location.search).get("section"); } catch (_) { return ""; }
    })();
    const requestedPane = sectionParam ? panes.find((p) => p.dataset.settingsPane === `sec-${sectionParam}`) : null;
    activatePane(
      errorPane ? errorPane.dataset.settingsPane
      : requestedPane ? requestedPane.dataset.settingsPane
      : (buttons[0]?.dataset.settingsTab || "")
    );
  }

  // Connection Tests: quick saved-host picker
  const probeForm = document.getElementById("probe-form");
  const candidatesData = parseJsonScript("probe-candidates-data");
  if (probeForm && candidatesData) {
    const targetSel = document.getElementById("id_target");
    const addrWrap = document.getElementById("probe-address-wrap");
    const addrInput = document.getElementById("id_address");
    const pillWrap = document.getElementById("probe-candidate-pills");

    const updateProbeCandidates = () => {
      if (!targetSel || !pillWrap) return;
      const target = targetSel.value;
      const hosts = candidatesData[target] || [];
      const apiOnly = target === "netbox" || target === "assetexplorer";
      if (addrWrap) addrWrap.classList.toggle("is-hidden", apiOnly);
      if (apiOnly && addrInput) addrInput.value = "";
      pillWrap.innerHTML = "";
      if (hosts.length && addrInput) {
        hosts.forEach((host) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "nbx-btn nbx-btn--sm nbx-mono";
          btn.textContent = host;
          btn.addEventListener("click", () => { addrInput.value = host; });
          pillWrap.appendChild(btn);
        });
        if (!addrInput.value.trim() && target !== "vcenter") {
          addrInput.value = hosts[0];
        }
      }
    };
    targetSel?.addEventListener("change", updateProbeCandidates);
    updateProbeCandidates();
  }
})();
