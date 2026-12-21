(() => {
  "use strict";
  const textInput = () => {
    const input = document.createElement("input");
    input.type = "text";
    input.className = "form-control";
    return input;
  };

  document.addEventListener("click", (event) => {
    const add = event.target.closest("[data-mapping-add]");
    if (add) {
      const rows = add.closest("fieldset")?.querySelector("[data-mapping-rows]");
      if (!rows) return;
      const row = document.createElement("div");
      row.className = "control-center-mapping-row";
      row.dataset.mappingRow = "";
      row.append(textInput(), textInput());
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "btn btn-outline-secondary";
      remove.dataset.mappingRemove = "";
      remove.textContent = "Remove";
      row.append(remove);
      rows.append(row);
      row.querySelector("input")?.focus();
      return;
    }
    const remove = event.target.closest("[data-mapping-remove]");
    if (remove) remove.closest("[data-mapping-row]")?.remove();
  });
})();
