/**
 * Safe DOM helper library and registry for per-algorithm workbench modules.
 * Avoids innerHTML when rendering dynamic data.
 */
(function (window) {
  window.AlgoModules = window.AlgoModules || {};

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v === undefined || v === null) return;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "style" && typeof v === "string") node.style.cssText = v;
      else if (k === "checked" || k === "disabled" || k === "readonly" || k === "selected") node[k] = Boolean(v);
      else node.setAttribute(k, String(v));
    });
    const list = Array.isArray(children) ? children : [children];
    list.forEach((child) => {
      if (child === undefined || child === null) return;
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    });
    return node;
  }

  function makeSelect(id, options, selectedValue) {
    const select = el("select", { id, class: "form-control" });
    options.forEach(({ value, label }) => {
      const opt = el("option", { value, text: label });
      if (String(value) === String(selectedValue)) opt.selected = true;
      select.appendChild(opt);
    });
    return select;
  }

  function makeMatrixCard(matrix, title) {
    const table = el("table", { class: "matrix-table" });
    matrix.forEach((row) => {
      const tr = document.createElement("tr");
      row.forEach((cell) => tr.appendChild(el("td", { text: String(cell) })));
      table.appendChild(tr);
    });
    const card = el("div", { class: "matrix-card" });
    if (title) card.appendChild(el("div", { class: "matrix-title", text: title }));
    card.appendChild(table);
    return card;
  }

  function makeStepCard(leftHead, rightHead, lines) {
    const head = el("div", { class: "step-card-head" }, [
      document.createTextNode(leftHead),
      rightHead !== undefined && rightHead !== null ? el("span", { text: String(rightHead) }) : null,
    ]);
    const body = el("div", { class: "step-card-body" });
    lines.forEach((line, idx) => {
      if (idx > 0) body.appendChild(document.createElement("br"));
      body.appendChild(document.createTextNode(line));
    });
    return el("div", { class: "step-card" }, [head, body]);
  }

  function randomHex(byteCount) {
    const arr = new Uint8Array(byteCount);
    window.crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  }

  window.CryptoUI = { el, makeSelect, makeMatrixCard, makeStepCard, randomHex };
})(window);
