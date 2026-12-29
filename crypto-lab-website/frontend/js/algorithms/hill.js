/** Hill Cipher workbench module. */
(function (window) {
  const { el, makeSelect, makeMatrixCard, makeStepCard } = window.CryptoUI;

  function renderGrid(size, values) {
    const wrap = document.getElementById("hillGridWrap");
    if (!wrap) return;
    const defaults = size === 2 ? [3, 3, 2, 5] : [6, 24, 1, 13, 16, 10, 20, 17, 15];
    const nums = Array.isArray(values) && values.length === size * size ? values : defaults;
    const grid = el("div", { class: `hill-grid size-${size}`, id: "hillGrid" });
    nums.forEach((v, i) => {
      grid.appendChild(el("input", { type: "number", class: "form-control hill-cell", "data-cell": i, value: v }));
    });
    wrap.replaceChildren(grid);
  }

  function getGridValues() {
    return Array.from(document.querySelectorAll("#hillGrid .hill-cell")).map((c) => Number(c.value || 0));
  }

  async function checkValidity() {
    const statusEl = document.getElementById("hillValidationBox");
    if (!statusEl) return;
    const size = Number(document.getElementById("paramSize")?.value ?? 2);
    try {
      const res = await window.CryptoAPI.validateHillMatrix({ size, key: getGridValues() });
      statusEl.classList.remove("hidden", "valid", "invalid");
      if (res.valid) {
        statusEl.classList.add("valid");
        statusEl.textContent = `✓ ${window.I18n.t("visuals.hill_invertible", "Invertible mod 26")} | det = ${res.determinant} (mod 26 = ${res.determinant_mod}), det⁻¹ = ${res.determinant_inverse}`;
      } else {
        statusEl.classList.add("invalid");
        statusEl.textContent = `✗ ${res.error}`;
      }
    } catch (err) {
      statusEl.classList.remove("hidden", "valid");
      statusEl.classList.add("invalid");
      statusEl.textContent = `✗ ${err.message}`;
    }
  }

  window.AlgoModules.hill = {
    renderParams(container, ctx) {
      const sizeSel = makeSelect("paramSize", [{ value: 2, label: "2 × 2" }, { value: 3, label: "3 × 3" }], 2);
      const checkBtn = el("button", {
        type: "button",
        id: "checkHillBtn",
        class: "btn-secondary btn-purple",
        style: "width:100%",
        text: `✓ ${ctx.t("params.check_hill", "Check Invertibility (mod 26)")}`,
      });
      sizeSel.addEventListener("change", (e) => {
        renderGrid(Number(e.target.value));
        document.getElementById("hillValidationBox").classList.add("hidden");
      });
      checkBtn.addEventListener("click", checkValidity);

      const topGrid = el("div", { class: "params-grid", style: "margin-bottom:0.75rem;" }, [
        el("div", { class: "form-group", style: "margin-bottom:0;" }, [
          el("label", { class: "form-label", for: "paramSize", text: ctx.t("params.matrix_size", "Matrix Size") }),
          sizeSel,
        ]),
        el("div", { class: "form-group", style: "display:flex;align-items:flex-end;margin-bottom:0;" }, [checkBtn]),
      ]);
      const matrixGroup = el("div", { class: "form-group", style: "margin-bottom:0;" }, [
        el("label", { class: "form-label", text: ctx.t("params.hill_key", "Key Matrix Grid") }),
        el("div", { id: "hillGridWrap" }),
        el("div", { id: "hillValidationBox", class: "hill-validation hidden" }),
      ]);
      container.replaceChildren(topGrid, matrixGroup);
      renderGrid(2);
    },
    collectParams() {
      return { size: Number(document.getElementById("paramSize")?.value ?? 2), key: getGridValues() };
    },
    applyParams(params) {
      const size = Number(params.size || 2);
      document.getElementById("paramSize").value = size;
      const vals = typeof params.key === "string"
        ? params.key.trim().split(/[\s,;]+/).map(Number)
        : params.key;
      renderGrid(size, vals);
    },
    renderExtras(extra, _steps, ctx) {
      const nodes = [];
      if (extra.key_matrix) nodes.push(makeMatrixCard(extra.key_matrix, ctx.t("visuals.hill_key_matrix", "Key Matrix (K)")));
      if (extra.inverse_matrix) nodes.push(makeMatrixCard(extra.inverse_matrix, ctx.t("visuals.hill_inv_matrix", "Inverse Matrix (K⁻¹ mod 26)")));
      if (extra.key_matrix) {
        nodes.push(el("div", { class: "matrix-card", style: "flex:1;min-width:190px;" }, [
          el("div", { class: "matrix-title", text: ctx.t("visuals.hill_math", "Modular Arithmetic") }),
          el("div", { class: "step-card-body" }, [
            document.createTextNode(`det(K) = ${extra.determinant}`), document.createElement("br"),
            document.createTextNode(`det(K) mod 26 = ${extra.determinant_mod_26}`), document.createElement("br"),
            document.createTextNode(`det⁻¹ mod 26 = ${extra.determinant_inverse_mod_26}`), document.createElement("br"),
            document.createTextNode(`${ctx.t("visuals.padded_label", "Padded")}: ${extra.padded_input}`),
          ]),
        ]));
      }
      return nodes;
    },
    renderSteps(steps, ctx) {
      const blk = ctx ? ctx.t("visuals.block_label", "Block") : "Block";
      return steps.map((s) =>
        makeStepCard(`${blk} ${s.block_index}`, `${s.input_block} → ${s.output_block}`, [
          `[${s.input_vector.join(",")}] → [${s.output_vector.join(",")}]`,
        ])
      );
    },
  };
})(window);
