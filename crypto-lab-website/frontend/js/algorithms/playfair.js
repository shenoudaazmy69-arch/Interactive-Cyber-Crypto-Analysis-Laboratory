/** Playfair Cipher workbench module. */
(function (window) {
  const { el, makeMatrixCard, makeStepCard } = window.CryptoUI;

  async function updatePreview(t) {
    const previewEl = document.getElementById("playfairPreview");
    const keyInput = document.getElementById("paramKey");
    if (!previewEl || !keyInput) return;
    try {
      const data = await window.CryptoAPI.previewPlayfairMatrix(keyInput.value || "MONARCHY");
      previewEl.replaceChildren(makeMatrixCard(data.matrix, t("visuals.playfair_matrix", "5×5 Matrix Preview")));
    } catch (_) {
      // Ignore transient preview errors
    }
  }

  window.AlgoModules.playfair = {
    renderParams(container, ctx) {
      const input = el("input", { type: "text", id: "paramKey", class: "form-control code-ltr", value: "MONARCHY" });
      input.addEventListener("input", () => updatePreview(ctx.t));
      const group = el("div", { class: "form-group" }, [
        el("label", { class: "form-label", for: "paramKey", text: ctx.t("params.keyword", "Keyword") }),
        input,
      ]);
      container.replaceChildren(group, el("div", { id: "playfairPreview" }));
      updatePreview(ctx.t);
    },
    collectParams() {
      return { key: document.getElementById("paramKey")?.value ?? "MONARCHY" };
    },
    applyParams(params, ctx) {
      if (params.key !== undefined) {
        document.getElementById("paramKey").value = params.key;
        updatePreview(ctx.t);
      }
    },
    renderExtras(extra, _steps, ctx) {
      return extra.matrix
        ? [makeMatrixCard(extra.matrix, ctx.t("visuals.playfair_matrix", "5×5 Key Matrix"))]
        : [];
    },
    renderSteps(steps, ctx) {
      const pairLbl = ctx ? ctx.t("visuals.pair_label", "Pair") : "Pair";
      const ruleLbl = ctx ? ctx.t("visuals.rule_label", "Rule") : "Rule";
      return steps.map((s) => {
        const ruleName = ctx ? ctx.t(`visuals.rule_${s.rule}`, s.rule) : s.rule;
        return makeStepCard(`${pairLbl} ${s.pair_index}`, `${s.input_pair} → ${s.output_pair}`, [`${ruleLbl}: ${ruleName}`]);
      });
    },
  };
})(window);
