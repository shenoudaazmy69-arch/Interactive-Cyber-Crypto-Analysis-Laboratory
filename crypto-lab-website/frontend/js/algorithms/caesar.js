/** Caesar Cipher workbench module. */
(function (window) {
  const { el, makeStepCard } = window.CryptoUI;

  window.AlgoModules.caesar = {
    renderParams(container, ctx) {
      const group = el("div", { class: "form-group", style: "margin-bottom:0;" }, [
        el("label", { class: "form-label", for: "paramShift", text: ctx.t("params.shift", "Shift (0–25)") }),
        el("input", { type: "number", id: "paramShift", class: "form-control code-ltr", min: 0, max: 25, value: 3 }),
      ]);
      container.replaceChildren(group);
    },
    collectParams() {
      return { shift: Number(document.getElementById("paramShift")?.value ?? 3) };
    },
    applyParams(params) {
      if (params.shift !== undefined) document.getElementById("paramShift").value = params.shift;
    },
    renderExtras() {
      return [];
    },
    renderSteps(steps, ctx) {
      const unchanged = ctx ? ctx.t("visuals.caesar_unchanged", "Non-alphabetic (unchanged)") : "Non-alphabetic (unchanged)";
      return steps.map((s) =>
        makeStepCard(`#${s.index + 1}`, `'${s.input_char}' → '${s.output_char}'`, [s.is_alpha ? s.formula : unchanged])
      );
    },
  };
})(window);
