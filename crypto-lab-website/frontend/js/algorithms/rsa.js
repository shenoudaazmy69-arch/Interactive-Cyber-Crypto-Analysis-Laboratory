/** RSA Cryptosystem workbench module. */
(function (window) {
  const { el, makeSelect, makeStepCard } = window.CryptoUI;

  function makeField(id, label, value, readonly = false) {
    return el("div", { class: "form-group", style: "margin-bottom:0;" }, [
      el("label", { class: "form-label", for: id, text: label }),
      el("input", { type: "number", id, class: "form-control code-ltr", value, readonly }),
    ]);
  }

  window.AlgoModules.rsa = {
    renderParams(container, ctx) {
      const bitsSel = makeSelect("rsaBits", [
        { value: 8, label: "8-bit" },
        { value: 12, label: "12-bit" },
        { value: 16, label: "16-bit" },
        { value: 24, label: "24-bit" },
      ], 16);
      const genBtn = el("button", {
        type: "button",
        id: "rsaGenBtn",
        class: "btn-secondary btn-purple",
        style: "width:100%",
        text: ctx.t("params.rsa_gen", "Generate Random Keys"),
      });
      genBtn.addEventListener("click", async () => {
        ctx.showError("");
        try {
          const keys = await window.CryptoAPI.generateRsaKeys({ bits: Number(bitsSel.value || 16) });
          document.getElementById("rsaP").value = keys.p;
          document.getElementById("rsaQ").value = keys.q;
          document.getElementById("rsaN").value = keys.n;
          document.getElementById("rsaPhi").value = keys.phi_n;
          document.getElementById("rsaE").value = keys.e;
          document.getElementById("rsaD").value = keys.d;
          ctx.showToast(ctx.t("visuals.rsa_generated_toast", "RSA keys generated: n={n}").replace("{n}", keys.n));
        } catch (err) {
          ctx.showError(err.message);
        }
      });

      container.replaceChildren(
        el("div", { class: "params-grid", style: "margin-bottom:0.75rem;" }, [
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "rsaBits", text: ctx.t("params.rsa_bits", "Prime Bit Size") }),
            bitsSel,
          ]),
          el("div", { class: "form-group", style: "display:flex;align-items:flex-end;margin-bottom:0;" }, [genBtn]),
        ]),
        el("div", { class: "params-grid" }, [
          makeField("rsaP", ctx.t("params.rsa_p", "Prime p"), 61),
          makeField("rsaQ", ctx.t("params.rsa_q", "Prime q"), 53),
          makeField("rsaE", ctx.t("params.rsa_e", "Public e"), 17),
          makeField("rsaN", ctx.t("params.rsa_n", "Modulus n"), 3233),
          makeField("rsaPhi", ctx.t("params.rsa_phi", "Totient φ(n)"), 3120, true),
          makeField("rsaD", ctx.t("params.rsa_d", "Private d"), 2753),
        ])
      );
    },
    collectParams() {
      return {
        p: document.getElementById("rsaP")?.value,
        q: document.getElementById("rsaQ")?.value,
        n: document.getElementById("rsaN")?.value,
        phi_n: document.getElementById("rsaPhi")?.value,
        e: document.getElementById("rsaE")?.value,
        d: document.getElementById("rsaD")?.value,
      };
    },
    applyParams(params) {
      [["rsaP", "p"], ["rsaQ", "q"], ["rsaN", "n"], ["rsaPhi", "phi_n"], ["rsaE", "e"], ["rsaD", "d"]].forEach(([id, key]) => {
        if (params[key] !== undefined) document.getElementById(id).value = params[key];
      });
    },
    renderExtras(extra, _steps, ctx) {
      const stats = [el("div", { class: "rsa-stat" }, [el("small", { text: "n" }), el("strong", { text: String(extra.n ?? "") })])];
      if (extra.e !== undefined) stats.push(el("div", { class: "rsa-stat" }, [el("small", { text: ctx.t("visuals.rsa_public_e", "e (Public)") }), el("strong", { text: String(extra.e) })]));
      if (extra.d !== undefined) stats.push(el("div", { class: "rsa-stat" }, [el("small", { text: ctx.t("visuals.rsa_private_d", "d (Private)") }), el("strong", { text: String(extra.d) })]));
      stats.push(el("div", { class: "rsa-stat" }, [el("small", { text: ctx.t("visuals.blocks_label", "Blocks") }), el("strong", { text: String(extra.block_count ?? "") })]));
      return [el("div", { class: "rsa-math-grid" }, stats)];
    },
    renderSteps(steps) {
      return steps.map((s) => makeStepCard(`#${s.index}`, `'${s.char}'`, [s.formula]));
    },
  };
})(window);
