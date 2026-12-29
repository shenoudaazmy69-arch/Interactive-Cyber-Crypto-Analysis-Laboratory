/** Cryptographic Hashing workbench module (SHA-256 / MD5). */
(function (window) {
  const { el, makeSelect, makeStepCard } = window.CryptoUI;

  window.AlgoModules.hash = {
    renderParams(container, ctx) {
      container.replaceChildren(
        el("div", { class: "params-grid" }, [
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramVariant", text: ctx.t("params.hash_variant", "Hash Type") }),
            makeSelect("paramVariant", [{ value: "SHA-256", label: "SHA-256" }, { value: "MD5", label: "MD5" }], "SHA-256"),
          ]),
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramFormat", text: ctx.t("params.output_format", "Output Format") }),
            makeSelect("paramFormat", [{ value: "hex", label: "Hex" }, { value: "base64", label: "Base64" }], "hex"),
          ]),
        ]),
        el("div", { class: "form-group", style: "margin-top:0.8rem;margin-bottom:0;" }, [
          el("label", { class: "form-label", for: "paramCompare", text: ctx.t("params.compare_hash", "Verify Against Digest (optional)") }),
          el("input", {
            type: "text",
            id: "paramCompare",
            class: "form-control code-ltr",
            placeholder: ctx.t("params.compare_hash_placeholder", "Paste expected hex/base64 hash..."),
          }),
        ])
      );
    },
    collectParams() {
      return {
        variant: document.getElementById("paramVariant")?.value ?? "SHA-256",
        output_format: document.getElementById("paramFormat")?.value ?? "hex",
        compare_hash: document.getElementById("paramCompare")?.value ?? "",
      };
    },
    applyParams(params) {
      if (params.variant) document.getElementById("paramVariant").value = params.variant;
      if (params.output_format) document.getElementById("paramFormat").value = params.output_format;
      if (params.compare_hash !== undefined) document.getElementById("paramCompare").value = params.compare_hash;
    },
    renderExtras(extra, _steps, ctx) {
      if (!extra.binary_preview) return [];
      const title = ctx.t("visuals.hash_digest_bits", "{variant} ({bits}-bit Digest)")
        .replace("{variant}", extra.variant)
        .replace("{bits}", extra.digest_bits);
      return [
        el("div", { class: "matrix-card", style: "width:100%;" }, [
          el("div", { class: "matrix-title", text: title }),
          el("div", { class: "step-card-body", text: `${ctx.t("visuals.binary_preview", "Binary preview")}: ${extra.binary_preview}` }),
        ]),
      ];
    },
    renderSteps(steps, ctx) {
      return steps.map((s) => {
        let label = s.label;
        if (ctx && s.stage) {
          const variant = (s.label || "").split(" ")[0] || "";
          label = ctx.t(`visuals.hash_stage_${s.stage}`, s.label).replace("{variant}", variant);
        }
        return makeStepCard(label, null, [s.value, s.preview]);
      });
    },
  };
})(window);
