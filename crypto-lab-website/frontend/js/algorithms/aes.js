/** AES Cipher workbench module. */
(function (window) {
  const { el, makeSelect, makeMatrixCard, makeStepCard, randomHex } = window.CryptoUI;

  window.AlgoModules.aes = {
    renderParams(container, ctx) {
      const sizeSel = makeSelect("paramKeySize", [
        { value: 128, label: "AES-128 (16B)" },
        { value: 192, label: "AES-192 (24B)" },
        { value: 256, label: "AES-256 (32B)" },
      ], 128);
      const modeSel = makeSelect("paramMode", [{ value: "CBC", label: "CBC" }, { value: "ECB", label: "ECB" }], "CBC");
      const fmtSel = makeSelect("paramFormat", [{ value: "hex", label: "Hex" }, { value: "base64", label: "Base64" }], "hex");
      const genBtn = el("button", {
        type: "button",
        id: "genKeyBtn",
        class: "btn-secondary btn-sm",
        text: ctx.t("params.generate_key", "Random Key"),
      });
      genBtn.addEventListener("click", () => {
        document.getElementById("paramKey").value = randomHex(Number(sizeSel.value || 128) / 8);
      });
      const ivGroup = el("div", { class: "form-group", id: "ivGroup", style: "margin-bottom:0;" }, [
        el("label", { class: "form-label", for: "paramIv", text: ctx.t("params.iv", "IV (32 Hex or 16 Bytes)") }),
        el("input", { type: "text", id: "paramIv", class: "form-control code-ltr", value: "000102030405060708090A0B0C0D0E0F" }),
      ]);
      modeSel.addEventListener("change", (e) => ivGroup.classList.toggle("hidden", e.target.value !== "CBC"));

      container.replaceChildren(
        el("div", { class: "params-grid", style: "margin-bottom:0.8rem;" }, [
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramKeySize", text: ctx.t("params.aes_key_size", "Key Size") }),
            sizeSel,
          ]),
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramMode", text: ctx.t("params.cipher_mode", "Mode") }),
            modeSel,
          ]),
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramFormat", text: ctx.t("params.output_format", "Display Format") }),
            fmtSel,
          ]),
        ]),
        el("div", { class: "form-group" }, [
          el("label", { class: "form-label", for: "paramKey" }, [
            el("span", { text: ctx.t("params.aes_key", "Key (Text or Hex)") }),
            genBtn,
          ]),
          el("input", { type: "text", id: "paramKey", class: "form-control code-ltr", value: "MySecretAESKey16" }),
        ]),
        ivGroup
      );
    },
    collectParams() {
      return {
        key_size: Number(document.getElementById("paramKeySize")?.value ?? 128),
        key: document.getElementById("paramKey")?.value ?? "",
        cipher_mode: document.getElementById("paramMode")?.value ?? "CBC",
        output_format: document.getElementById("paramFormat")?.value ?? "hex",
        iv: document.getElementById("paramIv")?.value ?? "",
      };
    },
    applyParams(params) {
      if (params.key_size) document.getElementById("paramKeySize").value = params.key_size;
      if (params.key) document.getElementById("paramKey").value = params.key;
      if (params.cipher_mode) {
        document.getElementById("paramMode").value = params.cipher_mode;
        document.getElementById("ivGroup").classList.toggle("hidden", params.cipher_mode !== "CBC");
      }
      if (params.iv) document.getElementById("paramIv").value = params.iv;
      if (params.output_format) document.getElementById("paramFormat").value = params.output_format;
    },
    renderExtras(extra, steps, ctx) {
      if (!steps.length || !steps[0].state_in) return [];
      return [
        makeMatrixCard(steps[0].state_in, `${ctx.t("visuals.aes_states", "State")} (${ctx.t("visuals.in_label", "In")})`),
        makeMatrixCard(steps[0].state_out, `${ctx.t("visuals.aes_states", "State")} (${ctx.t("visuals.out_label", "Out")})`),
        el("div", { class: "matrix-card" }, [
          el("div", { class: "matrix-title", text: `${extra.variant} (${extra.cipher_mode})` }),
          el("div", { class: "step-card-body" }, [
            document.createTextNode(`${ctx.t("visuals.rounds_label", "Rounds")}: ${extra.rounds}`), document.createElement("br"),
            document.createTextNode(`${ctx.t("visuals.block_label", "Block")}: 128-bit`), document.createElement("br"),
            document.createTextNode(`${ctx.t("visuals.blocks_label", "Blocks")}: ${extra.total_blocks}`),
          ]),
        ]),
      ];
    },
    renderSteps(steps, ctx) {
      const blk = ctx ? ctx.t("visuals.block_label", "Block") : "Block";
      const inLbl = ctx ? ctx.t("visuals.in_label", "In") : "In";
      const outLbl = ctx ? ctx.t("visuals.out_label", "Out") : "Out";
      return steps.map((s) =>
        makeStepCard(`${blk} ${s.block_index}`, "128-bit", [`${inLbl}: ${s.input_block_hex}`, `${outLbl}: ${s.output_block_hex}`])
      );
    },
  };
})(window);
