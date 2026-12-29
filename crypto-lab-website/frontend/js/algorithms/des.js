/** DES Cipher workbench module with real FIPS 46-3 trace display. */
(function (window) {
  const { el, makeSelect, makeStepCard, randomHex } = window.CryptoUI;

  window.AlgoModules.des = {
    renderParams(container, ctx) {
      const genBtn = el("button", {
        type: "button",
        id: "genKeyBtn",
        class: "btn-secondary btn-sm",
        text: ctx.t("params.generate_key", "Random Key"),
      });
      genBtn.addEventListener("click", () => {
        document.getElementById("paramKey").value = randomHex(8);
      });

      const modeSel = makeSelect("paramMode", [{ value: "ECB", label: "ECB" }, { value: "CBC", label: "CBC" }], "ECB");
      const fmtSel = makeSelect("paramFormat", [{ value: "hex", label: "Hex" }, { value: "base64", label: "Base64" }], "hex");
      const ivGroup = el("div", { class: "form-group hidden", id: "ivGroup", style: "margin-top:0.8rem;margin-bottom:0;" }, [
        el("label", { class: "form-label", for: "paramIv", text: ctx.t("params.iv", "IV (16 Hex or 8 Bytes)") }),
        el("input", { type: "text", id: "paramIv", class: "form-control code-ltr", value: "0123456789ABCDEF" }),
      ]);
      modeSel.addEventListener("change", (e) => ivGroup.classList.toggle("hidden", e.target.value !== "CBC"));

      container.replaceChildren(
        el("div", { class: "form-group" }, [
          el("label", { class: "form-label", for: "paramKey" }, [
            el("span", { text: ctx.t("params.des_key", "8-Byte Key (or 16 Hex)") }),
            genBtn,
          ]),
          el("input", { type: "text", id: "paramKey", class: "form-control code-ltr", value: "133457799BBCDFF1" }),
        ]),
        el("div", { class: "params-grid" }, [
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramMode", text: ctx.t("params.cipher_mode", "Mode") }),
            modeSel,
          ]),
          el("div", { class: "form-group", style: "margin-bottom:0;" }, [
            el("label", { class: "form-label", for: "paramFormat", text: ctx.t("params.output_format", "Display Format") }),
            fmtSel,
          ]),
        ]),
        ivGroup
      );
    },
    collectParams() {
      return {
        key: document.getElementById("paramKey")?.value ?? "",
        cipher_mode: document.getElementById("paramMode")?.value ?? "ECB",
        output_format: document.getElementById("paramFormat")?.value ?? "hex",
        iv: document.getElementById("paramIv")?.value ?? "",
      };
    },
    applyParams(params) {
      if (params.key) document.getElementById("paramKey").value = params.key;
      if (params.cipher_mode) {
        document.getElementById("paramMode").value = params.cipher_mode;
        document.getElementById("ivGroup").classList.toggle("hidden", params.cipher_mode !== "CBC");
      }
      if (params.iv) document.getElementById("paramIv").value = params.iv;
      if (params.output_format) document.getElementById("paramFormat").value = params.output_format;
    },
    renderExtras(extra, _steps, ctx) {
      const nodes = [];
      const tr = extra.feistel_trace;
      if (tr) {
        const makeRow = (label, hexVal) => {
          const line = document.createElement("div");
          line.style.cssText = "display:flex;flex-wrap:wrap;gap:0.35rem;justify-content:flex-start;";
          const k = el("span", { text: `${label}:` });
          const v = el("bdi", { text: hexVal });
          v.dir = "ltr";
          line.appendChild(k);
          line.appendChild(v);
          return line;
        };
        const rows = [];
        if (tr.cbc_xor_before_hex) rows.push(makeRow(ctx.t("visuals.cbc_xor_before", "CBC IV XOR (before IP)"), tr.cbc_xor_before_hex));
        rows.push(makeRow("PC-1", tr.pc1_hex), makeRow("IP", tr.ip_hex), makeRow("FP", tr.fp_hex));
        if (tr.cbc_xor_after_hex) rows.push(makeRow(ctx.t("visuals.cbc_xor_after", "CBC IV XOR (after FP)"), tr.cbc_xor_after_hex));
        rows.push(makeRow(ctx.t("visuals.final_block", "Final Block"), tr.final_block_hex));
        nodes.push(el("div", { class: "matrix-card", style: "width:100%;" }, [
          el("div", { class: "matrix-title", text: ctx.t("visuals.des_trace_summary", "DES Trace Summary (Block 1)") }),
          el("div", { class: "step-card-body" }, rows),
        ]));
      }
      if (Array.isArray(extra.feistel_rounds)) {
        const grid = el("div", { class: "steps-grid des-rounds-grid" });
        extra.feistel_rounds.forEach((r) => {
          grid.appendChild(makeStepCard(`R${r.round}`, `K:${r.subkey_hex.slice(0, 6)}`, [
            `L:${r.left_hex}`,
            `R:${r.right_hex}`,
            `f:${r.f_out_hex || "—"}`,
          ]));
        });
        nodes.push(el("div", { style: "width:100%;min-width:0;" }, [
          el("div", { class: "matrix-title", text: ctx.t("visuals.des_rounds", "Real DES Trace (16 Rounds)") }),
          grid,
        ]));
      }
      return nodes;
    },
    renderSteps(steps, ctx) {
      const blk = ctx ? ctx.t("visuals.block_label", "Block") : "Block";
      const inLbl = ctx ? ctx.t("visuals.in_label", "In") : "In";
      const outLbl = ctx ? ctx.t("visuals.out_label", "Out") : "Out";
      return steps.map((s) =>
        makeStepCard(`${blk} ${s.block_index}`, "64-bit", [`${inLbl}: ${s.input_block_hex}`, `${outLbl}: ${s.output_block_hex}`])
      );
    },
  };
})(window);
