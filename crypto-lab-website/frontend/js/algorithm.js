/**
 * Shared workbench controller for algorithm.html.
 * Delegates algorithm-specific parameters and step rendering to window.AlgoModules[algoId].
 */
(function (window) {
  let algoId = "caesar";
  let algoMeta = null;
  let currentMode = "encrypt";
  let lastResponse = null;
  let debounceTimer = null;

  const ctx = {
    t: (key, fallback) => window.I18n.t(key, fallback),
    showError,
    showToast,
  };

  function getModule() {
    return window.AlgoModules && window.AlgoModules[algoId];
  }

  function showToast(msg) {
    const toast = document.getElementById("toast");
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.add("show");
    setTimeout(() => toast.classList.remove("show"), 2200);
  }

  function showError(msg) {
    const box = document.getElementById("errorBox");
    if (!box) return;
    box.textContent = msg || "";
    box.classList.toggle("hidden", !msg);
  }

  function renderHeader() {
    if (!algoMeta) return;
    const lang = window.I18n.getLang();
    const displayName = algoMeta.name[lang] || algoMeta.name.en;
    document.getElementById("algoTitle").textContent = displayName;
    document.getElementById("navAlgoName").textContent = displayName;
    document.getElementById("algoSummary").textContent = algoMeta.summary[lang] || algoMeta.summary.en;
    document.getElementById("algoBadge").textContent = algoMeta.badge;
    document.title = `${algoMeta.name.en} — Cyber-Crypto Lab`;

    const notice = document.getElementById("securityNotice");
    if (notice) {
      const noteKey = `security.${algoId}`;
      const noteText = ctx.t(noteKey, "");
      const hasNote = Boolean(noteText && noteText !== noteKey);
      notice.textContent = hasNote ? noteText : "";
      notice.classList.toggle("hidden", !hasNote);
    }
  }

  function setupModeSwitch() {
    const encBtn = document.getElementById("btnModeEncrypt");
    const decBtn = document.getElementById("btnModeDecrypt");
    if (!encBtn || !decBtn) return;

    if (algoId === "hash") {
      currentMode = "hash";
      encBtn.dataset.mode = "hash";
      encBtn.setAttribute("data-i18n", "modes.hash");
      encBtn.textContent = ctx.t("modes.hash", "Hash");
      decBtn.classList.add("hidden");
    } else {
      currentMode = "encrypt";
      encBtn.dataset.mode = "encrypt";
      encBtn.setAttribute("data-i18n", "modes.encrypt");
      encBtn.textContent = ctx.t("modes.encrypt", "Encrypt");
      decBtn.classList.remove("hidden");
    }

    document.querySelectorAll(".mode-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === currentMode);
      btn.addEventListener("click", () => {
        currentMode = btn.dataset.mode;
        document.querySelectorAll(".mode-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        if (currentMode !== "decrypt") hideDecryptTimeBadge();
      });
    });
  }

  function renderParams() {
    const container = document.getElementById("dynamicParams");
    const mod = getModule();
    if (container && mod) mod.renderParams(container, ctx);
  }

  function applyPreset(example) {
    if (!example) return;
    document.getElementById("inputText").value = example.text || "";
    if (example.mode && algoId !== "hash") {
      currentMode = example.mode;
      document.querySelectorAll(".mode-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.mode === currentMode);
      });
    }
    const mod = getModule();
    if (mod && example.params) mod.applyParams(example.params, ctx);
  }

  function renderVisualsAndSteps(data) {
    const extrasEl = document.getElementById("visualExtras");
    const stepsEl = document.getElementById("stepsContainer");
    const countEl = document.getElementById("stepsCount");
    const mod = getModule();
    const extra = data.extra || {};
    const steps = data.steps || [];

    countEl.textContent = String(steps.length);
    extrasEl.replaceChildren(...(mod ? mod.renderExtras(extra, steps, ctx) : []));

    if (!steps.length) {
      stepsEl.replaceChildren(window.CryptoUI.el("div", { class: "step-card", text: ctx.t("workbench.no_steps", "No steps.") }));
      return;
    }
    stepsEl.replaceChildren(...(mod ? mod.renderSteps(steps, ctx) : []));
  }

  function hideDecryptTimeBadge() {
    document.getElementById("decrypt-time-badge")?.classList.add("hidden");
    const valEl = document.getElementById("decrypt-time-value");
    if (valEl) valEl.textContent = "0.00 ms";
  }

  function showDecryptTimeBadge(ms) {
    const badge = document.getElementById("decrypt-time-badge");
    const valEl = document.getElementById("decrypt-time-value");
    if (!badge || !valEl || ms === null || ms === undefined) return;
    const num = Number(ms);
    valEl.textContent = `${num > 0 && num < 0.01 ? num.toFixed(3) : num.toFixed(2)} ms`;
    badge.classList.remove("hidden");
  }

  function updateAltFormats(data) {
    const altFormats = document.getElementById("altFormats");
    const hexRow = document.getElementById("hexRow");
    const b64Row = document.getElementById("b64Row");
    if (!data.hex && !data.base64) {
      altFormats.classList.add("hidden");
      return;
    }
    altFormats.classList.remove("hidden");
    hexRow.classList.toggle("hidden", !data.hex);
    if (data.hex) document.getElementById("hexVal").textContent = data.hex;
    b64Row.classList.toggle("hidden", !data.base64);
    if (data.base64) document.getElementById("b64Val").textContent = data.base64;
  }

  async function executeAlgorithm({ setBaselineIfEmpty = true } = {}) {
    showError("");
    const verifyBox = document.getElementById("verifyBox");
    if (verifyBox) verifyBox.classList.add("hidden");

    const text = document.getElementById("inputText").value;
    if (!text) return;

    const runBtn = document.getElementById("runBtn");
    const originalLabel = runBtn.textContent;
    runBtn.disabled = true;
    runBtn.textContent = ctx.t("workbench.running", "Processing...");

    try {
      const mod = getModule();
      const data = await window.CryptoAPI.processCrypto({
        algorithm: algoId,
        mode: currentMode,
        text,
        params: mod ? mod.collectParams() : {},
        baseline_output: window.MetricsBar.getBaseline(),
      });
      lastResponse = data;
      document.getElementById("outputBox").textContent = data.result || "—";

      if (currentMode === "decrypt" && data.decrypt_time_ms !== null && data.decrypt_time_ms !== undefined) {
        showDecryptTimeBadge(data.decrypt_time_ms);
      } else {
        hideDecryptTimeBadge();
      }
      updateAltFormats(data);

      if (algoId === "hash" && data.extra && data.extra.verified !== null) {
        if (data.extra.verified) {
          verifyBox.textContent = ctx.t("workbench.verify_match", "Hash matches!");
          verifyBox.classList.remove("hidden");
        } else {
          showError(ctx.t("workbench.verify_mismatch", "Hash does not match."));
        }
      }
      if (setBaselineIfEmpty && (currentMode === "encrypt" || currentMode === "hash")) {
        window.MetricsBar.ensureBaseline(data.result || "");
      }
      window.MetricsBar.render(data.metrics);
      renderVisualsAndSteps(data);
    } catch (err) {
      hideDecryptTimeBadge();
      showError(err.message);
    } finally {
      runBtn.disabled = false;
      runBtn.textContent = ctx.t("workbench.run", originalLabel);
    }
  }

  function bindEvents() {
    document.getElementById("runBtn").addEventListener("click", () => executeAlgorithm());
    document.getElementById("inputText").addEventListener("input", () => {
      if (currentMode === "decrypt") return;
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        if (document.getElementById("inputText").value.trim()) executeAlgorithm({ setBaselineIfEmpty: false });
      }, 200);
    });
    document.getElementById("sampleBtn").addEventListener("click", () => {
      if (!algoMeta?.examples?.length) return;
      window.MetricsBar.clearBaseline();
      applyPreset(algoMeta.examples[0]);
      executeAlgorithm({ setBaselineIfEmpty: true });
    });
    document.getElementById("resetBaselineBtn").addEventListener("click", () => {
      window.MetricsBar.clearBaseline();
      showToast(ctx.t("metrics.baseline_cleared", "Baseline reset."));
      if (document.getElementById("inputText").value.trim()) executeAlgorithm({ setBaselineIfEmpty: true });
    });
    document.getElementById("swapBtn").addEventListener("click", () => {
      const output = document.getElementById("outputBox").textContent;
      if (!output || output === "—") return;
      document.getElementById("inputText").value = output;
      if (algoId !== "hash") {
        currentMode = currentMode === "encrypt" ? "decrypt" : "encrypt";
        document.querySelectorAll(".mode-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === currentMode));
        if (currentMode !== "decrypt") hideDecryptTimeBadge();
      }
    });
    document.getElementById("copyBtn").addEventListener("click", async () => {
      const text = document.getElementById("outputBox").textContent;
      if (!text || text === "—") return;
      await navigator.clipboard.writeText(text);
      showToast(ctx.t("workbench.copied", "Copied!"));
    });
    document.querySelectorAll(".copy-alt").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = document.getElementById(btn.dataset.target);
        if (!target?.textContent) return;
        await navigator.clipboard.writeText(target.textContent);
        showToast(ctx.t("workbench.copied", "Copied!"));
      });
    });
  }

  async function init() {
    algoId = (new URLSearchParams(window.location.search).get("algo") || "caesar").toLowerCase();
    await window.I18n.init();
    window.MetricsBar.init();
    try {
      const res = await window.CryptoAPI.fetchAlgorithmMeta(algoId);
      algoMeta = res.algorithm;
      renderHeader();
      setupModeSwitch();
      renderParams();
      bindEvents();
      if (algoMeta.examples?.length) {
        applyPreset(algoMeta.examples[0]);
        executeAlgorithm({ setBaselineIfEmpty: true });
      }
    } catch (err) {
      showError(`${ctx.t("workbench.load_error", "Could not load algorithm")} '${algoId}': ${err.message}`);
    }
    window.addEventListener("languageChanged", () => {
      renderHeader();
      const mod = getModule();
      const savedInput = document.getElementById("inputText")?.value;
      const savedParams = mod ? mod.collectParams() : {};
      renderParams();
      applyPreset({ text: savedInput, mode: currentMode, params: savedParams });
      if (lastResponse) renderVisualsAndSteps(lastResponse);
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})(window);
