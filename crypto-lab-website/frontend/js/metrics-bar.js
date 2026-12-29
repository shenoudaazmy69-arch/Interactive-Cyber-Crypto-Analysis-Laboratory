/**
 * Saves baseline output on first run and updates Avalanche (baseline-only verdict),
 * plaintext-output byte correlation, and DES/AES key sensitivity bars.
 */
(function (window) {
  let baselineCiphertext = null;
  let lastMetrics = null;

  function t(key, fallback) {
    return window.I18n.t(key, fallback);
  }

  function updateBaselineBadge() {
    const badge = document.getElementById("baselineBadge");
    if (!badge) return;
    if (baselineCiphertext !== null) {
      badge.classList.add("active");
      badge.textContent = t("metrics.using_baseline", "Baseline Active — Edit Plaintext");
    } else {
      badge.classList.remove("active");
      badge.textContent = t("metrics.no_baseline", "Baseline: Waiting for 1st Run");
    }
  }

  function renderAvalanche(cr) {
    const bitPct = Math.min(100, Math.max(0, Number(cr.bit_diff_percent || 0)));
    const hasVerdict = Boolean(cr.verdict_available);
    const level = hasVerdict ? (cr.level || "neutral") : "neutral";
    const crBar = document.getElementById("changeRateBar");
    const crVal = document.getElementById("changeRateVal");
    const crTag = document.getElementById("changeRateTag");
    const crFrac = document.getElementById("changeRateFraction");
    const crChar = document.getElementById("changeRateChar");

    if (crBar) {
      crBar.style.width = hasVerdict ? `${bitPct}%` : "0%";
      crBar.className = `progress-fill avalanche ${level}`;
    }
    if (crVal) crVal.textContent = hasVerdict ? `${bitPct.toFixed(2)}%` : "—";
    if (crTag) {
      crTag.textContent = hasVerdict
        ? t(`metrics.status.${cr.status}`, cr.status || "—")
        : t("metrics.awaiting_baseline", "No baseline yet");
      crTag.className = `metric-tag ${level}`;
    }
    if (crFrac) {
      crFrac.textContent = hasVerdict
        ? `${cr.bits_changed ?? 0} / ${cr.total_bits ?? 0} ${t("metrics.bits_changed", "bits changed")}`
        : t("metrics.compare_two_outputs", "Compare two outputs to evaluate avalanche");
    }
    if (crChar) {
      crChar.textContent = hasVerdict
        ? `${t("metrics.char_diff", "Char diff")}: ${Number(cr.char_diff_percent ?? 0).toFixed(2)}%`
        : "—";
    }
  }

  function renderCorrelation(rel) {
    const relBar = document.getElementById("relationBar");
    const relVal = document.getElementById("relationVal");
    const relTag = document.getElementById("relationTag");
    const relCorrText = document.getElementById("relationCorrText");
    const relEntropyText = document.getElementById("relationEntropyText");
    const relExplain = document.getElementById("relationExplain");

    if (relEntropyText) {
      const rPart = rel.pearson_r !== null && rel.pearson_r !== undefined ? ` (r=${rel.pearson_r})` : "";
      relEntropyText.textContent = `${t("metrics.entropy", "Entropy")}: ${Number(rel.entropy_bits ?? 0).toFixed(3)} / 8 bits${rPart}`;
    }

    if (!rel.verdict_available) {
      if (relBar) relBar.style.width = "0%";
      if (relVal) relVal.textContent = "—";
      if (relTag) {
        relTag.textContent = "—";
        relTag.className = "metric-tag";
      }
      if (relCorrText) {
        const template = t("metrics.sample_too_short", "Sample too short ({bytes}/{min} bytes) — no verdict.");
        relCorrText.textContent = template
          .replace("{bytes}", rel.sample_bytes ?? 0)
          .replace("{min}", rel.min_sample_bytes ?? 64);
      }
      if (relExplain) {
        relExplain.textContent = t(
          "metrics.correlation_short_reason",
          "Pearson byte correlation is unreliable below 64 bytes, so no verdict is shown."
        );
      }
      return;
    }

    const corrPct = Math.min(100, Math.max(0, Number(rel.correlation_percent || 0)));
    const corrLevel = corrPct <= 20 ? "high" : corrPct <= 50 ? "medium" : "low";
    if (relBar) relBar.style.width = `${corrPct}%`;
    if (relVal) relVal.textContent = `${corrPct.toFixed(2)}%`;
    if (relTag) {
      relTag.textContent = t(`metrics.status.${rel.status}`, rel.status || "—");
      relTag.className = `metric-tag ${corrLevel}`;
    }
    if (relCorrText) {
      relCorrText.textContent = `${corrPct.toFixed(2)}% ${t("metrics.stat_corr", "Byte correlation")}`;
    }
    if (relExplain) {
      relExplain.textContent = t(
        "metrics.correlation_hint",
        "Pearson correlation between input and output bytes (not Shannon confusion). Requires at least 64 bytes for a verdict."
      );
    }
  }

  function renderKeySensitivity(ks) {
    const card = document.getElementById("keySensitivityCard");
    if (!card) return;
    if (!ks || !ks.available) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    const pct = Math.min(100, Math.max(0, Number(ks.percent || 0)));
    const valEl = document.getElementById("keySensVal");
    const metaEl = document.getElementById("keySensMeta");
    const barEl = document.getElementById("keySensBar");
    if (valEl) valEl.textContent = `${pct.toFixed(2)}%`;
    if (metaEl) metaEl.textContent = `${ks.bits_changed ?? 0} / ${ks.total_bits ?? 0} ${t("metrics.bits_changed", "bits")}`;
    if (barEl) {
      barEl.style.width = `${pct}%`;
      const cls = pct >= 40 ? "high" : pct >= 20 ? "medium" : "low";
      barEl.className = `progress-fill avalanche ${cls}`;
      if (metaEl) metaEl.className = `metric-tag ${cls}`;
    }
  }

  function render(metrics) {
    if (!metrics) return;
    lastMetrics = metrics;
    renderAvalanche(metrics.change_rate || {});
    renderCorrelation(metrics.relationship || {});
    renderKeySensitivity(metrics.key_sensitivity || null);
    updateBaselineBadge();
  }

  function reset() {
    baselineCiphertext = null;
    lastMetrics = null;
    render({
      change_rate: { verdict_available: false },
      relationship: { verdict_available: false, sample_bytes: 0, min_sample_bytes: 64, entropy_bits: 0 },
      key_sensitivity: { available: false },
    });
  }

  function init() {
    window.addEventListener("languageChanged", () => {
      updateBaselineBadge();
      if (lastMetrics) render(lastMetrics);
    });
    updateBaselineBadge();
  }

  window.MetricsBar = {
    init,
    render,
    reset,
    ensureBaseline: (outputText) => {
      if (baselineCiphertext === null && outputText) {
        baselineCiphertext = outputText;
        updateBaselineBadge();
      }
    },
    getBaseline: () => baselineCiphertext,
    clearBaseline: () => {
      baselineCiphertext = null;
      updateBaselineBadge();
    },
  };
})(window);
