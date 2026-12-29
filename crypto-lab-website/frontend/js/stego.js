/**
 * Information Hiding (Steganography) page controller.
 * Uses safe DOM APIs (textContent) with zero innerHTML on dynamic data.
 */
(function (window) {
  let coverFile = null;
  let secretFile = null;
  let stegoFile = null;
  let secretMode = "text";
  let capacityBytes = 0;
  let beforeUrl = null;
  let afterUrl = null;

  const t = (key, fb) => window.I18n.t(key, fb);

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function decodeHeaderMeta(headerVal) {
    if (!headerVal) return {};
    try {
      return JSON.parse(atob(headerVal));
    } catch (_) {
      return {};
    }
  }

  function apiBase() {
    if (window.location.protocol.startsWith("http") && window.location.port === "5000") return "/api";
    return window.location.protocol.startsWith("http") && window.location.hostname !== "127.0.0.1" && window.location.hostname !== "localhost"
      ? "/api"
      : "http://127.0.0.1:5000/api";
  }

  function showBox(id, msg) {
    const box = document.getElementById(id);
    if (!box) return;
    box.textContent = msg || "";
    box.classList.toggle("hidden", !msg);
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function renderWarnings(containerId, warnings) {
    const wrap = document.getElementById(containerId);
    if (!wrap) return;
    wrap.replaceChildren();
    (warnings || []).forEach((w) => wrap.appendChild(el("div", "security-notice", w)));
  }

  function updateCapacityBar() {
    const bar = document.getElementById("capacityBar");
    if (!bar || !capacityBytes) return;
    const used = secretMode === "file"
      ? (secretFile ? secretFile.size : 0)
      : new TextEncoder().encode(document.getElementById("secretTextInput").value || "").length;
    const pct = Math.min(100, Math.round((used / capacityBytes) * 100));
    bar.style.width = `${pct}%`;
    bar.className = `progress-fill avalanche ${pct > 100 ? "low" : pct > 75 ? "medium" : "high"}`;
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "download.bin";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function bindDropzone(zoneId, inputId, onSelect) {
    const zone = document.getElementById(zoneId);
    const input = document.getElementById(inputId);
    if (!zone || !input) return;
    input.addEventListener("change", () => {
      if (input.files && input.files[0]) onSelect(input.files[0]);
    });
    ["dragenter", "dragover"].forEach((evt) =>
      zone.addEventListener(evt, (e) => {
        e.preventDefault();
        zone.classList.add("dragover");
      })
    );
    ["dragleave", "drop"].forEach((evt) =>
      zone.addEventListener(evt, (e) => {
        e.preventDefault();
        zone.classList.remove("dragover");
      })
    );
    zone.addEventListener("drop", (e) => {
      if (e.dataTransfer?.files?.[0]) onSelect(e.dataTransfer.files[0]);
    });
  }

  async function inspectCover(file) {
    coverFile = file;
    document.getElementById("coverFileName").textContent = `${file.name} (${formatBytes(file.size)})`;
    showBox("hideError", "");
    const fd = new FormData();
    fd.append("cover", file);
    try {
      const res = await fetch(`${apiBase()}/stego/capacity`, { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
      capacityBytes = data.usable_secret_bytes || data.capacity_bytes || 0;
      document.getElementById("capacityBox").classList.remove("hidden");
      document.getElementById("carrierBadge").textContent = data.carrier;
      document.getElementById("capacityText").textContent = `${t("stego.usable_capacity", "Usable capacity")}: ${formatBytes(capacityBytes)}`;
      renderWarnings("capacityWarnings", data.warnings);
      updateCapacityBar();

      if (file.type.startsWith("image/")) {
        if (beforeUrl) URL.revokeObjectURL(beforeUrl);
        beforeUrl = URL.createObjectURL(file);
        document.getElementById("beforePreviewImg").src = beforeUrl;
      }
    } catch (err) {
      document.getElementById("capacityBox").classList.add("hidden");
      showBox("hideError", err.message);
    }
  }

  function renderSampleBits(sampleBits) {
    const wrap = document.getElementById("sampleBitsWrap");
    wrap.replaceChildren();
    if (!sampleBits || !sampleBits.length) {
      wrap.classList.add("hidden");
      return;
    }
    const table = el("table", "bits-table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    [
      t("stego.col_idx", "Idx"),
      t("stego.col_channel", "Ch"),
      t("stego.col_before", "Before"),
      t("stego.col_after", "After"),
      t("stego.col_bit", "Bit"),
    ].forEach((h) => headRow.appendChild(el("th", "", h)));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    sampleBits.forEach((s) => {
      const tr = document.createElement("tr");
      [String(s.index), s.channel, s.before_bin, s.after_bin, String(s.bit)].forEach((v) =>
        tr.appendChild(el("td", "", v))
      );
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(el("div", "matrix-title", t("stego.sample_bits_title", "Sample LSB Changes (Before → After)")));
    wrap.appendChild(table);
    wrap.classList.remove("hidden");
  }

  function renderHideOutput(meta, blob) {
    const summary = document.getElementById("hideSummary");
    summary.replaceChildren(
      el("strong", "", `${t("stego.done_label", "Embedded successfully")}: ${meta.filename || "stego"}`),
      el("div", "step-card-body", `${meta.carrier || ""} • ${formatBytes(meta.payload_bytes || 0)} • ${meta.encrypted ? t("stego.encrypted_yes", "AES-256-GCM") : t("stego.encrypted_no", "Unencrypted")}`)
    );
    summary.classList.remove("hidden");
    renderWarnings("hideWarnings", meta.warnings);

    const stepsWrap = document.getElementById("hideSteps");
    stepsWrap.replaceChildren();
    (meta.steps || []).forEach((s) => {
      const card = el("div", "step-card");
      card.appendChild(el("div", "step-card-head", s.label));
      card.appendChild(el("div", "step-card-body", s.detail));
      stepsWrap.appendChild(card);
    });
    renderSampleBits(meta.sample_bits);

    const previewGrid = document.getElementById("imagePreviewGrid");
    if (blob.type.startsWith("image/") && beforeUrl) {
      if (afterUrl) URL.revokeObjectURL(afterUrl);
      afterUrl = URL.createObjectURL(blob);
      document.getElementById("afterPreviewImg").src = afterUrl;
      previewGrid.classList.remove("hidden");
    } else {
      previewGrid.classList.add("hidden");
    }
  }

  async function runHide() {
    showBox("hideError", "");
    if (!coverFile) return showBox("hideError", t("stego.err_no_cover", "Please choose a cover file first."));
    const fd = new FormData();
    fd.append("cover", coverFile);
    fd.append("password", document.getElementById("hidePassword").value || "");
    if (secretMode === "file") {
      if (!secretFile) return showBox("hideError", t("stego.err_no_secret", "Please choose a secret file."));
      fd.append("secret_file", secretFile);
    } else {
      const text = document.getElementById("secretTextInput").value;
      if (!text) return showBox("hideError", t("stego.err_no_secret", "Please enter a secret message."));
      fd.append("secret_text", text);
    }

    const btn = document.getElementById("hideBtn");
    btn.disabled = true;
    try {
      const res = await fetch(`${apiBase()}/stego/embed`, { method: "POST", body: fd });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      const meta = decodeHeaderMeta(res.headers.get("X-Stego-Meta"));
      const blob = await res.blob();
      renderHideOutput(meta, blob);
      triggerDownload(blob, meta.filename || "stego.bin");
    } catch (err) {
      showBox("hideError", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function runExtract() {
    showBox("extractError", "");
    document.getElementById("extractTextBox").classList.add("hidden");
    document.getElementById("extractFileBox").classList.add("hidden");
    document.getElementById("extractMeta").classList.add("hidden");
    if (!stegoFile) return showBox("extractError", t("stego.err_no_stego", "Please choose a stego file."));

    const fd = new FormData();
    fd.append("stego", stegoFile);
    fd.append("password", document.getElementById("extractPassword").value || "");

    const btn = document.getElementById("extractBtn");
    btn.disabled = true;
    try {
      const res = await fetch(`${apiBase()}/stego/extract`, { method: "POST", body: fd });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `HTTP ${res.status}`);
      }
      const contentType = res.headers.get("Content-Type") || "";
      const metaWrap = document.getElementById("extractMeta");

      if (contentType.includes("application/json")) {
        const data = await res.json();
        metaWrap.replaceChildren(el("div", "algo-badge", `${data.carrier} • ${formatBytes(data.size)} • ${data.encrypted ? t("stego.encrypted_yes", "AES-256-GCM") : t("stego.encrypted_no", "Unencrypted")}`));
        metaWrap.classList.remove("hidden");
        const box = document.getElementById("extractTextBox");
        box.textContent = data.text || "";
        box.classList.remove("hidden");
      } else {
        const meta = decodeHeaderMeta(res.headers.get("X-Stego-Meta"));
        const blob = await res.blob();
        metaWrap.replaceChildren(el("div", "algo-badge", `${meta.carrier || ""} • ${formatBytes(meta.size || blob.size)}`));
        metaWrap.classList.remove("hidden");
        const fileBox = document.getElementById("extractFileBox");
        const dlBtn = el("button", "btn-secondary", `⬇ ${t("stego.download_extracted", "Download")}: ${meta.name || "extracted.bin"}`);
        dlBtn.type = "button";
        dlBtn.addEventListener("click", () => triggerDownload(blob, meta.name || "extracted.bin"));
        fileBox.replaceChildren(dlBtn);
        fileBox.classList.remove("hidden");
        triggerDownload(blob, meta.name || "extracted.bin");
      }
    } catch (err) {
      showBox("extractError", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function bindTabs() {
    const tabHide = document.getElementById("tabHide");
    const tabExtract = document.getElementById("tabExtract");
    const pHide = document.getElementById("panelHide");
    const pExtract = document.getElementById("panelExtract");
    const setTab = (tab) => {
      const isHide = tab === "hide";
      tabHide.classList.toggle("active", isHide);
      tabExtract.classList.toggle("active", !isHide);
      tabHide.setAttribute("aria-selected", String(isHide));
      tabExtract.setAttribute("aria-selected", String(!isHide));
      pHide.classList.toggle("hidden", !isHide);
      pExtract.classList.toggle("hidden", isHide);
    };
    tabHide.addEventListener("click", () => setTab("hide"));
    tabExtract.addEventListener("click", () => setTab("extract"));

    const typeText = document.getElementById("secretTypeText");
    const typeFile = document.getElementById("secretTypeFile");
    typeText.addEventListener("click", () => {
      secretMode = "text";
      typeText.classList.add("active");
      typeFile.classList.remove("active");
      document.getElementById("secretTextInput").classList.remove("hidden");
      document.getElementById("secretDropzone").classList.add("hidden");
      updateCapacityBar();
    });
    typeFile.addEventListener("click", () => {
      secretMode = "file";
      typeFile.classList.add("active");
      typeText.classList.remove("active");
      document.getElementById("secretDropzone").classList.remove("hidden");
      document.getElementById("secretTextInput").classList.add("hidden");
      updateCapacityBar();
    });
  }

  async function init() {
    await window.I18n.init();
    bindTabs();
    bindDropzone("coverDropzone", "coverFileInput", inspectCover);
    bindDropzone("secretDropzone", "secretFileInput", (f) => {
      secretFile = f;
      document.getElementById("secretFileName").textContent = `${f.name} (${formatBytes(f.size)})`;
      updateCapacityBar();
    });
    bindDropzone("stegoDropzone", "stegoFileInput", (f) => {
      stegoFile = f;
      document.getElementById("stegoFileName").textContent = `${f.name} (${formatBytes(f.size)})`;
    });
    document.getElementById("secretTextInput").addEventListener("input", updateCapacityBar);
    document.getElementById("hideBtn").addEventListener("click", runHide);
    document.getElementById("extractBtn").addEventListener("click", runExtract);
  }

  document.addEventListener("DOMContentLoaded", init);
})(window);
