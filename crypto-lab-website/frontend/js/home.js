/**
 * Home page controller: fetches algorithms and renders 4 organized category groups
 * using safe DOM construction (textContent, no innerHTML on data).
 */
(function (window) {
  let allAlgorithms = [];
  let activeCategory = "all";
  let searchQuery = "";

  const GROUP_ORDER = [
    { key: "classical", accent: "primary" },
    { key: "symmetric", accent: "purple" },
    { key: "asymmetric", accent: "primary" },
    { key: "hashing", accent: "purple" },
  ];

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = text;
    return el;
  }

  function buildCard(algo, lang, accent) {
    const name = algo.name[lang] || algo.name.en;
    const summary = algo.summary[lang] || algo.summary.en;
    const keySpec = algo.key_spec[lang] || algo.key_spec.en;
    const categoryLabel = window.I18n.t(`categories.${algo.category}`, algo.category);
    const openText = window.I18n.t("home.open_tool", "Open Lab");

    const card = createEl("a", `algo-card${accent === "purple" ? " accent-purple" : ""}`);
    card.href = `algorithm.html?algo=${encodeURIComponent(algo.id)}`;

    const topWrap = document.createElement("div");
    const cardTop = createEl("div", "algo-card-top");
    cardTop.appendChild(createEl("span", "algo-category-tag", categoryLabel));
    cardTop.appendChild(createEl("span", "algo-badge", algo.badge));
    topWrap.appendChild(cardTop);
    topWrap.appendChild(createEl("h3", "", name));
    topWrap.appendChild(createEl("p", "", summary));

    const footer = createEl("div", "algo-card-footer");
    footer.appendChild(createEl("span", "key-spec", `🔑 ${keySpec}`));
    footer.appendChild(createEl("span", "launch-btn", `${openText} →`));

    card.appendChild(topWrap);
    card.appendChild(footer);
    return card;
  }

  function renderGroups() {
    const container = document.getElementById("algoGroups");
    if (!container) return;
    container.replaceChildren();

    const lang = window.I18n.getLang();
    const q = searchQuery.toLowerCase();
    const filtered = allAlgorithms.filter((algo) => {
      if (activeCategory !== "all" && algo.category !== activeCategory) return false;
      if (!q) return true;
      const haystack = `${algo.name.en} ${algo.name.ar} ${algo.summary.en} ${algo.summary.ar} ${algo.badge}`.toLowerCase();
      return haystack.includes(q);
    });

    if (filtered.length === 0) {
      const empty = createEl("div", "panel", window.I18n.t("home.no_results", "No algorithms found."));
      empty.style.textAlign = "center";
      empty.style.color = "var(--text-muted)";
      container.appendChild(empty);
      return;
    }

    GROUP_ORDER.forEach((grp) => {
      const items = filtered.filter((a) => a.category === grp.key);
      if (!items.length) return;

      const section = createEl("div", "group-section");
      section.dataset.group = grp.key;

      const header = createEl("div", "group-header");
      const title = createEl("h2", "group-title");
      title.appendChild(createEl("span", "group-dot"));
      title.appendChild(createEl("span", "", window.I18n.t(`categories.${grp.key}`, grp.key)));
      header.appendChild(title);
      header.appendChild(createEl("span", "group-count", String(items.length)));

      const grid = createEl("div", "algo-grid");
      items.forEach((algo) => grid.appendChild(buildCard(algo, lang, grp.accent)));

      section.appendChild(header);
      section.appendChild(grid);
      container.appendChild(section);
    });
  }

  function bindFilters() {
    const pills = document.getElementById("categoryPills");
    if (pills) {
      pills.addEventListener("click", (e) => {
        const btn = e.target.closest("button.pill-btn");
        if (!btn) return;
        pills.querySelectorAll("button.pill-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeCategory = btn.dataset.category || "all";
        renderGroups();
      });
    }

    const searchInput = document.getElementById("algoSearch");
    if (searchInput) {
      searchInput.addEventListener("input", (e) => {
        searchQuery = e.target.value.trim();
        renderGroups();
      });
    }
  }

  async function init() {
    await window.I18n.init();
    bindFilters();

    try {
      const data = await window.CryptoAPI.fetchAlgorithms();
      allAlgorithms = data.algorithms || [];
      renderGroups();
    } catch (err) {
      const container = document.getElementById("algoGroups");
      if (container) {
        container.replaceChildren(createEl("div", "alert-error", `${window.I18n.t("home.backend_error", "Backend connection error")}: ${err.message}`));
      }
    }

    window.addEventListener("languageChanged", renderGroups);
  }

  document.addEventListener("DOMContentLoaded", init);
})(window);
