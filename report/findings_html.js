(() => {
  const directory = document.getElementById("directory");
  const filters = document.getElementById("filters");
  const list = document.getElementById("directory-list");
  const search = document.getElementById("finding-search");
  const severity = document.getElementById("severity-filter");
  const status = document.getElementById("status-filter");
  const matchCount = document.getElementById("match-count");
  const noResults = document.getElementById("no-results");
  const mobile = window.matchMedia("(max-width: 820px)");
  const records = Array.from(list.children, (row) => {
    const link = row.querySelector("a");
    return {
      row,
      link,
      article: document.getElementById(link.hash.slice(1)),
      id: row.querySelector(".id").textContent.slice(1),
      title: row.querySelector(".row-title").textContent.toLowerCase(),
    };
  });

  let active;
  function markCurrent() {
    if (active) active.link.removeAttribute("aria-current");
    active = records.find((record) => !record.row.hidden && record.link.hash === location.hash);
    if (active) active.link.setAttribute("aria-current", "location");
  }

  function applyFilters() {
    const query = search.value.trim().toLowerCase();
    const idQuery = query.replace(/^#\s*/, "");
    let count = 0;
    for (const { row, article, title, id } of records) {
      const matches = (!severity.value || row.dataset.severity === severity.value) &&
        (!status.value || row.dataset.status === status.value) &&
        (!query || title.includes(query) || (idQuery && id.includes(idQuery)));
      row.hidden = article.hidden = !matches;
      if (matches) count++;
    }
    matchCount.textContent = count;
    noResults.hidden = count !== 0;
    list.scrollTop = 0;
    markCurrent();
  }

  search.addEventListener("input", applyFilters);
  severity.addEventListener("change", applyFilters);
  status.addEventListener("change", applyFilters);
  list.addEventListener("click", (event) => {
    if (mobile.matches && event.target.closest("a") && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
      directory.open = false;
    }
  });
  window.addEventListener("hashchange", () => {
    const target = records.find((record) => record.link.hash === location.hash);
    if (target && target.article.hidden) {
      search.value = severity.value = status.value = "";
      applyFilters();
      target.article.scrollIntoView();
    } else {
      markCurrent();
    }
  });
  mobile.addEventListener("change", () => { directory.open = !mobile.matches; });
  directory.open = !mobile.matches;
  filters.hidden = false;
  applyFilters();

  const openedForPrint = new Set();
  window.addEventListener("beforeprint", () => {
    document.body.classList.add("printing");
    for (const detail of document.querySelectorAll(".disclosures details:not([open])")) {
      openedForPrint.add(detail);
      detail.open = true;
    }
  });
  window.addEventListener("afterprint", () => {
    for (const detail of openedForPrint) detail.open = false;
    openedForPrint.clear();
    document.body.classList.remove("printing");
  });
})();
