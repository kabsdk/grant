(() => {
  const browser = document.querySelector("[data-ldap-browser]");
  if (!browser) return;

  const entries = [...browser.querySelectorAll("[data-ldap-target]")];
  const panels = [...browser.querySelectorAll("[data-ldap-panel]")];
  const filter = browser.querySelector("[data-ldap-filter]");
  const filterStatus = browser.querySelector("[data-ldap-filter-status]");

  function selectEntry(entry, updateLocation = true) {
    const panelID = entry.dataset.ldapTarget;
    entries.forEach((candidate) => {
      const selected = candidate === entry;
      candidate.classList.toggle("is-selected", selected);
      if (selected) candidate.setAttribute("aria-current", "true");
      else candidate.removeAttribute("aria-current");
    });
    panels.forEach((panel) => { panel.hidden = panel.id !== panelID; });
    if (updateLocation) history.replaceState(null, "", `#${panelID}`);
  }

  entries.forEach((entry) => entry.addEventListener("click", () => selectEntry(entry)));

  const requestedPanel = window.location.hash.slice(1);
  const requestedEntry = requestedPanel && entries.find((entry) => entry.dataset.ldapTarget === requestedPanel);
  if (requestedEntry) selectEntry(requestedEntry, false);

  if (!filter) return;
  const treeItems = [...browser.querySelectorAll("[data-ldap-tree-item]")];
  filter.addEventListener("input", () => {
    const query = filter.value.trim().toLocaleLowerCase();
    let directMatches = 0;
    [...treeItems].reverse().forEach((item) => {
      const directMatch = !query || item.dataset.search.toLocaleLowerCase().includes(query);
      const descendantMatch = [...item.querySelectorAll("[data-ldap-tree-item]")].some((child) => !child.hidden);
      item.hidden = !directMatch && !descendantMatch;
      if (query && directMatch) directMatches += 1;
      if (query && descendantMatch) {
        const branch = item.querySelector(":scope > details");
        if (branch) branch.open = true;
      }
    });
    filterStatus.textContent = query ? `${directMatches} matching ${directMatches === 1 ? "entry" : "entries"}` : "";
  });
})();
