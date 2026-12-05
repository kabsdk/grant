// The directory explorer: choosing an entry in the tree shows it on the right,
// the filter narrows the tree, and a value that names another entry leads to it.
(() => {
  const browser = document.querySelector("[data-ldap-browser]");
  if (!browser) return;

  const entries = [...browser.querySelectorAll("[data-ldap-target]")];
  const panels = [...browser.querySelectorAll("[data-ldap-panel]")];
  const byDN = new Map(entries.map((entry) => [entry.dataset.dn.toLowerCase(), entry]));
  const filter = browser.querySelector("[data-ldap-filter]");
  const filterStatus = browser.querySelector("[data-ldap-filter-status]");

  function selectEntry(entry, updateLocation = true) {
    const panelID = entry.dataset.ldapTarget;
    entries.forEach((candidate) => {
      const selected = candidate === entry;
      candidate.classList.toggle("on", selected);
      if (selected) candidate.setAttribute("aria-current", "true");
      else candidate.removeAttribute("aria-current");
    });
    panels.forEach((panel) => { panel.hidden = panel.id !== panelID; });
    if (updateLocation) history.replaceState(null, "", `#${panelID}`);
  }

  // Shows an entry that the tree may have folded or filtered away.
  function reveal(entry) {
    for (let item = entry.closest("[data-ldap-tree-item]"); item; item = item.parentElement.closest("[data-ldap-tree-item]")) {
      item.hidden = false;
      const branch = item.querySelector(":scope > details");
      if (branch && item !== entry.closest("[data-ldap-tree-item]")) branch.open = true;
    }
    entry.scrollIntoView({ block: "nearest" });
  }

  entries.forEach((entry) => entry.addEventListener("click", () => selectEntry(entry)));

  // Values such as member and memberOf name other entries: they lead there.
  browser.querySelectorAll(".vals code").forEach((code) => {
    const target = byDN.get(code.textContent.toLowerCase());
    if (!target) return;
    const link = document.createElement("button");
    link.type = "button";
    link.className = "link val";
    link.textContent = code.textContent;
    link.addEventListener("click", () => { selectEntry(target); reveal(target); });
    code.replaceWith(link);
  });

  const requestedPanel = window.location.hash.slice(1);
  const requestedEntry = requestedPanel && entries.find((entry) => entry.dataset.ldapTarget === requestedPanel);
  if (requestedEntry) { selectEntry(requestedEntry, false); reveal(requestedEntry); }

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
