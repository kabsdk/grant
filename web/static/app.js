// Grant management: what the pages do with script. Every page works without it: links, forms and the
// search page do the same, only with a page load. Here: the search window, suggestions under name fields,
// rows that open their item, trees that fold, lists that filter as you type, and menus that close.
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const store = (k, v) => { try { if (v === undefined) return JSON.parse(sessionStorage.getItem(k) || "null"); sessionStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; } return v; };
  const keep = (k, v) => { try { if (v === undefined) return JSON.parse(localStorage.getItem(k) || "null"); localStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; } return v; };

  /* ---------- Menus: one open at a time; a click elsewhere or Esc closes them ---------- */
  document.addEventListener("click", (e) => {
    for (const d of $$("details.menu[open]")) if (!d.contains(e.target)) d.open = false;
  });
  document.addEventListener("toggle", (e) => {
    const d = e.target;
    if (d.matches?.("details.menu") && d.open) for (const o of $$("details.menu[open]")) if (o !== d && !o.contains(d)) o.open = false;
  }, true);

  /* ---------- Rows that open their item: a click anywhere on the row but its links, buttons and fields ---------- */
  document.addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-href]");
    if (!tr || e.target.closest("a, button, input, select, textarea, label, form, summary")) return;
    if (getSelection()?.toString()) return;
    if (e.metaKey || e.ctrlKey) window.open(tr.dataset.href, "_blank");
    else location.href = tr.dataset.href;
  });

  /* ---------- Trees: a row shows when every branch above it is open. The fold is remembered per page. ---------- */
  const foldKey = "grant-fold:" + location.pathname;
  function applyFolds(table) {
    const open = new Map();
    for (const b of $$(".twist[data-k]", table)) open.set(b.dataset.k, b.getAttribute("aria-expanded") === "true");
    for (const tr of $$("tr[data-p]", table)) {
      let shown = true;
      for (let p = tr.dataset.p; p; p = p.slice(0, Math.max(0, p.lastIndexOf("/")))) {
        if (open.has(p) && !open.get(p)) { shown = false; break; }
        if (!p.includes("/")) break;
      }
      tr.classList.toggle("folded", !shown);
    }
  }
  function initTrees() {
    const saved = store(foldKey) || {};
    for (const table of $$("table.tree")) {
      // A filtered tree opens every branch that leads to a match.
      if (!table.hasAttribute("data-filtering"))
        for (const b of $$(".twist[data-k]", table)) if (b.dataset.k in saved) b.setAttribute("aria-expanded", saved[b.dataset.k] ? "true" : "false");
      applyFolds(table);
    }
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".twist[data-k]");
    if (b) {
      const open = b.getAttribute("aria-expanded") !== "true";
      b.setAttribute("aria-expanded", String(open));
      const saved = store(foldKey) || {}; saved[b.dataset.k] = open; store(foldKey, saved);
      applyFolds(b.closest("table"));
      return;
    }
    const all = e.target.closest("[data-fold-all]");
    if (all) {
      const open = all.dataset.foldAll === "open"; const saved = store(foldKey) || {};
      for (const t of $$("table.tree")) { for (const x of $$(".twist[data-k]", t)) { x.setAttribute("aria-expanded", String(open)); saved[x.dataset.k] = open; } applyFolds(t); }
      store(foldKey, saved);
    }
  });

  /* ---------- Lists that filter as you type: the page is fetched again and its list part swapped ---------- */
  let liveTimer = 0, liveCtl = null;
  async function liveSubmit(form) {
    const url = new URL(form.action || location.href, location.href);
    const data = new FormData(form);
    url.search = "";
    for (const [k, v] of data) if (v !== "") url.searchParams.append(k, v);
    liveCtl?.abort(); liveCtl = new AbortController();
    try {
      const res = await fetch(url, { signal: liveCtl.signal, headers: { "X-Grant-Live": "1" } });
      if (!res.ok) { location.href = url; return; }
      const doc = new DOMParser().parseFromString(await res.text(), "text/html");
      for (const part of $$("[data-live-part]")) {
        const next = doc.getElementById(part.id);
        if (next) part.replaceWith(next);
      }
      history.replaceState(null, "", url);
      initTrees(); initHowLong();
    } catch (err) {
      if (err.name !== "AbortError") location.href = url;
    }
  }
  document.addEventListener("input", (e) => {
    const form = e.target.closest("form[data-live]");
    if (!form || e.target.type !== "search") return;
    clearTimeout(liveTimer); liveTimer = setTimeout(() => liveSubmit(form), 220);
  });
  document.addEventListener("change", (e) => {
    const form = e.target.closest("form[data-live]");
    if (!form || e.target.type === "search") return;
    liveSubmit(form);
  });
  document.addEventListener("submit", (e) => {
    if (e.target.matches("form[data-live]")) { e.preventDefault(); liveSubmit(e.target); }
  });

  /* ---------- How long: the date field shows only for "Until a date…" ---------- */
  function initHowLong(root = document) {
    for (const d of $$("input.hl-d[data-hl-hidden]", root)) { d.hidden = true; d.removeAttribute("data-hl-hidden"); }
  }
  document.addEventListener("change", (e) => {
    const s = e.target.closest?.("select.hl-sel");
    if (!s) return;
    const d = s.parentElement.querySelector("input.hl-d");
    if (!d) return;
    d.hidden = s.value !== "date";
    if (!d.hidden) d.focus();
  });

  /* ---------- Approving for less: "Change" shows the choice, the button says it ---------- */
  // Without the script the choice shows at once; it belongs to the approve form either way.
  function initApproveFor(root = document) {
    for (const p of $$("[data-qpick]", root)) {
      p.hidden = true;
      for (const b of $$("[data-qchange]", p.parentElement)) b.hidden = false;
    }
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-qchange]");
    if (!b) return;
    const dd = b.closest("dd");
    $("[data-qshow]", dd).hidden = true;
    $("[data-qpick]", dd).hidden = false;
    $("select", dd).focus();
  });
  document.addEventListener("change", (e) => {
    const s = e.target.closest?.("select#qa");
    if (!s) return;
    const o = s.selectedOptions[0];
    const ends = o.dataset.ends;
    $("#qa-h").textContent = (ends ? "Approved today, it ends " + ends + "." : "It has no end.") + " You can shorten it, not lengthen it.";
    const ok = $("#qa-ok");
    if (!ok) return;
    if (s.value === s.dataset.gives) ok.textContent = "Approve";
    else if (s.value === "none") ok.textContent = "Approve with no end";
    else ok.textContent = "Approve for " + o.textContent.toLowerCase();
  });

  /* ---------- Asked before acting: a button with data-confirm ---------- */
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-confirm]");
    if (b && !confirm(b.dataset.confirm)) e.preventDefault();
  });

  /* ---------- Suggestions under a name field: Grant's own list, names first ---------- */
  // A field with data-suggest="group|role|user|person|service|grantable" gets the names Grant has.
  const sugg = document.createElement("div");
  sugg.className = "sugg"; sugg.id = "sugg"; sugg.setAttribute("role", "listbox"); sugg.hidden = true;
  let sfield = null, sitems = [], sat = -1, sctl = null, stimer = 0;
  function placeSugg() {
    if (!sfield) return;
    const r = sfield.getBoundingClientRect();
    sugg.style.minWidth = r.width + "px"; sugg.style.left = Math.max(8, r.left) + "px";
    const below = innerHeight - r.bottom, h = Math.min(288, sugg.scrollHeight);
    if (below < h + 12 && r.top > below) { sugg.style.top = ""; sugg.style.bottom = (innerHeight - r.top + 4) + "px"; }
    else { sugg.style.bottom = ""; sugg.style.top = (r.bottom + 4) + "px"; }
  }
  function hideSugg() { sugg.hidden = true; sat = -1; if (sfield) sfield.setAttribute("aria-expanded", "false"); }
  function drawSugg(list, total) {
    sitems = list; sat = -1;
    sugg.innerHTML = list.length
      ? list.map((x, i) => `<div class="si" role="option" id="si-${i}" data-i="${i}"><code>${esc(x.v)}</code>${x.l ? `<span class="muted">${esc(x.l)}</span>` : ""}</div>`).join("")
        + (total > list.length ? `<div class="sm">${list.length} of ${total}; type to narrow.</div>` : "")
      : `<div class="sm">Nothing matches.</div>`;
    sugg.hidden = false; sfield.setAttribute("aria-expanded", "true"); placeSugg();
  }
  async function loadSugg(field) {
    sctl?.abort(); sctl = new AbortController();
    const url = `/suggest?kind=${encodeURIComponent(field.dataset.suggest)}&q=${encodeURIComponent(field.value.trim())}`;
    try {
      const res = await fetch(url, { signal: sctl.signal });
      if (!res.ok) return;
      const body = await res.json();
      if (sfield === field && document.activeElement === field) drawSugg(body.items || [], body.total || 0);
    } catch (e) { /* aborted, or offline: the field still takes a typed name */ }
  }
  function markSugg(i) {
    const rows = $$(".si", sugg); if (!rows.length) return;
    sat = (i + rows.length) % rows.length;
    rows.forEach((r, j) => r.classList.toggle("on", j === sat));
    rows[sat].scrollIntoView({ block: "nearest" });
    sfield.setAttribute("aria-activedescendant", rows[sat].id);
  }
  function pickSugg(i) {
    const x = sitems[i]; if (!x || !sfield) return;
    sfield.value = x.v;
    sfield.dispatchEvent(new Event("change", { bubbles: true }));
    hideSugg();
  }
  function wireSugg(field) {
    if (field.dataset.wired) return;
    field.dataset.wired = "1";
    field.setAttribute("role", "combobox"); field.setAttribute("aria-autocomplete", "list");
    field.setAttribute("aria-controls", "sugg"); field.setAttribute("aria-expanded", "false"); field.autocomplete = "off";
  }
  document.addEventListener("focusin", (e) => { if (e.target.matches?.("input[data-suggest]")) wireSugg(e.target); });
  document.addEventListener("mousedown", (e) => {
    const f = e.target.closest?.("input[data-suggest]");
    if (f) { wireSugg(f); sfield = f; loadSugg(f); }
    const row = e.target.closest?.(".si");
    if (row) { e.preventDefault(); pickSugg(+row.dataset.i); }
  });
  document.addEventListener("input", (e) => {
    const f = e.target;
    if (!f.matches?.("input[data-suggest]") || !e.isTrusted) return;
    sfield = f; clearTimeout(stimer); stimer = setTimeout(() => loadSugg(f), 120);
  });
  document.addEventListener("keydown", (e) => {
    if (!sfield || e.target !== sfield) return;
    if (e.key === "ArrowDown") { e.preventDefault(); if (sugg.hidden) loadSugg(sfield); else markSugg(sat + 1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); if (!sugg.hidden) markSugg(sat - 1); }
    else if (e.key === "Enter" && !sugg.hidden && sat >= 0) { e.preventDefault(); pickSugg(sat); }
    else if (e.key === "Escape" && !sugg.hidden) { e.preventDefault(); e.stopImmediatePropagation(); hideSugg(); }
    else if (e.key === "Tab") hideSugg();
  }, true);
  document.addEventListener("focusout", (e) => { if (e.target === sfield) setTimeout(() => { if (document.activeElement !== sfield) hideSugg(); }, 0); });
  addEventListener("resize", hideSugg);
  addEventListener("scroll", (e) => { if (!sugg.contains(e.target)) hideSugg(); }, true);

  /* ---------- The search window: names, emails, UID and GID numbers, DNs, and "dave chat" answers ---------- */
  const RECENT = "grant-recent";
  let layer = null, pctl = null, ptimer = 0;
  function recentHTML() {
    const list = (keep(RECENT) || []).slice(0, 5);
    return list.length ? `<div class="pg">Recently opened</div>` + list.map((x) => `<a class="pi" role="option" href="${esc(x.href)}"><span class="pn">${esc(x.main)}</span><span class="sub">${esc(x.sub)}</span><span class="kind">${esc(x.kind)}</span></a>`).join("") : "";
  }
  async function palSearch(q) {
    pctl?.abort(); pctl = new AbortController();
    try {
      const res = await fetch(`/search?q=${encodeURIComponent(q)}`, { signal: pctl.signal, headers: { "X-Grant-Live": "1" } });
      if (!res.ok) return;
      const doc = new DOMParser().parseFromString(await res.text(), "text/html");
      const results = doc.getElementById("results");
      const box = $("#pres", layer);
      box.innerHTML = (q.trim() ? "" : recentHTML()) + (results ? results.innerHTML : "");
      $$(".pi", box).forEach((a, i) => { a.classList.toggle("on", i === 0); a.setAttribute("role", "option"); });
    } catch (e) { /* aborted */ }
  }
  function openPalette() {
    if (!layer) {
      layer = document.createElement("div");
      layer.className = "layer"; layer.hidden = true;
      layer.innerHTML = `<div class="pal" role="dialog" aria-modal="true" aria-label="Search"><form class="pal-in" action="/search" method="get" role="search"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg><input type="text" name="q" id="pq" autocomplete="off" spellcheck="false" placeholder="Search, or ask “dave chat”" aria-label="Search" aria-controls="pres"></form><div class="pal-res" id="pres" role="listbox"></div><div class="pal-foot"><span><kbd>↑</kbd><kbd>↓</kbd>Move</span><span><kbd>Enter</kbd>Open</span><span><kbd>Esc</kbd>Close</span></div></div>`;
      document.body.append(layer);
      layer.addEventListener("mousedown", (e) => { if (e.target === layer) closePalette(); });
      const input = $("#pq", layer);
      input.addEventListener("input", () => { clearTimeout(ptimer); ptimer = setTimeout(() => palSearch(input.value), 90); });
      input.addEventListener("keydown", (e) => {
        const items = $$("#pres .pi", layer);
        const at = items.findIndex((a) => a.classList.contains("on"));
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault(); if (!items.length) return;
          const next = (at + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
          items.forEach((a, j) => a.classList.toggle("on", j === next)); items[next].scrollIntoView({ block: "nearest" });
        } else if (e.key === "Enter") {
          if (items[at]) { e.preventDefault(); location.href = items[at].href; }
        } else if (e.key === "Escape") { e.preventDefault(); closePalette(); }
      });
    }
    layer.hidden = false;
    const input = $("#pq", layer); input.value = ""; input.focus();
    palSearch("");
  }
  function closePalette() { if (layer) layer.hidden = true; }
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-palette]");
    if (b) { e.preventDefault(); openPalette(); }
  });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (layer && !layer.hidden) closePalette(); else openPalette(); }
    else if (e.key === "Escape") { for (const d of $$("details.menu[open]")) d.open = false; }
  });

  /* ---------- Remember the item a page shows, for Recently opened ---------- */
  function remember() {
    const it = $("[data-recent]");
    if (!it) return;
    const entry = { href: location.pathname, main: it.dataset.main, sub: it.dataset.sub || "", kind: it.dataset.kind };
    const list = (keep(RECENT) || []).filter((x) => x.href !== entry.href);
    keep(RECENT, [entry, ...list].slice(0, 12));
  }

  /* ---------- Copy buttons ---------- */
  // The text is the button's data-copy, or its code. Plain HTTP outside localhost has no clipboard API.
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    const area = document.createElement("textarea");
    area.value = text; area.setAttribute("readonly", ""); area.style.position = "fixed"; area.style.opacity = "0";
    document.body.append(area); area.select();
    let ok = false; try { ok = document.execCommand("copy"); } catch (err) { ok = false; }
    area.remove();
    return ok ? Promise.resolve() : Promise.reject(new Error("copy refused"));
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-copy]");
    if (!b) return;
    const label = b.querySelector(".copy-label") || b;
    if (!b.dataset.idle) b.dataset.idle = label.innerHTML;
    copyText(b.dataset.copy || b.querySelector("code")?.textContent || "").then(
      () => { b.classList.add("copied"); label.textContent = "Copied"; },
      () => { label.textContent = "Select it and copy by hand"; });
    clearTimeout(b._t);
    b._t = setTimeout(() => { b.classList.remove("copied"); label.innerHTML = b.dataset.idle; }, 2000);
  });

  function start() { document.body.append(sugg); initTrees(); initHowLong(); initApproveFor(); remember(); }
  document.documentElement.classList.add("js");
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
