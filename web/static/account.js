"use strict";
// Every page works without this script; it saves clicks.
document.addEventListener("click", (event) => {
  // Services: Cancel folds an open ask form away again.
  const cancel = event.target.closest("[data-close-ask]");
  if (cancel) {
    cancel.closest("details").open = false;
    return;
  }
  // A row of a requests list opens its request, like its link.
  const row = event.target.closest("tr[data-href]");
  if (row && !event.target.closest("a, button")) location.href = row.dataset.href;
});

// On a phone the menu scrolls sideways: it starts with the page you're on in view.
(() => {
  const current = document.querySelector('.top nav a[aria-current="page"]');
  const nav = current && current.parentElement;
  if (!nav || nav.scrollWidth <= nav.clientWidth) return;
  nav.scrollLeft = Math.max(0, current.offsetLeft - nav.offsetLeft - (nav.clientWidth - current.offsetWidth) / 2);
})();

// Sign in: typing administrator says where that account signs in. After a
// refused sign-in as administrator the page already says it.
(() => {
  const note = document.getElementById("administrator-note");
  if (!note) return;
  const username = document.getElementById("username");
  username.addEventListener("input", () => { note.hidden = username.value.trim().toLowerCase() !== "administrator"; });
})();

// Services: a reason says how much room is left, and a link from the
// overview (#ask-service-role) opens that role's ask form.
document.querySelectorAll("textarea[data-count]").forEach((area) => {
  const count = document.getElementById(area.dataset.count);
  const update = () => { count.textContent = [...area.value].length + " of 500 characters"; };
  area.addEventListener("input", update);
});
(() => {
  const ask = location.hash.startsWith("#ask-") && document.getElementById(location.hash.slice(1));
  if (!ask || ask.tagName !== "DETAILS") return;
  ask.open = true;
  ask.closest("li").scrollIntoView({ block: "center" });
  ask.querySelector("select").focus();
})();
document.querySelectorAll("details.asking").forEach((ask) => {
  ask.addEventListener("toggle", () => { if (ask.open) ask.querySelector("select").focus(); });
});
// Asking to keep a role longer: the last day follows the length chosen.
document.querySelectorAll("[data-until]").forEach((until) => {
  const select = until.parentElement.querySelector("select");
  select.addEventListener("change", () => {
    const ends = select.selectedOptions[0].dataset.ends;
    until.textContent = ends ? "Until " + ends + " if approved today." : "With no end if approved.";
  });
});

// A request's decision: the reason for a rejection opens from Reject…, and
// Cancel folds it away. Without this script it shows below Approve.
(() => {
  const reject = document.getElementById("reject");
  if (!reject) return;
  const open = document.querySelector("[data-reject]");
  const cancel = reject.querySelector("[data-unreject]");
  const reason = reject.querySelector("textarea");
  if (!open) return; // nothing to approve here: the reason is all there is
  const show = (on) => {
    reject.hidden = !on;
    open.hidden = on;
    if (on) reason.focus();
  };
  cancel.hidden = false;
  reject.hidden = !reject.hasAttribute("data-open");
  open.hidden = !reject.hidden;
  open.addEventListener("click", () => show(true));
  cancel.addEventListener("click", () => { reason.value = ""; show(false); });
})();

// My account's password checks: each rule ticks off while you type, and the
// button waits until they all pass. The server checks everything again when
// you save, including common and earlier passwords, which only it knows.
// Without this script the form still works.
(() => {
  const list = document.getElementById("password-rules");
  if (!list) return;
  const form = list.closest("form");
  const password = form.querySelector('[name="new_password"]');
  const confirmation = form.querySelector('[name="confirmation"]');
  const current = form.querySelector('[name="current_password"]');
  const submit = form.querySelector('button[type="submit"]');
  const minimum = Number(list.dataset.minimum) || 1;
  const maximum = Math.min(Number(list.dataset.maximum) || 64, 64);
  const mix = list.dataset.mix !== "false";
  const special = list.dataset.special !== "false";
  const icon = {
    ok: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
    bad: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M7 7l10 10M17 7L7 17"/></svg>',
    wait: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="7"/></svg>'
  };
  const spoken = { ok: ": done", bad: ": not yet", wait: "" };

  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "quiet";
  toggle.textContent = "Show";
  toggle.setAttribute("aria-pressed", "false");
  toggle.setAttribute("aria-label", "Show the password");
  const row = document.createElement("div");
  row.className = "pwrow";
  password.replaceWith(row);
  row.append(password, toggle);
  toggle.addEventListener("click", () => {
    const reveal = password.type === "password";
    password.type = confirmation.type = reveal ? "text" : "password";
    toggle.textContent = reveal ? "Hide" : "Show";
    toggle.setAttribute("aria-pressed", String(reveal));
  });

  // The same character classes as Grant's own check: ASCII letters, digits,
  // and any other printable ASCII character as the special one.
  const classes = (value) => {
    const found = { upper: false, lower: false, digit: false, special: false };
    for (const character of value) {
      const c = character.codePointAt(0);
      const upper = c >= 65 && c <= 90, lower = c >= 97 && c <= 122, digit = c >= 48 && c <= 57;
      found.upper ||= upper;
      found.lower ||= lower;
      found.digit ||= digit;
      found.special ||= c >= 33 && c <= 126 && !upper && !lower && !digit;
    }
    return found;
  };

  const update = () => {
    const value = password.value;
    const length = [...value].length;
    const has = classes(value);
    const rule = (passed) => (length === 0 ? "wait" : passed ? "ok" : "bad");
    const rules = [
      ["At least " + minimum + " characters", rule(length >= minimum)],
      ["No more than " + maximum + " characters", rule(length <= maximum)]
    ];
    if (mix) rules.push(["An uppercase letter (A–Z)", rule(has.upper)], ["A lowercase letter (a–z)", rule(has.lower)], ["A number (0–9)", rule(has.digit)]);
    if (special) rules.push(["A special character, such as ! or #", rule(has.special)]);
    if (current) rules.push(["Different from your current password", length === 0 || current.value === "" ? "wait" : value !== current.value ? "ok" : "bad"]);
    rules.push(["Both entries match", confirmation.value === "" ? "wait" : confirmation.value === value ? "ok" : "bad"]);
    list.replaceChildren(...rules.map(([text, state]) => {
      const item = document.createElement("li");
      item.className = state;
      item.innerHTML = icon[state];
      const label = document.createElement("span");
      label.textContent = text;
      const status = document.createElement("span");
      status.className = "sr";
      status.textContent = spoken[state];
      label.append(status);
      item.append(label);
      return item;
    }));
    submit.disabled = !rules.every(([, state]) => state === "ok");
  };
  [password, confirmation, current].forEach((input) => input && input.addEventListener("input", update));
  update();
})();
