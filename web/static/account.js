"use strict";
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
      ["No more than " + maximum + " characters", rule(length <= maximum)],
      ["An uppercase letter (A–Z)", rule(has.upper)],
      ["A lowercase letter (a–z)", rule(has.lower)],
      ["A number (0–9)", rule(has.digit)]
    ];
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
