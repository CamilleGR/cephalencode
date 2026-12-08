// CephalEncode — UI logic.
// - generates payloads on the fly
// - category filter (sidebar) + name search (filter bar)
// - per-encoder on/off selection (+ check/uncheck-all on the shown rows)
// - fuzzing mode: a marker present in the payload is preserved through encoding
//   (injection point for ffuf/Burp). Block encoders cannot preserve it → they
//   are flagged and excluded from the wordlist.
// - click to copy, export the selection

const payloadInput = document.getElementById("payload");
const encSearchInput = document.getElementById("enc-search");
const clearSearchBtn = document.getElementById("clear-search");
const markerInput = document.getElementById("marker");
const markerCtl = markerInput.closest(".marker-ctl");
const toggleAllBox = document.getElementById("toggle-all");
const tableBody = document.getElementById("results");
const hint = document.getElementById("hint");
const copyAllBtn = document.getElementById("copy-all");
const downloadBtn = document.getElementById("download");
const shareBtn = document.getElementById("share");
const toast = document.getElementById("toast");
const categoriesNav = document.getElementById("categories");
const statusLeft = document.getElementById("status-left");
const statusRight = document.getElementById("status-right");

const ALL = "__all__";
let activeCategory = ALL;
let encSearch = "";
const disabled = new Set(); // names of unchecked encoders (excluded from the wordlist)

// --- Selection helpers ----------------------------------------------------

const isEnabled = (name) => !disabled.has(name);
const enabledEncoders = () => ENCODERS.filter((e) => isEnabled(e.name));

// --- Fuzzing helpers ------------------------------------------------------

const marker = () => markerInput.value;
const fuzzActive = () => marker() !== "" && payloadInput.value.includes(marker());

// Plain encoding (over the whole payload).
function encode(enc, payload) {
  try {
    return enc.fn(payload);
  } catch (err) {
    return "[error: " + err.message + "]";
  }
}

// Encoding with a preserved marker: split on the marker, encode each segment,
// rejoin with the literal marker intact.
function segEncode(enc, payload, m) {
  return payload
    .split(m)
    .map((seg) => encode(enc, seg))
    .join(m);
}

// Displayed value for an encoder, depending on the mode.
// Returns { value, preserved }: preserved === true/false/null.
function valueFor(enc, payload) {
  if (fuzzActive()) {
    if (enc.block) return { value: encode(enc, payload), preserved: false };
    return { value: segEncode(enc, payload, marker()), preserved: true };
  }
  return { value: encode(enc, payload), preserved: null };
}

// --- Display filters ------------------------------------------------------

function displayedEncoders() {
  const q = encSearch.trim().toLowerCase();
  return ENCODERS.filter(
    (e) =>
      (activeCategory === ALL || e.category === activeCategory) &&
      (q === "" || e.name.toLowerCase().includes(q))
  );
}

// Encoders actually exported (selected; in fuzz mode, excluding block encoders).
function exportableEncoders() {
  const list = enabledEncoders();
  return fuzzActive() ? list.filter((e) => !e.block) : list;
}

// --- Sidebar: categories --------------------------------------------------

function buildSidebar() {
  const counts = new Map();
  for (const e of ENCODERS) counts.set(e.category, (counts.get(e.category) || 0) + 1);

  categoriesNav.innerHTML = "";
  const addItem = (key, label, count) => {
    const item = document.createElement("div");
    item.className = "cat-item" + (key === activeCategory ? " active" : "");
    item.innerHTML = `<span>${label}</span><span class="cat-count">${count}</span>`;
    item.addEventListener("click", () => {
      activeCategory = key;
      buildSidebar();
      render();
    });
    categoriesNav.appendChild(item);
  };
  addItem(ALL, "All", ENCODERS.length);
  for (const [cat, n] of counts) addItem(cat, cat, n);
}

// --- Copy / toast ---------------------------------------------------------

function showToast(message) {
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.remove("show"), 1400);
}

async function copyText(text, successMessage) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMessage);
  } catch {
    // Fallback when the Clipboard API is unavailable (file://, permissions…).
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(successMessage);
    } catch {
      showToast("Copy failed");
    }
    document.body.removeChild(ta);
  }
}

// --- Rendering ------------------------------------------------------------

// Fills a value cell, highlighting the marker when requested.
function fillValueCell(td, value, m, highlight) {
  if (highlight && m && value.includes(m)) {
    for (const [i, part] of value.split(m).entries()) {
      if (i > 0) {
        const span = document.createElement("span");
        span.className = "mark";
        span.textContent = m;
        td.appendChild(span);
      }
      if (part) td.appendChild(document.createTextNode(part));
    }
  } else {
    td.textContent = value;
  }
}

function updateStatus(displayedCount) {
  const selected = enabledEncoders().length;
  statusLeft.textContent = selected + " selected / " + ENCODERS.length;

  const parts = [];
  parts.push(activeCategory === ALL ? "all categories" : activeCategory);
  if (encSearch.trim() !== "") parts.push(displayedCount + " shown");
  if (fuzzActive()) {
    const ignored = enabledEncoders().filter((e) => e.block).length;
    parts.push("fuzz: " + marker() + (ignored ? " · " + ignored + " block(s) skipped" : ""));
  }
  statusRight.textContent = parts.join(" · ");
}

function updateToggleAll(displayed) {
  const enabledCount = displayed.filter((e) => isEnabled(e.name)).length;
  if (displayed.length === 0) {
    toggleAllBox.checked = false;
    toggleAllBox.indeterminate = false;
    toggleAllBox.disabled = true;
    return;
  }
  toggleAllBox.disabled = false;
  toggleAllBox.checked = enabledCount === displayed.length;
  toggleAllBox.indeterminate = enabledCount > 0 && enabledCount < displayed.length;
}

function render() {
  const payload = payloadInput.value;
  const displayed = displayedEncoders();
  const fuzz = fuzzActive();
  const m = marker();
  tableBody.innerHTML = "";

  clearSearchBtn.hidden = encSearch === "";
  markerCtl.classList.toggle("active", fuzz);

  const hasPayload = payload.length > 0;
  copyAllBtn.disabled = !hasPayload || exportableEncoders().length === 0;
  downloadBtn.disabled = copyAllBtn.disabled;
  shareBtn.disabled = !hasPayload;

  if (!hasPayload) {
    hint.hidden = false;
    hint.textContent = "Enter a payload to generate the encodings. Click a row to copy it.";
    updateToggleAll(displayed);
    updateStatus(displayed.length);
    return;
  }

  if (displayed.length === 0) {
    hint.hidden = false;
    hint.textContent = "No encoding matches the filter.";
    updateToggleAll(displayed);
    updateStatus(0);
    return;
  }

  hint.hidden = true;

  for (const enc of displayed) {
    const { value, preserved } = valueFor(enc, payload);
    const excluded = !isEnabled(enc.name);
    const noMarker = fuzz && enc.block;

    const tr = document.createElement("tr");
    if (excluded) tr.classList.add("excluded");
    if (noMarker) tr.classList.add("no-marker");
    tr.title = "Click to copy";

    // Selection checkbox
    const tdCheck = document.createElement("td");
    tdCheck.className = "check";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = !excluded;
    box.title = excluded ? "Include in wordlist" : "Exclude from wordlist";
    box.addEventListener("click", (e) => e.stopPropagation()); // don't trigger copy
    box.addEventListener("change", () => {
      if (box.checked) disabled.delete(enc.name);
      else disabled.add(enc.name);
      render();
    });
    tdCheck.appendChild(box);

    const tdCat = document.createElement("td");
    tdCat.className = "cat";
    const badge = document.createElement("span");
    badge.textContent = enc.category;
    tdCat.appendChild(badge);

    const tdName = document.createElement("td");
    tdName.className = "name";
    tdName.textContent = enc.name;

    const tdValue = document.createElement("td");
    tdValue.className = "value";
    fillValueCell(tdValue, value, m, preserved === true);

    tr.append(tdCheck, tdCat, tdName, tdValue);
    tr.addEventListener("click", () => copyText(value, "Copied: " + enc.name));
    tableBody.appendChild(tr);
  }

  updateToggleAll(displayed);
  updateStatus(displayed.length);
}

// --- Share link -----------------------------------------------------------
// The payload lives in the URL fragment (#), which is never sent to the server
// (no CDN logs, no cache) — it stays client-side. base64url survives messaging
// apps intact (no <>"'% to mangle, no trailing chars to truncate the link).

function toB64url(str) {
  let bin = "";
  for (const b of new TextEncoder().encode(str)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bytes = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function shareLink() {
  const base = location.href.split(/[#?]/)[0]; // drop any existing query/fragment
  let frag = "p=" + toB64url(payloadInput.value);
  const m = marker();
  if (m !== "" && m !== "FUZZ") frag += "&m=" + toB64url(m); // only if customised
  return base + "#" + frag;
}

// Pre-fill the payload (and marker) from a shared link, if present.
function loadFromHash() {
  const h = location.hash.slice(1);
  if (!h) return;
  const params = new URLSearchParams(h);
  const p = params.get("p");
  const m = params.get("m");
  try {
    if (p !== null) payloadInput.value = fromB64url(p);
    if (m !== null) markerInput.value = fromB64url(m);
  } catch {
    // Malformed fragment: ignore and start empty.
  }
}

shareBtn.addEventListener("click", () => copyText(shareLink(), "Share link copied"));

// --- Export (over the selection, regardless of the display filter) --------

function wordlist() {
  const payload = payloadInput.value;
  const m = marker();
  const fuzz = fuzzActive();
  return exportableEncoders()
    .map((e) => (fuzz ? segEncode(e, payload, m) : encode(e, payload)))
    .join("\n");
}

copyAllBtn.addEventListener("click", () => {
  const n = exportableEncoders().length;
  copyText(wordlist(), "Wordlist copied (" + n + " payloads)");
});

downloadBtn.addEventListener("click", () => {
  const blob = new Blob([wordlist() + "\n"], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "cephalencode-wordlist.txt";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
});

// --- Check / uncheck all (shown encoders) ---------------------------------

toggleAllBox.addEventListener("change", () => {
  const displayed = displayedEncoders();
  const allEnabled = displayed.every((e) => isEnabled(e.name));
  for (const e of displayed) {
    if (allEnabled) disabled.add(e.name);
    else disabled.delete(e.name);
  }
  render();
});

// --- Name search ----------------------------------------------------------

encSearchInput.addEventListener("input", () => {
  encSearch = encSearchInput.value;
  render();
});

clearSearchBtn.addEventListener("click", () => {
  encSearch = "";
  encSearchInput.value = "";
  encSearchInput.focus();
  render();
});

// --- Fuzzing marker -------------------------------------------------------

markerInput.addEventListener("input", render);

payloadInput.addEventListener("input", render);

loadFromHash();
buildSidebar();
render();
