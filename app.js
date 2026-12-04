"use strict";

/* ======================================================================
   Card Vault — a small local-only card manager.
   Everything is encrypted with a passphrase-derived AES-GCM key and
   stored in this browser's IndexedDB. Nothing is ever sent anywhere.
   ====================================================================== */

const DB_NAME = "cardVaultDB";
const DB_VERSION = 3;
const VERIFIER_PLAINTEXT = "card-vault-ok";

let db = null;
let cryptoKey = null; // CryptoKey, held only in memory while unlocked
let cards = []; // decrypted in-memory list: {id, iv, ...fields}
let documents = []; // decrypted in-memory list: {id, name, mimeType, size, dataUrl, addedAt, folderId}
let folders = []; // decrypted in-memory list: {id, name}
let currentDocFolder = null; // null = "All documents"

/* ---------------------- IndexedDB helpers ---------------------- */

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const d = req.result;
      if (!d.objectStoreNames.contains("meta")) {
        d.createObjectStore("meta", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("cards")) {
        d.createObjectStore("cards", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("documents")) {
        d.createObjectStore("documents", { keyPath: "id" });
      }
      if (!d.objectStoreNames.contains("folders")) {
        d.createObjectStore("folders", { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function tx(storeName, mode) {
  return db.transaction(storeName, mode).objectStore(storeName);
}

function idbGet(storeName, key) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readonly").get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function idbGetAll(storeName) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readonly").getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
}

function idbPut(storeName, value) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readwrite").put(value);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

function idbDelete(storeName, key) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readwrite").delete(key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

function idbClear(storeName) {
  return new Promise((resolve, reject) => {
    const req = tx(storeName, "readwrite").clear();
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

/* ---------------------- Crypto helpers ---------------------- */

function b64enc(buf) {
  // Spreading the whole array into String.fromCharCode(...bytes) passes every
  // byte as its own function argument — for anything beyond a couple hundred
  // KB (a real photo, a document) that blows the JS engine's call-stack/
  // argument limit. Chunking keeps each call small regardless of input size.
  const bytes = new Uint8Array(buf);
  const CHUNK_SIZE = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK_SIZE));
  }
  return btoa(binary);
}
function b64dec(str) {
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0)).buffer;
}

async function deriveKey(passphrase, saltB64) {
  const salt = new Uint8Array(b64dec(saltB64));
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptObj(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(JSON.stringify(obj))
  );
  return { iv: b64enc(iv), data: b64enc(data) };
}

async function decryptObj(key, record) {
  const iv = new Uint8Array(b64dec(record.iv));
  const dec = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    b64dec(record.data)
  );
  return JSON.parse(new TextDecoder().decode(dec));
}

/* ---------------------- App state / DOM refs ---------------------- */

const $ = (sel) => document.querySelector(sel);
const lockScreen = $("#lockScreen");
const appEl = $("#app");
const setupForm = $("#setupForm");
const unlockForm = $("#unlockForm");
const lockSubtitle = $("#lockSubtitle");

let editingId = null;
let viewingId = null;
let frontImageData = null;
let backImageData = null;
let revealed = false;

/* ---------------------- Boot ---------------------- */

(async function init() {
  db = await openDb();
  const meta = await idbGet("meta", "config");
  if (meta) {
    lockSubtitle.textContent = "Enter your master passphrase to unlock.";
    unlockForm.classList.remove("hidden");
  } else {
    lockSubtitle.textContent = "First time here — let's set up your vault.";
    setupForm.classList.remove("hidden");
  }
})();

/* ---------------------- Setup / Unlock ---------------------- */

setupForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const p1 = $("#setupPass1").value;
  const p2 = $("#setupPass2").value;
  const err = $("#setupError");
  err.classList.add("hidden");

  if (p1 !== p2) {
    err.textContent = "Passphrases don't match.";
    err.classList.remove("hidden");
    return;
  }
  if (p1.length < 6) {
    err.textContent = "Use at least 6 characters.";
    err.classList.remove("hidden");
    return;
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const saltB64 = b64enc(salt);
  const key = await deriveKey(p1, saltB64);
  const verifier = await encryptObj(key, { check: VERIFIER_PLAINTEXT });

  await idbPut("meta", { id: "config", salt: saltB64, verifier });
  cryptoKey = key;
  cards = [];
  documents = [];
  folders = [];
  showApp();
});

unlockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const pass = $("#unlockPass").value;
  const err = $("#unlockError");
  err.classList.add("hidden");

  const meta = await idbGet("meta", "config");
  try {
    const key = await deriveKey(pass, meta.salt);
    const check = await decryptObj(key, meta.verifier);
    if (check.check !== VERIFIER_PLAINTEXT) {
      throw new Error("mismatch");
    }
    cryptoKey = key;
    await loadCards();
    await loadDocuments();
    await loadFolders();
    showApp();
  } catch (_err) {
    err.textContent = "Wrong passphrase. Try again.";
    err.classList.remove("hidden");
  }
});

$("#lockBtn").addEventListener("click", () => {
  cryptoKey = null;
  cards = [];
  documents = [];
  folders = [];
  currentDocFolder = null;
  $("#unlockPass").value = "";
  appEl.classList.add("hidden");
  lockScreen.classList.remove("hidden");
  setupForm.classList.add("hidden");
  unlockForm.classList.remove("hidden");
  lockSubtitle.textContent = "Enter your master passphrase to unlock.";
});

/* ---------------------- Change passphrase ---------------------- */

const changePassModal = $("#changePassModal");
const changePassForm = $("#changePassForm");

$("#changePassBtn").addEventListener("click", () => {
  changePassForm.reset();
  $("#changePassError").classList.add("hidden");
  changePassModal.classList.remove("hidden");
});

changePassForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("#changePassError");
  err.classList.add("hidden");

  const current = $("#cp_current").value;
  const next1 = $("#cp_new1").value;
  const next2 = $("#cp_new2").value;

  if (next1 !== next2) {
    err.textContent = "New passphrases don't match.";
    err.classList.remove("hidden");
    return;
  }
  if (next1.length < 6) {
    err.textContent = "Use at least 6 characters.";
    err.classList.remove("hidden");
    return;
  }

  const submitBtn = changePassForm.querySelector('button[type="submit"]');
  const originalLabel = submitBtn.textContent;

  try {
    const meta = await idbGet("meta", "config");
    let currentlyValid = false;
    try {
      const currentKey = await deriveKey(current, meta.salt);
      const check = await decryptObj(currentKey, meta.verifier);
      currentlyValid = check.check === VERIFIER_PLAINTEXT;
    } catch (_err) {
      currentlyValid = false;
    }
    if (!currentlyValid) {
      err.textContent = "Current passphrase is incorrect.";
      err.classList.remove("hidden");
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = "Updating…";

    const newSalt = crypto.getRandomValues(new Uint8Array(16));
    const newSaltB64 = b64enc(newSalt);
    const newKey = await deriveKey(next1, newSaltB64);
    const newVerifier = await encryptObj(newKey, { check: VERIFIER_PLAINTEXT });

    // We already hold every card's, document's, and folder's plaintext in
    // memory — re-encrypt each under the new key rather than decrypting from
    // disk again. Do all the (fast, parallel) crypto work before touching
    // IndexedDB, so there's no window where some records are re-keyed and
    // others aren't.
    const [reEncryptedCards, reEncryptedDocs, reEncryptedFolders] = await Promise.all([
      Promise.all(
        cards.map(async (c) => {
          const { id, ...fields } = c;
          const encrypted = await encryptObj(newKey, fields);
          return { id, ...encrypted };
        })
      ),
      Promise.all(
        documents.map(async (d) => {
          const { id, ...fields } = d;
          const encrypted = await encryptObj(newKey, fields);
          return { id, ...encrypted };
        })
      ),
      Promise.all(
        folders.map(async (f) => {
          const { id, ...fields } = f;
          const encrypted = await encryptObj(newKey, fields);
          return { id, ...encrypted };
        })
      ),
    ]);
    for (const rec of reEncryptedCards) {
      await idbPut("cards", rec);
    }
    for (const rec of reEncryptedDocs) {
      await idbPut("documents", rec);
    }
    for (const rec of reEncryptedFolders) {
      await idbPut("folders", rec);
    }
    await idbPut("meta", { id: "config", salt: newSaltB64, verifier: newVerifier });

    cryptoKey = newKey;
    changePassModal.classList.add("hidden");
    toast("Master passphrase updated");
  } catch (err2) {
    console.error("Failed to change passphrase", err2);
    err.textContent = "Couldn't update the passphrase — nothing was changed. Try again.";
    err.classList.remove("hidden");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = originalLabel;
  }
});

function showApp() {
  lockScreen.classList.add("hidden");
  appEl.classList.remove("hidden");
  renderGrid();
  renderFolderBar();
  renderDocuments();
}

/* ---------------------- Tab switching (Cards / Documents) ---------------------- */

function switchTab(which) {
  const isCards = which === "cards";
  $("#tabCardsBtn").classList.toggle("active", isCards);
  $("#tabDocsBtn").classList.toggle("active", !isCards);
  $("#cardsSection").classList.toggle("hidden", !isCards);
  $("#documentsSection").classList.toggle("hidden", isCards);
  $("#searchInput").classList.toggle("hidden", !isCards);
  $("#docSearchInput").classList.toggle("hidden", isCards);
}
$("#tabCardsBtn").addEventListener("click", () => switchTab("cards"));
$("#tabDocsBtn").addEventListener("click", () => switchTab("docs"));

/* ---------------------- Load / render cards ---------------------- */

async function loadCards() {
  const records = await idbGetAll("cards");
  cards = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      cards.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt card", rec.id, e);
    }
  }
  cards.sort((a, b) => (a.bank || "").localeCompare(b.bank || ""));
}

async function loadDocuments() {
  const records = await idbGetAll("documents");
  documents = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      documents.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt document", rec.id, e);
    }
  }
  documents.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
}

async function loadFolders() {
  const records = await idbGetAll("folders");
  folders = [];
  for (const rec of records) {
    try {
      const decrypted = await decryptObj(cryptoKey, rec);
      folders.push({ id: rec.id, ...decrypted });
    } catch (e) {
      console.error("Failed to decrypt folder", rec.id, e);
    }
  }
  folders.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
}

// Gradient per bank name, so the same bank always renders the same color
// (independent of card network/variant). Every distinct bank currently in
// the vault gets its OWN color — assigned by sorted position, not a hash —
// so two different banks never collide on the same color as long as there
// are no more distinct banks than colors below.
const BANK_GRADIENTS = [
  ["#1a237e", "#3949ab"], // indigo
  ["#b71c1c", "#e53935"], // red
  ["#1b5e20", "#43a047"], // green
  ["#006064", "#00acc1"], // teal
  ["#4a148c", "#8e24aa"], // purple
  ["#880e4f", "#d81b60"], // pink
  ["#263238", "#607d8b"], // blue-grey
  ["#e65100", "#fb8c00"], // orange
  ["#0d47a1", "#1e88e5"], // blue
  ["#3e2723", "#795548"], // brown
  ["#004d40", "#00897b"], // dark teal
  ["#311b92", "#5e35b1"], // deep purple
  ["#4e0330", "#9c2766"], // maroon
  ["#33691e", "#7cb342"], // olive
  ["#01579b", "#039be5"], // steel blue
  ["#4a0404", "#ad2e2e"], // brick red
  ["#1a3c34", "#2f7a63"], // forest
  ["#5d4037", "#8d6e63"], // taupe
  ["#37474f", "#78909c"], // slate
  ["#212121", "#616161"], // neutral grey (fallback for overflow)
];

function bankGradient(bank) {
  const key = (bank || "").trim().toLowerCase() || "unnamed bank";
  const distinctBanks = Array.from(
    new Set(cards.map((c) => (c.bank || "").trim().toLowerCase() || "unnamed bank"))
  ).sort();
  let idx = distinctBanks.indexOf(key);
  if (idx === -1) idx = distinctBanks.length; // new/unsaved bank name — park it past the known ones
  const [c1, c2] = BANK_GRADIENTS[idx % BANK_GRADIENTS.length];
  return `linear-gradient(135deg, ${c1}, ${c2})`;
}

function maskNumber(num, full) {
  const digits = (num || "").replace(/\s+/g, "");
  if (full) {
    return digits.replace(/(.{4})/g, "$1 ").trim();
  }
  const last4 = digits.slice(-4);
  return `•••• •••• •••• ${last4 || "????"}`;
}

function renderGrid() {
  const grid = $("#cardGrid");
  const empty = $("#emptyState");
  const q = $("#searchInput").value.trim().toLowerCase();

  const filtered = cards.filter((c) => {
    if (!q) return true;
    return [c.bank, c.nickname, c.holder, c.type, c.network]
      .filter(Boolean)
      .some((f) => f.toLowerCase().includes(q));
  });

  grid.innerHTML = "";
  if (cards.length === 0) {
    empty.classList.remove("hidden");
    grid.classList.add("hidden");
    return;
  }
  empty.classList.add("hidden");
  grid.classList.remove("hidden");

  for (const c of filtered) {
    const tile = document.createElement("div");
    tile.className = "card-tile";
    tile.style.background = bankGradient(c.bank);
    tile.innerHTML = `
      <div class="card-tile-top">
        <div>
          <div class="card-tile-bank">${escapeHtml(c.bank || "Unnamed bank")}</div>
          ${c.nickname ? `<div class="card-tile-nick">${escapeHtml(c.nickname)}</div>` : ""}
        </div>
        <span class="type-pill">${escapeHtml(c.type || "")}</span>
      </div>
      <div class="card-tile-number">${maskNumber(c.number, false)}</div>
      <div class="card-tile-bottom">
        <span>${escapeHtml(c.network || "")}</span>
        <span>${escapeHtml(c.expiry || "")}</span>
      </div>
    `;
    tile.addEventListener("click", () => openViewModal(c.id));
    grid.appendChild(tile);
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str ?? "";
  return div.innerHTML;
}

/* ---------------------- Card number: detect / format / validate ---------------------- */

function detectNetwork(digits) {
  if (/^4/.test(digits)) return "Visa";
  if (/^(5[1-5]|2[2-7])/.test(digits)) return "Mastercard";
  if (/^(34|37)/.test(digits)) return "Amex";
  if (/^6(011|5|0[1-9]|81|82)/.test(digits)) return "RuPay";
  if (/^6/.test(digits)) return "Discover";
  return null;
}

function groupDigits(digits, network) {
  if (network === "Amex") {
    const parts = [];
    const lens = [4, 6, 5];
    let idx = 0;
    for (const len of lens) {
      if (idx >= digits.length) break;
      parts.push(digits.slice(idx, idx + len));
      idx += len;
    }
    return parts.join(" ");
  }
  return digits.replace(/(.{4})/g, "$1 ").trim();
}

function formatNumberInputLive(input) {
  const network = $("#f_network").value;
  const caretPos = input.selectionStart ?? input.value.length;
  const digitsBeforeCaret = input.value.slice(0, caretPos).replace(/\D/g, "").length;
  const digits = input.value.replace(/\D/g, "").slice(0, 19);
  const formatted = groupDigits(digits, network);
  input.value = formatted;

  let seen = 0;
  let newCaret = formatted.length;
  for (let i = 0; i < formatted.length; i++) {
    if (/\d/.test(formatted[i])) {
      seen++;
      if (seen === digitsBeforeCaret) {
        newCaret = i + 1;
        break;
      }
    }
  }
  if (digitsBeforeCaret === 0) newCaret = 0;
  input.setSelectionRange(newCaret, newCaret);
}


/* ---------------------- Expiry: auto-slash / validate ---------------------- */

function formatExpiryLive(input) {
  let digits = input.value.replace(/\D/g, "").slice(0, 4);
  if (digits.length >= 3) {
    input.value = `${digits.slice(0, 2)}/${digits.slice(2)}`;
  } else {
    input.value = digits;
  }
}

function validateExpiryField() {
  const val = $("#f_expiry").value;
  const hint = $("#expiryHint");
  const m = val.match(/^(\d{2})\/(\d{2})$/);
  if (!val) {
    hint.textContent = "";
    hint.className = "field-hint";
    return;
  }
  if (!m) {
    hint.textContent = "⚠ Use MM/YY";
    hint.className = "field-hint warn";
    return;
  }
  const month = parseInt(m[1], 10);
  if (month < 1 || month > 12) {
    hint.textContent = "⚠ Month should be 01–12";
    hint.className = "field-hint warn";
    return;
  }
  const year2000 = 2000 + parseInt(m[2], 10);
  const expiryDate = new Date(year2000, month, 0); // last day of that month
  if (expiryDate < new Date()) {
    hint.textContent = "⚠ This card looks expired";
    hint.className = "field-hint warn";
    return;
  }
  hint.textContent = "";
  hint.className = "field-hint";
}

$("#searchInput").addEventListener("input", renderGrid);
$("#docSearchInput").addEventListener("input", renderDocuments);

/* ---------------------- Add / Edit modal ---------------------- */

const editModal = $("#editModal");
const cardForm = $("#cardForm");

function resetForm() {
  cardForm.reset();
  frontImageData = null;
  backImageData = null;
  $("#frontPreview").classList.add("hidden");
  $("#frontPreview").src = "";
  $("#frontPlaceholder").classList.remove("hidden");
  $("#backPreview").classList.add("hidden");
  $("#backPreview").src = "";
  $("#backPlaceholder").classList.remove("hidden");
  $("#expiryHint").textContent = "";
  $("#expiryHint").className = "field-hint";
  $("#formError").classList.add("hidden");
  $("#formError").textContent = "";
  $("#f_network").dataset.touched = "";
  updateLimitFieldVisibility();
}

function openAddModal() {
  editingId = null;
  resetForm();
  $("#editModalTitle").textContent = "Add card";
  editModal.classList.remove("hidden");
  $("#f_bank").focus();
}

function openEditModal(id) {
  const c = cards.find((x) => x.id === id);
  if (!c) return;
  editingId = id;
  resetForm();
  $("#editModalTitle").textContent = "Edit card";
  $("#f_bank").value = c.bank || "";
  $("#f_nickname").value = c.nickname || "";
  $("#f_type").value = c.type || "Credit";
  $("#f_network").value = c.network || "Visa";
  $("#f_holder").value = c.holder || "";
  $("#f_network").dataset.touched = "1"; // keep the stored network instead of re-guessing on edit
  $("#f_number").value = groupDigits((c.number || "").replace(/\D/g, ""), c.network || "Visa");
  $("#f_expiry").value = c.expiry || "";
  $("#f_cvv").value = c.cvv || "";
  $("#f_limit").value = c.creditLimit || "";
  $("#f_notes").value = c.notes || "";
  updateLimitFieldVisibility();
  validateExpiryField();
  if (c.frontImage) {
    frontImageData = c.frontImage;
    $("#frontPreview").src = c.frontImage;
    $("#frontPreview").classList.remove("hidden");
    $("#frontPlaceholder").classList.add("hidden");
  }
  if (c.backImage) {
    backImageData = c.backImage;
    $("#backPreview").src = c.backImage;
    $("#backPreview").classList.remove("hidden");
    $("#backPlaceholder").classList.add("hidden");
  }
  editModal.classList.remove("hidden");
}

$("#addCardBtn").addEventListener("click", openAddModal);
$("#emptyAddBtn").addEventListener("click", openAddModal);

document.querySelectorAll("[data-close]").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.target.closest(".modal-backdrop").classList.add("hidden");
  });
});

// auto-detect network from first digits (editable — user can still override),
// then format into groups (Amex: 4-6-5, others: 4-4-4-4).
$("#f_number").addEventListener("input", (e) => {
  const digits = e.target.value.replace(/\D/g, "");
  const guess = detectNetwork(digits);
  if (guess && !$("#f_network").dataset.touched) {
    $("#f_network").value = guess;
  }
  formatNumberInputLive(e.target);
});
$("#f_network").addEventListener("change", () => {
  $("#f_network").dataset.touched = "1";
  formatNumberInputLive($("#f_number"));
});

$("#f_expiry").addEventListener("input", (e) => {
  formatExpiryLive(e.target);
  validateExpiryField();
});

function updateLimitFieldVisibility() {
  const isCredit = $("#f_type").value === "Credit";
  $("#limitField").classList.toggle("hidden", !isCredit);
  if (!isCredit) {
    $("#f_limit").value = "";
  }
}
$("#f_type").addEventListener("change", updateLimitFieldVisibility);

// Indian-style comma grouping as you type, e.g. 200000 -> 2,00,000
function formatIndianGrouping(digits) {
  if (!digits) return "";
  let last3 = digits.slice(-3);
  let rest = digits.slice(0, -3);
  if (rest) {
    rest = rest.replace(/\B(?=(\d{2})+(?!\d))/g, ",");
    return `${rest},${last3}`;
  }
  return last3;
}

$("#f_limit").addEventListener("input", (e) => {
  const input = e.target;
  const caretPos = input.selectionStart ?? input.value.length;
  const digitsBeforeCaret = input.value.slice(0, caretPos).replace(/\D/g, "").length;
  const digits = input.value.replace(/\D/g, "").slice(0, 12);
  const formatted = formatIndianGrouping(digits);
  input.value = formatted;

  let seen = 0;
  let newCaret = formatted.length;
  for (let i = 0; i < formatted.length; i++) {
    if (/\d/.test(formatted[i])) {
      seen++;
      if (seen === digitsBeforeCaret) {
        newCaret = i + 1;
        break;
      }
    }
  }
  if (digitsBeforeCaret === 0) newCaret = 0;
  input.setSelectionRange(newCaret, newCaret);
});

const UNSUPPORTED_IMAGE_EXT = /\.(heic|heif)$/i;

function wireImageUpload(boxSelector, inputSelector, previewSelector, placeholderSelector, setter) {
  const box = $(boxSelector);
  const input = $(inputSelector);
  box.querySelector(".image-preview-wrap").addEventListener("click", () => input.click());
  input.addEventListener("change", async () => {
    const file = input.files[0];
    input.value = ""; // allow re-selecting the same file later
    if (!file) return;

    if (UNSUPPORTED_IMAGE_EXT.test(file.name) || file.type === "image/heic" || file.type === "image/heif") {
      toast("iPhone HEIC photos aren't supported by browsers — use \"Convert to JPEG\" when sharing the photo, or screenshot it, then upload that.");
      return;
    }
    if (file.type && !file.type.startsWith("image/")) {
      toast("That doesn't look like an image file.");
      return;
    }

    try {
      const dataUrl = await readFileAsDataUrl(file);
      const resized = await resizeImage(dataUrl, 900);
      setter(resized);
      $(previewSelector).src = resized;
      $(previewSelector).classList.remove("hidden");
      $(placeholderSelector).classList.add("hidden");
    } catch (err) {
      console.error("Image upload failed", err);
      toast("Couldn't load that image — try a JPG, PNG, or WebP file.");
    }
  });
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
    reader.readAsDataURL(file);
  });
}

function resizeImage(dataUrl, maxDim) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const timer = setTimeout(() => reject(new Error("Image took too long to load")), 8000);
    img.onload = () => {
      clearTimeout(timer);
      try {
        let { width, height } = img;
        if (width <= maxDim && height <= maxDim) {
          resolve(dataUrl);
          return;
        }
        const scale = maxDim / Math.max(width, height);
        width = Math.round(width * scale);
        height = Math.round(height * scale);
        const canvas = document.createElement("canvas");
        canvas.width = width;
        canvas.height = height;
        canvas.getContext("2d").drawImage(img, 0, 0, width, height);
        resolve(canvas.toDataURL("image/jpeg", 0.85));
      } catch (err) {
        reject(err);
      }
    };
    img.onerror = () => {
      clearTimeout(timer);
      reject(new Error("Browser couldn't decode this image format"));
    };
    img.src = dataUrl;
  });
}

wireImageUpload("#frontUploadBox", "#f_front", "#frontPreview", "#frontPlaceholder", (v) => (frontImageData = v));
wireImageUpload("#backUploadBox", "#f_back", "#backPreview", "#backPlaceholder", (v) => (backImageData = v));

document.querySelectorAll("[data-remove-image]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const which = btn.dataset.removeImage;
    if (which === "front") {
      frontImageData = null;
      $("#frontPreview").classList.add("hidden");
      $("#frontPreview").src = "";
      $("#frontPlaceholder").classList.remove("hidden");
    } else {
      backImageData = null;
      $("#backPreview").classList.add("hidden");
      $("#backPreview").src = "";
      $("#backPlaceholder").classList.remove("hidden");
    }
  });
});

cardForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const formError = $("#formError");
  formError.classList.add("hidden");

  const saveBtn = cardForm.querySelector('button[type="submit"]');
  const originalLabel = saveBtn.textContent;

  try {
    const cardObj = {
      bank: $("#f_bank").value.trim(),
      nickname: $("#f_nickname").value.trim(),
      type: $("#f_type").value,
      network: $("#f_network").value,
      holder: $("#f_holder").value.trim(),
      number: $("#f_number").value.replace(/\D/g, ""),
      expiry: $("#f_expiry").value.trim(),
      cvv: $("#f_cvv").value.trim(),
      creditLimit: $("#f_type").value === "Credit" ? $("#f_limit").value.trim() : "",
      notes: $("#f_notes").value.trim(),
      frontImage: frontImageData,
      backImage: backImageData,
    };

    if (!cardObj.bank || !cardObj.number) {
      formError.textContent = "Bank and card number are required.";
      formError.classList.remove("hidden");
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = "Saving…";

    const id = editingId || crypto.randomUUID();
    const encrypted = await encryptObj(cryptoKey, cardObj);
    await idbPut("cards", { id, ...encrypted });

    const idx = cards.findIndex((c) => c.id === id);
    if (idx >= 0) {
      cards[idx] = { id, ...cardObj };
    } else {
      cards.push({ id, ...cardObj });
    }
    cards.sort((a, b) => (a.bank || "").localeCompare(b.bank || ""));

    editModal.classList.add("hidden");
    renderGrid();
    toast(editingId ? "Card updated" : "Card added");
  } catch (err) {
    console.error("Failed to save card", err);
    formError.textContent = "Couldn't save the card — " + (err && err.message ? err.message : "something went wrong") + ". Please try again.";
    formError.classList.remove("hidden");
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = originalLabel;
  }
});

/* ---------------------- View modal ---------------------- */

const viewModal = $("#viewModal");

function openViewModal(id) {
  const c = cards.find((x) => x.id === id);
  if (!c) return;
  viewingId = id;
  revealed = false;

  $("#viewBankName").textContent = c.bank || "Unnamed bank";
  $("#viewNetwork").textContent = c.network || "";
  $("#viewType").textContent = c.type || "";
  $("#viewHolder").textContent = c.holder || "—";
  $("#viewExpiry").textContent = c.expiry || "—";
  $("#viewNumber").textContent = maskNumber(c.number, false);
  $("#viewCvv").textContent = "•••";
  $("#viewNotes").textContent = c.notes || "";
  $("#revealBtn").textContent = "👁 Reveal";

  if (c.type === "Credit" && c.creditLimit) {
    $("#viewLimit").textContent = c.creditLimit;
    $("#viewLimitRow").classList.remove("hidden");
  } else {
    $("#viewLimitRow").classList.add("hidden");
  }

  const visual = $("#viewCardVisual");
  visual.className = "card-visual";
  visual.style.background = bankGradient(c.bank);

  if (c.frontImage) {
    $("#viewFrontImg").src = c.frontImage;
    $("#viewFrontImg").classList.remove("hidden");
    $("#viewFrontNone").classList.add("hidden");
  } else {
    $("#viewFrontImg").classList.add("hidden");
    $("#viewFrontNone").classList.remove("hidden");
  }
  if (c.backImage) {
    $("#viewBackImg").src = c.backImage;
    $("#viewBackImg").classList.remove("hidden");
    $("#viewBackNone").classList.add("hidden");
  } else {
    $("#viewBackImg").classList.add("hidden");
    $("#viewBackNone").classList.remove("hidden");
  }

  viewModal.classList.remove("hidden");
}

$("#revealBtn").addEventListener("click", () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  revealed = !revealed;
  $("#viewNumber").textContent = maskNumber(c.number, revealed);
  $("#viewCvv").textContent = revealed ? c.cvv || "—" : "•••";
  $("#revealBtn").textContent = revealed ? "🙈 Hide" : "👁 Reveal";
});

$("#copyNumberBtn").addEventListener("click", async () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  await navigator.clipboard.writeText(c.number || "");
  toast("Card number copied");
});
$("#copyCvvBtn").addEventListener("click", async () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  await navigator.clipboard.writeText(c.cvv || "");
  toast("CVV copied");
});

$("#editCardBtn").addEventListener("click", () => {
  viewModal.classList.add("hidden");
  openEditModal(viewingId);
});

$("#deleteCardBtn").addEventListener("click", async () => {
  const c = cards.find((x) => x.id === viewingId);
  if (!c) return;
  if (!confirm(`Delete the ${c.bank || ""} card ending ${((c.number||"").slice(-4))}? This cannot be undone.`)) {
    return;
  }
  await idbDelete("cards", viewingId);
  cards = cards.filter((x) => x.id !== viewingId);
  viewModal.classList.add("hidden");
  renderGrid();
  toast("Card deleted");
});

document.querySelectorAll(".scan-image").forEach((img) => {
  img.addEventListener("click", () => {
    if (img.classList.contains("hidden")) return;
    $("#lightboxImg").src = img.src;
    $("#lightbox").classList.remove("hidden");
  });
});
$("#lightbox").addEventListener("click", () => $("#lightbox").classList.add("hidden"));

/* ---------------------- Documents ---------------------- */

const MAX_DOC_SIZE = 25 * 1024 * 1024; // keep IndexedDB + Drive sync payload sane

function docFolderId(d) {
  return d.folderId || null; // normalize older/unfiled records (no folderId field) to null
}

function formatBytes(bytes) {
  if (!bytes) return "0 KB";
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(kb < 10 ? 1 : 0)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}

function docIcon(mimeType, name) {
  const ext = (name.split(".").pop() || "").toLowerCase();
  if ((mimeType || "").startsWith("image/")) return "🖼️";
  if (mimeType === "application/pdf" || ext === "pdf") return "📕";
  if (/word/.test(mimeType) || ["doc", "docx"].includes(ext)) return "📝";
  if (/sheet|excel/.test(mimeType) || ["xls", "xlsx", "csv"].includes(ext)) return "📊";
  return "📄";
}

// Documents are stored as data URLs (like card images) but viewed/downloaded
// via object URLs instead — a data: URL this size can hit per-browser length
// limits when used as a navigation target or download href.
function dataUrlToBlob(dataUrl) {
  const [header, base64] = dataUrl.split(",");
  const mimeMatch = header.match(/data:(.*?);base64/);
  const mime = mimeMatch ? mimeMatch[1] : "application/octet-stream";
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: mime });
}

// Browsers only let a page hand a file to another app through the native share
// sheet (Web Share API) — there's no way to push a file into WhatsApp Web via a
// link. Where the share sheet supports files (most mobile browsers, some
// desktop ones), the user picks WhatsApp from it directly. Where it doesn't, we
// fall back to downloading the file and opening a WhatsApp chat so the user can
// attach it themselves in one extra tap. Everything here runs synchronously
// inside the click (no `await` before `window.open`/`a.click()`) — browsers
// only honor those as user-initiated if they fire before the handler yields,
// otherwise popup blockers silently swallow them.
function shareDocToWhatsApp(d) {
  const blob = dataUrlToBlob(d.dataUrl);
  const file = new File([blob], d.name, { type: d.mimeType || "application/octet-stream" });

  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    navigator.share({ files: [file], title: d.name }).catch((err) => {
      if (err && err.name === "AbortError") return; // user cancelled the share sheet
      console.error("Web Share failed", err);
    });
    return;
  }

  window.open(`https://wa.me/?text=${encodeURIComponent(`Sharing "${d.name}" — attaching it now.`)}`, "_blank");
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = d.name;
  a.click();
  URL.revokeObjectURL(url);
  toast("Your browser can't hand files to WhatsApp directly — downloaded it, attach it in the chat that just opened.");
}

function folderOptionsHtml(selectedId) {
  let html = `<option value="" ${!selectedId ? "selected" : ""}>Unfiled</option>`;
  for (const f of folders) {
    html += `<option value="${f.id}" ${selectedId === f.id ? "selected" : ""}>${escapeHtml(f.name)}</option>`;
  }
  return html;
}

function renderFolderBar() {
  const bar = $("#docsFolderBar");
  const allCount = documents.length;
  let html = `<button type="button" class="folder-pill ${currentDocFolder === null ? "active" : ""}" data-folder-select="">All (${allCount})</button>`;
  for (const f of folders) {
    const count = documents.filter((d) => docFolderId(d) === f.id).length;
    html += `
      <span class="folder-pill-group">
        <button type="button" class="folder-pill ${currentDocFolder === f.id ? "active" : ""}" data-folder-select="${f.id}">${escapeHtml(f.name)} (${count})</button>
        <button type="button" class="folder-delete-btn" data-folder-delete="${f.id}" title="Delete folder">✕</button>
      </span>
    `;
  }
  bar.innerHTML = html;
}

async function deleteFolder(id) {
  const f = folders.find((x) => x.id === id);
  if (!f) return;
  if (!confirm(`Delete folder "${f.name}"? Its documents will become Unfiled — they won't be deleted.`)) return;

  const affected = documents.filter((d) => docFolderId(d) === id);
  for (const d of affected) {
    d.folderId = null;
    const { id: docId, ...fields } = d;
    const encrypted = await encryptObj(cryptoKey, fields);
    await idbPut("documents", { id: docId, ...encrypted });
  }
  await idbDelete("folders", id);
  folders = folders.filter((x) => x.id !== id);
  if (currentDocFolder === id) {
    currentDocFolder = null;
  }
  renderFolderBar();
  renderDocuments();
  toast("Folder deleted");
}

$("#docsFolderBar").addEventListener("click", (e) => {
  const selId = e.target.dataset.folderSelect;
  const delId = e.target.dataset.folderDelete;
  if (selId !== undefined) {
    currentDocFolder = selId === "" ? null : selId;
    renderFolderBar();
    renderDocuments();
  } else if (delId) {
    deleteFolder(delId);
  }
});

$("#newFolderBtn").addEventListener("click", async () => {
  const name = prompt("Folder name:");
  if (!name || !name.trim()) return;
  try {
    const id = crypto.randomUUID();
    const encrypted = await encryptObj(cryptoKey, { name: name.trim() });
    await idbPut("folders", { id, ...encrypted });
    folders.push({ id, name: name.trim() });
    folders.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    renderFolderBar();
    renderDocuments();
    toast("Folder created");
  } catch (err) {
    console.error("Failed to create folder", err);
    toast("Couldn't create that folder — try again.");
  }
});

function renderDocuments() {
  const grid = $("#docsGrid");
  const empty = $("#docsEmptyState");
  const emptyTitle = $("#docsEmptyTitle");
  grid.innerHTML = "";

  const q = $("#docSearchInput").value.trim().toLowerCase();
  const filtered = documents.filter((d) => {
    if (currentDocFolder !== null && docFolderId(d) !== currentDocFolder) return false;
    if (q && !(d.name || "").toLowerCase().includes(q)) return false;
    return true;
  });

  if (filtered.length === 0) {
    emptyTitle.textContent =
      documents.length === 0 ? "No documents yet" : q ? "No documents match your search" : "No documents in this folder";
    empty.classList.remove("hidden");
    grid.classList.add("hidden");
    return;
  }
  empty.classList.add("hidden");
  grid.classList.remove("hidden");

  for (const d of filtered) {
    const tile = document.createElement("div");
    tile.className = "doc-tile";
    tile.innerHTML = `
      <div class="doc-tile-top">
        <div class="doc-icon">${docIcon(d.mimeType, d.name)}</div>
        <div class="doc-info">
          <div class="doc-name" title="${escapeHtml(d.name)}">${escapeHtml(d.name)}</div>
          <div class="doc-meta">${formatBytes(d.size)}</div>
        </div>
      </div>
      <select class="doc-folder-select" data-doc-folder="${d.id}">${folderOptionsHtml(docFolderId(d))}</select>
      <div class="doc-actions">
        <button type="button" class="btn btn-ghost btn-small" data-doc-view="${d.id}">View</button>
        <button type="button" class="btn btn-ghost btn-small" data-doc-download="${d.id}">Download</button>
        <button type="button" class="btn btn-whatsapp btn-small" data-doc-whatsapp="${d.id}" title="Share to WhatsApp">📲 WhatsApp</button>
        <button type="button" class="btn btn-ghost btn-small" data-doc-delete="${d.id}">Delete</button>
      </div>
    `;
    grid.appendChild(tile);
  }
}

$("#uploadDocBtn").addEventListener("click", () => $("#docFileInput").click());
$("#docsEmptyAddBtn").addEventListener("click", () => $("#docFileInput").click());

$("#docFileInput").addEventListener("change", async () => {
  const file = $("#docFileInput").files[0];
  $("#docFileInput").value = ""; // allow re-selecting the same file later
  if (!file) return;

  if (file.size > MAX_DOC_SIZE) {
    toast(`That file is too big (${formatBytes(file.size)}) — keep documents under ${formatBytes(MAX_DOC_SIZE)}.`);
    return;
  }

  try {
    const dataUrl = await readFileAsDataUrl(file);
    const id = crypto.randomUUID();
    const docObj = {
      name: file.name,
      mimeType: file.type || "application/octet-stream",
      size: file.size,
      dataUrl,
      addedAt: new Date().toISOString(),
      folderId: currentDocFolder,
    };
    const encrypted = await encryptObj(cryptoKey, docObj);
    await idbPut("documents", { id, ...encrypted });
    documents.push({ id, ...docObj });
    documents.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    renderFolderBar();
    renderDocuments();
    toast("Document uploaded");
  } catch (err) {
    console.error("Failed to upload document", err);
    toast("Couldn't upload that file — " + (err && err.message ? err.message : "something went wrong") + ".");
  }
});

$("#docsGrid").addEventListener("change", async (e) => {
  const moveId = e.target.dataset.docFolder;
  if (!moveId) return;
  const d = documents.find((x) => x.id === moveId);
  if (!d) return;
  try {
    d.folderId = e.target.value || null;
    const { id, ...fields } = d;
    const encrypted = await encryptObj(cryptoKey, fields);
    await idbPut("documents", { id, ...encrypted });
    renderFolderBar();
    renderDocuments();
  } catch (err) {
    console.error("Failed to move document", err);
    toast("Couldn't move that document — try again.");
  }
});

$("#docsGrid").addEventListener("click", async (e) => {
  const viewId = e.target.dataset.docView;
  const downloadId = e.target.dataset.docDownload;
  const whatsappId = e.target.dataset.docWhatsapp;
  const deleteId = e.target.dataset.docDelete;

  if (viewId) {
    const d = documents.find((x) => x.id === viewId);
    if (!d) return;
    if ((d.mimeType || "").startsWith("image/")) {
      $("#lightboxImg").src = d.dataUrl;
      $("#lightbox").classList.remove("hidden");
    } else {
      const url = URL.createObjectURL(dataUrlToBlob(d.dataUrl));
      window.open(url, "_blank");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    }
    return;
  }

  if (downloadId) {
    const d = documents.find((x) => x.id === downloadId);
    if (!d) return;
    const url = URL.createObjectURL(dataUrlToBlob(d.dataUrl));
    const a = document.createElement("a");
    a.href = url;
    a.download = d.name;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }

  if (whatsappId) {
    const d = documents.find((x) => x.id === whatsappId);
    if (!d) return;
    shareDocToWhatsApp(d);
    return;
  }

  if (deleteId) {
    const d = documents.find((x) => x.id === deleteId);
    if (!d) return;
    if (!confirm(`Delete "${d.name}"? This cannot be undone.`)) return;
    await idbDelete("documents", deleteId);
    documents = documents.filter((x) => x.id !== deleteId);
    renderFolderBar();
    renderDocuments();
    toast("Document deleted");
  }
});

/* ---------------------- Export / Import (shared by file + Drive) ---------------------- */

async function buildBackupObject() {
  const meta = await idbGet("meta", "config");
  const cardRecords = await idbGetAll("cards");
  const documentRecords = await idbGetAll("documents");
  const folderRecords = await idbGetAll("folders");
  return {
    app: "card-vault",
    version: 1,
    exportedAt: new Date().toISOString(),
    meta,
    cards: cardRecords,
    documents: documentRecords,
    folders: folderRecords,
  };
}

function isValidBackupObject(backup) {
  return !!backup && !!backup.meta && Array.isArray(backup.cards);
}

async function restoreFromBackupObject(backup) {
  if (!isValidBackupObject(backup)) {
    throw new Error("That doesn't look like a Card Vault backup.");
  }
  await idbClear("meta");
  await idbClear("cards");
  await idbClear("documents");
  await idbClear("folders");
  await idbPut("meta", backup.meta);
  for (const rec of backup.cards) {
    await idbPut("cards", rec);
  }
  // older backups (pre-Documents/Folders features) simply won't have these fields
  for (const rec of backup.documents || []) {
    await idbPut("documents", rec);
  }
  for (const rec of backup.folders || []) {
    await idbPut("folders", rec);
  }

  // force a fresh unlock against the restored vault
  cryptoKey = null;
  cards = [];
  documents = [];
  folders = [];
  currentDocFolder = null;
  appEl.classList.add("hidden");
  lockScreen.classList.remove("hidden");
  setupForm.classList.add("hidden");
  unlockForm.classList.remove("hidden");
  lockSubtitle.textContent = "Backup restored. Enter its master passphrase to unlock.";
  toast("Backup restored — please unlock");
}

$("#exportBtn").addEventListener("click", async () => {
  const backup = await buildBackupObject();
  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const stamp = new Date().toISOString().slice(0, 10);
  a.href = url;
  a.download = `card-vault-backup-${stamp}.json`;
  a.click();
  URL.revokeObjectURL(url);
  toast("Encrypted backup downloaded");
});

$("#importBtn").addEventListener("click", () => $("#importFile").click());

$("#importFile").addEventListener("change", async () => {
  const file = $("#importFile").files[0];
  if (!file) return;
  const text = await file.text();
  let backup;
  try {
    backup = JSON.parse(text);
  } catch {
    alert("That doesn't look like a valid backup file.");
    $("#importFile").value = "";
    return;
  }
  if (!isValidBackupObject(backup)) {
    alert("That doesn't look like a Card Vault backup file.");
    $("#importFile").value = "";
    return;
  }
  if (!confirm("Importing will REPLACE everything currently in this vault with the backup's contents. Continue?")) {
    $("#importFile").value = "";
    return;
  }
  await restoreFromBackupObject(backup);
  $("#importFile").value = "";
});

$("#restoreInsteadBtn").addEventListener("click", () => $("#importFile").click());

/* ---------------------- Google Drive sync ---------------------- */

const GOOGLE_CLIENT_ID = "117136584317-i9a6f82m7b65cqn33prqokstu7l5lhrc.apps.googleusercontent.com";
const DRIVE_SCOPE =
  "https://www.googleapis.com/auth/drive.appdata " +
  "https://www.googleapis.com/auth/userinfo.email " +
  "https://www.googleapis.com/auth/userinfo.profile";
const DRIVE_FILE_NAME = "card-vault-data.json";

let driveTokenClient = null;
let driveAccessToken = null;
let googleProfile = null; // { name, email, picture } once signed in

function ensureDriveTokenClient() {
  if (driveTokenClient) return driveTokenClient;
  if (!window.google || !window.google.accounts || !window.google.accounts.oauth2) {
    throw new Error("Google sign-in hasn't finished loading yet — wait a second and try again.");
  }
  driveTokenClient = google.accounts.oauth2.initTokenClient({
    client_id: GOOGLE_CLIENT_ID,
    scope: DRIVE_SCOPE,
    callback: () => {}, // replaced per-request below
  });
  return driveTokenClient;
}

function requestDriveToken() {
  return new Promise((resolve, reject) => {
    let client;
    try {
      client = ensureDriveTokenClient();
    } catch (err) {
      reject(err);
      return;
    }
    client.callback = (resp) => {
      if (resp.error) {
        reject(new Error(resp.error_description || resp.error));
        return;
      }
      driveAccessToken = resp.access_token;
      resolve(driveAccessToken);
    };
    client.error_callback = (err) => {
      reject(new Error(err && err.message ? err.message : "Google sign-in was cancelled or failed."));
    };
    client.requestAccessToken({ prompt: "" });
  });
}

async function getDriveToken() {
  if (driveAccessToken) return driveAccessToken;
  return requestDriveToken();
}

async function fetchGoogleProfile(token) {
  const res = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error("Couldn't fetch your Google profile");
  return res.json(); // { name, given_name, email, picture, ... }
}

// Signs in (if needed), fetches the profile the first time, and updates the UI.
async function ensureGoogleSignedIn() {
  const token = await getDriveToken();
  if (!googleProfile) {
    try {
      googleProfile = await fetchGoogleProfile(token);
    } catch (err) {
      console.warn("Could not fetch Google profile", err);
    }
  }
  setDriveConnectedUi(true);
  return token;
}

async function driveApiFetch(url, options, token) {
  const res = await fetch(url, {
    ...options,
    headers: { ...(options && options.headers), Authorization: `Bearer ${token}` },
  });
  if (res.status === 401) {
    // token expired/revoked — drop it so the next action re-prompts
    driveAccessToken = null;
    throw new Error("Your Google Drive session expired — click Connect again.");
  }
  if (!res.ok) {
    throw new Error(`Google Drive request failed (${res.status})`);
  }
  return res;
}

async function driveFindFileId(token) {
  const q = encodeURIComponent(`name='${DRIVE_FILE_NAME}' and trashed=false`);
  const res = await driveApiFetch(
    `https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=${q}&fields=files(id,modifiedTime)`,
    {},
    token
  );
  const data = await res.json();
  return data.files && data.files[0] ? data.files[0].id : null;
}

async function driveUpload(token, backupObj) {
  const existingId = await driveFindFileId(token);
  const body = JSON.stringify(backupObj);
  if (existingId) {
    await driveApiFetch(
      `https://www.googleapis.com/upload/drive/v3/files/${existingId}?uploadType=media`,
      { method: "PATCH", headers: { "Content-Type": "application/json" }, body },
      token
    );
  } else {
    const boundary = "cardvaultboundary";
    const metadata = { name: DRIVE_FILE_NAME, parents: ["appDataFolder"] };
    const multipartBody =
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
      `--${boundary}\r\nContent-Type: application/json\r\n\r\n${body}\r\n--${boundary}--`;
    await driveApiFetch(
      "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart",
      { method: "POST", headers: { "Content-Type": `multipart/related; boundary=${boundary}` }, body: multipartBody },
      token
    );
  }
}

async function driveDownload(token) {
  const fileId = await driveFindFileId(token);
  if (!fileId) return null;
  const res = await driveApiFetch(`https://www.googleapis.com/drive/v3/files/${fileId}?alt=media`, {}, token);
  return res.json();
}

function setDriveConnectedUi(connected) {
  $("#driveConnectBtn").classList.toggle("hidden", connected);
  $("#drivePushBtn").classList.toggle("hidden", !connected);
  $("#drivePullBtn").classList.toggle("hidden", !connected);
  $("#driveProfile").classList.toggle("hidden", !connected);
  if (connected && googleProfile) {
    const name = googleProfile.given_name || googleProfile.name || googleProfile.email || "Signed in";
    $("#driveName").textContent = name;
    $("#driveName").title = googleProfile.email || "";
    if (googleProfile.picture) {
      $("#driveAvatar").src = googleProfile.picture;
      $("#driveAvatar").classList.remove("hidden");
    } else {
      $("#driveAvatar").classList.add("hidden");
    }
  }
}

// Disables the clicked button and swaps in a progress label for the
// duration of fn(), so a slow network call can't be fired twice by someone
// clicking again because nothing seemed to happen the first time.
async function withButtonBusy(btn, busyLabel, fn) {
  if (btn.disabled) return; // already running — ignore the repeat click
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = busyLabel;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

$("#driveConnectBtn").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, "Connecting…", async () => {
    try {
      await ensureGoogleSignedIn();
      toast(googleProfile ? `Signed in as ${googleProfile.name || googleProfile.email}` : "Connected to Google Drive");
    } catch (err) {
      console.error("Google sign-in failed", err);
      toast(err.message || "Couldn't sign in with Google.");
    }
  })
);

$("#driveSignOutBtn").addEventListener("click", () => {
  if (driveAccessToken && window.google && window.google.accounts && window.google.accounts.oauth2) {
    google.accounts.oauth2.revoke(driveAccessToken, () => {});
  }
  driveAccessToken = null;
  googleProfile = null;
  setDriveConnectedUi(false);
  toast("Signed out of Google");
});

$("#drivePushBtn").addEventListener("click", (e) =>
  withButtonBusy(e.currentTarget, "Syncing…", async () => {
    try {
      const token = await ensureGoogleSignedIn();
      const backup = await buildBackupObject();
      await driveUpload(token, backup);
      toast("Synced to Google Drive");
    } catch (err) {
      console.error("Drive sync failed", err);
      toast(err.message || "Sync to Google Drive failed.");
    }
  })
);

async function pullFromDrive(triggerBtn) {
  if (!confirm("This will REPLACE everything currently in this vault with what's stored in Google Drive. Continue?")) {
    return;
  }
  await withButtonBusy(triggerBtn, "Pulling…", async () => {
    try {
      const token = await ensureGoogleSignedIn();
      const backup = await driveDownload(token);
      if (!backup) {
        toast("No backup found in Google Drive yet — use \"Sync to Drive\" on another device first.");
        return;
      }
      await restoreFromBackupObject(backup);
    } catch (err) {
      console.error("Drive restore failed", err);
      toast(err.message || "Restore from Google Drive failed.");
    }
  });
}

$("#drivePullBtn").addEventListener("click", (e) => pullFromDrive(e.currentTarget));
$("#restoreDriveBtn").addEventListener("click", (e) => pullFromDrive(e.currentTarget));

/* ---------------------- Toast ---------------------- */

let toastTimer = null;
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2200);
}

/* ---------------------- Esc to close modals ---------------------- */

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    document.querySelectorAll(".modal-backdrop:not(.hidden)").forEach((m) => m.classList.add("hidden"));
    $("#lightbox").classList.add("hidden");
  }
});
