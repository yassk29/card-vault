"use strict";

/* ======================================================================
   Card Vault — a small local-only card manager.
   Everything is encrypted with a passphrase-derived AES-GCM key and
   stored in this browser's IndexedDB. Nothing is ever sent anywhere.
   ====================================================================== */

const DB_NAME = "cardVaultDB";
const DB_VERSION = 1;
const VERIFIER_PLAINTEXT = "card-vault-ok";

let db = null;
let cryptoKey = null; // CryptoKey, held only in memory while unlocked
let cards = []; // decrypted in-memory list: {id, iv, ...fields}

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
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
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
    showApp();
  } catch (_err) {
    err.textContent = "Wrong passphrase. Try again.";
    err.classList.remove("hidden");
  }
});

$("#lockBtn").addEventListener("click", () => {
  cryptoKey = null;
  cards = [];
  $("#unlockPass").value = "";
  appEl.classList.add("hidden");
  lockScreen.classList.remove("hidden");
  setupForm.classList.add("hidden");
  unlockForm.classList.remove("hidden");
  lockSubtitle.textContent = "Enter your master passphrase to unlock.";
});

function showApp() {
  lockScreen.classList.add("hidden");
  appEl.classList.remove("hidden");
  renderGrid();
}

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

// Deterministic gradient per bank name, so the same bank always renders the
// same color (independent of card network/variant).
const BANK_GRADIENTS = [
  ["#1a237e", "#3949ab"],
  ["#b71c1c", "#ef6c00"],
  ["#1b5e20", "#2e7d32"],
  ["#006064", "#00838f"],
  ["#4a148c", "#7b1fa2"],
  ["#880e4f", "#c2185b"],
  ["#263238", "#546e7a"],
  ["#e65100", "#ff8f00"],
  ["#0d47a1", "#1976d2"],
  ["#3e2723", "#6d4c41"],
  ["#004d40", "#00695c"],
  ["#311b92", "#512da8"],
];

function hashString(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = (hash * 31 + str.charCodeAt(i)) | 0;
  }
  return Math.abs(hash);
}

function bankGradient(bank) {
  const key = (bank || "").trim().toLowerCase() || "unnamed bank";
  const [c1, c2] = BANK_GRADIENTS[hashString(key) % BANK_GRADIENTS.length];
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

/* ---------------------- Export / Import (shared by file + Drive) ---------------------- */

async function buildBackupObject() {
  const meta = await idbGet("meta", "config");
  const cardRecords = await idbGetAll("cards");
  return {
    app: "card-vault",
    version: 1,
    exportedAt: new Date().toISOString(),
    meta,
    cards: cardRecords,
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
  await idbPut("meta", backup.meta);
  for (const rec of backup.cards) {
    await idbPut("cards", rec);
  }

  // force a fresh unlock against the restored vault
  cryptoKey = null;
  cards = [];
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

$("#driveConnectBtn").addEventListener("click", async () => {
  try {
    await ensureGoogleSignedIn();
    toast(googleProfile ? `Signed in as ${googleProfile.name || googleProfile.email}` : "Connected to Google Drive");
  } catch (err) {
    console.error("Google sign-in failed", err);
    toast(err.message || "Couldn't sign in with Google.");
  }
});

$("#driveSignOutBtn").addEventListener("click", () => {
  if (driveAccessToken && window.google && window.google.accounts && window.google.accounts.oauth2) {
    google.accounts.oauth2.revoke(driveAccessToken, () => {});
  }
  driveAccessToken = null;
  googleProfile = null;
  setDriveConnectedUi(false);
  toast("Signed out of Google");
});

$("#drivePushBtn").addEventListener("click", async () => {
  try {
    const token = await ensureGoogleSignedIn();
    const backup = await buildBackupObject();
    await driveUpload(token, backup);
    toast("Synced to Google Drive");
  } catch (err) {
    console.error("Drive sync failed", err);
    toast(err.message || "Sync to Google Drive failed.");
  }
});

async function pullFromDrive() {
  if (!confirm("This will REPLACE everything currently in this vault with what's stored in Google Drive. Continue?")) {
    return;
  }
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
}

$("#drivePullBtn").addEventListener("click", pullFromDrive);
$("#restoreDriveBtn").addEventListener("click", pullFromDrive);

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
