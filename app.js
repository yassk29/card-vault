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

function networkClass(network) {
  const map = {
    Visa: "net-visa",
    Mastercard: "net-mastercard",
    RuPay: "net-rupay",
    Amex: "net-amex",
    Discover: "net-discover",
  };
  return map[network] || "net-other";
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
    tile.className = `card-tile ${networkClass(c.network)}`;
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
  $("#f_number").value = c.number || "";
  $("#f_expiry").value = c.expiry || "";
  $("#f_cvv").value = c.cvv || "";
  $("#f_notes").value = c.notes || "";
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

// auto-detect network from first digits (editable — user can still override)
$("#f_number").addEventListener("input", () => {
  const digits = $("#f_number").value.replace(/\s+/g, "");
  let guess = null;
  if (/^4/.test(digits)) guess = "Visa";
  else if (/^(5[1-5]|2[2-7])/.test(digits)) guess = "Mastercard";
  else if (/^(34|37)/.test(digits)) guess = "Amex";
  else if (/^6/.test(digits)) guess = "RuPay";
  if (guess && !$("#f_network").dataset.touched) {
    $("#f_network").value = guess;
  }
});
$("#f_network").addEventListener("change", () => {
  $("#f_network").dataset.touched = "1";
});

function wireImageUpload(boxSelector, inputSelector, previewSelector, placeholderSelector, setter) {
  const box = $(boxSelector);
  const input = $(inputSelector);
  box.querySelector(".image-preview-wrap").addEventListener("click", () => input.click());
  input.addEventListener("change", () => {
    const file = input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      resizeImage(reader.result, 900).then((resized) => {
        setter(resized);
        $(previewSelector).src = resized;
        $(previewSelector).classList.remove("hidden");
        $(placeholderSelector).classList.add("hidden");
      });
    };
    reader.readAsDataURL(file);
  });
}

function resizeImage(dataUrl, maxDim) {
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => {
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
  const cardObj = {
    bank: $("#f_bank").value.trim(),
    nickname: $("#f_nickname").value.trim(),
    type: $("#f_type").value,
    network: $("#f_network").value,
    holder: $("#f_holder").value.trim(),
    number: $("#f_number").value.replace(/\s+/g, ""),
    expiry: $("#f_expiry").value.trim(),
    cvv: $("#f_cvv").value.trim(),
    notes: $("#f_notes").value.trim(),
    frontImage: frontImageData,
    backImage: backImageData,
  };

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

  const visual = $("#viewCardVisual");
  visual.className = `card-visual ${networkClass(c.network)}`;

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

/* ---------------------- Export / Import ---------------------- */

$("#exportBtn").addEventListener("click", async () => {
  const meta = await idbGet("meta", "config");
  const cardRecords = await idbGetAll("cards");
  const backup = {
    app: "card-vault",
    version: 1,
    exportedAt: new Date().toISOString(),
    meta,
    cards: cardRecords,
  };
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
    return;
  }
  if (!backup.meta || !Array.isArray(backup.cards)) {
    alert("That doesn't look like a Card Vault backup file.");
    return;
  }
  if (!confirm("Importing will REPLACE everything currently in this vault with the backup's contents. Continue?")) {
    $("#importFile").value = "";
    return;
  }

  await idbClear("meta");
  await idbClear("cards");
  await idbPut("meta", backup.meta);
  for (const rec of backup.cards) {
    await idbPut("cards", rec);
  }
  $("#importFile").value = "";

  // force a fresh unlock against the restored vault
  cryptoKey = null;
  cards = [];
  appEl.classList.add("hidden");
  lockScreen.classList.remove("hidden");
  setupForm.classList.add("hidden");
  unlockForm.classList.remove("hidden");
  lockSubtitle.textContent = "Backup restored. Enter its master passphrase to unlock.";
  toast("Backup imported — please unlock");
});

$("#restoreInsteadBtn").addEventListener("click", () => $("#importFile").click());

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
