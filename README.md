# Card Vault

A small, local-only web app for keeping track of your credit/debit cards from
different banks — so you stop digging through a drawer or a dozen banking
apps when you need to pay. Store each card's number, expiry, CVV, and a photo
of the front and back, and pull up the real thing in a couple of clicks.

No server, no account required, no cloud, by default — it's a single static
page you open in a browser. Optional Google Drive sync lets you reach the
same vault from more than one device (see below).

## How it's kept safe

- **Nothing leaves your device.** All data lives in your browser's IndexedDB,
  on your machine only. There is no backend and no network call anywhere in
  the code.
- **Encrypted at rest.** The first time you open it you set a master
  passphrase. Every card (numbers, CVV, notes, and the card images) is
  encrypted with AES-256-GCM using a key derived from that passphrase
  (PBKDF2, 200,000 iterations). The passphrase itself is never stored —
  only you know it, and losing it means losing access to the data, by
  design.
- **The passphrase is per-browser-profile.** It unlocks the vault for that
  browser only; closing the tab/browser re-locks it.
- **Safe to publish the code.** The files in this repo are just the app —
  empty of any of your card data. Your actual cards only ever exist inside
  your browser's local storage, so pushing this folder to GitHub (even a
  public repo) does not expose anything personal.

## Cross-device sync (Google Drive)

"Connect Drive" authenticates with your own Google account (via Google
Identity Services, no backend involved) and lets "Sync to Drive" /
"Pull from Drive" upload or download the *same encrypted blob* that Export /
Import use — now to a hidden `appDataFolder` file in your own Google Drive
instead of a manually-moved file. The app only ever requests the
`drive.appdata` scope, which restricts it to that one hidden file — it
cannot see or touch anything else in your Drive.

Google sign-in only decides *which* encrypted file is yours — it never
decrypts anything. You still need your master passphrase to unlock the data
after pulling it onto a new device.

This requires a one-time Google Cloud OAuth setup (a free Google Cloud
project, OAuth consent screen in "Testing" mode with yourself as a test
user, and a Web application OAuth Client ID with your deployed URL(s) listed
under "Authorized JavaScript origins"). The Client ID itself is not a
secret — it's safe to have it directly in `app.js`, the same way it's safe
in any client-side web app; the real access control is Google's consent
screen plus the origin allowlist.

### What this is *not*

It's a convenience tool for your own devices, not a hardened password
manager. It has no two-factor auth, no remote wipe, and `.vault.json` backup
files export the **encrypted** blob (not a decryption key) — still, keep
backup files somewhere private, since anyone with your passphrase could read
one. If this matters a lot to you, consider a dedicated password manager
instead for anything beyond personal convenience.

## Using it

Just open `index.html` in your browser — double-click it, or serve it
locally:

```bash
cd ~/Documents/card-vault
python3 -m http.server 2900
```

Then visit `http://localhost:2900`.

1. **First run:** create a master passphrase (6+ characters). Remember it —
   there is no "forgot password" option, on purpose.
2. **Add a card:** bank name, type (credit/debit), network, number, expiry,
   CVV, and optionally photos of the front and back.
3. **Find a card fast:** search by bank, nickname, or cardholder; click a
   tile to view it, reveal the full number/CVV, copy either to your
   clipboard, or zoom into the card photos.
4. **Documents:** switch to the "Documents" tab to upload any file (PDFs,
   scans, anything up to 25MB) — encrypted the same way as your cards. View,
   download, share to WhatsApp, or delete from there. Use "+ New folder" to
   organize documents into folders (e.g. "Identity", "Property") — move a
   document between folders from the dropdown on its tile, or search by
   filename in the Documents search box; deleting a folder keeps its
   documents, just marks them Unfiled. "WhatsApp" opens your device's native
   share sheet with the file attached where that's supported; otherwise it
   downloads the file and opens a WhatsApp chat so you can attach it
   yourself — browsers don't let a page hand a file to WhatsApp directly.
5. **Back up:** "Export" downloads an encrypted `card-vault-backup-*.json`
   file (still needs your passphrase to read) — useful if you clear browser
   data or move to a new machine. "Import" restores from one of these files.
   Documents are included in the backup and in Google Drive sync.
6. **Change your passphrase:** "Change passphrase" re-encrypts every card and
   document under a new key, without needing to re-add anything.
7. **Lock:** click "Lock" any time to clear the key from memory; your data
   stays encrypted in IndexedDB until you unlock again.

## Publishing this to your own GitHub

The repo is already initialized locally. To push it:

```bash
cd ~/Documents/card-vault
gh repo create card-vault --private --source=. --remote=origin --push
```

(Drop `--private` if you want it public — remember, the code itself has no
card data in it either way, but `--private` is the safer default for a
personal utility repo.) If you don't have the `gh` CLI, create an empty repo
on github.com instead and run:

```bash
git remote add origin git@github.com:<your-username>/card-vault.git
git branch -M main
git push -u origin main
```

## Tech

Plain HTML/CSS/JS, no build step, no dependencies. Storage via IndexedDB,
encryption via the browser's native Web Crypto API (AES-GCM + PBKDF2).
