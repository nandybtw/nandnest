# NandNest 🪺

A password manager you own (formerly "My Vault", then "Keyhive"). It runs in the browser, installs like an app on your phone and computer, works offline, and can sync between devices with end-to-end encryption.

## Chrome extension
The `extension/` folder is the NandNest Chrome extension. It has your full vault in the toolbar popup, offers to **save** logins when you sign up or log in, and **fills** them in when you click a password box. It shares the same encrypted format and GitHub sync as the web and phone app.

Install (no Web Store needed): download `nandnest-extension.zip` and unzip it, or use the `extension` folder. Then open `chrome://extensions`, switch on **Developer mode**, click **Load unpacked**, and pick the folder. Pin NandNest from the puzzle-piece menu.

How it stays safe:
- Unlocking in the popup hands the key to the extension's background worker, kept in memory only (`chrome.storage.session`). It's forgotten when you press Lock, after 15 minutes idle, or when Chrome closes.
- Websites never get your list. The page script only learns which usernames fit *that* site, and gets a password only when you pick one. Its buttons live in a closed shadow DOM that the page can't read or click.
- Logins are matched to sites by domain, so a look-alike site isn't offered your Instagram password.
- Rebuild after changing the web app: `./tools/build-extension.sh`.

## Android app
The `android/` folder is the NandNest Android app. It shows the same vault screens (the web app runs inside it) and adds:
- **Autofill in apps and Chrome:** it fills logins in apps like Instagram or banking apps, and in Chrome, using Android's autofill system. It offers to save new logins too.
- **Fingerprint unlock** through Android's own fingerprint screen. The key is protected by the phone's secure hardware.
- No screenshots of the app, sensitive clipboard, and the key is kept in memory for 5 minutes only.

GitHub Actions builds it on every change (`.github/workflows/android.yml`). Download `NandNest.apk` from the **android-latest** release. To install updates over the old version, the repo needs the secrets `KEYHIVE_KEYSTORE_B64` and `KEYHIVE_KEYSTORE_PASSWORD`.

After installing: open NandNest → More → **Turn on NandNest autofill**. In Chrome, also turn on Settings → Autofill services → "Autofill using another service".

## Files
- `index.html`, `app.css`, `app.js`: the app
- `core.js`: encryption, sync and site matching, shared with the extension
- `manifest.webmanifest`, `sw.js`, `icon.svg`, `icon-192.png`, `icon-512.png`: these let it install on a home screen and open with no internet

## What it does
- One master password unlocks an encrypted vault. Each login has site, web address, username, password and notes. The last 5 old passwords of a login are kept.
- Search, copy username or password (the clipboard clears after 30 seconds), show or hide.
- Strong password generator.
- Folders (Social, Banking, Work, or your own) with quick filter buttons, and ★ favourites that stay at the top.
- Coloured letter icons for each site. They're drawn on your device, so no site learns which accounts you have.
- 2FA codes: paste a site's 2FA setup key and NandNest shows the 6-digit login code, like Google Authenticator.
- Fingerprint / face unlock (More → Fingerprint / face unlock), per device. It uses a passkey with the WebAuthn PRF extension: your fingerprint, face or screen lock releases a secret that unlocks a locked copy of the vault key kept on that device. It needs iOS 18+ Safari, or Chrome on Android, Windows or Mac with a supported authenticator. Changing the master password switches it off until you set it up again.
- Password health check (More → Password health check): a score out of 100, with weak, reused, old (over a year) and leaked passwords listed. Tap one to fix it.
- Leak check uses Have I Been Pwned's private range lookup. Only the first 5 characters of each password's SHA-1 fingerprint are sent, never the password.
- Import from Chrome, Edge, Firefox, Bitwarden, LastPass and most apps that export a passwords CSV. Duplicates are skipped. Delete the CSV afterwards, since it isn't encrypted.
- Locks after 5 minutes idle.
- Encrypted backup file, restore, change master password, erase vault.
- **Sync (optional):** keeps an encrypted copy in a secret gist in your GitHub account. Changes from each device are combined login by login: the newest edit wins, and deletes carry over. If you change the master password on one device, the others ask for the new one once.

## How it keeps things safe
- Your master password goes through PBKDF2-SHA256 with 600,000 rounds and a random salt to make a 256-bit key.
- The vault is encrypted with AES-256-GCM, with a fresh random IV on every save. A wrong password or a tampered file won't open.
- Only encrypted data is saved, both in the browser and on GitHub. The master password is never stored or sent. The GitHub sync code is stored inside the encrypted vault.
- The page can only talk to api.github.com (sync) and api.pwnedpasswords.com (leak check, only when you press it). This is enforced by its content security policy.

## Setting it up
1. Host these files on GitHub Pages (free). The code becomes public, which is normal for password managers and is safe because it holds no passwords. Your vault never goes in the code.
2. Open the page on your computer, create your vault, then go to More, Set up sync, and follow the 3 steps to make a sync code.
3. On your phone, open the same page and choose "Get my vault from sync". Then add it to your home screen (Safari: Share, then Add to Home Screen. Chrome: menu, then Install app).

## Limits
- If you forget the master password, nothing can recover the vault. That is by design.
- A "secret" gist is hidden, not private: anyone with its exact link could download it, but it's encrypted with your master password. That's why a long master password matters.
- No autofill into other apps. Copy and paste only.
- Keeping 2FA codes in the same vault as passwords is convenient, but it means your master password protects both. For your most important accounts (main email, bank), you may prefer a separate authenticator app.
- PBKDF2 is used because every browser has it built in. Argon2id is stronger against GPU cracking and could be added later.
