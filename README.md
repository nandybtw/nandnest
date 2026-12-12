# My Vault

A password manager you own. It runs in the browser, installs like an app on your phone and computer, works offline, and can sync between devices with end-to-end encryption.

## Files
- `index.html`: the whole app
- `manifest.webmanifest`, `sw.js`, `icon.svg`, `icon-192.png`, `icon-512.png`: these let it install on a home screen and open with no internet

## What it does
- One master password unlocks an encrypted vault. Each login has site, web address, username, password and notes. The last 5 old passwords of a login are kept.
- Search, copy username or password (the clipboard clears after 30 seconds), show or hide.
- Strong password generator.
- Locks after 5 minutes idle.
- Encrypted backup file, restore, change master password, erase vault.
- **Sync (optional):** keeps an encrypted copy in a secret gist in your GitHub account. Changes from each device are combined login by login: the newest edit wins, and deletes carry over. If you change the master password on one device, the others ask for the new one once.

## How it keeps things safe
- Your master password goes through PBKDF2-SHA256 with 600,000 rounds and a random salt to make a 256-bit key.
- The vault is encrypted with AES-256-GCM, with a fresh random IV on every save. A wrong password or a tampered file won't open.
- Only encrypted data is saved, both in the browser and on GitHub. The master password is never stored or sent. The GitHub sync code is stored inside the encrypted vault.
- The page can only talk to api.github.com (content security policy), and only for sync.

## Setting it up
1. Host these files on GitHub Pages (free). The code becomes public, which is normal for password managers and is safe because it holds no passwords. Your vault never goes in the code.
2. Open the page on your computer, create your vault, then go to More, Set up sync, and follow the 3 steps to make a sync code.
3. On your phone, open the same page and choose "Get my vault from sync". Then add it to your home screen (Safari: Share, then Add to Home Screen. Chrome: menu, then Install app).

## Limits
- If you forget the master password, nothing can recover the vault. That is by design.
- A "secret" gist is hidden, not private: anyone with its exact link could download it, but it's encrypted with your master password. That's why a long master password matters.
- No autofill into other apps. Copy and paste only.
- PBKDF2 is used because every browser has it built in. Argon2id is stronger against GPU cracking and could be added later.
