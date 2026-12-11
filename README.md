# Hub Dispatch Portal (GitHub Pages Ready)

A 100% browser-local, AES-256 encrypted dispatch planning & FE suggestion web app.

## Files
- `index.html` — Main HTML shell with strict Content Security Policy (CSP) & `noindex` meta
- `styles.css` — Mobile + laptop responsive styles
- `app.js` — Streaming AVTD parser, HQ Plan & Audit engine, Web Crypto AES-256-GCM decryption
- `data.enc.js` — Encrypted hub baseline (no FE names, IDs, or vehicle numbers in plaintext)
- `robots.txt` & `.nojekyll` — Search-engine block & GitHub Pages config

## How to Publish Live on GitHub Pages
1. Create a new repository on GitHub (e.g., `hub-dispatch`).
2. Upload all files from this folder directly to the repository root (`index.html`, `styles.css`, `app.js`, `data.enc.js`, `robots.txt`, `.nojekyll`).
3. Go to **Settings -> Pages -> Build and deployment -> Branch -> `main` / `(root)` -> Save**.
4. Open your live HTTPS URL (`https://<your-username>.github.io/<repo-name>/`) from any laptop or phone.

## Security & Changing Your Passcode
- **Initial Passcode:** `Shillong@793`
- **Change immediately:** After unlocking, click **Key** in the top bar, enter your own strong passcode, download the new `data.enc.js`, and replace `data.enc.js` in your GitHub repository.
- **Zero Server Storage:** CSP (`connect-src 'none'`) blocks all outbound network requests. Uploaded CSVs stay strictly in your device's RAM and are wiped on **Lock**, tab close, or 30 minutes of inactivity.
