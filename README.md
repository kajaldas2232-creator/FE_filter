# Shillong Hub — FE & Dispatch Finder (v2.0)

Clean, browser-local dispatch planning & FE suggestion app ready for GitHub Pages (laptop & phone).

## Files
- `index.html` — Clean shell with cache-busting `?v=2.0`, CSP (`connect-src 'none'`), and `noindex`
- `styles.css` — Minimalist light responsive UI
- `app.js` — All 6 modules (Plan & Audit, Live Pending, 2MB streaming AVTD Queue, Bulk MWN, FE & Routes, Offline Finder) + Changelog
- `baseline.js` — Shillong 3-day FE/Route/Locality/Pincode baseline (update independently anytime)
- `robots.txt` & `.nojekyll` — Search-engine block & GitHub Pages support

## How to Publish & Update on GitHub Pages
1. Upload all files to your GitHub repo root (`index.html`, `styles.css`, `app.js`, `baseline.js`, `robots.txt`, `.nojekyll`).
2. Enable **Settings → Pages → Branch: `main` / `(root)` → Save**.
3. For future updates (`v2.1`, `v2.2`, etc.), replace the updated file(s) and bump `?v=...` in `index.html` so phones/laptops load the latest version immediately without browser cache issues.
