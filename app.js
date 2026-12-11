/* Hub Dispatch — Encrypted Client-Side App (Zero Inline Handlers, CSP-Safe) */
(function () {
  'use strict';

  let BASELINE = null;
  let unlockedPass = '';
  let failCount = 0;
  let lockUntil = 0;
  let idleTimer = null;
  const IDLE_MS = 30 * 60 * 1000; // 30-min auto-lock
  const SESS_KEY = 'hub_session_pw_v1';

  const HOLD_REMARKS = new Set([
    'on hold. finance embargo',
    'code verified cancellation',
    'maximum attempts reached'
  ]);
  const JUNK_ROUTES = new Set(['', '22', '42', '58', '_m243', '_m297', 'm-88', 'route-3']);
  const BP_CORE_PINS = new Set(['793001', '793002']);

  const state = {
    tab: 'plan',
    avtdRaw: [],
    avtdFiles: [],
    avtdRows: [],
    avtdMap: new Map(),
    ucidCx: new Map(),
    uaidCx: new Map(),
    liveLearn: { routes: {}, locs: {}, pins: {}, uans: {}, fe: {} },
    hqRaw: [],
    hqFileName: '',
    hqRows: [],
    hqMap: new Map(),
    overrides: new Map(),
    planAudit: { open: false, scanned: new Set(), active: false },
    feAudit: {},
    cap: {
      'van (or eeco)': { wt: 450, ships: 30, cft: 80 },
      'mini truck (ace)': { wt: 750, ships: 45, cft: 130 },
      'pickup truck': { wt: 1200, ships: 45, cft: 180 },
      'super ace (7/7.5ft)': { wt: 1200, ships: 45, cft: 180 }
    },
    fPlan: { bucket: 'disp', md: 'all', pdt: 'all', route: 'all', q: '' },
    fLive: { view: 'route', status: 'pending', md: 'all', pinScope: 'all', pdt: 'all', q: '', cxOnly: false },
    fAvtd: { rem: 'not_disp', md: 'all', pinScope: 'all', pdt: 'all', route: 'all', q: '', page: 1 },
    fFeRt: { sub: 'routes', md: 'all', q: '' },
    fFind: { q: '', md: 'all', pdt: 'all' },
    bulkLast: []
  };

  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, m => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[m]));
  const cleanWB = s => String(s == null ? '' : s).trim().replace(/^[\x60\x27]+/, '').replace(/\.0$/, '');
  const norm = s => { const v = String(s == null ? '' : s).trim().toLowerCase(); return (v === 'none' || v === 'nan' || v === 'null') ? '' : v; };
  const titleCase = s => String(s || '').replace(/\b\w/g, c => c.toUpperCase());
  const num = v => { const n = parseFloat(String(v == null ? '' : v).replace(/,/g, '')); return isNaN(n) ? 0 : n; };

  /* ==================== WEB CRYPTO (AES-256-GCM + PBKDF2) ==================== */
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  async function deriveAesKey(passphrase, saltBytes, iterations, usages) {
    const enc = new TextEncoder();
    const keyMat = await window.crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return window.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
      keyMat,
      { name: 'AES-GCM', length: 256 },
      false,
      usages
    );
  }

  async function decryptBaseline(passphrase) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('HTTPS required for AES-256 decryption (open via GitHub Pages or localhost).');
    }
    const encObj = window.HUB_ENC_DATA;
    if (!encObj || !encObj.ct) throw new Error('Missing data.enc.js file.');
    const salt = b64ToBytes(encObj.salt);
    const iv = b64ToBytes(encObj.iv);
    const ct = b64ToBytes(encObj.ct);
    const key = await deriveAesKey(passphrase, salt, encObj.iter || 200000, ['decrypt']);
    const ptBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, ct);
    const jsonText = new TextDecoder().decode(ptBuf);
    return JSON.parse(jsonText);
  }

  async function encryptBaseline(obj, newPassphrase) {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const iter = 200000;
    const key = await deriveAesKey(newPassphrase, salt, iter, ['encrypt']);
    const ptBytes = new TextEncoder().encode(JSON.stringify(obj));
    const ctBuf = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, ptBytes);
    return {
      v: 1,
      alg: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iter: iter,
      salt: bytesToB64(salt),
      iv: bytesToB64(iv),
      ct: bytesToB64(new Uint8Array(ctBuf))
    };
  }

  function resetIdleTimer() {
    if (!BASELINE) return;
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      lockWorkspace('Auto-locked after 30 min inactivity');
    }, IDLE_MS);
  }

  function wipeLoadedData() {
    state.avtdRaw = []; state.avtdFiles = []; state.avtdRows = []; state.avtdMap.clear();
    state.ucidCx.clear(); state.uaidCx.clear();
    state.liveLearn = { routes: {}, locs: {}, pins: {}, uans: {}, fe: {} };
    state.hqRaw = []; state.hqFileName = ''; state.hqRows = []; state.hqMap.clear();
    state.overrides.clear();
    state.planAudit = { open: false, scanned: new Set(), active: false };
    state.feAudit = {};
    state.bulkLast = [];
  }

  function lockWorkspace(msg) {
    wipeLoadedData();
    BASELINE = null;
    unlockedPass = '';
    clearTimeout(idleTimer);
    try { sessionStorage.removeItem(SESS_KEY); } catch (e) {}
    $('mwnSearch').value = '';
    $('searchCard').style.display = 'none';
    $('searchCard').innerHTML = '';
    $('bulkIn').value = '';
    $('bulkOut').innerHTML = '';
    $('pwModal').style.display = 'none';
    $('appShell').style.display = 'none';
    $('lockScreen').style.display = 'flex';
    $('lockPass').value = '';
    $('lockErr').textContent = msg || '';
    $('lockPass').focus();
  }

  async function tryUnlock(pass, saveSession) {
    const errEl = $('lockErr');
    const btn = $('btnUnlock');
    const now = Date.now();
    if (now < lockUntil) {
      errEl.textContent = 'Too many attempts. Wait ' + Math.ceil((lockUntil - now) / 1000) + 's.';
      return;
    }
    if (!pass) {
      errEl.textContent = 'Enter passcode.';
      return;
    }
    btn.disabled = true;
    btn.textContent = 'Decrypting...';
    errEl.textContent = '';
    try {
      BASELINE = await decryptBaseline(pass);
      unlockedPass = pass;
      failCount = 0;
      if (saveSession) {
        try { sessionStorage.setItem(SESS_KEY, pass); } catch (e) {}
      }
      $('lockScreen').style.display = 'none';
      $('appShell').style.display = 'block';
      $('lockPass').value = '';
      resetIdleTimer();
      updateHeaderBadges();
      renderCurrentTab();
    } catch (e) {
      failCount++;
      if (e && String(e.message || '').includes('HTTPS')) {
        errEl.textContent = e.message;
      } else {
        if (failCount >= 5) {
          lockUntil = Date.now() + 20000;
          failCount = 0;
          errEl.textContent = 'Wrong passcode. Locked for 20s.';
        } else {
          errEl.textContent = 'Invalid passcode (' + failCount + '/5).';
        }
      }
      try { sessionStorage.removeItem(SESS_KEY); } catch (ex) {}
    } finally {
      btn.disabled = false;
      btn.textContent = 'Unlock Workspace';
    }
  }

  /* ==================== UI HELPERS ==================== */
  let toastT = null;
  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastT);
    toastT = setTimeout(() => el.classList.remove('show'), 2200);
  }

  function copyText(txt, label) {
    if (!txt) { toast('Nothing to copy'); return; }
    const done = () => toast(label || 'Copied');
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(txt, done));
    } else {
      fallbackCopy(txt, done);
    }
  }
  function fallbackCopy(txt, cb) {
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    if (cb) cb();
  }

  // CSV formula-injection safe export
  function safeCsvCell(v) {
    let s = String(v == null ? '' : v);
    if (/^[=+@\t\r]/.test(s) || (/^-/.test(s) && isNaN(Number(s)))) {
      s = "'" + s;
    }
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(a.href), 1500);
  }

  function downloadCSV(filename, headers, rows) {
    const lines = [headers.map(safeCsvCell).join(',')];
    for (const r of rows) lines.push(r.map(safeCsvCell).join(','));
    downloadBlob(filename, lines.join('\n'), 'text/csv;charset=utf-8;');
  }

  function setProg(pct) {
    const el = $('progBar');
    el.style.width = pct <= 0 ? '0%' : Math.min(100, pct) + '%';
    if (pct >= 100) setTimeout(() => { el.style.width = '0%'; }, 350);
  }

  /* ==================== RFC-4180 STREAMING CSV PARSERS ==================== */
  function parseCSVLine(line) {
    const out = [];
    let cur = '', inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inQ) {
        if (ch === '"') {
          if (line[i + 1] === '"') { cur += '"'; i++; }
          else inQ = false;
        } else cur += ch;
      } else {
        if (ch === '"') inQ = true;
        else if (ch === ',') { out.push(cur); cur = ''; }
        else cur += ch;
      }
    }
    out.push(cur);
    return out;
  }

  function parseFullCSV(text) {
    const rows = [];
    let row = [], cur = '', inQ = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inQ) {
        if (ch === '"') {
          if (text[i + 1] === '"') { cur += '"'; i++; }
          else inQ = false;
        } else cur += ch;
      } else {
        if (ch === '"') inQ = true;
        else if (ch === ',') { row.push(cur); cur = ''; }
        else if (ch === '\n' || ch === '\r') {
          if (ch === '\r' && text[i + 1] === '\n') i++;
          row.push(cur); cur = '';
          if (row.length > 1 || row[0] !== '') rows.push(row);
          row = [];
        } else cur += ch;
      }
    }
    if (cur !== '' || row.length > 0) {
      row.push(cur);
      if (row.length > 1 || row[0] !== '') rows.push(row);
    }
    return rows;
  }

  const AVTD_NEEDED = [
    'mwn','cl','pdt','cn','st','ss','AVTD_Cat','AVTD_Cut_off_flag','NSL_REMARKS',
    'Total_Attempted','locality','to_pin','pt','box_count','wt_in_kg','Main_Remarks',
    'vt','vn','md','ucid_uci','uan_uai','nm','flare_info_display_name','route_bp_name',
    'fu_emp_id','fu_name','dn','date_ntd'
  ];

  function detectCSVType(headerArr) {
    const set = new Set(headerArr.map(h => h.trim().toLowerCase()));
    if (set.has('mwn') && (set.has('main_remarks') || set.has('flare_info_display_name'))) return 'avtd';
    if (set.has('waybill') && (set.has('current status') || set.has('dispatch center'))) return 'hq';
    return 'unknown';
  }

  function streamAVTDFile(file, append) {
    return new Promise((resolve, reject) => {
      const CHUNK = 2 * 1024 * 1024;
      const centerKey = norm($('centerInp').value) || 'shillong';
      let offset = 0, leftover = '', headers = null, idxMap = {}, cnIdx = -1;
      const kept = [];
      let totalRows = 0;

      function nextChunk() {
        const slice = file.slice(offset, offset + CHUNK);
        const reader = new FileReader();
        reader.onload = e => {
          const text = leftover + (e.target.result || '');
          const lines = text.split(/\r?\n/);
          leftover = (offset + CHUNK < file.size) ? lines.pop() : '';

          for (let i = 0; i < lines.length; i++) {
            const ln = lines[i];
            if (!ln) continue;
            if (!headers) {
              headers = parseCSVLine(ln.replace(/^\uFEFF/, ''));
              const t = detectCSVType(headers);
              if (t === 'hq') {
                setProg(0);
                resolve({ reroute: 'hq', file });
                return;
              }
              headers.forEach((h, idx) => {
                const k = h.trim();
                if (!(k in idxMap)) idxMap[k] = idx;
              });
              cnIdx = idxMap['cn'] !== undefined ? idxMap['cn'] : -1;
              continue;
            }
            totalRows++;
            if (cnIdx >= 0 && ln.toLowerCase().indexOf(centerKey) === -1) continue;
            const cols = parseCSVLine(ln);
            if (cnIdx >= 0) {
              const cnVal = (cols[cnIdx] || '').toLowerCase();
              if (cnVal.indexOf(centerKey) === -1) continue;
            }
            const rec = { _src: file.name };
            for (const k of AVTD_NEEDED) {
              const ci = idxMap[k];
              rec[k] = (ci !== undefined && ci < cols.length) ? cols[ci].trim() : '';
            }
            kept.push(rec);
          }

          offset += CHUNK;
          setProg(Math.round((Math.min(offset, file.size) / Math.max(1, file.size)) * 100));
          if (offset < file.size) {
            setTimeout(nextChunk, 0);
          } else {
            if (leftover && headers) {
              if (cnIdx < 0 || leftover.toLowerCase().indexOf(centerKey) !== -1) {
                const cols = parseCSVLine(leftover);
                if (cnIdx < 0 || (cols[cnIdx] || '').toLowerCase().indexOf(centerKey) !== -1) {
                  const rec = { _src: file.name };
                  for (const k of AVTD_NEEDED) {
                    const ci = idxMap[k];
                    rec[k] = (ci !== undefined && ci < cols.length) ? cols[ci].trim() : '';
                  }
                  kept.push(rec);
                }
              }
            }
            if (!append) { state.avtdRaw = kept; state.avtdFiles = [file.name]; }
            else { state.avtdRaw = state.avtdRaw.concat(kept); state.avtdFiles.push(file.name); }
            setProg(100);
            resolve({ reroute: null, kept: kept.length, total: totalRows });
          }
        };
        reader.onerror = () => reject(reader.error);
        reader.readAsText(slice);
      }
      nextChunk();
    });
  }

  function loadHQFile(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = e => {
        const txt = (e.target.result || '').replace(/^\uFEFF/, '');
        const all = parseFullCSV(txt);
        if (all.length < 2) { resolve({ reroute: null, kept: 0 }); return; }
        let hdr = all[0].map(h => h.trim());
        const t = detectCSVType(hdr);
        if (t === 'avtd') {
          resolve({ reroute: 'avtd', file });
          return;
        }
        const dataRows = all.slice(1);
        const bagIdx = hdr.findIndex(h => h.toLowerCase() === 'bag seal no');
        const modalLen = dataRows.reduce((m, r) => {
          if (r.length === hdr.length - 1) m.short++;
          else if (r.length === hdr.length) m.exact++;
          return m;
        }, { short: 0, exact: 0 });
        if (bagIdx === 41 && modalLen.short > modalLen.exact) {
          hdr = hdr.slice(0, 41).concat(hdr.slice(42));
        }

        const idx = {};
        hdr.forEach((h, i) => { idx[h.toLowerCase()] = i; });
        const get = (row, names) => {
          for (const n of names) {
            const ci = idx[n];
            if (ci !== undefined && ci < row.length) {
              const v = (row[ci] || '').trim();
              if (v && v.toLowerCase() !== 'none' && v.toLowerCase() !== 'nan') return v;
            }
          }
          return '';
        };

        const centerKey = norm($('centerInp').value) || 'shillong';
        const out = [];
        for (const r of dataRows) {
          if (r.length < 10) continue;
          const dc = get(r, ['dispatch center']);
          if (dc && dc.toLowerCase().indexOf(centerKey) === -1) continue;
          const wb = cleanWB(get(r, ['waybill']));
          if (!wb) continue;
          const wtG = Math.max(num(get(r, ['weight'])), num(get(r, ['dws weight'])), num(get(r, ['internal weight'])));
          const L = num(get(r, ['length'])), B = num(get(r, ['breadth'])), H = num(get(r, ['height']));
          const cft = (L > 0 && B > 0 && H > 0) ? (L * B * H) / 28316.8466 : 0;
          const uaidRaw = get(r, ['uaid']).toLowerCase();
          const directCx = get(r, ['consignee name', 'customer name', 'cx name', 'consignee', 'nm']);
          out.push({
            wb,
            mwb: cleanWB(get(r, ['master waybill number'])),
            mpsType: get(r, ['shipment type']),
            mpsCnt: Math.round(num(get(r, ['mps count']))),
            cl: get(r, ['client']),
            cxDirect: directCx,
            cn: dc,
            scanLoc: get(r, ['scan location']),
            st: get(r, ['current status']) || 'Pending',
            rem: get(r, ['remarks']) || get(r, ['pending / returned remarks']),
            nsl: get(r, ['nsl current code']) || get(r, ['nsl codes']),
            pdt: get(r, ['product-type']) || 'B2C',
            pt: get(r, ['type']) || 'Pre-paid',
            cod: Math.round(num(get(r, ['cod amount']))),
            wt: +(wtG / 1000).toFixed(2),
            cft: +cft.toFixed(2),
            pin: get(r, ['pin']).replace(/\.0$/, ''),
            loc: norm(get(r, ['locality'])),
            city: get(r, ['city']),
            bin: get(r, ['space id']),
            dc: Math.round(num(get(r, ['dispatch count']))),
            att: Math.round(num(get(r, ['attempt count']))),
            dt: get(r, ['date']),
            fpd: get(r, ['first pending']),
            actDt: get(r, ['action date']),
            ucid: norm(get(r, ['ucid'])),
            uaidFull: uaidRaw.includes('|') ? uaidRaw : '',
            uan: uaidRaw ? uaidRaw.split('|')[0].trim() : ''
          });
        }
        state.hqRaw = out;
        state.hqFileName = file.name;
        state.overrides.clear();
        state.planAudit = { open: false, scanned: new Set(), active: false };
        state.feAudit = {};
        resolve({ reroute: null, kept: out.length });
      };
      reader.onerror = () => reject(reader.error);
      reader.readAsText(file);
    });
  }

  /* ==================== HYBRID SUGGESTION ENGINE ==================== */
  function getFeMeta(feName) {
    if (!feName || feName === 'Unassigned' || !BASELINE) return { id: '', md: '', vt: '', vn: '' };
    return state.liveLearn.fe[feName] || BASELINE.fe[feName] || { id: '', md: '', vt: '', vn: '' };
  }

  function getAllFeNames() {
    const s = new Set(BASELINE ? Object.keys(BASELINE.fe) : []);
    Object.keys(state.liveLearn.fe).forEach(k => s.add(k));
    return Array.from(s).sort();
  }

  function suggest(routeRaw, locRaw, pinRaw, uanRaw, pdtRaw) {
    const L = state.liveLearn;
    const B = BASELINE || { routes: {}, locs: {}, pins: {}, uans: {}, fe: {} };
    let route = norm(routeRaw);
    if (JUNK_ROUTES.has(route)) route = '';
    const loc = norm(locRaw);
    const pin = String(pinRaw || '').trim().replace(/\.0$/, '');
    const uan = (uanRaw && uanRaw !== 'empty_rec_id_shillong') ? norm(uanRaw) : '';
    const pdt = (pdtRaw || 'B2C').trim();

    if (pin && !pin.startsWith('793') && !route) {
      return { route: 'misroute', fe: 'Unassigned', alts: [], md: '', vt: '', vn: '', emp: '', bpOut0102: false, misroute: true };
    }

    if (!route && uan && L.uans[uan] && L.uans[uan].r) route = L.uans[uan].r;
    if (!route && uan && B.uans[uan] && B.uans[uan].r) route = B.uans[uan].r;
    if (!route && loc && L.locs[loc] && L.locs[loc].r) route = L.locs[loc].r;
    if (!route && loc && B.locs[loc] && B.locs[loc].r) route = B.locs[loc].r;
    if (!route && pin && L.pins[pin] && L.pins[pin].r) route = L.pins[pin].r;
    if (!route && pin && B.pins[pin] && B.pins[pin].r) route = B.pins[pin].r;
    if (!route) route = 'unmapped';

    const scores = {};
    const addMap = (map, w) => {
      if (!map) return;
      let tot = 0;
      for (const k in map) tot += map[k];
      if (!tot) return;
      for (const k in map) scores[k] = (scores[k] || 0) + (map[k] / tot) * w;
    };

    if (uan && L.uans[uan]) addMap(L.uans[uan].fe, 75);
    if (uan && B.uans[uan]) addMap(B.uans[uan].fe, 50);
    if (loc && L.locs[loc]) addMap(L.locs[loc].fe, 52);
    if (loc && B.locs[loc]) addMap(B.locs[loc].fe, 35);
    if (route && L.routes[route]) {
      if (L.routes[route].pdt[pdt]) addMap(L.routes[route].pdt[pdt], 45);
      addMap(L.routes[route].all, 22);
    }
    if (route && B.routes[route]) {
      if (B.routes[route].pdt && B.routes[route].pdt[pdt]) addMap(B.routes[route].pdt[pdt], 30);
      addMap(B.routes[route].all, 15);
    }
    if (pin && L.pins[pin]) addMap(L.pins[pin].fe, 30);
    if (pin && B.pins[pin]) addMap(B.pins[pin].fe, 20);

    const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
    const fe = ranked.length ? ranked[0][0] : 'Unassigned';
    const alts = ranked.slice(1, 3).map(x => x[0]);
    const meta = getFeMeta(fe);
    const bpOut0102 = meta.md === 'agent' && pin && !BP_CORE_PINS.has(pin);
    return {
      route, fe, alts, md: meta.md || '', vt: meta.vt || '', vn: meta.vn || '', emp: meta.id || '',
      bpOut0102, misroute: false
    };
  }

  function rebuildAll() {
    const LL = { routes: {}, locs: {}, pins: {}, uans: {}, fe: {} };
    state.avtdMap.clear();
    state.ucidCx.clear();
    state.uaidCx.clear();

    const inc = (obj, k) => { obj[k] = (obj[k] || 0) + 1; };
    const dedup = new Map();
    for (const r of state.avtdRaw) {
      const mwn = cleanWB(r.mwn);
      if (!mwn) continue;
      dedup.set(mwn, r);
    }

    for (const r of dedup.values()) {
      const nm = (r.nm || '').trim();
      const ucid = norm(r.ucid_uci);
      const uaidF = norm(r.uan_uai);
      if (nm) {
        if (ucid) state.ucidCx.set(ucid, nm);
        if (uaidF && uaidF.includes('|')) state.uaidCx.set(uaidF, nm);
      }
      const fe = (r.dn || '').trim();
      if (!fe) continue;
      let md = norm(r.md);
      const emp = (r.fu_emp_id || '').trim();
      if (!md && emp.toUpperCase().startsWith('BP')) md = 'agent';
      if (!md) md = 'regular';
      if (!LL.fe[fe]) LL.fe[fe] = { id: emp, md, vt: norm(r.vt), vn: (r.vn || '').trim().toUpperCase() };
      const rt = JUNK_ROUTES.has(norm(r.flare_info_display_name)) ? '' : norm(r.flare_info_display_name);
      const loc = norm(r.locality);
      const pin = String(r.to_pin || '').trim().replace(/\.0$/, '');
      const uan = uaidF ? uaidF.split('|')[0].trim() : '';
      const pdt = (r.pdt || 'B2C').trim();

      if (rt) {
        if (!LL.routes[rt]) LL.routes[rt] = { all: {}, pdt: {} };
        inc(LL.routes[rt].all, fe);
        if (!LL.routes[rt].pdt[pdt]) LL.routes[rt].pdt[pdt] = {};
        inc(LL.routes[rt].pdt[pdt], fe);
      }
      if (loc) {
        if (!LL.locs[loc]) LL.locs[loc] = { r: rt, fe: {} };
        if (!LL.locs[loc].r && rt) LL.locs[loc].r = rt;
        inc(LL.locs[loc].fe, fe);
      }
      if (pin) {
        if (!LL.pins[pin]) LL.pins[pin] = { r: rt, fe: {} };
        if (!LL.pins[pin].r && rt) LL.pins[pin].r = rt;
        inc(LL.pins[pin].fe, fe);
      }
      if (uan && uan !== 'empty_rec_id_shillong') {
        if (!LL.uans[uan]) LL.uans[uan] = { r: rt, fe: {} };
        if (!LL.uans[uan].r && rt) LL.uans[uan].r = rt;
        inc(LL.uans[uan].fe, fe);
      }
    }
    state.liveLearn = LL;

    state.avtdRows = [];
    for (const [mwn, r] of dedup.entries()) {
      const uaidF = norm(r.uan_uai);
      const uan = uaidF ? uaidF.split('|')[0].trim() : '';
      const pin = String(r.to_pin || '').trim().replace(/\.0$/, '');
      const sug = suggest(r.flare_info_display_name, r.locality, pin, uan, r.pdt);
      const actFe = (r.dn || '').trim();
      const actMd = actFe ? (norm(r.md) || ((r.fu_emp_id || '').toUpperCase().startsWith('BP') ? 'agent' : 'regular')) : sug.md;
      const obj = {
        mwn,
        cl: r.cl || '',
        cx: (r.nm || '').trim(),
        pdt: (r.pdt || 'B2C').trim(),
        st: r.st || '',
        ss: r.ss || '',
        rem: r.Main_Remarks || '',
        nsl: r.NSL_REMARKS || '',
        att: Math.round(num(r.Total_Attempted)),
        pt: r.pt || '',
        wt: +num(r.wt_in_kg).toFixed(2),
        boxes: Math.max(1, Math.round(num(r.box_count))),
        pin,
        loc: norm(r.locality),
        routeRaw: norm(r.flare_info_display_name),
        routeBp: (r.route_bp_name || '').trim(),
        actFe,
        actEmp: (r.fu_emp_id || '').trim(),
        actVt: norm(r.vt),
        actVn: (r.vn || '').trim().toUpperCase(),
        md: actMd,
        sug,
        bpOut0102: actMd === 'agent' && pin && !BP_CORE_PINS.has(pin)
      };
      state.avtdRows.push(obj);
      state.avtdMap.set(mwn, obj);
    }

    state.hqMap.clear();
    state.hqRows = [];
    for (const r of state.hqRaw) {
      const av = state.avtdMap.get(r.wb);
      const avRoute = av && !JUNK_ROUTES.has(av.routeRaw) ? av.routeRaw : '';
      const sug = suggest(avRoute, r.loc, r.pin, r.uan, r.pdt);
      let cx = r.cxDirect || '';
      let cxSrc = cx ? 'HQ' : '';
      if (!cx && av && av.cx) { cx = av.cx; cxSrc = 'AVTD'; }
      if (!cx && r.ucid && state.ucidCx.has(r.ucid)) { cx = state.ucidCx.get(r.ucid); cxSrc = 'UCID'; }
      if (!cx && r.uaidFull && state.uaidCx.has(r.uaidFull)) { cx = state.uaidCx.get(r.uaidFull); cxSrc = 'UAID'; }

      const remLow = norm(r.rem);
      const isHold = HOLD_REMARKS.has(remLow);
      const isResched = remLow.includes('rescheduled');
      const isExpected = norm(r.st) === 'in transit';
      const staleAvtd = !!(av && (norm(av.rem) === 'dispatched' || norm(av.ss) === 'delivered') && norm(r.st) === 'pending');

      const obj = {
        ...r,
        cx, cxSrc,
        sug,
        assignedFe: sug.fe,
        assignedRoute: sug.route,
        isHold, isResched, isExpected,
        avtdMatch: av || null,
        staleAvtd
      };
      state.hqRows.push(obj);
      state.hqMap.set(r.wb, obj);
    }

    // MPS Master Integrity
    const mpsGroups = new Map();
    for (const r of state.hqRows) {
      if (!r.mwb) continue;
      if (!mpsGroups.has(r.mwb)) mpsGroups.set(r.mwb, []);
      mpsGroups.get(r.mwb).push(r);
    }
    for (const grp of mpsGroups.values()) {
      if (grp.length < 2) continue;
      const masterRow = grp.find(x => x.wb === x.mwb) || grp[0];
      const feCounts = {};
      grp.forEach(x => { feCounts[x.sug.fe] = (feCounts[x.sug.fe] || 0) + 1; });
      const topFe = masterRow.sug.fe !== 'Unassigned'
        ? masterRow.sug.fe
        : Object.entries(feCounts).sort((a, b) => b[1] - a[1])[0][0];
      const topRt = masterRow.sug.route !== 'unmapped' ? masterRow.sug.route : grp[0].sug.route;
      const meta = getFeMeta(topFe);
      for (const x of grp) {
        x.assignedFe = topFe;
        x.assignedRoute = topRt;
        x.sug = { ...x.sug, fe: topFe, route: topRt, md: meta.md || x.sug.md, vt: meta.vt || x.sug.vt, vn: meta.vn || x.sug.vn };
      }
    }

    for (const r of state.hqRows) {
      if (state.overrides.has(r.wb)) {
        const ov = state.overrides.get(r.wb);
        const meta = getFeMeta(ov);
        r.assignedFe = ov;
        r.assignedMd = meta.md || '';
        r.assignedVt = meta.vt || '';
        r.assignedVn = meta.vn || '';
      } else {
        r.assignedMd = r.sug.md || '';
        r.assignedVt = r.sug.vt || '';
        r.assignedVn = r.sug.vn || '';
      }
      r.bpOut0102 = r.assignedMd === 'agent' && r.pin && !BP_CORE_PINS.has(r.pin);
    }

    for (const a of state.avtdRows) {
      a.hqMatch = state.hqMap.get(a.mwn) || null;
    }

    updateHeaderBadges();
    renderCurrentTab();
  }

  function updateHeaderBadges() {
    const hqCnt = state.hqRows.length;
    const avCnt = state.avtdRows.length;
    const pendHq = state.hqRows.filter(x => !x.isExpected).length;
    $('cntPlan').textContent = hqCnt;
    $('cntLive').textContent = pendHq || hqCnt;
    $('cntAvtd').textContent = avCnt;
    $('cntFeRt').textContent = avCnt
      ? new Set(state.avtdRows.map(x => x.actFe).filter(Boolean)).size
      : (hqCnt ? new Set(state.hqRows.map(x => x.assignedFe).filter(x => x !== 'Unassigned')).size : 0);

    const hasAny = hqCnt > 0 || avCnt > 0;
    $('btnClear').style.display = hasAny ? '' : 'none';
    $('btnAddAvtd').style.display = avCnt > 0 ? '' : 'none';
    const pill = $('loadPill');
    if (hasAny) {
      const parts = [];
      if (hqCnt) parts.push('HQ: ' + hqCnt);
      if (avCnt) parts.push('AVTD: ' + avCnt);
      pill.textContent = parts.join(' | ');
      pill.style.display = '';
    } else {
      pill.style.display = 'none';
    }
  }

  function mdBadge(md) {
    if (md === 'agent') return '<span class="pill p-bp">BP</span>';
    if (md === 'regular') return '<span class="pill p-reg">REG</span>';
    return '<span class="pill p-mut">-</span>';
  }

  function bindUploadTriggers(root) {
    root.querySelectorAll('[data-open-file]').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = $(btn.dataset.openFile);
        if (target) target.click();
      });
    });
  }

  /* ==================== TAB 1: PLAN & AUDIT ==================== */
  function calcVehNeeded(vt, wt, ships, cft) {
    const c = state.cap[vt] || { wt: 600, ships: 35, cft: 120 };
    const vWt = wt > 0 ? Math.ceil(wt / Math.max(1, c.wt)) : 1;
    const vSh = Math.ceil(ships / Math.max(1, c.ships));
    const vCf = cft > 0 ? Math.ceil(cft / Math.max(1, c.cft)) : 1;
    const utilPct = Math.round(Math.max(wt / Math.max(1, c.wt), ships / Math.max(1, c.ships), cft / Math.max(1, c.cft)) * 100);
    return { need: Math.max(1, vWt, vSh, vCf), utilPct, cap: c };
  }

  function renderPlan() {
    const el = $('p-plan');
    if (!state.hqRows.length) {
      el.innerHTML = `<div class="empty">
        <h3>Upload Expected + In-Center HQ CSV</h3>
        <p>Estimates vehicles needed, segregates waybills FE-wise, and checks missed dispatches.</p>
        <button type="button" class="btn btn-blue" data-open-file="hqFile">Upload HQ / Plan CSV</button>
      </div>`;
      bindUploadTriggers(el);
      return;
    }

    const all = state.hqRows;
    const dispAll = all.filter(r => !r.isHold);
    const expCnt = dispAll.filter(r => r.isExpected).length;
    const hubCnt = dispAll.filter(r => !r.isExpected).length;
    const holdCnt = all.filter(r => r.isHold).length;

    const f = state.fPlan;
    const q = norm(f.q);
    const rows = all.filter(r => {
      if (f.bucket === 'disp' && r.isHold) return false;
      if (f.bucket === 'exp' && (r.isHold || !r.isExpected)) return false;
      if (f.bucket === 'hub' && (r.isHold || r.isExpected)) return false;
      if (f.bucket === 'hold' && !r.isHold) return false;
      if (f.md !== 'all' && r.assignedMd !== f.md) return false;
      if (f.pdt !== 'all' && r.pdt !== f.pdt) return false;
      if (f.route !== 'all' && r.assignedRoute !== f.route) return false;
      if (q && !(r.wb.toLowerCase().includes(q) || r.loc.includes(q) || r.pin.includes(q) || r.assignedFe.toLowerCase().includes(q) || (r.cx || '').toLowerCase().includes(q) || r.cl.toLowerCase().includes(q))) return false;
      return true;
    });

    const feGroups = new Map();
    for (const r of rows) {
      const k = r.assignedFe || 'Unassigned';
      if (!feGroups.has(k)) feGroups.set(k, []);
      feGroups.get(k).push(r);
    }

    let totVeh = 0, regVeh = 0, bpVeh = 0, totWt = 0, totCft = 0;
    const vtMix = {};
    const feCardsData = [];
    let lightRegSum = { wt: 0, ships: 0, cft: 0, cnt: 0 };

    for (const [fe, list] of feGroups.entries()) {
      const meta = getFeMeta(fe);
      const md = meta.md || '';
      const vt = meta.vt || 'van (or eeco)';
      const wt = list.reduce((s, x) => s + x.wt, 0);
      const cft = list.reduce((s, x) => s + x.cft, 0);
      const exp = list.filter(x => x.isExpected).length;
      const hub = list.length - exp;
      const cod = list.reduce((s, x) => s + x.cod, 0);
      const routes = Array.from(new Set(list.map(x => x.assignedRoute).filter(Boolean)));
      const calc = fe === 'Unassigned' ? { need: 0, utilPct: 0 } : calcVehNeeded(vt, wt, list.length, cft);
      totWt += wt; totCft += cft;
      if (fe !== 'Unassigned') {
        totVeh += calc.need;
        if (md === 'regular') regVeh += calc.need;
        else if (md === 'agent') bpVeh += calc.need;
        vtMix[vt] = (vtMix[vt] || 0) + calc.need;
        if (md === 'regular' && calc.utilPct < 25) {
          lightRegSum.wt += wt; lightRegSum.ships += list.length; lightRegSum.cft += cft; lightRegSum.cnt++;
        }
      }
      feCardsData.push({ fe, meta, md, vt, list, wt, cft, exp, hub, cod, routes, calc });
    }
    feCardsData.sort((a, b) => {
      if (a.fe === 'Unassigned') return 1;
      if (b.fe === 'Unassigned') return -1;
      if (a.md !== b.md) return a.md === 'regular' ? -1 : 1;
      return b.list.length - a.list.length;
    });

    let minFleet = totVeh;
    if (lightRegSum.cnt > 1) {
      const mergedNeed = calcVehNeeded('van (or eeco)', lightRegSum.wt, lightRegSum.ships, lightRegSum.cft).need;
      minFleet = totVeh - lightRegSum.cnt + mergedNeed;
    }

    const vtMixStr = Object.entries(vtMix).map(([k, v]) => `${v} ${k.split(' ')[0]}`).join(', ') || '-';
    const allRoutes = Array.from(new Set(all.map(x => x.assignedRoute))).sort();

    let auditHtml = '';
    if (state.planAudit.open) {
      const scanned = state.planAudit.scanned;
      const dispWbs = new Set(dispAll.map(x => x.wb));
      let matched = 0, missedList = [], extraList = [];
      if (state.planAudit.active) {
        for (const r of dispAll) {
          if (scanned.has(r.wb)) matched++;
          else missedList.push(r);
        }
        for (const w of scanned) if (!dispWbs.has(w)) extraList.push(w);
      }
      auditHtml = `<div class="drawer">
        <div class="flex" style="margin-bottom:6px">
          <strong>Hub-Wide Miss Audit</strong>
          <button type="button" class="btn btn-pri btn-xs" id="btnRunAudit">Run Audit</button>
          ${state.avtdRows.length ? '<button type="button" class="btn btn-blue btn-xs" id="btnAuditAvtd">Check vs Loaded AVTD</button>' : ''}
          ${state.planAudit.active ? `<button type="button" class="btn btn-xs" id="btnCopyMissed">Copy Missed (${missedList.length})</button><button type="button" class="btn btn-xs" id="btnExpMissed">Export Missed CSV</button>` : ''}
          <button type="button" class="btn btn-xs ml-a" id="btnCloseAudit">Close</button>
        </div>
        <textarea id="auditTxt" class="box" placeholder="Paste dispatched / scanned waybills to check which assigned shipments were missed...">${esc(Array.from(scanned).join('\n'))}</textarea>
        ${state.planAudit.active ? `<div class="flex" style="margin-top:8px">
          <span class="pill p-ok">Dispatched: ${matched}</span>
          <span class="pill p-bad">Missed: ${missedList.length}</span>
          <span class="pill p-mut">Not in Plan: ${extraList.length}</span>
        </div>` : ''}
      </div>`;
    }

    const feOpts = getAllFeNames().map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join('');

    el.innerHTML = `
      <div class="kpis">
        <div class="kpi ${f.bucket==='disp'?'on':''}" data-pb="disp"><div class="kl">Dispatchable</div><div class="kv">${dispAll.length}</div><div class="ks">${totWt.toFixed(0)} kg · ${totCft.toFixed(0)} cft</div></div>
        <div class="kpi ${f.bucket==='exp'?'on':''}" data-pb="exp"><div class="kl">Expected</div><div class="kv">${expCnt}</div><div class="ks">In Transit</div></div>
        <div class="kpi ${f.bucket==='hub'?'on':''}" data-pb="hub"><div class="kl">In-Center</div><div class="kv">${hubCnt}</div><div class="ks">Pending</div></div>
        <div class="kpi ${f.bucket==='hold'?'on':''}" data-pb="hold"><div class="kl">Holds / Cancel</div><div class="kv">${holdCnt}</div><div class="ks">Excluded</div></div>
        <div class="kpi"><div class="kl">Est. Vehicles</div><div class="kv">${totVeh}</div><div class="ks">Reg ${regVeh} · BP ${bpVeh}</div></div>
        <div class="kpi"><div class="kl">Vehicle Mix</div><div class="kv" style="font-size:13px;margin-top:4px">${esc(vtMixStr)}</div><div class="ks">Min merged: ${minFleet}</div></div>
      </div>

      <div class="cap-bar">
        <strong>Capacity:</strong>
        ${Object.entries(state.cap).map(([vt, c]) => `
          <span class="cap-grp">
            <span>${esc(vt.split(' ')[0].toUpperCase())}</span>
            <input type="number" data-cap-vt="${esc(vt)}" data-cap-k="wt" value="${c.wt}" title="Max kg">kg
            <input type="number" data-cap-vt="${esc(vt)}" data-cap-k="ships" value="${c.ships}" title="Max WBs">wb
            <input type="number" data-cap-vt="${esc(vt)}" data-cap-k="cft" value="${c.cft}" title="Max CFT">cft
          </span>`).join('')}
      </div>

      <div class="bar">
        <div class="seg">
          <button type="button" class="${f.md==='all'?'on':''}" data-pmd="all">All</button>
          <button type="button" class="${f.md==='regular'?'on-reg':''}" data-pmd="regular">Regular</button>
          <button type="button" class="${f.md==='agent'?'on-bp':''}" data-pmd="agent">BP Agent</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.pdt==='all'?'on':''}" data-ppdt="all">All PDT</button>
          <button type="button" class="${f.pdt==='B2C'?'on':''}" data-ppdt="B2C">B2C</button>
          <button type="button" class="${f.pdt==='Heavy'?'on':''}" data-ppdt="Heavy">Heavy</button>
          <button type="button" class="${f.pdt==='B2B'?'on':''}" data-ppdt="B2B">B2B</button>
        </div>
        <select class="inp-sm" id="planRtSel">
          <option value="all">All Routes</option>
          ${allRoutes.map(rt => `<option value="${esc(rt)}" ${f.route===rt?'selected':''}>${esc(titleCase(rt))}</option>`).join('')}
        </select>
        <input class="inp-sm" id="planQ" placeholder="Filter WB / FE / Loc / PIN..." value="${esc(f.q)}" style="width:190px">
        <button type="button" class="btn btn-blue btn-xs ml-a" id="btnToggleAudit">Miss Audit</button>
        <button type="button" class="btn btn-xs" id="btnExpPlan">Export Plan CSV</button>
      </div>

      ${auditHtml}

      <div id="feCardsWrap">
        ${feCardsData.map((g, gi) => {
          const fa = state.feAudit[g.fe] || { open: false, scanned: new Set(), active: false };
          const globalActive = state.planAudit.active;
          const missedWbs = [];
          const matchedWbs = [];
          const activeSet = fa.active ? fa.scanned : (globalActive ? state.planAudit.scanned : null);
          let wrongFe = [];
          if (activeSet) {
            const assignedSet = new Set(g.list.map(x => x.wb));
            for (const x of g.list) {
              if (activeSet.has(x.wb)) matchedWbs.push(x.wb);
              else missedWbs.push(x.wb);
            }
            if (fa.active) {
              for (const w of fa.scanned) if (!assignedSet.has(w)) wrongFe.push(w);
            }
          }
          const overCls = g.calc.utilPct > 100 ? 'over' : '';
          return `<div class="card">
            <div class="card-h" data-toggle="fec-${gi}">
              <div class="flex">
                <strong>${esc(g.fe)}</strong>
                ${mdBadge(g.md)}
                ${g.meta.vt ? `<span class="sub">${esc(titleCase(g.meta.vt))} · <span class="mono">${esc(g.meta.vn || '-')}</span></span>` : ''}
                <span class="pill p-mut">${esc(g.routes.map(titleCase).join(', '))}</span>
              </div>
              <div class="flex">
                <span class="pill p-mut"><strong>${g.list.length}</strong> WBs (${g.exp}E / ${g.hub}H)</span>
                <span class="sub">${g.wt.toFixed(1)} kg · ${g.cft.toFixed(1)} cft</span>
                <span class="util ${overCls}" title="${g.calc.utilPct}%"><span style="width:${Math.min(100, g.calc.utilPct)}%"></span></span>
                <span class="pill ${g.calc.need>1?'p-bad':'p-ok'}">${g.calc.need}x Veh</span>
                ${activeSet ? `<span class="pill ${missedWbs.length?'p-bad':'p-ok'}">${missedWbs.length ? missedWbs.length + ' Missed' : 'All OK'}</span>` : ''}
                <button type="button" class="btn btn-xs" data-copy-fe="${esc(g.fe)}">Copy WBs</button>
                ${missedWbs.length ? `<button type="button" class="btn btn-xs btn-danger" data-copy-femiss="${esc(g.fe)}">Copy Missed</button>` : ''}
                <button type="button" class="btn btn-xs" data-chk-fe="${esc(g.fe)}">Check FE</button>
              </div>
            </div>
            <div class="inline-audit ${fa.open?'open':''}" id="fa-${gi}">
              <div class="flex" style="margin-bottom:6px">
                <strong>${esc(g.fe)} — Scanned / Dispatched WBs</strong>
                <button type="button" class="btn btn-pri btn-xs" data-run-fe="${esc(g.fe)}" data-fi="${gi}">Check</button>
                <button type="button" class="btn btn-xs" data-clr-fe="${esc(g.fe)}">Reset</button>
                ${fa.active ? `<span class="pill p-ok">Matched: ${matchedWbs.length}</span><span class="pill p-bad">Missed: ${missedWbs.length}</span>${wrongFe.length?`<span class="pill p-warn">Wrong FE / Extra: ${wrongFe.length}</span>`:''}` : ''}
              </div>
              <textarea class="box" id="fat-${gi}" style="min-height:60px" placeholder="Paste WBs scanned by ${esc(g.fe)}...">${esc(Array.from(fa.scanned).join('\n'))}</textarea>
              ${fa.active && wrongFe.length ? `<div class="sub" style="margin-top:5px;color:var(--warn-fg)">Extra/Wrong FE WBs: <span class="mono">${esc(wrongFe.join(', '))}</span></div>` : ''}
            </div>
            <div class="card-b" id="fec-${gi}" style="display:${gi < 2 ? 'block' : 'none'}">
              <table>
                <thead><tr>
                  <th>Waybill</th><th>Status</th><th>CX / Client</th><th>Route / Locality</th><th>PIN</th><th>Bin</th><th>PDT</th><th>Wt / CFT</th><th>COD</th><th>Remarks</th><th>Reassign FE</th>
                </tr></thead>
                <tbody>
                  ${g.list.map(x => {
                    const isMissed = activeSet && !activeSet.has(x.wb);
                    const isMatched = activeSet && activeSet.has(x.wb);
                    const rowBg = isMissed ? 'background:#fff1f2' : (isMatched ? 'background:#f0fdf4' : '');
                    return `<tr style="${rowBg}">
                      <td class="mono"><strong>${esc(x.wb)}</strong>${x.mwb ? `<div class="sub">MPS ${x.mpsCnt||''}</div>` : ''}</td>
                      <td>${x.isHold ? '<span class="pill p-bad">Hold</span>' : (x.isExpected ? '<span class="pill p-reg">Expected</span>' : '<span class="pill p-warn">In-Center</span>')}${isMissed ? ' <span class="pill p-bad">MISSED</span>' : ''}${isMatched ? ' <span class="pill p-ok">OK</span>' : ''}</td>
                      <td>${x.cx ? `<strong>${esc(x.cx)}</strong><div class="sub">${esc(x.cl)}</div>` : `<span class="sub">${esc(x.cl)}</span>`}</td>
                      <td><strong>${esc(titleCase(x.assignedRoute))}</strong><div class="sub">${esc(titleCase(x.loc || x.city))}</div></td>
                      <td class="mono">${esc(x.pin)}${x.bpOut0102 ? ' <span class="pill p-bad" title="BP outside 01/02">!</span>' : ''}</td>
                      <td class="mono">${esc(x.bin || '-')}</td>
                      <td><span class="pill p-mut">${esc(x.pdt)}</span></td>
                      <td class="mono">${x.wt}kg<div class="sub">${x.cft}cft</div></td>
                      <td class="mono">${x.cod ? '₹' + x.cod : '-'}</td>
                      <td class="sub">${esc(x.rem)}${x.dc ? ` (D:${x.dc})` : ''}</td>
                      <td><select class="sel-fe" data-re-wb="${esc(x.wb)}"><option value="${esc(x.assignedFe)}">${esc(x.assignedFe)}</option>${feOpts}</select></td>
                    </tr>`;
                  }).join('')}
                </tbody>
              </table>
            </div>
          </div>`;
        }).join('')}
      </div>
    `;

    el.querySelectorAll('[data-pb]').forEach(b => b.addEventListener('click', () => { state.fPlan.bucket = b.dataset.pb; renderPlan(); }));
    el.querySelectorAll('[data-pmd]').forEach(b => b.addEventListener('click', () => { state.fPlan.md = b.dataset.pmd; renderPlan(); }));
    el.querySelectorAll('[data-ppdt]').forEach(b => b.addEventListener('click', () => { state.fPlan.pdt = b.dataset.ppdt; renderPlan(); }));
    const rtSel = $('planRtSel'); if (rtSel) rtSel.addEventListener('change', () => { state.fPlan.route = rtSel.value; renderPlan(); });
    const pq = $('planQ'); if (pq) pq.addEventListener('input', () => { state.fPlan.q = pq.value; renderPlan(); });
    el.querySelectorAll('[data-cap-vt]').forEach(inp => {
      inp.addEventListener('change', () => {
        const vt = inp.dataset.capVt, k = inp.dataset.capK;
        state.cap[vt][k] = Math.max(1, parseInt(inp.value, 10) || 1);
        renderPlan();
      });
    });
    el.querySelectorAll('[data-toggle]').forEach(h => {
      h.addEventListener('click', () => {
        const box = $(h.dataset.toggle);
        if (box) box.style.display = box.style.display === 'none' ? 'block' : 'none';
      });
    });
    el.querySelectorAll('[data-copy-fe]').forEach(btn => {
      btn.addEventListener('click', ev => {
        ev.stopPropagation();
        const fe = btn.dataset.copyFe;
        const g = feCardsData.find(x => x.fe === fe);
        if (g) copyText(g.list.map(x => x.wb).join('\n'), `Copied ${g.list.length} WBs (${fe})`);
      });
    });
    el.querySelectorAll('[data-copy-femiss]').forEach(btn => {
      btn.addEventListener('click', ev => {
        ev.stopPropagation();
        const fe = btn.dataset.copyFemiss;
        const g = feCardsData.find(x => x.fe === fe);
        const fa = state.feAudit[fe];
        const activeSet = (fa && fa.active) ? fa.scanned : state.planAudit.scanned;
        if (g && activeSet) {
          const miss = g.list.filter(x => !activeSet.has(x.wb)).map(x => x.wb);
          copyText(miss.join('\n'), `Copied ${miss.length} missed WBs (${fe})`);
        }
      });
    });
    el.querySelectorAll('[data-chk-fe]').forEach(btn => {
      btn.addEventListener('click', ev => {
        ev.stopPropagation();
        const fe = btn.dataset.chkFe;
        if (!state.feAudit[fe]) state.feAudit[fe] = { open: false, scanned: new Set(), active: false };
        state.feAudit[fe].open = !state.feAudit[fe].open;
        renderPlan();
      });
    });
    el.querySelectorAll('[data-run-fe]').forEach(btn => {
      btn.addEventListener('click', () => {
        const fe = btn.dataset.runFe;
        const txt = ($('fat-' + btn.dataset.fi) || {}).value || '';
        const toks = txt.split(/[\s,;]+/).map(cleanWB).filter(Boolean);
        state.feAudit[fe] = { open: true, scanned: new Set(toks), active: true };
        renderPlan();
      });
    });
    el.querySelectorAll('[data-clr-fe]').forEach(btn => {
      btn.addEventListener('click', () => {
        delete state.feAudit[btn.dataset.clrFe];
        renderPlan();
      });
    });
    el.querySelectorAll('[data-re-wb]').forEach(sel => {
      sel.addEventListener('change', () => {
        state.overrides.set(sel.dataset.reWb, sel.value);
        rebuildAll();
      });
    });

    const tAud = $('btnToggleAudit');
    if (tAud) tAud.addEventListener('click', () => { state.planAudit.open = !state.planAudit.open; renderPlan(); });
    const cAud = $('btnCloseAudit');
    if (cAud) cAud.addEventListener('click', () => { state.planAudit.open = false; renderPlan(); });
    const rAud = $('btnRunAudit');
    if (rAud) rAud.addEventListener('click', () => {
      const txt = ($('auditTxt') || {}).value || '';
      const toks = txt.split(/[\s,;]+/).map(cleanWB).filter(Boolean);
      state.planAudit = { open: true, scanned: new Set(toks), active: true };
      renderPlan();
    });
    const aAvtd = $('btnAuditAvtd');
    if (aAvtd) aAvtd.addEventListener('click', () => {
      const dispSet = new Set(state.avtdRows.filter(x => norm(x.rem) === 'dispatched' || x.actFe).map(x => x.mwn));
      state.planAudit = { open: true, scanned: dispSet, active: true };
      renderPlan();
    });
    const cMiss = $('btnCopyMissed');
    if (cMiss) cMiss.addEventListener('click', () => {
      const miss = dispAll.filter(x => !state.planAudit.scanned.has(x.wb)).map(x => x.wb);
      copyText(miss.join('\n'), `Copied ${miss.length} missed WBs`);
    });
    const eMiss = $('btnExpMissed');
    if (eMiss) eMiss.addEventListener('click', () => {
      const miss = dispAll.filter(x => !state.planAudit.scanned.has(x.wb));
      downloadCSV('Missed_Waybills.csv',
        ['Waybill','Assigned_FE','Mode','Route','Locality','PIN','Bin','PDT','Weight_kg','COD','Status','Remarks','CX_Name'],
        miss.map(x => [x.wb, x.assignedFe, x.assignedMd, x.assignedRoute, x.loc, x.pin, x.bin, x.pdt, x.wt, x.cod, x.st, x.rem, x.cx])
      );
    });
    const ePlan = $('btnExpPlan');
    if (ePlan) ePlan.addEventListener('click', () => {
      downloadCSV('Dispatch_Plan.csv',
        ['Waybill','MPS_Master','Assigned_FE','Mode','Vehicle_Type','Vehicle_No','Route','Locality','PIN','Bin','PDT','Weight_kg','CFT','COD','Status','Remarks','CX_Name','Client'],
        rows.map(x => [x.wb, x.mwb, x.assignedFe, x.assignedMd, x.assignedVt, x.assignedVn, x.assignedRoute, x.loc, x.pin, x.bin, x.pdt, x.wt, x.cft, x.cod, x.st, x.rem, x.cx, x.cl])
      );
    });
  }

  /* ==================== TAB 2: LIVE PENDING ==================== */
  function renderLive() {
    const el = $('p-live');
    if (!state.hqRows.length) {
      el.innerHTML = `<div class="empty">
        <h3>Upload Live Pending HQ CSV</h3>
        <p>Route-wise pending segregation with FE suggestion, Hub Bin, and CX Name.</p>
        <button type="button" class="btn btn-blue" data-open-file="hqFile">Upload HQ / Plan CSV</button>
      </div>`;
      bindUploadTriggers(el);
      return;
    }

    const all = state.hqRows;
    const f = state.fLive;
    const q = norm(f.q);
    const pendOnly = all.filter(x => !x.isExpected);
    const expOnly = all.filter(x => x.isExpected);
    const cxCount = all.filter(x => x.cx).length;
    const staleCount = all.filter(x => x.staleAvtd).length;

    const baseList = f.status === 'pending' ? (pendOnly.length ? pendOnly : all) : (f.status === 'exp' ? expOnly : all);
    const rows = baseList.filter(r => {
      if (f.md !== 'all' && r.assignedMd !== f.md) return false;
      if (f.pinScope === '0102' && !BP_CORE_PINS.has(r.pin)) return false;
      if (f.pinScope === 'out' && BP_CORE_PINS.has(r.pin)) return false;
      if (f.pdt !== 'all' && r.pdt !== f.pdt) return false;
      if (f.cxOnly && !r.cx) return false;
      if (q && !(r.wb.toLowerCase().includes(q) || r.loc.includes(q) || r.pin.includes(q) || r.assignedFe.toLowerCase().includes(q) || r.assignedRoute.includes(q) || (r.cx || '').toLowerCase().includes(q) || r.cl.toLowerCase().includes(q))) return false;
      return true;
    });

    const rtMap = new Map();
    for (const r of rows) {
      const k = r.assignedRoute || 'unmapped';
      if (!rtMap.has(k)) rtMap.set(k, []);
      rtMap.get(k).push(r);
    }
    const rtCards = Array.from(rtMap.entries()).sort((a, b) => b[1].length - a[1].length);

    el.innerHTML = `
      <div class="kpis">
        <div class="kpi ${f.status==='pending'?'on':''}" data-ls="pending"><div class="kl">Pending</div><div class="kv">${pendOnly.length}</div></div>
        <div class="kpi ${f.status==='exp'?'on':''}" data-ls="exp"><div class="kl">In Transit</div><div class="kv">${expOnly.length}</div></div>
        <div class="kpi ${f.status==='all'?'on':''}" data-ls="all"><div class="kl">Total HQ</div><div class="kv">${all.length}</div></div>
        <div class="kpi ${f.cxOnly?'on':''}" id="kpiCx"><div class="kl">CX Matched</div><div class="kv">${cxCount}/${all.length}</div><div class="ks">${cxCount < all.length && !state.avtdRows.length ? '+ Upload AVTD' : 'Resolved'}</div></div>
        ${staleCount ? `<div class="kpi"><div class="kl">AVTD Stale</div><div class="kv" style="color:var(--bad-fg)">${staleCount}</div><div class="ks">Status mismatch</div></div>` : ''}
      </div>

      <div class="bar">
        <div class="seg">
          <button type="button" class="${f.view==='route'?'on':''}" data-lv="route">Route Cards</button>
          <button type="button" class="${f.view==='table'?'on':''}" data-lv="table">Table</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.md==='all'?'on':''}" data-lmd="all">All</button>
          <button type="button" class="${f.md==='regular'?'on-reg':''}" data-lmd="regular">Regular</button>
          <button type="button" class="${f.md==='agent'?'on-bp':''}" data-lmd="agent">BP Agent</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.pinScope==='all'?'on':''}" data-lp="all">All PINs</button>
          <button type="button" class="${f.pinScope==='0102'?'on-bp':''}" data-lp="0102">793001/02</button>
          <button type="button" class="${f.pinScope==='out'?'on':''}" data-lp="out">Outside 01/02</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.pdt==='all'?'on':''}" data-lpdt="all">All PDT</button>
          <button type="button" class="${f.pdt==='B2C'?'on':''}" data-lpdt="B2C">B2C</button>
          <button type="button" class="${f.pdt==='Heavy'?'on':''}" data-lpdt="Heavy">Heavy</button>
          <button type="button" class="${f.pdt==='B2B'?'on':''}" data-lpdt="B2B">B2B</button>
        </div>
        <input class="inp-sm" id="liveQ" placeholder="Search WB / CX / Route / PIN..." value="${esc(f.q)}" style="width:190px">
        ${cxCount < all.length && !state.avtdRows.length ? '<button type="button" class="btn btn-xs" data-open-file="avtdFile">+ AVTD for CX</button>' : ''}
        <button type="button" class="btn btn-xs ml-a" id="btnExpLive">Export CSV</button>
      </div>

      ${f.view === 'route' ? rtCards.map(([rt, list], ri) => {
        const feSplit = {};
        list.forEach(x => { feSplit[x.assignedFe] = (feSplit[x.assignedFe] || 0) + 1; });
        const feStr = Object.entries(feSplit).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} (${v})`).join(', ');
        const bins = Array.from(new Set(list.map(x => x.bin).filter(Boolean))).slice(0, 6).join(', ');
        const pins = Array.from(new Set(list.map(x => x.pin).filter(Boolean))).join(', ');
        const codSum = list.reduce((s, x) => s + x.cod, 0);
        return `<div class="card">
          <div class="card-h" data-ltog="lrc-${ri}">
            <div class="flex">
              <strong>${esc(titleCase(rt))}</strong>
              ${rt === 'misroute' ? '<span class="pill p-bad">Non-Shillong PIN</span>' : ''}
              <span class="pill p-mut"><strong>${list.length}</strong></span>
              <span class="sub">${esc(feStr)}</span>
            </div>
            <div class="flex">
              ${bins ? `<span class="sub mono">Bin: ${esc(bins)}</span>` : ''}
              <span class="sub mono">PIN: ${esc(pins)}</span>
              ${codSum ? `<span class="pill p-warn">COD ₹${codSum.toLocaleString('en-IN')}</span>` : ''}
              <button type="button" class="btn btn-xs" data-lcopy="${esc(rt)}">Copy WBs</button>
            </div>
          </div>
          <div class="card-b" id="lrc-${ri}" style="display:${ri < 3 ? 'block' : 'none'}">
            ${renderLiveTableHTML(list)}
          </div>
        </div>`;
      }).join('') : `<div class="card"><div class="card-b">${renderLiveTableHTML(rows)}</div></div>`}
    `;

    bindUploadTriggers(el);
    el.querySelectorAll('[data-ls]').forEach(b => b.addEventListener('click', () => { state.fLive.status = b.dataset.ls; renderLive(); }));
    el.querySelectorAll('[data-lv]').forEach(b => b.addEventListener('click', () => { state.fLive.view = b.dataset.lv; renderLive(); }));
    el.querySelectorAll('[data-lmd]').forEach(b => b.addEventListener('click', () => { state.fLive.md = b.dataset.lmd; renderLive(); }));
    el.querySelectorAll('[data-lp]').forEach(b => b.addEventListener('click', () => { state.fLive.pinScope = b.dataset.lp; renderLive(); }));
    el.querySelectorAll('[data-lpdt]').forEach(b => b.addEventListener('click', () => { state.fLive.pdt = b.dataset.lpdt; renderLive(); }));
    const kcx = $('kpiCx'); if (kcx) kcx.addEventListener('click', () => { state.fLive.cxOnly = !state.fLive.cxOnly; renderLive(); });
    const lq = $('liveQ'); if (lq) lq.addEventListener('input', () => { state.fLive.q = lq.value; renderLive(); });
    el.querySelectorAll('[data-ltog]').forEach(h => {
      h.addEventListener('click', () => {
        const box = $(h.dataset.ltog);
        if (box) box.style.display = box.style.display === 'none' ? 'block' : 'none';
      });
    });
    el.querySelectorAll('[data-lcopy]').forEach(btn => {
      btn.addEventListener('click', ev => {
        ev.stopPropagation();
        const list = rtMap.get(btn.dataset.lcopy) || [];
        copyText(list.map(x => x.wb).join('\n'), `Copied ${list.length} WBs (${titleCase(btn.dataset.lcopy)})`);
      });
    });
    const eliv = $('btnExpLive');
    if (eliv) eliv.addEventListener('click', () => {
      downloadCSV('Live_Pending.csv',
        ['Waybill','CX_Name','Client','Route','Locality','PIN','Bin','Suggested_FE','Alternate_FE','Mode','PDT','COD','Weight_kg','Status','Remarks'],
        rows.map(x => [x.wb, x.cx, x.cl, x.assignedRoute, x.loc, x.pin, x.bin, x.assignedFe, x.sug.alts.join(' / '), x.assignedMd, x.pdt, x.cod, x.wt, x.st, x.rem])
      );
    });
  }

  function renderLiveTableHTML(list) {
    return `<table>
      <thead><tr>
        <th>Waybill</th><th>CX Name / Client</th><th>Locality / PIN</th><th>Bin</th><th>PDT</th><th>Suggested FE</th><th>Alt FE</th><th>COD</th><th>Remarks</th>
      </tr></thead>
      <tbody>
        ${list.map(x => `<tr>
          <td class="mono"><strong>${esc(x.wb)}</strong>${x.staleAvtd ? ' <span class="pill p-bad" title="AVTD showed Dispatched/Delivered">AVTD Stale</span>' : ''}</td>
          <td>${x.cx ? `<strong>${esc(x.cx)}</strong> <span class="pill p-ok">${esc(x.cxSrc)}</span><div class="sub">${esc(x.cl)}</div>` : `<span class="sub">${esc(x.cl)}</span>`}</td>
          <td>${esc(titleCase(x.loc || x.city || '-'))}<div class="sub mono">${esc(x.pin)}${x.bpOut0102 ? ' <span class="pill p-bad">!</span>' : ''}</div></td>
          <td class="mono">${esc(x.bin || '-')}</td>
          <td><span class="pill p-mut">${esc(x.pdt)}</span></td>
          <td><strong>${esc(x.assignedFe)}</strong> ${mdBadge(x.assignedMd)}<div class="sub mono">${esc(x.assignedVn || '')}</div></td>
          <td class="sub">${esc(x.sug.alts.join(', ') || '-')}</td>
          <td class="mono">${x.cod ? '₹' + x.cod : '-'}</td>
          <td class="sub">${esc(x.rem)}${x.dc ? ` (D:${x.dc})` : ''}</td>
        </tr>`).join('')}
      </tbody>
    </table>`;
  }

  /* ==================== TAB 3: AVTD QUEUE ==================== */
  function renderAvtd() {
    const el = $('p-avtd');
    if (!state.avtdRows.length) {
      el.innerHTML = `<div class="empty">
        <h3>Upload AVTD CSV (80MB–250MB+ supported)</h3>
        <p>Streams in 2MB chunks, filters to "${esc($('centerInp').value)}" and suggests Route &amp; FE.</p>
        <button type="button" class="btn btn-pri" data-open-file="avtdFile">Upload AVTD CSV</button>
      </div>`;
      bindUploadTriggers(el);
      return;
    }

    const all = state.avtdRows;
    const f = state.fAvtd;
    const q = norm(f.q);
    const cPend = all.filter(x => norm(x.rem) === 'pending').length;
    const cPost = all.filter(x => norm(x.rem).includes('post cutoff')).length;
    const cCli = all.filter(x => norm(x.rem).includes('client')).length;
    const cDisp = all.filter(x => norm(x.rem) === 'dispatched').length;
    const cNotDisp = all.length - cDisp;

    const rows = all.filter(r => {
      const rl = norm(r.rem);
      if (f.rem === 'not_disp' && rl === 'dispatched') return false;
      if (f.rem === 'pending' && rl !== 'pending') return false;
      if (f.rem === 'post' && !rl.includes('post cutoff')) return false;
      if (f.rem === 'client' && !rl.includes('client')) return false;
      if (f.rem === 'disp' && rl !== 'dispatched') return false;
      if (f.md !== 'all' && r.md !== f.md) return false;
      if (f.pinScope === '0102' && !BP_CORE_PINS.has(r.pin)) return false;
      if (f.pinScope === 'out' && BP_CORE_PINS.has(r.pin)) return false;
      if (f.pdt !== 'all' && r.pdt !== f.pdt) return false;
      if (f.route !== 'all' && r.sug.route !== f.route) return false;
      if (q && !(r.mwn.toLowerCase().includes(q) || r.loc.includes(q) || r.pin.includes(q) || r.cx.toLowerCase().includes(q) || (r.actFe || r.sug.fe).toLowerCase().includes(q) || r.sug.route.includes(q))) return false;
      return true;
    });

    const PER = 100;
    const maxPg = Math.max(1, Math.ceil(rows.length / PER));
    if (f.page > maxPg) f.page = maxPg;
    const pageRows = rows.slice((f.page - 1) * PER, f.page * PER);
    const allRoutes = Array.from(new Set(all.map(x => x.sug.route))).sort();

    el.innerHTML = `
      <div class="kpis">
        <div class="kpi ${f.rem==='not_disp'?'on':''}" data-ar="not_disp"><div class="kl">Pending Dispatch</div><div class="kv">${cNotDisp}</div></div>
        <div class="kpi ${f.rem==='pending'?'on':''}" data-ar="pending"><div class="kl">Pending</div><div class="kv">${cPend}</div></div>
        <div class="kpi ${f.rem==='post'?'on':''}" data-ar="post"><div class="kl">Post Cutoff</div><div class="kv">${cPost}</div></div>
        <div class="kpi ${f.rem==='client'?'on':''}" data-ar="client"><div class="kl">Client Issue</div><div class="kv">${cCli}</div></div>
        <div class="kpi ${f.rem==='disp'?'on':''}" data-ar="disp"><div class="kl">Dispatched</div><div class="kv">${cDisp}</div></div>
        <div class="kpi ${f.rem==='all'?'on':''}" data-ar="all"><div class="kl">Total Filtered</div><div class="kv">${all.length}</div></div>
      </div>

      <div class="bar">
        <div class="seg">
          <button type="button" class="${f.md==='all'?'on':''}" data-amd="all">All</button>
          <button type="button" class="${f.md==='regular'?'on-reg':''}" data-amd="regular">Regular</button>
          <button type="button" class="${f.md==='agent'?'on-bp':''}" data-amd="agent">BP Agent</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.pinScope==='all'?'on':''}" data-ap="all">All PINs</button>
          <button type="button" class="${f.pinScope==='0102'?'on-bp':''}" data-ap="0102">793001/02</button>
          <button type="button" class="${f.pinScope==='out'?'on':''}" data-ap="out">Outside 01/02</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.pdt==='all'?'on':''}" data-apdt="all">All PDT</button>
          <button type="button" class="${f.pdt==='B2C'?'on':''}" data-apdt="B2C">B2C</button>
          <button type="button" class="${f.pdt==='Heavy'?'on':''}" data-apdt="Heavy">Heavy</button>
          <button type="button" class="${f.pdt==='B2B'?'on':''}" data-apdt="B2B">B2B</button>
        </div>
        <select class="inp-sm" id="avtdRtSel">
          <option value="all">All Routes</option>
          ${allRoutes.map(rt => `<option value="${esc(rt)}" ${f.route===rt?'selected':''}>${esc(titleCase(rt))}</option>`).join('')}
        </select>
        <input class="inp-sm" id="avtdQ" placeholder="Search MWN / CX / FE / PIN..." value="${esc(f.q)}" style="width:190px">
        <button type="button" class="btn btn-xs ml-a" id="btnCopyAvtd">Copy WBs (${rows.length})</button>
        <button type="button" class="btn btn-xs" id="btnExpAvtd">Export CSV</button>
      </div>

      <div class="card">
        <div class="card-b">
          <table>
            <thead><tr>
              <th>MWN</th><th>Main Remarks</th><th>CX Name</th><th>Route / Locality</th><th>PIN</th><th>PDT</th><th>FE (Actual / Suggested)</th><th>Alt FEs</th><th>Vehicle</th>
            </tr></thead>
            <tbody>
              ${pageRows.map(x => {
                const feShow = x.actFe || x.sug.fe;
                const vehShow = x.actFe ? `${x.actVt} · ${x.actVn}` : `${x.sug.vt} · ${x.sug.vn}`;
                return `<tr>
                  <td class="mono"><strong>${esc(x.mwn)}</strong>${x.hqMatch ? ` <span class="pill p-warn" title="Live HQ: ${esc(x.hqMatch.st)}">HQ: ${esc(x.hqMatch.st)}</span>` : ''}</td>
                  <td><span class="pill ${norm(x.rem)==='dispatched'?'p-ok':'p-warn'}">${esc(x.rem || x.ss)}</span><div class="sub">${esc(x.nsl)}</div></td>
                  <td><strong>${esc(x.cx || '-')}</strong><div class="sub">${esc(x.cl)}</div></td>
                  <td><strong>${esc(titleCase(x.sug.route))}</strong><div class="sub">${esc(titleCase(x.loc || '-'))}</div></td>
                  <td class="mono">${esc(x.pin)}${x.bpOut0102 ? ' <span class="pill p-bad" title="BP outside 01/02">!</span>' : ''}</td>
                  <td><span class="pill p-mut">${esc(x.pdt)}</span></td>
                  <td><strong>${esc(feShow)}</strong> ${mdBadge(x.md)}${x.actFe ? '' : ' <span class="sub">(Sug)</span>'}</td>
                  <td class="sub">${esc(x.sug.alts.join(', ') || '-')}</td>
                  <td class="sub mono">${esc(vehShow)}</td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
        <div class="pg">
          <span>Showing ${rows.length ? (f.page-1)*PER+1 : 0}–${Math.min(f.page*PER, rows.length)} of ${rows.length}</span>
          <div class="flex">
            <button type="button" class="btn btn-xs" id="pgPrev" ${f.page<=1?'disabled':''}>Prev</button>
            <span>${f.page} / ${maxPg}</span>
            <button type="button" class="btn btn-xs" id="pgNext" ${f.page>=maxPg?'disabled':''}>Next</button>
          </div>
        </div>
      </div>
    `;

    el.querySelectorAll('[data-ar]').forEach(b => b.addEventListener('click', () => { state.fAvtd.rem = b.dataset.ar; state.fAvtd.page = 1; renderAvtd(); }));
    el.querySelectorAll('[data-amd]').forEach(b => b.addEventListener('click', () => { state.fAvtd.md = b.dataset.amd; state.fAvtd.page = 1; renderAvtd(); }));
    el.querySelectorAll('[data-ap]').forEach(b => b.addEventListener('click', () => { state.fAvtd.pinScope = b.dataset.ap; state.fAvtd.page = 1; renderAvtd(); }));
    el.querySelectorAll('[data-apdt]').forEach(b => b.addEventListener('click', () => { state.fAvtd.pdt = b.dataset.apdt; state.fAvtd.page = 1; renderAvtd(); }));
    const ars = $('avtdRtSel'); if (ars) ars.addEventListener('change', () => { state.fAvtd.route = ars.value; state.fAvtd.page = 1; renderAvtd(); });
    const aq = $('avtdQ'); if (aq) aq.addEventListener('input', () => { state.fAvtd.q = aq.value; state.fAvtd.page = 1; renderAvtd(); });
    const pp = $('pgPrev'); if (pp) pp.addEventListener('click', () => { state.fAvtd.page--; renderAvtd(); });
    const pn = $('pgNext'); if (pn) pn.addEventListener('click', () => { state.fAvtd.page++; renderAvtd(); });
    const ca = $('btnCopyAvtd'); if (ca) ca.addEventListener('click', () => copyText(rows.map(x => x.mwn).join('\n'), `Copied ${rows.length} MWNs`));
    const ea = $('btnExpAvtd'); if (ea) ea.addEventListener('click', () => {
      downloadCSV('AVTD_Filtered.csv',
        ['MWN','Main_Remarks','NSL','CX_Name','Route','Locality','PIN','PDT','FE','Alternate_FE','Mode','Vehicle'],
        rows.map(x => [x.mwn, x.rem, x.nsl, x.cx, x.sug.route, x.loc, x.pin, x.pdt, x.actFe || x.sug.fe, x.sug.alts.join(' / '), x.md, x.actVn || x.sug.vn])
      );
    });
  }

  /* ==================== TAB 4: BULK MWN ==================== */
  function runBulk() {
    const toks = ($('bulkIn').value || '').split(/[\s,;]+/).map(cleanWB).filter(Boolean);
    const uniq = Array.from(new Set(toks));
    const out = uniq.map(wb => {
      const hq = state.hqMap.get(wb);
      const av = state.avtdMap.get(wb);
      if (hq) {
        return {
          wb, found: true, src: av ? 'HQ+AVTD' : 'HQ',
          cx: hq.cx || (av ? av.cx : ''),
          route: hq.assignedRoute, loc: hq.loc, pin: hq.pin, bin: hq.bin, pdt: hq.pdt,
          fe: hq.assignedFe, alts: hq.sug.alts.join(', '), md: hq.assignedMd, vn: hq.assignedVn,
          st: hq.st, rem: hq.rem
        };
      }
      if (av) {
        return {
          wb, found: true, src: 'AVTD',
          cx: av.cx, route: av.sug.route, loc: av.loc, pin: av.pin, bin: '-', pdt: av.pdt,
          fe: av.actFe || av.sug.fe, alts: av.sug.alts.join(', '), md: av.md, vn: av.actVn || av.sug.vn,
          st: av.rem || av.ss, rem: av.nsl
        };
      }
      return { wb, found: false, src: '-', cx: '-', route: '-', loc: '-', pin: '-', bin: '-', pdt: '-', fe: 'Not Found', alts: '-', md: '', vn: '-', st: '-', rem: 'Upload CSV containing MWN' };
    });
    state.bulkLast = out;
    const fnd = out.filter(x => x.found).length;
    $('bulkStat').textContent = uniq.length ? `${fnd} / ${uniq.length} found` : '';
    $('bulkOut').innerHTML = uniq.length ? `<div class="card"><div class="card-b">
      <table>
        <thead><tr><th>MWN</th><th>Source</th><th>CX Name</th><th>Route / Locality</th><th>PIN</th><th>Bin</th><th>FE</th><th>Alt FE</th><th>Status / Remarks</th></tr></thead>
        <tbody>${out.map(x => `<tr>
          <td class="mono"><strong>${esc(x.wb)}</strong></td>
          <td><span class="pill ${x.found?'p-ok':'p-bad'}">${esc(x.src)}</span></td>
          <td>${esc(x.cx || '-')}</td>
          <td><strong>${esc(titleCase(x.route))}</strong><div class="sub">${esc(titleCase(x.loc))}</div></td>
          <td class="mono">${esc(x.pin)}</td>
          <td class="mono">${esc(x.bin)}</td>
          <td><strong>${esc(x.fe)}</strong> ${mdBadge(x.md)}<div class="sub mono">${esc(x.vn)}</div></td>
          <td class="sub">${esc(x.alts)}</td>
          <td class="sub">${esc(x.st)} · ${esc(x.rem)}</td>
        </tr>`).join('')}</tbody>
      </table>
    </div></div>` : '';
  }

  /* ==================== TAB 5: FE & ROUTES ==================== */
  function renderFeRoutes() {
    const el = $('p-feroutes');
    const hasAvtd = state.avtdRows.length > 0;
    const hasHq = state.hqRows.length > 0;
    if (!hasAvtd && !hasHq) {
      el.innerHTML = `<div class="empty">
        <h3>Upload AVTD or HQ CSV</h3>
        <p>Shows active Routes, FEs, Localities, Pincodes and BP 793001/02 audit from your uploaded file.</p>
        <div class="flex" style="justify-content:center">
          <button type="button" class="btn btn-pri" data-open-file="avtdFile">Upload AVTD CSV</button>
          <button type="button" class="btn btn-blue" data-open-file="hqFile">Upload HQ CSV</button>
        </div>
      </div>`;
      bindUploadTriggers(el);
      return;
    }

    const srcRows = hasAvtd
      ? state.avtdRows.map(x => ({ fe: x.actFe || x.sug.fe, md: x.md, vt: x.actVt || x.sug.vt, vn: x.actVn || x.sug.vn, emp: x.actEmp || x.sug.emp, route: x.sug.route, loc: x.loc, pin: x.pin, pdt: x.pdt }))
      : state.hqRows.map(x => ({ fe: x.assignedFe, md: x.assignedMd, vt: x.assignedVt, vn: x.assignedVn, emp: getFeMeta(x.assignedFe).id, route: x.assignedRoute, loc: x.loc, pin: x.pin, pdt: x.pdt }));

    const f = state.fFeRt;
    const q = norm(f.q);
    const bpAll = srcRows.filter(x => x.md === 'agent');
    const bpIn = bpAll.filter(x => BP_CORE_PINS.has(x.pin)).length;
    const bpPct = bpAll.length ? ((bpIn / bpAll.length) * 100).toFixed(1) : '0.0';

    const filt = srcRows.filter(r => {
      if (f.md !== 'all' && r.md !== f.md) return false;
      if (q && !(r.fe.toLowerCase().includes(q) || r.route.includes(q) || r.loc.includes(q) || r.pin.includes(q) || (r.vn || '').toLowerCase().includes(q))) return false;
      return true;
    });

    let bodyHtml = '';
    if (f.sub === 'routes') {
      const map = new Map();
      for (const r of filt) {
        if (!map.has(r.route)) map.set(r.route, { tot: 0, reg: 0, bp: 0, fes: {}, pins: {}, locs: {} });
        const o = map.get(r.route);
        o.tot++; if (r.md === 'agent') o.bp++; else if (r.md === 'regular') o.reg++;
        o.fes[r.fe] = (o.fes[r.fe] || 0) + 1;
        if (r.pin) o.pins[r.pin] = (o.pins[r.pin] || 0) + 1;
        if (r.loc) o.locs[r.loc] = (o.locs[r.loc] || 0) + 1;
      }
      const items = Array.from(map.entries()).sort((a, b) => b[1].tot - a[1].tot);
      bodyHtml = `<div class="grid2">${items.map(([rt, o]) => {
        const topFes = Object.entries(o.fes).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${k} (${v})`).join(', ');
        const topPins = Object.entries(o.pins).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}(${v})`).join(', ');
        const topLocs = Object.entries(o.locs).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k]) => titleCase(k)).join(', ');
        return `<div class="card"><div class="card-b pad">
          <div class="flex" style="margin-bottom:6px">
            <strong>${esc(titleCase(rt))}</strong>
            <span class="pill p-mut">${o.tot}</span>
            ${o.reg ? `<span class="pill p-reg">REG ${o.reg}</span>` : ''}
            ${o.bp ? `<span class="pill p-bp">BP ${o.bp}</span>` : ''}
          </div>
          <div class="sub" style="margin-bottom:4px"><strong>FEs:</strong> ${esc(topFes)}</div>
          <div class="sub mono" style="margin-bottom:4px"><strong>PINs:</strong> ${esc(topPins || '-')}</div>
          <div class="sub"><strong>Locations:</strong> ${esc(topLocs || '-')}</div>
        </div></div>`;
      }).join('')}</div>`;
    } else if (f.sub === 'fes') {
      const map = new Map();
      for (const r of filt) {
        if (!map.has(r.fe)) map.set(r.fe, { tot: 0, md: r.md, vt: r.vt, vn: r.vn, emp: r.emp, routes: {}, pins: {}, locs: {} });
        const o = map.get(r.fe);
        o.tot++;
        o.routes[r.route] = (o.routes[r.route] || 0) + 1;
        if (r.pin) o.pins[r.pin] = (o.pins[r.pin] || 0) + 1;
        if (r.loc) o.locs[r.loc] = (o.locs[r.loc] || 0) + 1;
      }
      const items = Array.from(map.entries()).sort((a, b) => b[1].tot - a[1].tot);
      bodyHtml = `<div class="grid3">${items.map(([fe, o]) => {
        const rts = Object.entries(o.routes).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${titleCase(k)}(${v})`).join(', ');
        const pins = Object.entries(o.pins).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}(${v})`).join(', ');
        const locs = Object.entries(o.locs).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k]) => titleCase(k)).join(', ');
        return `<div class="card"><div class="card-b pad">
          <div class="flex" style="margin-bottom:5px">
            <strong>${esc(fe)}</strong> ${mdBadge(o.md)}
            <span class="pill p-mut ml-a">${o.tot}</span>
          </div>
          <div class="sub mono" style="margin-bottom:4px">${esc(o.emp || '-')} · ${esc(titleCase(o.vt || '-'))} · ${esc(o.vn || '-')}</div>
          <div class="sub" style="margin-bottom:3px"><strong>Routes:</strong> ${esc(rts)}</div>
          <div class="sub mono" style="margin-bottom:3px"><strong>PINs:</strong> ${esc(pins || '-')}</div>
          <div class="sub"><strong>Locs:</strong> ${esc(locs || '-')}</div>
        </div></div>`;
      }).join('')}</div>`;
    } else {
      const map = new Map();
      for (const r of filt) {
        if (!r.pin) continue;
        if (!map.has(r.pin)) map.set(r.pin, { tot: 0, reg: 0, bp: 0, routes: {}, fes: {}, locs: {} });
        const o = map.get(r.pin);
        o.tot++; if (r.md === 'agent') o.bp++; else if (r.md === 'regular') o.reg++;
        o.routes[r.route] = (o.routes[r.route] || 0) + 1;
        o.fes[r.fe] = (o.fes[r.fe] || 0) + 1;
        if (r.loc) o.locs[r.loc] = (o.locs[r.loc] || 0) + 1;
      }
      const items = Array.from(map.entries()).sort((a, b) => b[1].tot - a[1].tot);
      bodyHtml = `<div class="card"><div class="card-b"><table>
        <thead><tr><th>PIN</th><th>Total</th><th>REG</th><th>BP</th><th>BP %</th><th>Routes</th><th>Top FEs</th><th>Locations</th></tr></thead>
        <tbody>${items.map(([pin, o]) => {
          const pct = o.tot ? ((o.bp / o.tot) * 100).toFixed(0) + '%' : '0%';
          const rts = Object.keys(o.routes).map(titleCase).join(', ');
          const fes = Object.entries(o.fes).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${k}(${v})`).join(', ');
          const locs = Object.keys(o.locs).slice(0, 6).map(titleCase).join(', ');
          return `<tr>
            <td class="mono"><strong>${esc(pin)}</strong>${BP_CORE_PINS.has(pin) ? ' <span class="pill p-bp">01/02</span>' : ''}</td>
            <td><strong>${o.tot}</strong></td>
            <td>${o.reg}</td>
            <td>${o.bp}</td>
            <td>${pct}</td>
            <td>${esc(rts)}</td>
            <td class="sub">${esc(fes)}</td>
            <td class="sub">${esc(locs)}</td>
          </tr>`;
        }).join('')}</tbody>
      </table></div></div>`;
    }

    el.innerHTML = `
      <div class="bar">
        <div class="seg">
          <button type="button" class="${f.sub==='routes'?'on':''}" data-frsub="routes">Routes</button>
          <button type="button" class="${f.sub==='fes'?'on':''}" data-frsub="fes">FEs</button>
          <button type="button" class="${f.sub==='pins'?'on':''}" data-frsub="pins">Pincodes</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.md==='all'?'on':''}" data-frmd="all">All</button>
          <button type="button" class="${f.md==='regular'?'on-reg':''}" data-frmd="regular">Regular</button>
          <button type="button" class="${f.md==='agent'?'on-bp':''}" data-frmd="agent">BP Agent</button>
        </div>
        <input class="inp-sm" id="frQ" placeholder="Filter route / FE / location / PIN..." value="${esc(f.q)}" style="width:220px">
        <span class="pill p-bp ml-a">BP 793001/02: ${bpIn}/${bpAll.length} (${bpPct}%)</span>
      </div>
      ${bodyHtml}
    `;

    el.querySelectorAll('[data-frsub]').forEach(b => b.addEventListener('click', () => { state.fFeRt.sub = b.dataset.frsub; renderFeRoutes(); }));
    el.querySelectorAll('[data-frmd]').forEach(b => b.addEventListener('click', () => { state.fFeRt.md = b.dataset.frmd; renderFeRoutes(); }));
    const frq = $('frQ'); if (frq) frq.addEventListener('input', () => { state.fFeRt.q = frq.value; renderFeRoutes(); });
  }

  /* ==================== TAB 6: OFFLINE FINDER ==================== */
  function renderFinder() {
    const el = $('p-finder');
    if (!BASELINE) return;
    const f = state.fFind;
    const q = norm(f.q);

    let quickHtml = '';
    if (q) {
      const isPin = /^\d{6}$/.test(q);
      const sug = suggest(BASELINE.routes[q] ? q : '', isPin ? '' : q, isPin ? q : '', '', f.pdt === 'all' ? 'B2C' : f.pdt);
      if (sug.fe !== 'Unassigned') {
        quickHtml = `<div class="card"><div class="card-b pad flex">
          <span><strong>Match:</strong> ${esc(titleCase(q))}</span>
          <span class="pill p-mut">Route: ${esc(titleCase(sug.route))}</span>
          <span><strong>Primary FE:</strong> ${esc(sug.fe)} ${mdBadge(sug.md)}</span>
          <span class="sub mono">${esc(titleCase(sug.vt))} · ${esc(sug.vn)}</span>
          <span class="sub"><strong>Alt:</strong> ${esc(sug.alts.join(', ') || '-')}</span>
        </div></div>`;
      }
    }

    const routes = Object.entries(BASELINE.routes).filter(([rt, o]) => {
      if (f.md === 'agent' && !o.ag) return false;
      if (f.md === 'regular' && !o.reg) return false;
      if (!q) return true;
      if (rt.includes(q)) return true;
      if (Object.keys(o.pins || {}).some(p => p.includes(q))) return true;
      if (Object.keys(o.locs || {}).some(l => l.includes(q))) return true;
      if (Object.keys(o.all || {}).some(fn => fn.toLowerCase().includes(q))) return true;
      return false;
    });

    el.innerHTML = `
      <div class="bar">
        <input class="inp-sm" id="findQ" placeholder="Type Locality, PIN (793001), Route or FE..." value="${esc(f.q)}" style="width:280px">
        <div class="seg">
          <button type="button" class="${f.md==='all'?'on':''}" data-fmd="all">All</button>
          <button type="button" class="${f.md==='regular'?'on-reg':''}" data-fmd="regular">Regular</button>
          <button type="button" class="${f.md==='agent'?'on-bp':''}" data-fmd="agent">BP Agent</button>
        </div>
        <div class="seg">
          <button type="button" class="${f.pdt==='all'?'on':''}" data-fpdt="all">All PDT</button>
          <button type="button" class="${f.pdt==='B2C'?'on':''}" data-fpdt="B2C">B2C</button>
          <button type="button" class="${f.pdt==='Heavy'?'on':''}" data-fpdt="Heavy">Heavy</button>
          <button type="button" class="${f.pdt==='B2B'?'on':''}" data-fpdt="B2B">B2B</button>
        </div>
      </div>
      ${quickHtml}
      <div class="grid2">
        ${routes.map(([rt, o]) => {
          const srcMap = (f.pdt !== 'all' && o.pdt && o.pdt[f.pdt]) ? o.pdt[f.pdt] : o.all;
          const fes = Object.entries(srcMap || {}).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => {
            const m = BASELINE.fe[k] || {};
            return `${k} ${m.md==='agent'?'[BP]':'[REG]'} (${v})`;
          }).join(', ');
          const pins = Object.keys(o.pins || {}).slice(0, 6).join(', ');
          const locs = Object.keys(o.locs || {}).slice(0, 10).map(titleCase).join(', ');
          return `<div class="card"><div class="card-b pad">
            <div class="flex" style="margin-bottom:5px">
              <strong>${esc(titleCase(rt))}</strong>
              ${o.bp ? '<span class="pill p-bp">BP Route</span>' : '<span class="pill p-reg">Regular Zone</span>'}
              <span class="sub ml-a">REG ${o.reg} · BP ${o.ag}</span>
            </div>
            <div class="sub" style="margin-bottom:3px"><strong>FEs:</strong> ${esc(fes || '-')}</div>
            <div class="sub mono" style="margin-bottom:3px"><strong>PINs:</strong> ${esc(pins)}</div>
            <div class="sub"><strong>Locs:</strong> ${esc(locs)}</div>
          </div></div>`;
        }).join('')}
      </div>
    `;

    const fq = $('findQ'); if (fq) fq.addEventListener('input', () => { state.fFind.q = fq.value; renderFinder(); });
    el.querySelectorAll('[data-fmd]').forEach(b => b.addEventListener('click', () => { state.fFind.md = b.dataset.fmd; renderFinder(); }));
    el.querySelectorAll('[data-fpdt]').forEach(b => b.addEventListener('click', () => { state.fFind.pdt = b.dataset.fpdt; renderFinder(); }));
  }

  /* ==================== HEADER INSTANT SEARCH ==================== */
  function runHeaderSearch() {
    const raw = ($('mwnSearch').value || '').trim();
    const card = $('searchCard');
    if (!raw) { card.style.display = 'none'; card.innerHTML = ''; return; }
    const wb = cleanWB(raw);
    const ql = raw.toLowerCase();

    const hq = state.hqMap.get(wb) || state.hqRows.find(x => (x.cx || '').toLowerCase().includes(ql));
    const av = state.avtdMap.get(wb) || state.avtdRows.find(x => (x.cx || '').toLowerCase().includes(ql));

    if (!hq && !av) {
      card.style.display = 'block';
      card.innerHTML = `<div class="flex"><span>No match for <strong class="mono">${esc(raw)}</strong> in loaded files.</span><button type="button" class="btn btn-xs ml-a" id="btnCloseSearch">Close</button></div>`;
      const cs = $('btnCloseSearch');
      if (cs) cs.addEventListener('click', () => { $('mwnSearch').value = ''; card.style.display = 'none'; });
      return;
    }

    const mwn = hq ? hq.wb : av.mwn;
    const cx = (hq && hq.cx) || (av && av.cx) || '-';
    const route = hq ? hq.assignedRoute : av.sug.route;
    const loc = hq ? hq.loc : av.loc;
    const pin = hq ? hq.pin : av.pin;
    const fe = hq ? hq.assignedFe : (av.actFe || av.sug.fe);
    const alts = hq ? hq.sug.alts : av.sug.alts;
    const md = hq ? hq.assignedMd : av.md;
    const vn = hq ? hq.assignedVn : (av.actVn || av.sug.vn);
    const vt = hq ? hq.assignedVt : (av.actVt || av.sug.vt);

    card.style.display = 'block';
    card.innerHTML = `<div class="flex">
      <strong class="mono">${esc(mwn)}</strong>
      <span>CX: <strong>${esc(cx)}</strong></span>
      <span class="pill p-mut">Route: ${esc(titleCase(route))}</span>
      <span>${esc(titleCase(loc || '-'))} (${esc(pin)})</span>
      <span>FE: <strong>${esc(fe)}</strong> ${mdBadge(md)}</span>
      <span class="sub mono">${esc(titleCase(vt))} · ${esc(vn)}</span>
      <span class="sub">Alt: ${esc(alts.join(', ') || '-')}</span>
      ${hq ? `<span class="pill p-warn">HQ: ${esc(hq.st)} · ${esc(hq.rem)} ${hq.bin ? '· Bin ' + esc(hq.bin) : ''}</span>` : ''}
      ${av ? `<span class="pill p-mut">AVTD: ${esc(av.rem || av.ss)}</span>` : ''}
      <button type="button" class="btn btn-xs ml-a" id="btnCloseSearch">Close</button>
    </div>`;
    const cs = $('btnCloseSearch');
    if (cs) cs.addEventListener('click', () => { $('mwnSearch').value = ''; card.style.display = 'none'; });
  }

  /* ==================== ROUTING & FILE HANDLERS ==================== */
  function switchTab(t) {
    state.tab = t;
    document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.t === t));
    document.querySelectorAll('.pane').forEach(p => p.classList.toggle('active', p.id === 'p-' + t));
    renderCurrentTab();
  }

  function renderCurrentTab() {
    if (!BASELINE) return;
    if (state.tab === 'plan') renderPlan();
    else if (state.tab === 'live') renderLive();
    else if (state.tab === 'avtd') renderAvtd();
    else if (state.tab === 'feroutes') renderFeRoutes();
    else if (state.tab === 'finder') renderFinder();
  }

  async function handleAvtdFiles(fileList, append) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    let totalKept = 0;
    for (let i = 0; i < files.length; i++) {
      const res = await streamAVTDFile(files[i], append || i > 0);
      if (res.reroute === 'hq') {
        await handleHqFile(res.file);
        return;
      }
      totalKept += res.kept || 0;
    }
    rebuildAll();
    if (!state.hqRows.length && (state.tab === 'plan' || state.tab === 'live')) switchTab('avtd');
    toast(`Loaded ${totalKept} AVTD rows`);
  }

  async function handleHqFile(file) {
    if (!file) return;
    const res = await loadHQFile(file);
    if (res.reroute === 'avtd') {
      await handleAvtdFiles([res.file], false);
      return;
    }
    rebuildAll();
    const hasExp = state.hqRows.some(x => x.isExpected);
    switchTab(hasExp ? 'plan' : 'live');
    toast(`Loaded ${res.kept} HQ rows`);
  }

  /* ==================== BOOTSTRAP ==================== */
  document.addEventListener('DOMContentLoaded', () => {
    // Lock Screen events
    $('btnUnlock').addEventListener('click', () => tryUnlock($('lockPass').value, $('chkRemember').checked));
    $('lockPass').addEventListener('keydown', e => {
      if (e.key === 'Enter') tryUnlock($('lockPass').value, $('chkRemember').checked);
    });
    $('btnTogglePw').addEventListener('click', () => {
      const inp = $('lockPass');
      const isPw = inp.type === 'password';
      inp.type = isPw ? 'text' : 'password';
      $('btnTogglePw').textContent = isPw ? 'Hide' : 'Show';
    });

    // Change Passcode modal events
    $('btnPassModal').addEventListener('click', () => {
      $('newPass1').value = ''; $('newPass2').value = ''; $('pwModalErr').textContent = '';
      $('pwModal').style.display = 'flex';
      $('newPass1').focus();
    });
    $('btnClosePwModal').addEventListener('click', () => { $('pwModal').style.display = 'none'; });
    $('btnGenEnc').addEventListener('click', async () => {
      const p1 = $('newPass1').value, p2 = $('newPass2').value;
      const err = $('pwModalErr');
      if (p1.length < 6) { err.textContent = 'Passcode must be at least 6 characters.'; return; }
      if (p1 !== p2) { err.textContent = 'Passcodes do not match.'; return; }
      err.textContent = '';
      const btn = $('btnGenEnc');
      btn.disabled = true; btn.textContent = 'Encrypting...';
      try {
        const encObj = await encryptBaseline(BASELINE, p1);
        const jsContent = '/* Encrypted Hub Baseline Data (AES-256-GCM + PBKDF2-SHA256) */\nwindow.HUB_ENC_DATA = ' + JSON.stringify(encObj) + ';\n';
        downloadBlob('data.enc.js', jsContent, 'application/javascript;charset=utf-8;');
        $('pwModal').style.display = 'none';
        toast('Downloaded data.enc.js — upload to GitHub');
      } catch (e) {
        err.textContent = 'Encryption failed: ' + (e.message || e);
      } finally {
        btn.disabled = false; btn.textContent = 'Download New data.enc.js';
      }
    });

    // Lock button & idle reset
    $('btnLock').addEventListener('click', () => lockWorkspace('Locked. Session & CSV data wiped from RAM.'));
    ['click', 'keydown', 'touchstart'].forEach(ev => window.addEventListener(ev, resetIdleTimer, { passive: true }));

    // App navigation & uploads
    document.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.t)));
    $('btnUpHq').addEventListener('click', () => $('hqFile').click());
    $('btnUpAvtd').addEventListener('click', () => $('avtdFile').click());
    $('btnAddAvtd').addEventListener('click', () => $('avtdAddFile').click());

    $('hqFile').addEventListener('change', e => { if (e.target.files[0]) handleHqFile(e.target.files[0]); e.target.value = ''; });
    $('avtdFile').addEventListener('change', e => { if (e.target.files.length) handleAvtdFiles(e.target.files, false); e.target.value = ''; });
    $('avtdAddFile').addEventListener('change', e => { if (e.target.files.length) handleAvtdFiles(e.target.files, true); e.target.value = ''; });

    $('btnClear').addEventListener('click', () => {
      wipeLoadedData();
      rebuildAll();
      toast('Cleared all loaded data');
    });

    $('mwnSearch').addEventListener('input', runHeaderSearch);
    $('btnBulkGo').addEventListener('click', runBulk);
    $('btnBulkClr').addEventListener('click', () => { $('bulkIn').value = ''; $('bulkOut').innerHTML = ''; $('bulkStat').textContent = ''; state.bulkLast = []; });
    $('btnBulkCopy').addEventListener('click', () => {
      if (!state.bulkLast.length) return toast('Run search first');
      const tsv = ['MWN\tCX\tRoute\tLocality\tPIN\tBin\tFE\tAlt_FE\tStatus']
        .concat(state.bulkLast.map(x => [x.wb, x.cx, x.route, x.loc, x.pin, x.bin, x.fe, x.alts, x.st].join('\t'))).join('\n');
      copyText(tsv, `Copied ${state.bulkLast.length} rows`);
    });
    $('btnBulkExp').addEventListener('click', () => {
      if (!state.bulkLast.length) return toast('Run search first');
      downloadCSV('Bulk_MWN.csv',
        ['MWN','Source','CX_Name','Route','Locality','PIN','Bin','FE','Alt_FE','Mode','Vehicle','Status','Remarks'],
        state.bulkLast.map(x => [x.wb, x.src, x.cx, x.route, x.loc, x.pin, x.bin, x.fe, x.alts, x.md, x.vn, x.st, x.rem])
      );
    });

    // Window drag-and-drop (active only when unlocked)
    let dragC = 0;
    window.addEventListener('dragenter', e => {
      if (!BASELINE) return;
      e.preventDefault(); dragC++; $('dropOv').classList.add('show');
    });
    window.addEventListener('dragleave', e => {
      if (!BASELINE) return;
      e.preventDefault(); dragC--; if (dragC <= 0) { dragC = 0; $('dropOv').classList.remove('show'); }
    });
    window.addEventListener('dragover', e => { if (BASELINE) e.preventDefault(); });
    window.addEventListener('drop', async e => {
      if (!BASELINE) return;
      e.preventDefault(); dragC = 0; $('dropOv').classList.remove('show');
      const files = Array.from(e.dataTransfer.files || []).filter(f => f.name.toLowerCase().endsWith('.csv'));
      if (!files.length) return;
      for (const f of files) {
        const head = await f.slice(0, 2048).text();
        const firstLine = head.split(/\r?\n/)[0].replace(/^\uFEFF/, '');
        const t = detectCSVType(parseCSVLine(firstLine));
        if (t === 'hq') await handleHqFile(f);
        else await handleAvtdFiles([f], state.avtdRows.length > 0);
      }
    });

    // Auto-unlock if saved in current tab's sessionStorage
    try {
      const saved = sessionStorage.getItem(SESS_KEY);
      if (saved) { tryUnlock(saved, true); return; }
    } catch (e) {}
    $('lockPass').focus();
  });
})();
