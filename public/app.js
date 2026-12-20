// Shared helpers
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
const $ = (s) => document.querySelector(s);
async function api(path, body) {
  const res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const err = new Error(data.error || res.statusText); err.data = data; throw err; }
  return data;
}
function show(el, kind, text) { el = typeof el === 'string' ? $(el) : el; el.className = 'msg ' + kind; el.textContent = text; }
function roleLine(u) {
  return u?.identity?.method === 'gov' ? 'Gov name: ' + esc(u.identity.name) : 'Not verified yet';
}
function idLine(u) {
  return u?.identity?.method === 'gov' ? '<span class="pill ok">Verified · gov (Reclaim)</span>' : '<span class="pill bad">Not verified</span>';
}
function initials(name) { return (name || '?').split(/\s+/).map((w) => w[0]).slice(0, 2).join('').toUpperCase(); }
function nav() {
  document.body.insertAdjacentHTML('afterbegin', `<header><a class="logo" href="/">Signet</a>
  <a href="/enroll.html">1 · Enrol</a><a href="/meetings.html">2 · Verified meetings</a></header>`);
}
nav();

function runProof(path, body, box, msgEl, mode = 'phone') {
  const w = mode === 'phone' ? null : window.open('about:blank', '_blank');
  return new Promise(async (resolve, reject) => {
    try {
      const { proofId, url, qr } = await api(path, { ...body, mode });
      if (w && !w.closed) w.location.href = url;
      box = typeof box === 'string' ? $(box) : box;
      box.innerHTML = mode === 'phone'
        ? `<p class="small">Scan this QR with your phone's camera. It opens the Reclaim app, where you log in to the gov voter portal. Keep this page open while the proof completes.</p><img src="${qr}" width="240">`
        : `<p class="small">Open the verification link in your browser and complete the gov login.</p>
          <p><a href="${esc(url)}" target="_blank" rel="noopener"><button type="button">Open verification link</button></a> <button type="button" class="secondary" data-copy>Copy link</button></p>
          <p class="small mono" style="word-break:break-all">${esc(url)}</p>`;
      const cp = box.querySelector('[data-copy]');
      if (cp) cp.onclick = () => navigator.clipboard?.writeText(url).then(() => { cp.textContent = 'Copied'; });
      box.style.display = 'block';
      if (msgEl) show(msgEl, 'info', 'Waiting for your gov name proof…');
      let pollFailures = 0;
      const t = setInterval(async () => {
        let s;
        try {
          s = await api('/api/proofs/' + proofId);
          pollFailures = 0;
        } catch (e) {
          pollFailures++;
          if (pollFailures >= 3) {
            clearInterval(t);
            reject(new Error(`Cannot reach Signet to check verification status: ${e.message}. Restart Signet and begin again.`));
          }
          return;
        }
        if (s.status === 'verified') { clearInterval(t); box.style.display = 'none'; resolve(s.result); }
        if (s.status === 'failed') { clearInterval(t); reject(new Error('Proof failed: ' + s.error)); }
        if (s.status === 'none') { clearInterval(t); reject(new Error('The server restarted, so this verification was lost. Please start again.')); }
      }, 2000);
    } catch (e) {
      if (w && !w.closed) w.close();
      reject(e);
    }
  });
}
