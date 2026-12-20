// Signet v0: prove the real person is behind this exact action using Reclaim's gov name provider.
// No passkeys. Run: npm install && npm start, then open http://localhost:3000
require('dotenv').config({ quiet: true, override: true }); // .env wins over stale shell variables
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const QRCode = require('qrcode');
const nodemailer = require('nodemailer');

const PORT = Number(process.env.PORT || 3000);
const ORIGIN = process.env.ORIGIN || `http://localhost:${PORT}`;
const RECLAIM = {
  orgId: process.env.RECLAIM_ORG_ID,
  orgSecret: process.env.RECLAIM_ORG_SECRET,
  providerId: process.env.RECLAIM_PROVIDER_ID || 'df5a1dde-5c44-4a1a-8828-0115d9ba9258',
  providerVersion: process.env.RECLAIM_PROVIDER_VERSION || '',
};
const RECLAIM_ON = Boolean(RECLAIM.orgId && RECLAIM.orgSecret && RECLAIM.providerId);
// Email: any SMTP server works (e.g. Gmail with an app password). Without it, emails are saved as previews.
const SMTP = {
  host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
  user: process.env.SMTP_USER, pass: process.env.SMTP_PASS,
  from: process.env.MAIL_FROM || process.env.SMTP_USER,
};
const EMAIL_ON = Boolean(SMTP.host && SMTP.user && SMTP.pass);
const mailer = EMAIL_ON
  ? nodemailer.createTransport({ host: SMTP.host, port: SMTP.port, secure: SMTP.port === 465, auth: { user: SMTP.user, pass: SMTP.pass } })
  : nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'unix' });
const NULLIFIER_SALT = process.env.SIGNET_NULLIFIER_SALT || 'signet-dev-salt';

// ---------- tiny JSON "database" ----------
const DB_FILE = path.join(__dirname, 'data', 'db.json');
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
let db = { users: {} };
if (fs.existsSync(DB_FILE)) db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
db.meetings = db.meetings || {};
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
if (db.payments || db.presence) {
  delete db.payments;
  delete db.presence;
  save();
}

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
const id = () => crypto.randomBytes(6).toString('hex');

// A person is enrolled once Reclaim proves their name from an active gov voter portal session.
const govIdentity = (u) => (u?.identity?.method === 'gov' && u.identity.nullifier ? u.identity : null);
const isEnrolled = (u) => Boolean(govIdentity(u));
const findByGovName = (nullifier) => Object.values(db.users).find((u) => isEnrolled(u) && u.identity.nullifier === nullifier);
function publicUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    displayName: u.displayName,
    enrolled: isEnrolled(u),
    identity: isEnrolled(u) ? {
      method: 'gov',
      source: u.identity.source,
      verifiedAt: u.identity.verifiedAt,
      name: u.identity.name,
    } : null,
  };
}
function normalizeName(name) {
  return String(name || '').toLowerCase().replace(/[^\p{L}\s]/gu, '').split(/\s+/).filter(Boolean).join(' ');
}
function nameNullifier(name) {
  return crypto.createHash('sha256').update(`${NULLIFIER_SALT}|${normalizeName(name)}`).digest('hex');
}
function markVerified(user, name) {
  user.displayName = name;
  user.identity = {
    method: 'gov',
    source: 'reclaim-zktls',
    provider: RECLAIM.providerId,
    name,
    nullifier: nameNullifier(name),
    verifiedAt: Date.now(),
  };
  // drop data kept by earlier versions (passkeys, roles, LinkedIn and old identity records)
  delete user.credential; delete user.keyFingerprint; delete user.identities; delete user.role;
  delete user.impostor; delete user.linkedin;
}

function enrolDigest(displayName, nonce) {
  const canonical = JSON.stringify({ signet: 'gov-enrol/v1', displayName, nonce });
  return { canonical, digest: sha256(canonical) };
}
function joinDigest(m, inv, nonce) {
  const canonical = JSON.stringify({ signet: 'gov-meeting-join/v1', meetingId: m.id, invite: inv.token, nonce });
  return { canonical, digest: sha256(canonical) };
}
const contextFor = (canonical) => '0x' + sha256(canonical).toString('hex').slice(0, 40);

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const wrap = (fn) => (req, res) => Promise.resolve(fn(req, res)).catch((e) => {
  console.error(e);
  res.status(400).json({ error: e.message });
});

app.get('/api/config', (_req, res) => res.json({ reclaim: RECLAIM_ON, email: EMAIL_ON ? 'smtp' : 'preview', origin: ORIGIN }));

// ---------- Reclaim gov name proof ----------
const proofs = {};
function govName(params) {
  params = params || {};
  const keys = Object.keys(params);
  const firstName = keys.find((x) => /^first.?name$/i.test(x));
  const lastName = keys.find((x) => /^last.?name$/i.test(x));
  const nameKey = keys.find((x) => /^name$/i.test(x)) || keys.find((x) => /name/i.test(x));
  const name = firstName || lastName
    ? [firstName ? params[firstName] : '', lastName ? params[lastName] : ''].join(' ').trim()
    : nameKey ? String(params[nameKey]).trim() : '';
  return { name, keys };
}
// Reclaim Builder (build.reclaimprotocol.org). The old dev-portal apps (app id + secret) were shut down in Dec 2026.
// Signet creates one Builder session per action. Because Signet runs on localhost, results come through a "pull"
// callback subscription that Signet keeps alive (90 s lease, renewed every 30 s) and polls every 3 s.
// Each proof is checked by @reclaimprotocol/client (Builder's signed result, attestor signatures, session binding),
// then Signet's own rules: one proof, from an HTTPS request to an allowed gov host, made for this exact action.
const BUILDER = (process.env.RECLAIM_BUILDER_URL || 'https://build.reclaimprotocol.org').replace(/\/+$/, '');
const ALLOWED_HASHES = (process.env.RECLAIM_ALLOWED_HASHES || '0xfad18a2c8e51dc6a61de897481cf11d8291a9117dcfc2f55c2207faa8a1fd8c3')
  .split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
const ALLOWED_HOSTS = (process.env.RECLAIM_ALLOWED_HOSTS || 'gov.in')
  .split(',').map((h) => h.trim().toLowerCase().replace(/^\*?\./, '')).filter(Boolean);
const hostAllowed = (host) => ALLOWED_HOSTS.some((h) => host === h || host.endsWith('.' + h));
const TERMINAL = ['verification_success', 'verification_rejected', 'verification_error', 'verification_cancelled', 'session_expired', 'billing_required'];
let reclaimClient;
async function reclaimLib() {
  const lib = await import('@reclaimprotocol/client');
  reclaimClient ??= lib.ReclaimVerification.create({ orgSecret: RECLAIM.orgSecret });
  return { lib, reclaim: reclaimClient };
}
async function builder(method, p, body) {
  const r = await fetch(BUILDER + p, {
    method,
    headers: { authorization: `Bearer ${RECLAIM.orgSecret}`, accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`Reclaim ${method} ${p} failed (${r.status}): ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : null;
}
const reclaimLog = (line) => { try { fs.appendFileSync(path.join(__dirname, 'data', 'reclaim.log'), `${new Date().toISOString()} ${line}\n`); } catch {} };

// sessionId -> { context, onResult(proofOutcomes), onFail(err), started }
const pendingSessions = new Map();
let pullLeaseAt = 0;
async function renewPull() {
  await builder('POST', '/verifications/callback-subscriptions', { deliveryMode: 'pull', events: TERMINAL });
  pullLeaseAt = Date.now();
}
let polling = false;
async function pollEvents() {
  if (polling || !pendingSessions.size) return;
  polling = true;
  try {
    if (Date.now() - pullLeaseAt > 30 * 1000) await renewPull();
    const { items = [] } = await builder('GET', '/verifications/callback-events?pending=true&limit=50');
    const done = [];
    for (const ev of items) {
      const waiting = pendingSessions.get(ev.sessionId);
      if (!waiting) { done.push(ev.id); continue; } // a stale session from before a restart
      if (!TERMINAL.includes(ev.event)) { done.push(ev.id); continue; }
      pendingSessions.delete(ev.sessionId);
      done.push(ev.id);
      reclaimLog(`session ${ev.sessionId} ${ev.event}${ev.event === 'verification_success' ? '' : ' ' + JSON.stringify(ev.envelope ?? ev).slice(0, 600)}`);
      if (ev.event !== 'verification_success') { waiting.onFail(new Error(`Reclaim: ${ev.event.replace(/_/g, ' ')}`)); continue; }
      try {
        const { reclaim } = await reclaimLib();
        let outcome;
        try {
          outcome = await reclaim.results.receive(ev.envelope, { reclaimSessionId: ev.sessionId, expectedAud: RECLAIM.orgId });
        } catch (e) {
          // The gov provider is an AI provider: it publishes no fixed request hash, so the client's recipe hash
          // check can fail even for a genuine proof. Retry with the proof's own hash, but only after Signet's
          // own host rules pass (see checkGovProof). Signatures and session binding are still checked.
          const proofs = e?.outcome?.proofs || e?.proofs || [];
          const raw = proofs.map((p) => p.proof).filter(Boolean);
          if (raw.length !== 1 || !/hash/i.test(e.message || '')) throw e;
          const { lib } = await reclaimLib();
          const hash = checkGovProof(raw[0], lib);
          outcome = await reclaim.results.receive(ev.envelope, { reclaimSessionId: ev.sessionId, expectedAud: RECLAIM.orgId, hashes: [hash] });
        }
        if (outcome.kind !== 'result') throw new Error('Reclaim sent no result');
        await waiting.onResult(outcome.result.proofs || []);
      } catch (e) {
        reclaimLog(`session ${ev.sessionId} verify failed: ${e.message}`);
        waiting.onFail(e);
      }
    }
    if (done.length) await builder('POST', '/verifications/callback-events/acknowledge', { ids: done });
    for (const [id, w] of pendingSessions) {
      if (Date.now() - w.started > 15 * 60 * 1000) { pendingSessions.delete(id); w.onFail(new Error('Timed out waiting for the proof')); }
    }
  } catch (e) {
    console.error('[reclaim] poll', e.message);
  } finally {
    polling = false;
  }
}
setInterval(pollEvents, 3000).unref();

// Signet's own rule for the gov provider: one HTTPS request proof to an allowed gov host (or a known hash),
// with redactions. Returns the proof's request hash.
function checkGovProof(proof, lib) {
  let params = {};
  try { params = JSON.parse(proof.claimData.parameters || '{}'); } catch {}
  const hash = String(lib.proofHashes(proof)[0] || '').toLowerCase();
  let host = '';
  try { const u = new URL(params.url); if (u.protocol === 'https:') host = u.hostname.toLowerCase(); } catch {}
  reclaimLog(`proof request host ${host || '(not https)'} hash ${hash}`);
  if (!ALLOWED_HASHES.includes(hash)) {
    if (!host || !hostAllowed(host)) throw new Error(`The proof came from ${host || 'a non-HTTPS page'}, which is not an allowed gov site`);
    if (params.method && !['GET', 'POST'].includes(params.method)) throw new Error('The proof used an unexpected request method');
    if (!params.responseRedactions?.length) throw new Error('The proof does not redact what it extracts');
  }
  return hash;
}

const SHARE_PAGES = { web: 'builder', extension: 'reclaim-browser-extension', phone: 'verifier-app' };
const proofMode = (body) => (['web', 'extension', 'phone'].includes(body.mode) ? body.mode : (body.phone ? 'phone' : 'web'));
async function startProof(kind, canonical, onProof, mode) {
  if (!RECLAIM_ON) throw new Error('Reclaim keys are not set in .env (RECLAIM_ORG_ID, RECLAIM_ORG_SECRET)');
  const { reclaim } = await reclaimLib();
  if (Date.now() - pullLeaseAt > 30 * 1000) await renewPull(); // sessions need a live callback subscription
  const context = contextFor(canonical);
  const session = await reclaim.sessions.create({
    providers: [{ providerId: RECLAIM.providerId, ...(RECLAIM.providerVersion ? { version: RECLAIM.providerVersion } : {}) }],
    context: { signetContext: context, signetKind: `signet-${kind}` },
    verificationClientUrl: `${BUILDER}/share/${SHARE_PAGES[mode] || 'builder'}`,
  });
  const url = session.verificationUrl;
  const qr = mode === 'phone' ? await QRCode.toDataURL(url) : null;
  const proofId = b64u(crypto.randomBytes(16));
  proofs[proofId] = { status: 'waiting', kind };
  reclaimLog(`session ${session.id} created for ${kind} provider ${RECLAIM.providerId}@${RECLAIM.providerVersion || 'latest'} via ${mode}`);
  pendingSessions.set(session.id, {
    started: Date.now(),
    onResult: async (outcomes) => {
      try {
        const valid = outcomes.filter((o) => o.proofValid);
        if (outcomes.length !== 1 || valid.length !== 1) throw new Error(`Expected one valid proof, got ${valid.length} of ${outcomes.length}`);
        const [o] = valid;
        const { lib } = await reclaimLib();
        checkGovProof(o.proof, lib);
        // The Builder session is bound to this one action; also check the context we put on it.
        const ctx = o.data?.context || {};
        const got = String(ctx.signetContext ?? ctx.contextAddress ?? '').toLowerCase();
        if (got && got !== context) throw new Error('This proof was made for a different action');
        const { name, keys } = govName(o.data?.extractedParameters || {});
        if (!name) throw new Error(`The proof did not include a gov name (fields: ${keys.join(', ') || 'none'})`);
        const result = await onProof(name);
        proofs[proofId] = { status: 'verified', kind, result };
      } catch (e) {
        proofs[proofId] = { status: 'failed', kind, error: e.message };
      }
    },
    onFail: (e) => { proofs[proofId] = { status: 'failed', kind, error: [e?.name, e?.message || String(e)].filter(Boolean).join(': ') }; },
  });
  return { proofId, url, qr };
}
app.get('/api/proofs/:id', (req, res) => res.json(proofs[req.params.id] || { status: 'none' }));

// ---------- users & enrolment ----------
app.get('/api/users', (_req, res) => res.json(Object.values(db.users).filter(isEnrolled).map(publicUser)));
app.get('/api/users/:id', (req, res) => {
  const u = db.users[req.params.id];
  if (!u) return res.status(404).json({ error: 'No such user' });
  res.json(publicUser(u));
});

// Enrol = one gov name proof. Doing it again with the same name signs you back in.
app.post('/api/enroll/start', wrap(async (req, res) => {
  const displayName = String(req.body.displayName || '').trim();
  if (!displayName) throw new Error('Enter your full name');
  const invite = req.body.invite ? String(req.body.invite) : null;
  const { canonical } = enrolDigest(displayName, b64u(crypto.randomBytes(16)));
  res.json(await startProof('enrol', canonical, async (name) => {
    if (normalizeName(name) !== normalizeName(displayName)) throw new Error('The gov name does not match the name you entered');
    const nullifier = nameNullifier(name);
    let user = findByGovName(nullifier);
    const existed = Boolean(user);
    if (!user) {
      user = { id: id(), displayName: name, createdAt: Date.now() };
      db.users[user.id] = user;
    }
    markVerified(user, name);
    if (invite) {
      const { inv } = findInvite(invite);
      if (inv && !inv.expectedUserId && !inv.verifiedUserId) inv.expectedUserId = user.id;
    }
    save();
    return { user: publicUser(user), existed };
  }, proofMode(req.body)));
}));

// ---------- verified-only meeting invites ----------
// The host creates a meeting on any platform. Each invitee gets a Signet link, never the real one.
// The real link is released only after the invitee presents a fresh gov name proof for that invite.
const PLATFORMS = {
  zoom: { name: 'Zoom', pattern: /^https:\/\/([a-z0-9-]+\.)?zoom\.us\//i, demo: () => `https://zoom.us/j/${Math.floor(1e9 + Math.random() * 9e9)}` },
  meet: { name: 'Google Meet', pattern: /^https:\/\/meet\.google\.com\//i, demo: () => {
    const r = (n) => Array.from({ length: n }, () => 'abcdefghijklmnopqrstuvwxyz'[Math.floor(Math.random() * 26)]).join('');
    return `https://meet.google.com/${r(3)}-${r(4)}-${r(3)}`;
  } },
  teams: { name: 'Microsoft Teams', pattern: /^https:\/\/teams\.(microsoft|live)\.com\//i, demo: () => `https://teams.microsoft.com/l/meetup-join/demo-${id()}` },
  webex: { name: 'Webex', pattern: /^https:\/\/([a-z0-9-]+\.)?webex\.com\//i, demo: () => `https://meet.webex.com/meet/demo-${id()}` },
};
const EARLY_JOIN_MS = 15 * 60 * 1000;

function findInvite(token) {
  for (const m of Object.values(db.meetings)) {
    const inv = m.invites.find((i) => i.token === token);
    if (inv) return { m, inv };
  }
  return {};
}
function meetingWindow(m) {
  if (m.mode === 'instant') return { open: true };
  const start = new Date(m.startsAt).getTime();
  const end = start + (m.durationMin || 60) * 60 * 1000;
  const now = Date.now();
  if (now < start - EARLY_JOIN_MS) return { open: false, reason: `Opens 15 minutes before the start (${new Date(start).toISOString()})` };
  if (now > end) return { open: false, reason: 'This meeting has ended' };
  return { open: true };
}
function hostView(m) {
  const { acceptedIds, ...rest } = m; // field from the old Aadhaar / ID-card rules; no longer used
  return {
    ...rest,
    platformName: PLATFORMS[m.platform].name,
    host: publicUser(db.users[m.hostId]),
    invites: m.invites.map(({ expectedDobHash, dobMatched, ...i }) => ({ ...i, verifiedUser: publicUser(db.users[i.verifiedUserId]), joinUrl: `${ORIGIN}/join.html?inv=${i.token}` })),
  };
}

app.get('/api/platforms', (_req, res) => res.json(Object.entries(PLATFORMS).map(([k, v]) => ({ id: k, name: v.name }))));

app.post('/api/meetings', wrap(async (req, res) => {
  const { platform, title, mode, startsAt, durationMin, url, hostId, invitees, demo } = req.body;
  const P = PLATFORMS[platform];
  if (!P) throw new Error('Pick a platform');
  if (!isEnrolled(db.users[hostId])) throw new Error('Pick a host who has verified with gov');
  if (mode === 'scheduled' && !(startsAt && !isNaN(new Date(startsAt)))) throw new Error('Pick a start time');
  let link = String(url || '').trim();
  if (demo) link = P.demo();
  if (!link) throw new Error(`Paste the ${P.name} link, or use a demo link`);
  if (!demo && !P.pattern.test(link)) throw new Error(`That doesn't look like a ${P.name} link`);
  const list = (Array.isArray(invitees) ? invitees : []).filter((x) => x && (x.name || x.userId));
  for (const x of list) if (x.email && !cleanEmail(x.email)) throw new Error(`"${x.email}" is not a valid email address`);
  if (!list.length) throw new Error('Add at least one invitee');
  const m = {
    id: id(), platform, title: String(title || 'Meeting').trim(), mode: mode === 'scheduled' ? 'scheduled' : 'instant',
    startsAt: mode === 'scheduled' ? new Date(startsAt).toISOString() : new Date().toISOString(),
    durationMin: Number(durationMin) || 30, url: link, demoLink: Boolean(demo), hostId, createdAt: Date.now(),
    tz: typeof req.body.tz === 'string' && req.body.tz.length < 64 ? req.body.tz : 'UTC',
    invites: list.map((x) => ({
      token: b64u(crypto.randomBytes(12)),
      name: x.userId ? db.users[x.userId]?.displayName : String(x.name).trim(),
      expectedUserId: x.userId && isEnrolled(db.users[x.userId]) ? x.userId : null,
      email: cleanEmail(x.email),
      status: 'invited', attempts: [],
    })),
  };
  db.meetings[m.id] = m;
  save();
  if (req.body.sendEmails) {
    for (const inv of m.invites.filter((i) => i.email)) await sendInviteEmail(m, inv);
  }
  res.json(hostView(m));
}));

app.get('/api/meetings', (_req, res) => res.json(Object.values(db.meetings).sort((a, b) => b.createdAt - a.createdAt).map(hostView)));
app.delete('/api/meetings/:id', (req, res) => {
  if (!db.meetings[req.params.id]) return res.status(404).json({ error: 'No such meeting' });
  delete db.meetings[req.params.id];
  save();
  res.sendStatus(204);
});
app.get('/api/meetings/:id', (req, res) => {
  const m = db.meetings[req.params.id];
  if (!m) return res.status(404).json({ error: 'No such meeting' });
  res.json(hostView(m));
});

// Public invite info: everything except the real meeting link.
app.get('/api/invites/:token', (req, res) => {
  const { m, inv } = findInvite(req.params.token);
  if (!m) return res.status(404).json({ error: 'This invite link is not valid' });
  res.json({
    title: m.title, platform: m.platform, platformName: PLATFORMS[m.platform].name, mode: m.mode, startsAt: m.startsAt,
    durationMin: m.durationMin, host: publicUser(db.users[m.hostId]), inviteeName: inv.name,
    boundTo: inv.expectedUserId || inv.verifiedUserId ? publicUser(db.users[inv.expectedUserId || inv.verifiedUserId]) : null,
    status: inv.status, window: meetingWindow(m),
  });
});

// Join = a fresh gov name proof bound to this invite.
app.post('/api/invites/:token/proof', wrap(async (req, res) => {
  const { m, inv } = findInvite(req.params.token);
  if (!m) throw new Error('This invite link is not valid');
  const w = meetingWindow(m);
  if (!w.open) throw new Error(w.reason);
  const { canonical } = joinDigest(m, inv, b64u(crypto.randomBytes(16)));
  res.json(await startProof('join', canonical, async (name) => {
    const fail = (reason) => {
      inv.attempts.push({ at: Date.now(), ok: false, reason });
      save();
      throw new Error(reason);
    };
    const w2 = meetingWindow(m);
    if (!w2.open) fail(w2.reason);
    if (normalizeName(name) !== normalizeName(inv.name)) fail('The gov name does not match the invitee name');
    const nullifier = nameNullifier(name);
    let user = findByGovName(nullifier);
    const bound = inv.expectedUserId || inv.verifiedUserId;
    if (bound && (!user || user.id !== bound)) fail(`This invite belongs to ${db.users[bound]?.displayName || 'someone else'}, and this gov name isn't theirs`);
    if (!user) {
      user = { id: id(), displayName: inv.name, createdAt: Date.now() };
      db.users[user.id] = user;
    }
    markVerified(user, name);
    inv.status = 'verified';
    inv.verifiedUserId = user.id;
    inv.verifiedAt = Date.now();
    inv.attempts.push({ at: Date.now(), ok: true, by: user.displayName });
    save();
    return { url: m.url, demoLink: m.demoLink, platformName: PLATFORMS[m.platform].name, user: publicUser(user) };
  }, proofMode(req.body)));
}));

// Calendar file for scheduled meetings. It carries the Signet link, never the real one.
function buildIcs(m, inv) {
  const fmt = (d) => new Date(d).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const start = new Date(m.startsAt);
  const end = new Date(start.getTime() + m.durationMin * 60000);
  const join = `${ORIGIN}/join.html?inv=${inv.token}`;
  const esc = (t) => String(t).replace(/[\\,;]/g, (c) => '\\' + c).replace(/\n/g, '\\n');
  return [
    'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Signet//Verified Meetings//EN', 'METHOD:REQUEST', 'BEGIN:VEVENT',
    `UID:${m.id}-${inv.token}@signet`, `DTSTAMP:${fmt(Date.now())}`, `DTSTART:${fmt(start)}`, `DTEND:${fmt(end)}`,
    `SUMMARY:${esc(m.title)} (${PLATFORMS[m.platform].name}, Signet verified)`,
    `DESCRIPTION:${esc(`Join via Signet. You'll verify your gov name before the ${PLATFORMS[m.platform].name} link opens:\n${join}`)}`,
    `URL:${join}`, `LOCATION:${join}`, 'END:VEVENT', 'END:VCALENDAR',
  ].join('\r\n');
}
app.get('/api/invites/:token/ics', (req, res) => {
  const { m, inv } = findInvite(req.params.token);
  if (!m) return res.status(404).send('Not found');
  res.setHeader('Content-Type', 'text/calendar; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="signet-${m.id}.ics"`);
  res.send(buildIcs(m, inv));
});

// ---------- email invitations ----------
function cleanEmail(e) {
  const v = String(e || '').trim();
  return /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(v) ? v : null;
}
const htmlEsc = (t) => String(t ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function composeInvite(m, inv) {
  const host = db.users[m.hostId];
  const P = PLATFORMS[m.platform].name;
  const join = `${ORIGIN}/join.html?inv=${inv.token}`;
  let when = 'now';
  if (m.mode !== 'instant') {
    try {
      when = new Date(m.startsAt).toLocaleString('en-GB', { timeZone: m.tz || 'UTC', dateStyle: 'full', timeStyle: 'short' }) + ` (${m.tz || 'UTC'})`;
    } catch { when = new Date(m.startsAt).toUTCString(); }
  }
  const hostId = govIdentity(host) ? 'authenticated via gov (Reclaim)' : 'not authenticated';
  const subject = `${host.displayName} invited you to "${m.title}" (${P}, Signet verified)`;
  const text = [
    `Hi ${inv.name},`, '',
    `${host.displayName} (${hostId}) invited you to a ${P} meeting: "${m.title}", ${when}, ${m.durationMin} min.`, '',
    'This is a Signet verified meeting. To join, open your personal link below. You will log in to the gov voter portal',
    'through Reclaim, and then the meeting opens.', '',
    `Verify and join: ${join}`, '',
    'This link is personal to you. Forwarding it will not let anyone else in.',
    `Signet never emails the ${P} link itself, so if someone sends you a direct link claiming to be this meeting, be careful.`,
  ].join('\n');
  const html = `<div style="font-family:-apple-system,Segoe UI,Arial,sans-serif;max-width:560px;margin:auto;color:#111">
  <p>Hi ${htmlEsc(inv.name)},</p>
  <p><b>${htmlEsc(host.displayName)}</b> <span style="color:#555">(${htmlEsc(hostId)})</span> invited you to a <b>${htmlEsc(P)}</b> meeting:</p>
  <div style="border:1px solid #ddd;border-radius:10px;padding:16px;margin:16px 0">
    <div style="font-size:18px;font-weight:700">${htmlEsc(m.title)}</div>
    <div style="color:#555;margin-top:4px">${htmlEsc(when)} · ${m.durationMin} min · ${htmlEsc(P)}</div>
  </div>
  <p>This is a <b>Signet verified meeting</b>. Open your personal link, verify your gov name with Reclaim, and the meeting opens.</p>
  <p><a href="${htmlEsc(join)}" style="display:inline-block;background:#2f6fe0;color:#fff;padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:600">Verify and join</a></p>
  <p style="color:#666;font-size:13px">This link is personal to you; forwarding it won't let anyone else in. Signet never emails the ${htmlEsc(P)} link itself.</p>
  </div>`;
  const attachments = m.mode === 'scheduled' ? [{ filename: 'invite.ics', content: buildIcs(m, inv), contentType: 'text/calendar; method=REQUEST' }] : [];
  return { from: EMAIL_ON ? SMTP.from : 'Signet <no-reply@signet.local>', to: inv.email, subject, text, html, attachments };
}
async function sendInviteEmail(m, inv) {
  const msg = composeInvite(m, inv);
  try {
    const info = await mailer.sendMail(msg);
    if (EMAIL_ON) {
      inv.emailStatus = { mode: 'sent', to: inv.email, at: Date.now(), messageId: info.messageId };
    } else {
      // Preview mode: keep the exact email so the host can see what would be sent.
      const dir = path.join(path.dirname(DB_FILE), 'outbox');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, `${inv.token}.eml`), info.message);
      inv.emailStatus = { mode: 'preview', to: inv.email, at: Date.now() };
    }
  } catch (e) {
    inv.emailStatus = { mode: 'failed', to: inv.email, at: Date.now(), error: e.message };
  }
  save();
  return inv.emailStatus;
}

// Send (or resend) one invite, optionally setting/changing the address first.
app.post('/api/invites/:token/email', wrap(async (req, res) => {
  const { m, inv } = findInvite(req.params.token);
  if (!m) throw new Error('No such invite');
  if (req.body.email !== undefined) {
    const e = cleanEmail(req.body.email);
    if (!e) throw new Error('Enter a valid email address');
    inv.email = e;
  }
  if (!inv.email) throw new Error('Add an email address first');
  const st = await sendInviteEmail(m, inv);
  if (st.mode === 'failed') throw new Error(`Email failed: ${st.error}`);
  res.json(st);
}));

// Preview of the email (what the invitee receives), for the host.
app.get('/api/invites/:token/email-preview', (req, res) => {
  const { m, inv } = findInvite(req.params.token);
  if (!m) return res.status(404).send('Not found');
  const msg = composeInvite(m, { ...inv, email: inv.email || '(no address yet)' });
  res.type('html').send(`<!doctype html><meta charset="utf-8"><title>Email preview</title>
  <div style="font-family:-apple-system,Arial;background:#f3f4f6;padding:20px"><div style="max-width:620px;margin:auto;background:#fff;border-radius:10px;padding:16px">
  <div style="color:#666;font-size:13px">${EMAIL_ON ? '' : '<b style="color:#b45309">PREVIEW MODE: no SMTP set, so nothing is actually sent.</b><br>'}
  From: ${htmlEsc(msg.from)}<br>To: ${htmlEsc(msg.to)}<br>Subject: <b>${htmlEsc(msg.subject)}</b>${msg.attachments.length ? '<br>Attachment: invite.ics' : ''}</div><hr>${msg.html}</div></div>`);
});

app.listen(PORT, () => {
  console.log(`Signet running at ${ORIGIN}`);
  console.log(RECLAIM_ON ? `Reclaim gov name proof: ON (provider ${RECLAIM.providerId}@${RECLAIM.providerVersion || 'latest'})` : 'Reclaim gov name proof: OFF. Add keys to .env.');
});
