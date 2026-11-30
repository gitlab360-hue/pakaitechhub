'use strict';
/* PAK AI TechHub — tiny zero-dependency server.
   Serves the site, stores admin changes (data/site.json), accepts image/audio uploads,
   stores contact-form leads and (optionally) emails them. Needs Node 18+. */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000, HOST = process.env.HOST || '0.0.0.0';
const ROOT = __dirname, PUB = path.join(ROOT, 'public');
const DATA = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const UP = path.join(DATA, 'uploads'), BK = path.join(DATA, 'backups');
[DATA, UP, BK].forEach(d => fs.mkdirSync(d, { recursive: true }));
const F = { site: path.join(DATA, 'site.json'), secrets: path.join(DATA, 'secrets.json'), leads: path.join(DATA, 'leads.json'), appts: path.join(DATA, 'appointments.json') };

/* ---------- small helpers ---------- */
const readJSON = (f, def) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { return def; } };
const writeJSON = (f, o) => { const t = f + '.' + process.pid + '.tmp'; fs.writeFileSync(t, JSON.stringify(o, null, 2)); fs.renameSync(t, f); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const str = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
const escAttr = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const clientIp = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

const hashPw = p => { const s = crypto.randomBytes(16); return s.toString('hex') + ':' + crypto.scryptSync(p, s, 32).toString('hex'); };
const checkPw = (p, st) => {
  try { const [s, h] = st.split(':'); const x = crypto.scryptSync(p, Buffer.from(s, 'hex'), 32); return crypto.timingSafeEqual(x, Buffer.from(h, 'hex')); }
  catch (e) { return false; }
};

/* ---------- secrets (admin password hash, session key, SMTP) ---------- */
let secrets = readJSON(F.secrets, null);
if (!secrets) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  secrets = { sessionKey: crypto.randomBytes(32).toString('hex'), pw: hashPw(pw), smtp: {}, web3key: '' };
  writeJSON(F.secrets, secrets);
  console.log('\n  First run — admin password: ' + pw + '\n  (change it from Admin → Settings)\n');
} else if (process.env.ADMIN_PASSWORD && !checkPw(process.env.ADMIN_PASSWORD, secrets.pw)) {
  secrets.pw = hashPw(process.env.ADMIN_PASSWORD); writeJSON(F.secrets, secrets);
  console.log('  Admin password reset from ADMIN_PASSWORD environment variable.');
}
const saveSecrets = () => { writeJSON(F.secrets, secrets); try { fs.chmodSync(F.secrets, 0o600); } catch (e) {} };
try { fs.chmodSync(F.secrets, 0o600); } catch (e) {}

/* ---------- sessions (signed cookie, no server state) ---------- */
const sign = p => crypto.createHmac('sha256', secrets.sessionKey).update(p).digest('base64url');
function mkToken() { const p = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 3600e3 })).toString('base64url'); return p + '.' + sign(p); }
function authed(req) {
  const c = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith('sess='));
  if (!c) return false;
  const [p, s] = c.slice(5).split('.');
  if (!p || !s) return false;
  const e = sign(p);
  if (e.length !== s.length || !crypto.timingSafeEqual(Buffer.from(e), Buffer.from(s))) return false;
  try { return JSON.parse(Buffer.from(p, 'base64url').toString()).exp > Date.now(); } catch (x) { return false; }
}
const isHttps = req => !!req.socket.encrypted || String(req.headers['x-forwarded-proto'] || '').split(',')[0] === 'https';

/* ---------- tiny rate limiter ---------- */
const hits = new Map();
function limited(key, max, winMs) {
  const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < winMs);
  a.push(now); hits.set(key, a);
  if (hits.size > 5000) for (const [k, v] of hits) if (!v.some(t => now - t < winMs)) hits.delete(k);
  return a.length > max;
}

/* ---------- request / response ---------- */
function body(req, max) {
  return new Promise((resolve, reject) => {
    let n = 0, over = false; const b = [];
    req.on('data', c => { n += c.length; if (n > max) { over = true; b.length = 0; return; } if (!over) b.push(c); });
    req.on('end', () => over ? reject(Object.assign(new Error('too large'), { code: 413 })) : resolve(Buffer.concat(b)));
    req.on('error', reject);
  });
}
async function jsonBody(req, max) { try { const o = JSON.parse((await body(req, max)).toString('utf8')); return o && typeof o === 'object' ? o : null; } catch (e) { if (e.code === 413) throw e; return null; } }
function json(res, code, o, extra) {
  res.writeHead(code, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, extra || {}));
  res.end(JSON.stringify(o));
}

/* ---------- uploads: only real images / audio (checked by file signature) ---------- */
function sniff(b) {
  if (b.length < 12) return null;
  const s = (a, z) => b.toString('latin1', a, z);
  if (b[0] === 0x89 && s(1, 4) === 'PNG') return ['png', 'image/png'];
  if (b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return ['jpg', 'image/jpeg'];
  if (s(0, 4) === 'GIF8') return ['gif', 'image/gif'];
  if (s(0, 4) === 'RIFF' && s(8, 12) === 'WEBP') return ['webp', 'image/webp'];
  if (b[0] === 0 && b[1] === 0 && b[2] === 1 && b[3] === 0) return ['ico', 'image/x-icon'];
  if (s(0, 4) === 'RIFF' && s(8, 12) === 'WAVE') return ['wav', 'audio/wav'];
  if (s(0, 3) === 'ID3' || (b[0] === 0xFF && (b[1] & 0xE0) === 0xE0)) return ['mp3', 'audio/mpeg'];
  if (s(0, 4) === 'OggS') return ['ogg', 'audio/ogg'];
  if (s(4, 8) === 'ftyp') return ['m4a', 'audio/mp4'];
  if (b[0] === 0x1A && b[1] === 0x45 && b[2] === 0xDF && b[3] === 0xA3) return ['webm', 'audio/webm'];
  return null;
}
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8',
  '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg', '.wav': 'audio/wav', '.m4a': 'audio/mp4', '.webm': 'audio/webm', '.svg': 'image/svg+xml'
};

/* ---------- built-in SMTP client (koi npm install nahi chahiye) ---------- */
const net = require('net'), tls = require('tls');
const SMTP_PRESETS = {
  namecheap: { host: 'mail.privateemail.com', port: 465, secure: true },
  gmail: { host: 'smtp.gmail.com', port: 465, secure: true },
  outlook: { host: 'smtp.office365.com', port: 587, secure: false },
  zoho: { host: 'smtp.zoho.com', port: 465, secure: true },
  yahoo: { host: 'smtp.mail.yahoo.com', port: 465, secure: true }
};
function smtpResolve(s) {
  s = s || {};
  const dom = String(s.user || '').split('@')[1] || '', d = dom.toLowerCase();
  let k = s.provider && s.provider !== 'auto' ? s.provider : (/gmail|googlemail/.test(d) ? 'gmail' : /outlook|hotmail|office365|live\./.test(d) ? 'outlook' : /zoho/.test(d) ? 'zoho' : /yahoo/.test(d) ? 'yahoo' : s.host && !s.provider ? 'custom' : 'namecheap');
  if (k === 'custom') return { host: s.host, port: +s.port || 587, secure: !!s.secure };
  return SMTP_PRESETS[k] || SMTP_PRESETS.namecheap;
}
const smtpReady = s => !!s && ((s.user && s.pass) || (s.host && (!s.provider || s.provider === 'custom')));
const mimeWord = t => { t = String(t || '').replace(/[\r\n]+/g, ' '); if (/^[\x20-\x7e]*$/.test(t)) return t; const cp = Array.from(t), parts = []; for (let i = 0; i < cp.length; i += 24) parts.push('=?UTF-8?B?' + Buffer.from(cp.slice(i, i + 24).join(''), 'utf8').toString('base64') + '?='); return parts.join('\r\n '); };
const cleanAddr = a => String(a || '').replace(/[\r\n<>"]/g, '').trim();
async function smtpMail(cfgS, { to, subject, text, replyTo, fromName }) {
  const r = smtpResolve(cfgS), user = cleanAddr(cfgS.user), pass = String(cfgS.pass || '');
  const fromAddr = cleanAddr(user || (String(cfgS.from || '').match(/<([^>]+)>/) || [])[1] || cfgS.from), toAddr = cleanAddr(to);
  if (!r.host) throw new Error('SMTP host nahi mila');
  if (!/^[^@\s]+@[^@\s]+$/.test(toAddr) || !/^[^@\s]+@[^@\s]+$/.test(fromAddr)) throw new Error('Email address sahi nahi');
  const queue = [], waiters = []; let buf = '', closed = null, sock = null;
  const pump = () => { for (;;) { const lines = buf.split('\r\n'); let end = -1; for (let i = 0; i < lines.length - 1; i++) if (/^\d{3}( |$)/.test(lines[i])) { end = i; break; } if (end < 0) return; const resp = { code: +lines[end].slice(0, 3), lines: lines.slice(0, end + 1) }; buf = lines.slice(end + 1).join('\r\n'); const w = waiters.shift(); if (w) w.res(resp); else queue.push(resp); } };
  const attach = sk => { sock = sk; sk.setTimeout(20000, () => sk.destroy(new Error('SMTP timeout'))); sk.on('data', d => { buf += d.toString('utf8'); pump(); }); const bad = e => { closed = e || new Error('SMTP connection band ho gaya'); while (waiters.length) waiters.shift().rej(closed); }; sk.on('error', bad); sk.on('close', () => bad()); };
  const read = () => queue.length ? Promise.resolve(queue.shift()) : closed ? Promise.reject(closed) : new Promise((res, rej) => waiters.push({ res, rej }));
  const cmd = async (line, ok) => { sock.write(line + '\r\n'); const x = await read(); if (!ok.includes(x.code)) throw new Error('SMTP ' + x.code + ': ' + x.lines.join(' ').slice(4, 160)); return x; };
  const first = await new Promise((res, rej) => { const sk = r.secure ? tls.connect({ host: r.host, port: r.port, servername: r.host }) : net.connect(r.port, r.host); sk.once(r.secure ? 'secureConnect' : 'connect', () => res(sk)); sk.once('error', rej); setTimeout(() => rej(new Error('SMTP connect timeout')), 15000).unref(); });
  attach(first);
  try {
    let g = await read(); if (g.code !== 220) throw new Error('SMTP greeting ' + g.code);
    let ehlo = await cmd('EHLO pakaitechub.local', [250]);
    if (!r.secure && ehlo.lines.some(l => /STARTTLS/i.test(l))) {
      await cmd('STARTTLS', [220]);
      sock.removeAllListeners('data'); const plain = sock; buf = ''; queue.length = 0;
      const up = tls.connect({ socket: plain, servername: r.host }); await new Promise((res, rej) => { up.once('secureConnect', res); up.once('error', rej); });
      closed = null; attach(up); ehlo = await cmd('EHLO pakaitechub.local', [250]);
    }
    if (user && pass) {
      const caps = ehlo.lines.join(' ').toUpperCase();
      if (/AUTH[^\r\n]*PLAIN/.test(caps) || !/AUTH/.test(caps)) await cmd('AUTH PLAIN ' + Buffer.from('\0' + user + '\0' + pass).toString('base64'), [235]);
      else { await cmd('AUTH LOGIN', [334]); await cmd(Buffer.from(user).toString('base64'), [334]); await cmd(Buffer.from(pass).toString('base64'), [235]); }
    }
    await cmd('MAIL FROM:<' + fromAddr + '>', [250]);
    await cmd('RCPT TO:<' + toAddr + '>', [250, 251]);
    await cmd('DATA', [354]);
    const dom = fromAddr.split('@')[1] || 'localhost', name = String(fromName || '').replace(/[\r\n"<>]/g, '').trim();
    const head = ['From: ' + (name ? mimeWord(name) + ' ' : '') + '<' + fromAddr + '>', 'To: <' + toAddr + '>'].concat(replyTo && /^[^@\s]+@[^@\s]+$/.test(cleanAddr(replyTo)) ? ['Reply-To: <' + cleanAddr(replyTo) + '>'] : [], ['Subject: ' + mimeWord(subject), 'Date: ' + new Date().toUTCString(), 'Message-ID: <' + crypto.randomBytes(12).toString('hex') + '@' + dom + '>', 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64']);
    const body = Buffer.from(String(text || ''), 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n');
    sock.write(head.join('\r\n') + '\r\n\r\n' + body + '.\r\n');
    const fin = await read(); if (fin.code !== 250) throw new Error('SMTP ' + fin.code + ': ' + fin.lines.join(' ').slice(4, 160));
    try { sock.write('QUIT\r\n'); } catch (e) {}
    return true;
  } finally { try { sock.destroy(); } catch (e) {} }
}

/* ---------- email (optional) ---------- */
async function notify(lead) {
  const site = readJSON(F.site, {}), brand = site.brand || 'PAK AI TechHub';
  const to = (secrets.smtp && (secrets.smtp.to || secrets.smtp.user)) || site.email;
  const subject = (lead.via === 'expo' ? 'Expo registration — ' : 'New inquiry — ') + brand;
  const text = ['New inquiry — ' + brand, '',
    'Name: ' + lead.first + ' ' + lead.last, 'Company: ' + (lead.company || '-'), 'Job title: ' + (lead.job || '-'), 'Country: ' + (lead.country || '-'),
    'Email: ' + lead.email, 'Phone: ' + (lead.phone || '-'), 'Industry: ' + (lead.industry || '-'),
    'Stage: ' + (lead.stage || '-'), 'Interested in: ' + (lead.interests || '-'), 'Budget: ' + (lead.budget || '-'), 'Follow-up: ' + (lead.meet || '-'), 'Reaching out about: ' + (lead.reach || '-'), 'Product: ' + (lead.product || '-'), 'Via: ' + (lead.via || '-'), '', 'Message:', lead.msg || '-'].join('\n');
  try {
    if (secrets.web3key) {
      const r = await fetch('https://api.web3forms.com/submit', {
        method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, signal: AbortSignal.timeout(10000),
        body: JSON.stringify({ access_key: secrets.web3key, subject, from_name: lead.first + ' ' + lead.last, email: lead.email, message: text })
      });
      return r.ok ? { sent: true } : { sent: false, err: 'Web3Forms HTTP ' + r.status };
    }
    const s = secrets.smtp || {};
    if (smtpReady(s)) {
      await smtpMail(s, { to, subject, text, replyTo: lead.email, fromName: brand });
      return { sent: true };
    }
    return { sent: false, err: 'Email delivery configured nahi (Admin → Settings)' };
  } catch (e) { return { sent: false, err: String(e.message || e).slice(0, 200) }; }
}

/* ---------- appointments (slot engine + emails) ---------- */
const BOOK_DEF = { enabled: true, autoConfirm: true, days: [1, 2, 3, 4, 5, 6], start: '10:00', end: '18:00', slot: 30, ahead: 14, capacity: 1, notice: 2, tz: '+05:00', tzName: 'PKT', blocked: '', services: '' };
const bookingCfg = () => Object.assign({}, BOOK_DEF, (readJSON(F.site, {}) || {}).booking || {});
const pad2 = n => String(n).padStart(2, '0');
const tzMin = tz => { const m = /^([+-])(\d{1,2}):?(\d{2})$/.exec(String(tz || '').trim()); return m ? (m[1] === '-' ? -1 : 1) * (+m[2] * 60 + +m[3]) : 300; };
const hmMin = t => { const m = /^(\d{1,2}):(\d{2})$/.exec(String(t || '').trim()); return m && +m[1] < 24 && +m[2] < 60 ? +m[1] * 60 + +m[2] : null; };
const ymdOf = d => d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate());
const nowLocal = b => new Date(Date.now() + tzMin(b.tz) * 60000); // read with UTC getters = business wall-clock
const fmtTime12 = t => { const h = +t.slice(0, 2); return ((h % 12) || 12) + ':' + t.slice(3, 5) + ' ' + (h < 12 ? 'AM' : 'PM'); };
const fmtDateLong = (date, ur) => new Date(date + 'T00:00:00Z').toLocaleDateString(ur ? 'ur-PK' : 'en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const normPhone = s => { let d = String(s || '').replace(/\D/g, ''); if (/^00/.test(d)) d = d.slice(2); if (/^0\d{10}$/.test(d)) d = '92' + d.slice(1); return d; };
function slotsFor(date, b, appts) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const d = new Date(date + 'T00:00:00Z'); if (isNaN(d)) return null;
  const now = nowLocal(b), today = ymdOf(now);
  const max = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + (+b.ahead || 14)));
  if (date < today || d > max) return [];
  if (!(b.days || []).map(Number).includes(d.getUTCDay())) return [];
  if (String(b.blocked || '').split(/[,\s]+/).includes(date)) return [];
  const s = hmMin(b.start), e = hmMin(b.end), step = Math.max(10, +b.slot || 30); if (s == null || e == null) return [];
  const nowMin = now.getUTCHours() * 60 + now.getUTCMinutes() + (+b.notice || 0) * 60, cap = Math.max(1, +b.capacity || 1), out = [];
  for (let t = s; t + step <= e; t += step) {
    const label = pad2(Math.floor(t / 60)) + ':' + pad2(t % 60);
    if (date === today && t < nowMin) continue;
    if (appts.filter(a => a.date === date && a.time === label && a.status !== 'cancelled').length < cap) out.push(label);
  }
  return out;
}
const genRef = all => { const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; for (;;) { let r = 'PAK-'; for (let i = 0; i < 4; i++) r += A[crypto.randomInt(A.length)]; if (!all.some(x => x.ref === r)) return r; } };

async function smtpSend({ to, subject, text, replyTo }) {
  const s = secrets.smtp || {};
  if (!(smtpReady(s))) return { sent: false, err: 'Email set nahi (Admin → Settings → Email setup)' };
  try {
    await smtpMail(s, { to, subject, text, replyTo, fromName: (readJSON(F.site, {}).brand || 'PAK AI TechHub') });
    return { sent: true };
  } catch (e) { return { sent: false, err: String(e.message || e).slice(0, 200) }; }
}
async function deliver({ to, subject, text, replyTo, customer }) {
  try {
    if (!customer && secrets.web3key) { // Web3Forms can only mail the key owner, never a customer
      const r = await fetch('https://api.web3forms.com/submit', { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, signal: AbortSignal.timeout(10000), body: JSON.stringify({ access_key: secrets.web3key, subject, from_name: 'Website booking', email: replyTo || undefined, message: text }) });
      return r.ok ? { sent: true } : { sent: false, err: 'Web3Forms HTTP ' + r.status };
    }
    return await smtpSend({ to, subject, text, replyTo });
  } catch (e) { return { sent: false, err: String(e.message || e).slice(0, 200) }; }
}
function mailFor(a, kind) {
  const site = readJSON(F.site, {}), b = bookingCfg(), brand = site.brand || 'PAK AI TechHub', ur = a.lang === 'ur', tzl = b.tzName || ('UTC' + b.tz);
  const when = fmtDateLong(a.date, ur) + (ur ? '، ' : ', ') + fmtTime12(a.time) + ' (' + tzl + ')';
  const loc = site.location || '', mq = site.mapQuery || loc, map = mq ? 'https://www.google.com/maps/search/?api=1&query=' + encodeURIComponent(mq) : '';
  const wa = String(site.whatsapp || '').replace(/\D/g, '');
  if (kind === 'owner') return { subject: 'New appointment ' + a.ref + ' — ' + a.name, text: ['New appointment — ' + brand, '', 'Status: ' + a.status, 'Reference: ' + a.ref, 'When: ' + when, 'Name: ' + a.name, 'Phone/WhatsApp: +' + a.phone, 'Email: ' + (a.email || '-'), 'Topic: ' + (a.service || '-'), 'Note: ' + (a.note || '-'), '', 'Manage: Admin → Appointments'].join('\n') };
  const tail = ur ? ['', 'تبدیلی یا منسوخی کے لیے اس ای میل کا جواب دیں' + (wa ? ' یا واٹس ایپ کریں: +' + wa : '') + '۔', '', '— ' + brand] : ['', 'Need to change or cancel? Reply to this email' + (wa ? ' or WhatsApp us on +' + wa : '') + '.', '', '— ' + brand];
  const place = loc ? (ur ? ['مقام: ' + loc].concat(map ? ['نقشہ: ' + map] : []) : ['Location: ' + loc].concat(map ? ['Map: ' + map] : [])) : [];
  if (kind === 'cancelled') return ur
    ? { subject: brand + ' — اپائنٹمنٹ ' + a.ref + ' منسوخ', text: ['السلام علیکم ' + a.name + '،', '', 'آپ کی اپائنٹمنٹ ' + a.ref + ' (' + when + ') منسوخ کر دی گئی ہے۔ دوبارہ بکنگ کے لیے ہم سے رابطہ کریں۔'].concat(tail).join('\n') }
    : { subject: brand + ' — appointment ' + a.ref + ' cancelled', text: ['Hello ' + a.name + ',', '', 'Your appointment ' + a.ref + ' (' + when + ') has been cancelled. Please contact us to rebook.'].concat(tail).join('\n') };
  const ok = kind === 'confirmed';
  return ur
    ? { subject: brand + ' — اپائنٹمنٹ ' + (ok ? 'کنفرم' : 'کی درخواست موصول') + ' ' + a.ref, text: ['السلام علیکم ' + a.name + '،', '', ok ? 'آپ کی اپائنٹمنٹ کنفرم ہے۔' : 'آپ کی درخواست مل گئی ہے، ہم جلد تصدیق کریں گے۔', '', 'ریفرنس: ' + a.ref, 'وقت: ' + when, 'موضوع: ' + (a.service || '-')].concat(place, tail).join('\n') }
    : { subject: brand + ' — appointment ' + (ok ? 'confirmed' : 'request received') + ' ' + a.ref, text: ['Hello ' + a.name + ',', '', ok ? 'Your appointment is confirmed.' : 'We have received your request and will confirm shortly.', '', 'Reference: ' + a.ref, 'When: ' + when, 'Topic: ' + (a.service || '-')].concat(place, tail).join('\n') };
}
const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => null)]);
const ownerAddr = () => (secrets.smtp && (secrets.smtp.to || secrets.smtp.user)) || readJSON(F.site, {}).email || '';
const mailCustomer = (a, kind) => a.email ? deliver(Object.assign({ to: a.email, customer: true }, mailFor(a, kind))) : Promise.resolve(null);
const mailOwner = a => deliver(Object.assign({ to: ownerAddr(), replyTo: a.email || undefined }, mailFor(a, 'owner')));

/* ---------- pages ---------- */
function seoTags(site, origin) {
  const brand = site.brand || 'PAK AI TechHub', title = brand + ' — ' + (site.tagline || 'AI for every business, everywhere.');
  const desc = str(site.heroSub || 'Browse AI products, try before you buy, and put them to work.', 200);
  let img = site.heroImage || site.logoUrl || '';
  if (img.startsWith('/') && !img.startsWith('//')) img = origin + img; else if (!/^https?:\/\//i.test(img)) img = '';
  return '<!--SEO-->\n<title>' + escAttr(title) + '</title>\n<meta name="description" content="' + escAttr(desc) + '">\n' +
    '<meta property="og:type" content="website">\n<meta property="og:title" content="' + escAttr(title) + '">\n<meta property="og:description" content="' + escAttr(desc) + '">\n' +
    (img ? '<meta property="og:image" content="' + escAttr(img) + '">\n<meta name="twitter:card" content="summary_large_image">\n' : '<meta name="twitter:card" content="summary">\n') + '<!--/SEO-->';
}
function servePage(req, res) {
  let html;
  try { html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8'); } catch (e) { res.writeHead(500); return res.end('public/index.html missing'); }
  const site = readJSON(F.site, {});
  const origin = (String(req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http')).split(',')[0]) + '://' + (req.headers.host || 'localhost');
  const boot = '<script>window.__CFG=' + JSON.stringify(site).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029') + '</script>';
  html = html.replace('<!--BOOT-->', () => boot).replace(/<!--SEO-->[\s\S]*?<!--\/SEO-->/, () => seoTags(site, origin));
  res.writeHead(200, {
    'Content-Type': MIME['.html'], 'Cache-Control': 'no-cache',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data: blob: https:; media-src 'self' data: blob: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; connect-src 'self' https://dns.google; frame-src https://www.google.com https://maps.google.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self' mailto:"
  });
  res.end(html);
}
function serveFile(res, dir, rel, immutable) {
  const f = path.normalize(path.join(dir, rel));
  const ext = path.extname(f).toLowerCase();
  if (!f.startsWith(dir + path.sep) || rel.split(/[\\/]/).some(s => s.startsWith('.')) || !MIME[ext] || ext === '.html') { res.writeHead(404); return res.end('Not found'); }
  fs.stat(f, (e, st) => {
    if (e || !st.isFile()) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[ext], 'Content-Length': st.size, 'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache' });
    fs.createReadStream(f).pipe(res);
  });
}

/* ---------- API ---------- */
async function api(req, res, p) {
  const m = req.method, ip = clientIp(req);
  if (m !== 'GET' && p !== '/api/contact' && p !== '/api/appointments' && req.headers['x-requested-with'] !== 'admin') return json(res, 403, { error: 'Forbidden' });
  const need = () => { if (!authed(req)) { json(res, 401, { error: 'Login required' }); return false; } return true; };

  if (p === '/api/ping' && m === 'GET') return json(res, 200, { server: true, authed: authed(req) });
  if (p === '/api/config' && m === 'GET') return json(res, 200, readJSON(F.site, {}));

  if (p === '/api/login' && m === 'POST') {
    if (limited('login:' + ip, 8, 10 * 60e3)) return json(res, 429, { error: 'Too many attempts' });
    const o = await jsonBody(req, 4000);
    if (!o || typeof o.password !== 'string' || !checkPw(o.password, secrets.pw)) { await sleep(500); return json(res, 401, { error: 'Wrong password' }); }
    return json(res, 200, { ok: true }, { 'Set-Cookie': 'sess=' + mkToken() + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200' + (isHttps(req) ? '; Secure' : '') });
  }
  if (p === '/api/logout' && m === 'POST') return json(res, 200, { ok: true }, { 'Set-Cookie': 'sess=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });

  if (p === '/api/config' && m === 'PUT') {
    if (!need()) return;
    const o = await jsonBody(req, 3 * 1024 * 1024);
    if (!o || Array.isArray(o)) return json(res, 400, { error: 'Invalid JSON' });
    try {
      if (fs.existsSync(F.site)) fs.copyFileSync(F.site, path.join(BK, 'site-' + Date.now() + '.json'));
      const old = fs.readdirSync(BK).filter(n => n.startsWith('site-')).sort();
      old.slice(0, Math.max(0, old.length - 30)).forEach(n => { try { fs.unlinkSync(path.join(BK, n)); } catch (e) {} });
    } catch (e) { /* backup is best-effort */ }
    o.updatedAt = new Date().toISOString();
    writeJSON(F.site, o);
    return json(res, 200, { ok: true });
  }

  if (p === '/api/upload' && m === 'POST') {
    if (!need()) return;
    const b = await body(req, 8 * 1024 * 1024), t = sniff(b);
    if (!t) return json(res, 415, { error: 'Sirf PNG, JPG, GIF, WEBP, ICO ya MP3/WAV/OGG/M4A audio allowed hai' });
    const name = crypto.randomBytes(10).toString('hex') + '.' + t[0];
    fs.writeFileSync(path.join(UP, name), b);
    return json(res, 200, { ok: true, url: '/uploads/' + name, type: t[1] });
  }

  if (p === '/api/leads') {
    if (!need()) return;
    if (m === 'GET') return json(res, 200, readJSON(F.leads, []));
    if (m === 'DELETE') { writeJSON(F.leads, []); return json(res, 200, { ok: true }); }
  }
  if (p.startsWith('/api/leads/') && m === 'PUT') {
    if (!need()) return;
    const id = p.slice(11), o = await jsonBody(req, 4000); if (!o) return json(res, 400, { error: 'Invalid JSON' });
    const L = readJSON(F.leads, []), l = L.find(x => x.id === id); if (!l) return json(res, 404, { error: 'Not found' });
    if (typeof o.status === 'string' && ['New', 'Contacted', 'In discussion', 'Won', 'Not interested'].includes(o.status)) l.status = o.status;
    if (typeof o.note === 'string') l.note = str(o.note, 500);
    writeJSON(F.leads, L); return json(res, 200, { ok: true });
  }

  if (p === '/api/settings') {
    if (!need()) return;
    if (m === 'GET') { const s = secrets.smtp || {}; const rs = smtpResolve(s); return json(res, 200, { smtp: { host: s.host || '', port: s.port || 587, secure: !!s.secure, user: s.user || '', from: s.from || '', to: s.to || '', provider: s.provider || 'auto', passSet: !!s.pass, resolved: rs.host + ':' + rs.port + (rs.secure ? ' (SSL)' : ' (STARTTLS)') }, web3keySet: !!secrets.web3key }); }
    if (m === 'PUT') {
      const o = await jsonBody(req, 8000); if (!o) return json(res, 400, { error: 'Invalid JSON' });
      const s = o.smtp || {}, cur = secrets.smtp || {};
      if (o.smtp) secrets.smtp = { host: str(s.host, 200), port: +s.port || 587, secure: !!s.secure, user: str(s.user, 200), pass: s.pass ? str(s.pass, 200) : (cur.pass || ''), from: str(s.from, 200), to: str(s.to, 200), provider: ['auto', 'namecheap', 'gmail', 'outlook', 'zoho', 'yahoo', 'custom'].includes(s.provider) ? s.provider : 'auto' };
      if (o.clearWeb3) secrets.web3key = ''; else if (typeof o.web3key === 'string' && o.web3key.trim()) secrets.web3key = str(o.web3key, 100);
      saveSecrets(); return json(res, 200, { ok: true });
    }
  }
  if (p === '/api/password' && m === 'PUT') {
    if (!need()) return;
    const o = await jsonBody(req, 2000);
    if (!o || !checkPw(String(o.current || ''), secrets.pw)) { await sleep(400); return json(res, 400, { error: 'Current password galat hai' }); }
    if (typeof o.next !== 'string' || o.next.length < 8) return json(res, 400, { error: 'Naya password kam az kam 8 characters ka ho' });
    secrets.pw = hashPw(o.next); saveSecrets(); return json(res, 200, { ok: true });
  }
  if (p === '/api/test-email' && m === 'POST') {
    if (!need()) return;
    const r = await notify({ first: 'Test', last: 'Message', email: (secrets.smtp && (secrets.smtp.to || secrets.smtp.user)) || 'test@example.com', msg: 'This is a test email from your admin panel.', via: 'admin-test' });
    return json(res, 200, r);
  }

  if (p === '/api/slots' && m === 'GET') {
    if (limited('slots:' + ip, 90, 60e3)) return json(res, 429, { error: 'Too many requests' });
    const date = new URL(req.url, 'http://x').searchParams.get('date') || '', b = bookingCfg();
    const s = b.enabled === false ? [] : slotsFor(date, b, readJSON(F.appts, []));
    return s ? json(res, 200, { date, slots: s }) : json(res, 400, { error: 'Invalid date' });
  }
  if (p === '/api/appointments' && m === 'POST') {
    const o = await jsonBody(req, 10000);
    if (!o) return json(res, 400, { error: 'Invalid request' });
    if (o.website) return json(res, 200, { ok: true, ref: 'PAK-0000', status: 'pending' }); // honeypot
    if (limited('appt:' + ip, 6, 10 * 60e3)) return json(res, 429, { error: 'Bohat zyada requests — thori der baad try karein' });
    const b = bookingCfg(); if (b.enabled === false) return json(res, 403, { error: 'Booking band hai' });
    const a = { id: crypto.randomUUID(), createdAt: new Date().toISOString(), status: b.autoConfirm === false ? 'pending' : 'confirmed', lang: o.lang === 'ur' ? 'ur' : 'en',
      name: str(o.name, 80), phone: normPhone(o.phone), email: str(o.email, 120), service: str(o.service, 120), note: str(o.note, 500), date: str(o.date, 10), time: str(o.time, 5) };
    if (a.name.length < 2 || a.phone.length < 7 || a.phone.length > 15 || (a.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(a.email))) return json(res, 400, { error: 'Naam, sahi phone number aur (agar diya ho) sahi email zaroori hai' });
    const all = readJSON(F.appts, []), free = slotsFor(a.date, b, all);   // no await between check and write => no double booking
    if (!free || !free.includes(a.time)) return json(res, 409, { error: 'Yeh waqt dastiyab nahi' });
    a.ref = genRef(all); all.unshift(a); writeJSON(F.appts, all.slice(0, 5000));
    const r = await withTimeout(Promise.all([mailOwner(a), mailCustomer(a, a.status)]), 8000);
    try { const cur = readJSON(F.appts, []), x = cur.find(y => y.id === a.id); if (x) { x.mail = { owner: r ? (r[0].sent ? 'sent' : 'failed') : 'pending', customer: !a.email ? 'none' : (r ? (r[1] && r[1].sent ? 'sent' : 'failed') : 'pending') }; writeJSON(F.appts, cur); } } catch (e) {}
    return json(res, 200, { ok: true, ref: a.ref, status: a.status, emailedCustomer: !!(r && r[1] && r[1].sent) });
  }
  if (p === '/api/appointments' && m === 'GET') { if (!need()) return; return json(res, 200, readJSON(F.appts, [])); }
  if (p.startsWith('/api/appointments/') && (m === 'PUT' || m === 'DELETE')) {
    if (!need()) return;
    const id = p.slice(18), all = readJSON(F.appts, []), i = all.findIndex(x => x.id === id);
    if (i < 0) return json(res, 404, { error: 'Not found' });
    if (m === 'DELETE') { all.splice(i, 1); writeJSON(F.appts, all); return json(res, 200, { ok: true }); }
    const o = await jsonBody(req, 2000);
    if (!o || !['pending', 'confirmed', 'cancelled', 'done'].includes(o.status)) return json(res, 400, { error: 'Invalid status' });
    const a = all[i], changed = a.status !== o.status; a.status = o.status; writeJSON(F.appts, all);
    let emailed = null;
    if (changed && a.email && (o.status === 'confirmed' || o.status === 'cancelled')) { const r = await withTimeout(mailCustomer(a, o.status), 8000); emailed = !!(r && r.sent); }
    return json(res, 200, { ok: true, emailed });
  }

  if (p === '/api/contact' && m === 'POST') {
    if (limited('contact:' + ip, 40, 10 * 60e3)) return json(res, 429, { error: 'Bohat zyada requests — thori der baad try karein' });
    const o = await jsonBody(req, 20000);
    if (!o) return json(res, 400, { error: 'Invalid request' });
    if (o.website) return json(res, 200, { ok: true }); // honeypot
    const lead = { id: crypto.randomUUID(), at: new Date().toISOString(), via: str(o.via, 20) || 'email' };
    ['first', 'last', 'job', 'country', 'email', 'phone', 'industry', 'reach', 'product', 'company', 'stage', 'budget', 'meet'].forEach(k => lead[k] = str(o[k], 200));
    lead.interests = str(o.interests, 600); lead.status = 'New';
    lead.msg = str(o.msg, 3000);
    if (!lead.first || !lead.last || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(lead.email)) return json(res, 400, { error: 'Naam aur sahi email zaroori hai' });
    const L = readJSON(F.leads, []); L.unshift(lead); writeJSON(F.leads, L.slice(0, 2000));
    const r = await notify(lead);
    return json(res, 200, { ok: true, emailed: r.sent });
  }
  return json(res, 404, { error: 'Not found' });
}

/* ---------- server ---------- */
const server = http.createServer(async (req, res) => {
  try {
    res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY'); res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    let p; try { p = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch (e) { res.writeHead(400); return res.end('Bad request'); }
    if (p.startsWith('/api/')) return await api(req, res, p);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    if (p.startsWith('/uploads/')) return serveFile(res, UP, p.slice(9), true);
    if (p === '/' || p === '/index.html') return servePage(req, res);
    return serveFile(res, PUB, p.slice(1), false);
  } catch (e) {
    if (e && e.code !== 413) console.error(e);
    if (!res.headersSent) json(res, e && e.code === 413 ? 413 : 500, { error: e && e.code === 413 ? 'File bohat bari hai' : 'Server error' }); else res.end();
  }
});
server.listen(PORT, HOST, () => console.log('PAK AI TechHub running → http://localhost:' + PORT + '   (data folder: ' + DATA + ')'));
