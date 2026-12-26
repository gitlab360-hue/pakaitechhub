/* Pak Ai Tec Hub — Cloudflare Pages "advanced mode" worker (_worker.js): handles /api/* and /uploads/*, everything else is static.
   Storage: Cloudflare D1 (binding name: DB). Admin password: environment variable ADMIN_PASSWORD.
   Email: built-in SMTP client over cloudflare:sockets (Namecheap Private Email, Gmail, Outlook, Zoho...). */
import { connect } from 'cloudflare:sockets';

const enc = new TextEncoder(), dec = new TextDecoder();
const str = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
const b64u = s => b64(enc.encode(s));
const b64url = u8 => b64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };

/* ---------- D1 ---------- */
let schemaP = null;
function ready(db) {
  if (!schemaP) schemaP = db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)'),
    db.prepare('CREATE TABLE IF NOT EXISTS leads (id TEXT PRIMARY KEY, at TEXT, j TEXT)'),
    db.prepare('CREATE TABLE IF NOT EXISTS appts (id TEXT PRIMARY KEY, at TEXT, d TEXT, t TEXT, j TEXT)'),
    db.prepare('CREATE TABLE IF NOT EXISTS files (name TEXT PRIMARY KEY, type TEXT, b64 TEXT)'),
    db.prepare('CREATE TABLE IF NOT EXISTS vchunks (name TEXT, i INTEGER, b64 TEXT, PRIMARY KEY(name,i))'),
    db.prepare('CREATE TABLE IF NOT EXISTS hits (day TEXT, at INTEGER, vid TEXT, kind TEXT, path TEXT, first INTEGER, src TEXT, ref TEXT, camp TEXT, country TEXT, city TEXT, device TEXT, browser TEXT, os TEXT)'),
    db.prepare('CREATE INDEX IF NOT EXISTS hits_day ON hits(day)')
  ]).catch(e => { schemaP = null; throw e; });
  return schemaP;
}
async function kvGet(db, k, def) { const r = await db.prepare('SELECT v FROM kv WHERE k=?').bind(k).first(); if (!r) return def; try { return JSON.parse(r.v); } catch (e) { return def; } }
const kvSet = (db, k, o) => db.prepare('INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, JSON.stringify(o)).run();

/* ---------- sessions (signed cookie; key derived from ADMIN_PASSWORD) ---------- */
async function hmac(key, data) { const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(data))); }
const safeEq = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i]; return r === 0; };
async function pwOk(env, p) { if (!env.ADMIN_PASSWORD) return false; const a = await hmac('pw', String(p)), b = await hmac('pw', String(env.ADMIN_PASSWORD)); return safeEq(a, b); }
async function mkToken(env) { const p = b64url(enc.encode(JSON.stringify({ exp: Date.now() + 12 * 3600e3 }))); return p + '.' + b64url(await hmac('sess:' + env.ADMIN_PASSWORD, p)); }
async function authed(req, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const c = (req.headers.get('cookie') || '').split(';').map(s => s.trim()).find(s => s.startsWith('sess='));
  if (!c) return false; const [p, s] = c.slice(5).split('.'); if (!p || !s) return false;
  const e = b64url(await hmac('sess:' + env.ADMIN_PASSWORD, p)); if (e.length !== s.length || !safeEq(enc.encode(e), enc.encode(s))) return false;
  try { return JSON.parse(dec.decode(fromB64url(p))).exp > Date.now(); } catch (x) { return false; }
}

/* ---------- rate limit (per isolate; also use Cloudflare WAF rate limiting if you like) ---------- */
const hits = new Map();
function limited(key, max, winMs) { const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < winMs); a.push(now); hits.set(key, a); if (hits.size > 3000) hits.clear(); return a.length > max; }

const json = (code, o, extra) => new Response(JSON.stringify(o), { status: code, headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, extra || {}) });
async function jsonBody(req, max) { try { const t = await req.text(); if (t.length > max) throw Object.assign(new Error('too large'), { code: 413 }); const o = JSON.parse(t); return o && typeof o === 'object' ? o : null; } catch (e) { if (e.code === 413) throw e; return null; } }

/* ---------- analytics (no cookies, IP is never stored) ---------- */
const BOT_UA = /bot|crawl|spider|slurp|preview|lighthouse|headless|curl|wget|python|monitor|facebookexternalhit/i;
const pkDay = t => new Date(t + 5 * 3600e3).toISOString().slice(0, 10);   /* Pakistan time */
function srcName(ref, utm, own) {
  if (utm) return utm.charAt(0).toUpperCase() + utm.slice(1, 40);
  let h = ''; try { h = new URL(ref).hostname.replace(/^www\./, '').toLowerCase(); } catch (e) { return 'Direct'; }
  if (!h || h === own.replace(/^www\./, '')) return 'Direct';
  const M = [[/chatgpt|openai/, 'ChatGPT'], [/perplexity/, 'Perplexity'], [/claude\.ai/, 'Claude'], [/gemini\.google/, 'Gemini'], [/copilot/, 'Copilot'], [/(^|\.)google\./, 'Google'], [/bing\./, 'Bing'], [/duckduckgo/, 'DuckDuckGo'], [/yahoo\./, 'Yahoo'],
    [/facebook|(^|\.)fb\./, 'Facebook'], [/instagram/, 'Instagram'], [/linkedin|lnkd\.in/, 'LinkedIn'], [/youtube|youtu\.be/, 'YouTube'], [/whatsapp|wa\.me/, 'WhatsApp'], [/(^|\.)t\.co$|twitter|(^|\.)x\.com$/, 'X (Twitter)'], [/tiktok/, 'TikTok']];
  const f = M.find(x => x[0].test(h)); return f ? f[1] : h.slice(0, 60);
}
function uaInfo(u) {
  return {
    device: /ipad|tablet/i.test(u) ? 'Tablet' : /mobi|android|iphone/i.test(u) ? 'Mobile' : 'Desktop',
    browser: /edg/i.test(u) ? 'Edge' : /opr|opera/i.test(u) ? 'Opera' : /samsungbrowser/i.test(u) ? 'Samsung' : /firefox|fxios/i.test(u) ? 'Firefox' : /chrome|crios/i.test(u) ? 'Chrome' : /safari/i.test(u) ? 'Safari' : 'Other',
    os: /windows/i.test(u) ? 'Windows' : /android/i.test(u) ? 'Android' : /iphone|ipad|ipod/i.test(u) ? 'iOS' : /mac os/i.test(u) ? 'macOS' : /linux/i.test(u) ? 'Linux' : 'Other'
  };
}
async function addHit(db, req, env, o, ip, host) {
  const ua = req.headers.get('user-agent') || ''; if (BOT_UA.test(ua)) return;
  const now = Date.now(), day = pkDay(now), cf = req.cf || {}, U = uaInfo(ua);
  const vid = b64url(await hmac('visit:' + (env.ADMIN_PASSWORD || 'x'), day + '|' + ip + '|' + ua)).slice(0, 16);
  const ev = o.t === 'event', first = !ev && o.f ? 1 : 0;
  let ref = ''; try { const r = new URL(str(o.r, 300)); if (r.hostname.replace(/^www\./, '') !== host.replace(/^www\./, '')) ref = r.hostname + r.pathname.slice(0, 80); } catch (e) { }
  await db.prepare('INSERT INTO hits(day,at,vid,kind,path,first,src,ref,camp,country,city,device,browser,os) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .bind(day, now, vid, ev ? str(o.e, 20) : 'view', str(o.p, 120) || '/', first, first ? srcName(str(o.r, 300), str(o.us, 40), host) : '', first ? ref : '', first ? str(o.uc, 60) : '',
      str(cf.country, 4) || '??', str(cf.city, 60), U.device, U.browser, U.os).run();
  if (Math.random() < 0.002) await db.prepare('DELETE FROM hits WHERE at<?').bind(now - 400 * 864e5).run();
}
async function stats(db, days) {
  const since = pkDay(Date.now() - (days - 1) * 864e5), q = async (sql) => (await db.prepare(sql).bind(since).all()).results;
  const V = "FROM hits WHERE day>=? AND kind='view'";
  const top = (col, extra) => q(`SELECT ${col} AS k, COUNT(DISTINCT vid) AS v, COUNT(*) AS n ${V} ${extra || ''} GROUP BY ${col} ORDER BY v DESC, n DESC LIMIT 15`);
  const [total, daily, pages, sources, refs, camps, countries, cities, devices, browsers, os, events, hours, recent] = await Promise.all([
    q(`SELECT COUNT(DISTINCT vid) AS v, COUNT(*) AS n ${V}`),
    q(`SELECT day AS k, COUNT(DISTINCT vid) AS v, COUNT(*) AS n ${V} GROUP BY day ORDER BY day`),
    top('path'), top('src', 'AND first=1'), top('ref', "AND ref<>''"), top('camp', "AND camp<>''"), top('country'), top('city', "AND city<>''"), top('device'), top('browser'), top('os'),
    q("SELECT kind AS k, COUNT(DISTINCT vid) AS v, COUNT(*) AS n FROM hits WHERE day>=? AND kind<>'view' GROUP BY kind ORDER BY n DESC"),
    q(`SELECT CAST(((at/1000+18000)%86400)/3600 AS INTEGER) AS k, COUNT(DISTINCT vid) AS v, COUNT(*) AS n ${V} GROUP BY k ORDER BY k`),
    q(`SELECT at, path, src, country, city, device, browser ${V} AND first=1 ORDER BY at DESC LIMIT 40`)
  ]);
  const cnt = async t => (await db.prepare(`SELECT COUNT(*) AS n FROM ${t} WHERE at>=?`).bind(new Date(Date.parse(since + 'T00:00:00Z') - 5 * 3600e3).toISOString()).first()).n;
  const s2 = pkDay(Date.now() - (2 * days - 1) * 864e5), utc = d => new Date(Date.parse(d + 'T00:00:00Z') - 5 * 3600e3).toISOString();
  const prev = await db.prepare("SELECT COUNT(DISTINCT vid) AS v, COUNT(*) AS n FROM hits WHERE day>=? AND day<? AND kind='view'").bind(s2, since).first();
  const pc = await db.prepare("SELECT COUNT(*) AS n FROM hits WHERE day>=? AND day<? AND kind IN ('whatsapp','phone','email')").bind(s2, since).first();
  for (const t of ['leads', 'appts']) prev[t] = (await db.prepare(`SELECT COUNT(*) AS n FROM ${t} WHERE at>=? AND at<?`).bind(utc(s2), utc(since)).first()).n;
  prev.clicks = pc.n;
  const online = (await db.prepare('SELECT COUNT(DISTINCT vid) AS n FROM hits WHERE at>?').bind(Date.now() - 5 * 60e3).first()).n;
  return { prev, online, since, today: pkDay(Date.now()), total: total[0] || { v: 0, n: 0 }, daily, pages, sources, refs, camps, countries, cities, devices, browsers, os, events, hours, recent, leads: await cnt('leads'), appts: await cnt('appts') };
}

/* ---------- uploads: only real images / audio (checked by file signature) ---------- */
function sniff(b) {
  if (b.length < 12) return null;
  const s = (a, z) => String.fromCharCode.apply(null, b.subarray(a, z));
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

/* ---------- SMTP over cloudflare:sockets ---------- */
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
const mimeWord = t => { t = String(t || '').replace(/[\r\n]+/g, ' '); if (/^[\x20-\x7e]*$/.test(t)) return t; const cp = Array.from(t), parts = []; for (let i = 0; i < cp.length; i += 24) parts.push('=?UTF-8?B?' + b64u(cp.slice(i, i + 24).join('')) + '?='); return parts.join('\r\n '); };
const cleanAddr = a => String(a || '').replace(/[\r\n<>"]/g, '').trim();
async function smtpMail(cfgS, { to, subject, text, replyTo, fromName }) {
  const r = smtpResolve(cfgS), user = cleanAddr(cfgS.user), pass = String(cfgS.pass || '');
  const fromAddr = cleanAddr(user || (String(cfgS.from || '').match(/<([^>]+)>/) || [])[1] || cfgS.from), toAddr = cleanAddr(to);
  if (!r.host) throw new Error('SMTP host nahi mila');
  if (!/^[^@\s]+@[^@\s]+$/.test(toAddr) || !/^[^@\s]+@[^@\s]+$/.test(fromAddr)) throw new Error('Email address sahi nahi');
  const sock = connect({ hostname: r.host, port: r.port }, { secureTransport: r.secure ? 'on' : 'starttls', allowHalfOpen: false });
  let w = sock.writable.getWriter(), rd = sock.readable.getReader(), buf = '';
  const timeout = (p, ms, what) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('SMTP timeout ' + what)), ms))]);
  const readResp = async () => {
    for (;;) {
      const lines = buf.split('\r\n'); let end = -1;
      for (let i = 0; i < lines.length - 1; i++) if (/^\d{3}( |$)/.test(lines[i])) { end = i; break; }
      if (end >= 0) { const resp = { code: +lines[end].slice(0, 3), lines: lines.slice(0, end + 1) }; buf = lines.slice(end + 1).join('\r\n'); return resp; }
      const { value, done } = await timeout(rd.read(), 20000, 'read'); if (done) throw new Error('SMTP connection band ho gaya');
      buf += dec.decode(value, { stream: true });
    }
  };
  const send = s => w.write(enc.encode(s));
  const cmd = async (line, ok) => { await send(line + '\r\n'); const x = await readResp(); if (!ok.includes(x.code)) throw new Error('SMTP ' + x.code + ': ' + x.lines.join(' ').slice(4, 160)); return x; };
  try {
    const g = await readResp(); if (g.code !== 220) throw new Error('SMTP greeting ' + g.code);
    let ehlo = await cmd('EHLO pakaitechub.local', [250]);
    if (!r.secure && ehlo.lines.some(l => /STARTTLS/i.test(l))) {
      await cmd('STARTTLS', [220]);
      w.releaseLock(); rd.releaseLock(); const t = sock.startTls({ expectedServerHostname: r.host }); w = t.writable.getWriter(); rd = t.readable.getReader(); buf = '';
      ehlo = await cmd('EHLO pakaitechub.local', [250]);
    }
    if (user && pass) {
      const caps = ehlo.lines.join(' ').toUpperCase();
      if (/AUTH[^\r\n]*PLAIN/.test(caps) || !/AUTH/.test(caps)) await cmd('AUTH PLAIN ' + b64u('\0' + user + '\0' + pass), [235]);
      else { await cmd('AUTH LOGIN', [334]); await cmd(b64u(user), [334]); await cmd(b64u(pass), [235]); }
    }
    await cmd('MAIL FROM:<' + fromAddr + '>', [250]);
    await cmd('RCPT TO:<' + toAddr + '>', [250, 251]);
    await cmd('DATA', [354]);
    const dom = fromAddr.split('@')[1] || 'localhost', name = String(fromName || '').replace(/[\r\n"<>]/g, '').trim();
    const head = ['From: ' + (name ? mimeWord(name) + ' ' : '') + '<' + fromAddr + '>', 'To: <' + toAddr + '>'].concat(replyTo && /^[^@\s]+@[^@\s]+$/.test(cleanAddr(replyTo)) ? ['Reply-To: <' + cleanAddr(replyTo) + '>'] : [], ['Subject: ' + mimeWord(subject), 'Date: ' + new Date().toUTCString(), 'Message-ID: <' + crypto.randomUUID() + '@' + dom + '>', 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64']);
    const bodyB = b64u(String(text || '')).replace(/.{1,76}/g, '$&\r\n');
    await send(head.join('\r\n') + '\r\n\r\n' + bodyB + '.\r\n');
    const fin = await readResp(); if (fin.code !== 250) throw new Error('SMTP ' + fin.code + ': ' + fin.lines.join(' ').slice(4, 160));
    try { await send('QUIT\r\n'); } catch (e) {}
    return true;
  } finally { try { sock.close(); } catch (e) {} }
}

/* ---------- booking engine (same as server.js) ---------- */
const BOOK_DEF = { enabled: true, autoConfirm: true, days: [1, 2, 3, 4, 5, 6], start: '10:00', end: '18:00', slot: 30, ahead: 14, capacity: 1, notice: 2, tz: '+05:00', tzName: 'PKT', blocked: '', services: '' };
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
const genRef = all => { const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; for (;;) { let r = 'PAK-'; for (let i = 0; i < 4; i++) r += A[crypto.getRandomValues(new Uint32Array(1))[0] % A.length]; if (!all.some(x => x.ref === r)) return r; } };
function mailFor(a, kind, site, b) {
  const brand = site.brand || 'Pak Ai Tec Hub', ur = a.lang === 'ur', tzl = b.tzName || ('UTC' + b.tz);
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

/* ---------- email helpers ---------- */
const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => null)]);
async function getSecrets(db) { const s = await kvGet(db, 'secrets', null); return s && typeof s === 'object' ? s : { smtp: {}, web3key: '' }; }
async function deliver(S, site, { to, subject, text, replyTo, customer }) {
  try {
    if (!customer && S.web3key) {
      const r = await fetch('https://api.web3forms.com/submit', { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ access_key: S.web3key, subject, from_name: 'Website', email: replyTo || undefined, message: text }) });
      return r.ok ? { sent: true } : { sent: false, err: 'Web3Forms HTTP ' + r.status };
    }
    const s = S.smtp || {};
    if (!smtpReady(s)) return { sent: false, err: 'Email set nahi (Admin → Settings → Email setup)' };
    await smtpMail(s, { to, subject, text, replyTo, fromName: site.brand || 'Pak Ai Tec Hub' });
    return { sent: true };
  } catch (e) { return { sent: false, err: String(e.message || e).slice(0, 200) }; }
}
async function notify(S, site, lead) {
  const brand = site.brand || 'Pak Ai Tec Hub', to = (S.smtp && (S.smtp.to || S.smtp.user)) || site.email;
  const subject = (lead.via === 'expo' ? 'Expo registration — ' : 'New inquiry — ') + brand;
  const text = ['New inquiry — ' + brand, '',
    'Name: ' + lead.first + ' ' + lead.last, 'Company: ' + (lead.company || '-'), 'Job title: ' + (lead.job || '-'), 'Country: ' + (lead.country || '-'),
    'Email: ' + lead.email, 'Phone: ' + (lead.phone || '-'), 'Industry: ' + (lead.industry || '-'),
    'Stage: ' + (lead.stage || '-'), 'Interested in: ' + (lead.interests || '-'), 'Budget: ' + (lead.budget || '-'), 'Follow-up: ' + (lead.meet || '-'), 'Reaching out about: ' + (lead.reach || '-'), 'Product: ' + (lead.product || '-'), 'Via: ' + (lead.via || '-'), '', 'Message:', lead.msg || '-'].join('\n');
  return deliver(S, site, { to, subject, text, replyTo: lead.email });
}


function leadConfirm(site, lead) {
  const brand = site.brand || 'Pak Ai Tec Hub', expo = lead.via === 'expo', wa = String(site.whatsapp || '').replace(/\D/g, '');
  const ev = [site.expoEvent, site.expoDates, site.expoVenue].filter(Boolean).join(' · ');
  const rows = [lead.company ? 'Company: ' + lead.company : '', lead.interests ? 'Interested in: ' + lead.interests : '', lead.meet ? 'Preferred follow-up: ' + lead.meet : '', lead.phone ? 'Phone: ' + lead.phone : ''].filter(Boolean);
  return { subject: brand + ' — we received your ' + (expo ? 'registration' : 'message'),
    text: ['Hello ' + lead.first + ',', '', 'Thank you for ' + (expo ? 'registering with ' : 'contacting ') + brand + '.' + (expo && ev ? ' (' + ev + ')' : ''), 'We have received your details and our team will get back to you shortly.'].concat(rows.length ? ['', 'What you sent us:'].concat(rows) : [], ['', 'If anything needs correcting, just reply to this email' + (wa ? ' or WhatsApp us on +' + wa : '') + '.', '', '— ' + brand]).join('\n') };
}

/* video: fixed 900 KB chunks, max 36 chunks (~31 MB) */
const VCH = 900 * 1024, VMAXC = 36;
function vsniff(b) {
  if (b.length < 12) return null;
  const s = (a, z) => String.fromCharCode.apply(null, b.subarray(a, z));
  if (s(4, 8) === 'ftyp') return s(8, 12) === 'M4A ' ? null : ['mp4', 'video/mp4'];
  if (b[0] === 0x1A && b[1] === 0x45 && b[2] === 0xDF && b[3] === 0xA3) return ['webm', 'video/webm'];
  return null;
}
/* ---------- main handler ---------- */
async function handle(context) {
  const { request: req, env } = context, url = new URL(req.url), p = decodeURIComponent(url.pathname), m = req.method;
  const ip = req.headers.get('cf-connecting-ip') || '';
  try {
    if (!env.DB) return json(503, { error: 'D1 database binding "DB" set nahi (README: Cloudflare setup)' });
    await ready(env.DB);
    const db = env.DB;

    if (p.startsWith('/uploads/')) {
      const nm = p.slice(9), f = await db.prepare('SELECT type,b64 FROM files WHERE name=?').bind(nm).first();
      if (!f) return new Response('Not found', { status: 404 });
      const H = { 'Content-Type': f.type, 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' };
      if (f.b64.startsWith('V:')) {            /* chunked video: V:<size>:<chunks>:<chunkBytes> */
        const [, sz, cn, ch] = f.b64.split(':').map((x, i) => i ? +x : x);
        H['Accept-Ranges'] = 'bytes';
        let a = 0, z = sz - 1, st = 200;
        const rg = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get('range') || '');
        if (rg && (rg[1] || rg[2])) {
          if (rg[1]) { a = +rg[1]; if (rg[2]) z = Math.min(z, +rg[2]); } else { a = Math.max(0, sz - +rg[2]); }
          if (a > z || a >= sz) return new Response(null, { status: 416, headers: { 'Content-Range': 'bytes */' + sz } });
          st = 206; H['Content-Range'] = 'bytes ' + a + '-' + z + '/' + sz;
        }
        H['Content-Length'] = String(z - a + 1);
        if (m === 'HEAD') return new Response(null, { status: st, headers: H });
        let ci = Math.floor(a / ch);
        const body = new ReadableStream({
          async pull(c) {
            if (ci * ch > z || ci >= cn) { c.close(); return; }
            const r = await db.prepare('SELECT b64 FROM vchunks WHERE name=? AND i=?').bind(nm.replace(/\.\w+$/, ''), ci).first();
            if (!r) { c.error(new Error('chunk missing')); return; }
            const bin = atob(r.b64), u = new Uint8Array(bin.length); for (let k = 0; k < bin.length; k++) u[k] = bin.charCodeAt(k);
            const s0 = Math.max(0, a - ci * ch), e0 = Math.min(u.length, z - ci * ch + 1);
            c.enqueue(u.subarray(s0, e0)); ci++;
          }
        });
        return new Response(body, { status: st, headers: H });
      }
      const bin = atob(f.b64), u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
      return new Response(u, { headers: H });
    }
    if (!p.startsWith('/api/')) return new Response('Not found', { status: 404 });
    if (m !== 'GET' && p !== '/api/contact' && p !== '/api/appointments' && p !== '/api/hit' && req.headers.get('x-requested-with') !== 'admin') return json(403, { error: 'Forbidden' });
    const isAdmin = await authed(req, env);
    const need = () => isAdmin ? null : json(401, { error: 'Login required' });
    const secure = url.protocol === 'https:';

    if (p === '/api/ping' && m === 'GET') return json(200, { server: true, cloud: true, authed: isAdmin, pwSet: !!env.ADMIN_PASSWORD });
    if (p === '/api/hit' && m === 'POST') {
      if (!isAdmin && !limited('hit:' + ip, 120, 10 * 60e3)) { const o = await jsonBody(req, 2000); if (o) await addHit(db, req, env, o, ip, url.hostname).catch(() => {}); }
      return new Response(null, { status: 204 });
    }
    if (p === '/api/stats' && m === 'GET') { const d = need(); if (d) return d; return json(200, await stats(db, Math.min(365, Math.max(1, +url.searchParams.get('days') || 30)))); }
    if (p === '/api/config' && m === 'GET') return json(200, await kvGet(db, 'site', {}), { 'Cache-Control': 'no-store' });

    if (p === '/api/login' && m === 'POST') {
      if (limited('login:' + ip, 8, 10 * 60e3)) return json(429, { error: 'Too many attempts' });
      if (!env.ADMIN_PASSWORD) return json(500, { error: 'Cloudflare mein ADMIN_PASSWORD set nahi (Settings → Variables and Secrets)' });
      const o = await jsonBody(req, 4000);
      if (!o || typeof o.password !== 'string' || !(await pwOk(env, o.password))) { await sleep(500); return json(401, { error: 'Wrong password' }); }
      return json(200, { ok: true }, { 'Set-Cookie': 'sess=' + (await mkToken(env)) + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200' + (secure ? '; Secure' : '') });
    }
    if (p === '/api/logout' && m === 'POST') return json(200, { ok: true }, { 'Set-Cookie': 'sess=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });

    if (p === '/api/config' && m === 'PUT') {
      const d = need(); if (d) return d;
      const t = await req.text(); if (t.length > 1.8 * 1024 * 1024) return json(413, { error: 'Config bohat bari hai (images upload karke link use karein)' });
      let o; try { o = JSON.parse(t); } catch (e) { o = null; }
      if (!o || typeof o !== 'object' || Array.isArray(o)) return json(400, { error: 'Invalid JSON' });
      try {
        const old = await kvGet(db, 'site', null); if (old) await kvSet(db, 'bak:' + String(Date.now()), old);
        const keys = (await db.prepare("SELECT k FROM kv WHERE k LIKE 'bak:%' ORDER BY k").all()).results.map(r => r.k);
        for (const k of keys.slice(0, Math.max(0, keys.length - 20))) await db.prepare('DELETE FROM kv WHERE k=?').bind(k).run();
      } catch (e) { /* backup best-effort */ }
      o.updatedAt = new Date().toISOString();
      await kvSet(db, 'site', o);
      return json(200, { ok: true });
    }

    if (p === '/api/upload' && m === 'POST') {
      const d = need(); if (d) return d;
      const ab = await req.arrayBuffer(); if (ab.byteLength > 1.4 * 1024 * 1024) return json(413, { error: 'File 1.4 MB se choti honi chahiye (image compress karein)' });
      const b = new Uint8Array(ab), t = sniff(b);
      if (!t) return json(415, { error: 'Sirf PNG, JPG, GIF, WEBP, ICO ya MP3/WAV/OGG/M4A audio allowed hai' });
      const name = b64url(crypto.getRandomValues(new Uint8Array(10))).replace(/[-_]/g, 'x') + '.' + t[0];
      await db.prepare('INSERT INTO files(name,type,b64) VALUES(?,?,?)').bind(name, t[1], b64(b)).run();
      return json(200, { ok: true, url: '/uploads/' + name, type: t[1] });
    }

    /* ----- video upload in chunks (admin only): up to ~30 MB mp4 / webm ----- */
    if (p === '/api/upload-video' && m === 'POST') {
      const d = need(); if (d) return d;
      const id = url.searchParams.get('id') || '', i = +url.searchParams.get('i'), n = +url.searchParams.get('n');
      if (!/^[a-f0-9]{16}$/.test(id) || !Number.isInteger(i) || !Number.isInteger(n) || i < 0 || n < 1 || n > VMAXC || i >= n) return json(400, { error: 'Bad chunk' });
      const ab = await req.arrayBuffer(); if (ab.byteLength > VCH || ab.byteLength < 1) return json(413, { error: 'Chunk size galat' });
      const b = new Uint8Array(ab);
      if (i === 0) { const t = vsniff(b); if (!t) return json(415, { error: 'Sirf MP4 (H.264) ya WEBM video allowed hai' }); }
      await db.prepare('INSERT INTO vchunks(name,i,b64) VALUES(?,?,?) ON CONFLICT(name,i) DO UPDATE SET b64=excluded.b64').bind(id, i, b64(b)).run();
      return json(200, { ok: true });
    }
    if (p === '/api/video/finish' && m === 'POST') {
      const d = need(); if (d) return d;
      const o = await jsonBody(req, 2000); const id = o && String(o.id || ''), n = o && +o.n, size = o && +o.size;
      if (!id || !/^[a-f0-9]{16}$/.test(id) || !Number.isInteger(n) || n < 1 || n > VMAXC || !Number.isInteger(size)) return json(400, { error: 'Bad request' });
      const rows = (await db.prepare('SELECT i, length(b64) AS l FROM vchunks WHERE name=? ORDER BY i').bind(id).all()).results;
      if (rows.length !== n || rows.some((r, k) => r.i !== k)) return json(400, { error: 'Kuch chunks missing hain — dobara upload karein' });
      const first = await db.prepare('SELECT b64 FROM vchunks WHERE name=? AND i=0').bind(id).first();
      const bin = atob(first.b64.slice(0, 64)), hd = new Uint8Array(bin.length); for (let k = 0; k < bin.length; k++) hd[k] = bin.charCodeAt(k);
      const t = vsniff(hd); if (!t) return json(415, { error: 'Video format sahi nahi' });
      if (size > (n - 1) * VCH && size <= n * VCH) { /* size must fit the chunk count */ } else return json(400, { error: 'Size match nahi hua' });
      const name = id + '.' + t[0];
      await db.prepare('INSERT INTO files(name,type,b64) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET type=excluded.type,b64=excluded.b64').bind(name, t[1], 'V:' + size + ':' + n + ':' + VCH).run();
      return json(200, { ok: true, url: '/uploads/' + name, type: t[1] });
    }
    if (p === '/api/video/delete' && m === 'POST') {
      const d = need(); if (d) return d;
      const o = await jsonBody(req, 2000); const u = o && String(o.url || ''), mm = /^\/uploads\/([a-f0-9]{16})\.(mp4|webm)$/.exec(u);
      if (!mm) return json(400, { error: 'Bad url' });
      await db.batch([db.prepare('DELETE FROM vchunks WHERE name=?').bind(mm[1]), db.prepare("DELETE FROM files WHERE name=? AND b64 LIKE 'V:%'").bind(mm[1] + '.' + mm[2])]);
      return json(200, { ok: true });
    }

    if (p === '/api/leads' && (m === 'GET' || m === 'DELETE')) {
      const d = need(); if (d) return d;
      if (m === 'GET') return json(200, (await db.prepare('SELECT j FROM leads ORDER BY at DESC LIMIT 5000').all()).results.map(r => JSON.parse(r.j)));
      await db.prepare('DELETE FROM leads').run(); return json(200, { ok: true });
    }
    if (p.startsWith('/api/leads/') && m === 'PUT') {
      const d = need(); if (d) return d;
      const id = p.slice(11), o = await jsonBody(req, 4000); if (!o) return json(400, { error: 'Invalid JSON' });
      const r = await db.prepare('SELECT j FROM leads WHERE id=?').bind(id).first(); if (!r) return json(404, { error: 'Not found' });
      const l = JSON.parse(r.j);
      if (typeof o.status === 'string' && ['New', 'Contacted', 'In discussion', 'Won', 'Not interested'].includes(o.status)) l.status = o.status;
      if (typeof o.note === 'string') l.note = str(o.note, 500);
      await db.prepare('UPDATE leads SET j=? WHERE id=?').bind(JSON.stringify(l), id).run(); return json(200, { ok: true });
    }

    if (p === '/api/settings') {
      const d = need(); if (d) return d;
      const S = await getSecrets(db);
      if (m === 'GET') { const s = S.smtp || {}, rs = smtpResolve(s); return json(200, { smtp: { host: s.host || '', port: s.port || 587, secure: !!s.secure, user: s.user || '', from: s.from || '', to: s.to || '', provider: s.provider || 'auto', passSet: !!s.pass, resolved: rs.host + ':' + rs.port + (rs.secure ? ' (SSL)' : ' (STARTTLS)') }, web3keySet: !!S.web3key, cloud: true }); }
      if (m === 'PUT') {
        const o = await jsonBody(req, 8000); if (!o) return json(400, { error: 'Invalid JSON' });
        const s = o.smtp || {}, cur = S.smtp || {};
        if (o.smtp) S.smtp = { host: str(s.host, 200), port: +s.port || 587, secure: !!s.secure, user: str(s.user, 200), pass: s.pass ? str(s.pass, 200) : (cur.pass || ''), from: str(s.from, 200), to: str(s.to, 200), provider: ['auto', 'namecheap', 'gmail', 'outlook', 'zoho', 'yahoo', 'custom'].includes(s.provider) ? s.provider : 'auto' };
        if (o.clearWeb3) S.web3key = ''; else if (typeof o.web3key === 'string' && o.web3key.trim()) S.web3key = str(o.web3key, 100);
        await kvSet(db, 'secrets', S); return json(200, { ok: true });
      }
    }
    if (p === '/api/password' && m === 'PUT') { const d = need(); if (d) return d; return json(400, { error: 'Cloudflare par password yahan nahi badalta: Cloudflare → Pages → Settings → Variables and Secrets mein ADMIN_PASSWORD badlein, phir Redeploy.' }); }
    if (p === '/api/test-email' && m === 'POST') {
      const d = need(); if (d) return d;
      const S = await getSecrets(db), site = await kvGet(db, 'site', {});
      return json(200, await notify(S, site, { first: 'Test', last: 'Message', email: (S.smtp && (S.smtp.to || S.smtp.user)) || 'test@example.com', msg: 'This is a test email from your admin panel.', via: 'admin-test' }));
    }

    const bookingCfg = site => Object.assign({}, BOOK_DEF, (site || {}).booking || {});
    const apptsOn = async date => (await db.prepare('SELECT j FROM appts WHERE d=?').bind(date).all()).results.map(r => JSON.parse(r.j));

    if (p === '/api/slots' && m === 'GET') {
      if (limited('slots:' + ip, 90, 60e3)) return json(429, { error: 'Too many requests' });
      const date = url.searchParams.get('date') || '', b = bookingCfg(await kvGet(db, 'site', {}));
      const s = b.enabled === false ? [] : slotsFor(date, b, /^\d{4}-\d{2}-\d{2}$/.test(date) ? await apptsOn(date) : []);
      return s ? json(200, { date, slots: s }) : json(400, { error: 'Invalid date' });
    }
    if (p === '/api/appointments' && m === 'POST') {
      const o = await jsonBody(req, 10000);
      if (!o) return json(400, { error: 'Invalid request' });
      if (o.website) return json(200, { ok: true, ref: 'PAK-0000', status: 'pending' });
      if (limited('appt:' + ip, 12, 10 * 60e3)) return json(429, { error: 'Bohat zyada requests — thori der baad try karein' });
      const site = await kvGet(db, 'site', {}), b = bookingCfg(site); if (b.enabled === false) return json(403, { error: 'Booking band hai' });
      const a = { id: crypto.randomUUID(), createdAt: new Date().toISOString(), status: b.autoConfirm === false ? 'pending' : 'confirmed', lang: o.lang === 'ur' ? 'ur' : 'en',
        name: str(o.name, 80), phone: normPhone(o.phone), email: str(o.email, 120), service: str(o.service, 120), note: str(o.note, 500), date: str(o.date, 10), time: str(o.time, 5) };
      if (a.name.length < 2 || a.phone.length < 7 || a.phone.length > 15 || (a.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(a.email))) return json(400, { error: 'Naam, sahi phone number aur (agar diya ho) sahi email zaroori hai' });
      const free = slotsFor(a.date, b, await apptsOn(a.date));
      if (!free || !free.includes(a.time)) return json(409, { error: 'Yeh waqt dastiyab nahi' });
      for (let i = 0; i < 20; i++) { a.ref = genRef([]); if (!(await db.prepare("SELECT 1 x FROM appts WHERE json_extract(j,'$.ref')=?").bind(a.ref).first())) break; }
      await db.prepare('INSERT INTO appts(id,at,d,t,j) VALUES(?,?,?,?,?)').bind(a.id, a.createdAt, a.date, a.time, JSON.stringify(a)).run();
      const cap = Math.max(1, +b.capacity || 1), n = (await apptsOn(a.date)).filter(x => x.time === a.time && x.status !== 'cancelled').length;
      if (n > cap) { await db.prepare('DELETE FROM appts WHERE id=?').bind(a.id).run(); return json(409, { error: 'Yeh waqt dastiyab nahi' }); }
      const S = await getSecrets(db), owner = (S.smtp && (S.smtp.to || S.smtp.user)) || site.email || '';
      const r = await withTimeout(Promise.all([
        deliver(S, site, Object.assign({ to: owner, replyTo: a.email || undefined }, mailFor(a, 'owner', site, b))),
        a.email ? deliver(S, site, Object.assign({ to: a.email, customer: true }, mailFor(a, a.status, site, b))) : Promise.resolve(null)]), 8000);
      a.mail = { owner: r ? (r[0].sent ? 'sent' : 'failed') : 'pending', customer: !a.email ? 'none' : (r ? (r[1] && r[1].sent ? 'sent' : 'failed') : 'pending') };
      try { await db.prepare('UPDATE appts SET j=? WHERE id=?').bind(JSON.stringify(a), a.id).run(); } catch (e) {}
      return json(200, { ok: true, ref: a.ref, status: a.status, emailedCustomer: !!(r && r[1] && r[1].sent) });
    }
    if (p === '/api/appointments' && m === 'GET') { const d = need(); if (d) return d; return json(200, (await db.prepare('SELECT j FROM appts ORDER BY at DESC LIMIT 5000').all()).results.map(r => JSON.parse(r.j))); }
    if (p.startsWith('/api/appointments/') && (m === 'PUT' || m === 'DELETE')) {
      const d = need(); if (d) return d;
      const id = p.slice(18), row = await db.prepare('SELECT j FROM appts WHERE id=?').bind(id).first();
      if (!row) return json(404, { error: 'Not found' });
      if (m === 'DELETE') { await db.prepare('DELETE FROM appts WHERE id=?').bind(id).run(); return json(200, { ok: true }); }
      const o = await jsonBody(req, 2000);
      if (!o || !['pending', 'confirmed', 'cancelled', 'done'].includes(o.status)) return json(400, { error: 'Invalid status' });
      const a = JSON.parse(row.j), changed = a.status !== o.status; a.status = o.status;
      await db.prepare('UPDATE appts SET j=? WHERE id=?').bind(JSON.stringify(a), id).run();
      let emailed = null;
      if (changed && a.email && (o.status === 'confirmed' || o.status === 'cancelled')) {
        const site = await kvGet(db, 'site', {}), S = await getSecrets(db);
        const r = await withTimeout(deliver(S, site, Object.assign({ to: a.email, customer: true }, mailFor(a, o.status, site, bookingCfg(site)))), 8000); emailed = !!(r && r.sent);
      }
      return json(200, { ok: true, emailed });
    }

    if (p === '/api/contact' && m === 'POST') {
      if (limited('contact:' + ip, 40, 10 * 60e3)) return json(429, { error: 'Bohat zyada requests — thori der baad try karein' });
      const o = await jsonBody(req, 20000);
      if (!o) return json(400, { error: 'Invalid request' });
      if (o.website) return json(200, { ok: true });
      const lead = { id: crypto.randomUUID(), at: new Date().toISOString(), via: str(o.via, 20) || 'email' };
      ['first', 'last', 'job', 'country', 'email', 'phone', 'industry', 'reach', 'product', 'company', 'stage', 'budget', 'meet'].forEach(k => lead[k] = str(o[k], 200));
      lead.interests = str(o.interests, 600); lead.status = 'New'; lead.msg = str(o.msg, 3000);
      if (!lead.first || !lead.last || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(lead.email)) return json(400, { error: 'Naam aur sahi email zaroori hai' });
      await db.prepare('INSERT INTO leads(id,at,j) VALUES(?,?,?)').bind(lead.id, lead.at, JSON.stringify(lead)).run();
      const S = await getSecrets(db), site = await kvGet(db, 'site', {});
      const mailP = Promise.all([notify(S, site, lead).catch(() => ({ sent: false })),
        smtpReady(S.smtp || {}) ? deliver(S, site, Object.assign({ to: lead.email, customer: true }, leadConfirm(site, lead))).catch(() => ({ sent: false })) : Promise.resolve(null)]).then(r => r[0]);
      if (context.waitUntil) context.waitUntil(mailP);
      const r = await withTimeout(mailP, 6000);
      return json(200, { ok: true, emailed: !!(r && r.sent) });
    }
    return json(404, { error: 'Not found' });
  } catch (e) {
    return json(e && e.code === 413 ? 413 : 500, { error: e && e.code === 413 ? 'File bohat bari hai' : 'Server error: ' + String(e && e.message || e).slice(0, 160) });
  }
}

export default {
  async fetch(request, env, ctx) {
    const p = new URL(request.url).pathname;
    if (p.startsWith('/api/') || p.startsWith('/uploads/')) return handle({ request, env, waitUntil: ctx.waitUntil.bind(ctx) });
    return env.ASSETS.fetch(request);
  }
};
