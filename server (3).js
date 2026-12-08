const express = require('express'), crypto = require('crypto'), fs = require('fs'), path = require('path');
const { PORT = 3000, DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, BASE_URL = 'http://localhost:3000',
  SESSION_SECRET = 'change-me', ADMIN_DISCORD_IDS = '', DATA_DIR = './data', BOT_TOKEN, GUILD_ID } = process.env;
let ROLE_MAP = {}; try { ROLE_MAP = JSON.parse(process.env.ROLE_MAP || '{}'); } catch {}
const ADMINS = ADMIN_DISCORD_IDS.split(',').map(s => s.trim()).filter(Boolean);
const TIERS = ['HT1','LT1','HT2','LT2','HT3','LT3','HT4','LT4','HT5','LT5'];
const MODES = ['vanilla','sword','axe','pot','nethop','smp','uhc','mace'];
const REGIONS = ['EU','NA','AS','SA','OC','AF'];
const secure = BASE_URL.startsWith('https');

// ---- база (JSON-файл) ----
fs.mkdirSync(DATA_DIR, { recursive: true });
const FILE = path.join(DATA_DIR, 'db.json');
let db = { players: [], requests: [] };
try { db = { ...db, ...JSON.parse(fs.readFileSync(FILE, 'utf8')) }; } catch {}
const persist = () => { fs.writeFileSync(FILE + '.tmp', JSON.stringify(db)); fs.renameSync(FILE + '.tmp', FILE); };

// ---- сесії (підписана кука) ----
const sign = v => crypto.createHmac('sha256', SESSION_SECRET).update(v).digest('base64url');
const mk = obj => { const b = Buffer.from(JSON.stringify(obj)).toString('base64url'); return b + '.' + sign(b); };
const rd = t => { if (!t) return null; const [b, s] = t.split('.'); if (!s || sign(b) !== s) return null;
  try { const o = JSON.parse(Buffer.from(b, 'base64url')); return o.exp > Date.now() ? o : null; } catch { return null; } };
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(x => x[0]));
const setCookie = (res, k, v, age) => res.append('Set-Cookie', `${k}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure ? '; Secure' : ''}`);

const app = express();
app.use(express.json({ limit: '20kb' }));
app.use((req, _res, next) => { req.user = rd(cookies(req).st_session); if (req.user) req.user.admin = ADMINS.includes(req.user.id); next(); });
const needLogin = (req, res, next) => req.user ? next() : res.status(401).json({ error: 'login' });
const needAdmin = (req, res, next) => req.user?.admin ? next() : res.status(403).json({ error: 'admin' });

// ---- вхід через Discord ----
app.get('/auth/login', (_req, res) => {
  const state = crypto.randomBytes(16).toString('hex'); setCookie(res, 'st_state', state, 600);
  const q = new URLSearchParams({ client_id: DISCORD_CLIENT_ID, redirect_uri: BASE_URL + '/auth/callback', response_type: 'code', scope: 'identify', state });
  res.redirect('https://discord.com/oauth2/authorize?' + q);
});
app.get('/auth/callback', async (req, res) => {
  try {
    if (!req.query.code || req.query.state !== cookies(req).st_state) return res.status(400).send('Bad state');
    const tr = await fetch('https://discord.com/api/oauth2/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: DISCORD_CLIENT_ID, client_secret: DISCORD_CLIENT_SECRET, grant_type: 'authorization_code', code: req.query.code, redirect_uri: BASE_URL + '/auth/callback' }) });
    const tok = await tr.json(); if (!tok.access_token) throw new Error('Discord token: ' + (tok.error || '') + ' ' + (tok.error_description || ''));
    const u = await (await fetch('https://discord.com/api/users/@me', { headers: { Authorization: 'Bearer ' + tok.access_token } })).json();
    setCookie(res, 'st_session', mk({ id: u.id, name: u.global_name || u.username, exp: Date.now() + 30 * 864e5 }), 30 * 86400);
    res.redirect('/');
  } catch (e) { console.error('LOGIN ERROR:', e.message); res.status(500).send('Помилка входу: ' + e.message); }
});
app.get('/auth/logout', (_req, res) => { setCookie(res, 'st_session', '', 0); res.redirect('/'); });
app.get('/api/me', (req, res) => res.json({ user: req.user ? { id: req.user.id, name: req.user.name, admin: req.user.admin } : null }));

// ---- ролі в Discord за найкращим тіром ----
async function syncRole(p) {
  if (!BOT_TOKEN || !GUILD_ID || !p.discordId) return;
  let best = 99; for (const ed of ['java', 'bedrock']) for (const t of Object.values(p.t[ed] || {})) best = Math.min(best, TIERS.indexOf(t));
  for (const [tier, role] of Object.entries(ROLE_MAP)) { if (!role) continue;
    try { await fetch(`https://discord.com/api/guilds/${GUILD_ID}/members/${p.discordId}/roles/${role}`,
      { method: TIERS.indexOf(tier) === best ? 'PUT' : 'DELETE', headers: { Authorization: 'Bot ' + BOT_TOKEN } }); } catch {} }
}

// ---- гравці ----
app.get('/api/players', (_req, res) => res.json(db.players));
app.post('/api/players', needAdmin, (req, res) => {
  const b = req.body || {}, n = String(b.n || '').trim();
  if (!/^[A-Za-z0-9_]{3,16}$/.test(n)) return res.status(400).json({ error: 'nick' });
  const t = { java: {}, bedrock: {} };
  for (const ed of ['java', 'bedrock']) for (const m of MODES) { const v = b.t?.[ed]?.[m]; if (TIERS.includes(v)) t[ed][m] = v; }
  const p = { n, r: REGIONS.includes(b.r) ? b.r : 'EU', t, discordId: /^\d{5,25}$/.test(b.discordId || '') ? b.discordId : '' };
  const i = db.players.findIndex(x => x.n.toLowerCase() === n.toLowerCase());
  if (i >= 0) db.players[i] = p; else db.players.push(p);
  persist(); syncRole(p); res.json(p);
});
app.delete('/api/players/:n', needAdmin, (req, res) => {
  const i = db.players.findIndex(x => x.n.toLowerCase() === req.params.n.toLowerCase());
  if (i >= 0) { const [p] = db.players.splice(i, 1); persist(); p.t = { java: {}, bedrock: {} }; syncRole(p); }
  res.json({ ok: true });
});

// ---- заявки на тест (одна на людину) ----
app.post('/api/requests', needLogin, (req, res) => {
  const b = req.body || {}, n = String(b.n || '').trim();
  if (!/^[A-Za-z0-9_]{3,16}$/.test(n) || !MODES.includes(b.mo) || !['java', 'bedrock'].includes(b.ed)) return res.status(400).json({ error: 'bad' });
  const r = { id: req.user.id, n, ed: b.ed, mo: b.mo, c: String(b.c || req.user.name).slice(0, 60), ts: Date.now() };
  db.requests = db.requests.filter(x => x.id !== r.id); db.requests.push(r); persist(); res.json({ ok: true });
});
app.get('/api/requests', needAdmin, (_req, res) => res.json(db.requests));
app.delete('/api/requests/:id', needAdmin, (req, res) => { db.requests = db.requests.filter(x => x.id !== req.params.id); persist(); res.json({ ok: true }); });

app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
['DISCORD_CLIENT_ID','DISCORD_CLIENT_SECRET','ADMIN_DISCORD_IDS','SESSION_SECRET','BASE_URL'].forEach(k => { if (!process.env[k]) console.error('MISSING ENV: ' + k); });
app.listen(PORT, () => console.log('SnowTiers on ' + PORT));
