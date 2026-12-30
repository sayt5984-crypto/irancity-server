/* سرور ایران سیتی — Cloudflare Worker + Durable Object
 * رمزها فقط به‌صورت هش (PBKDF2) ذخیره می‌شوند و آیدی ورود هیچ‌وقت برای بازیکن دیگری ارسال نمی‌شود.
 * دیگران فقط «اسم» و «شناسهٔ ۶ حرفی» را می‌بینند. */
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'POST,OPTIONS' };
const ADMIN_ID = 'admin', ADMIN_FIRST_PASSWORD = '@admin';
const MAX_HP = 150, DAMAGE = 20, SALARY = 3000000, JAIL_MS = 2 * 60000, SAME_TARGET_MS = 10 * 60000, HEAL_MS = 2 * 60000;
const WEAPONS = { baton: { range: 3.5, wait: 700 }, gun: { range: 32, wait: 1000 } };
const PERMS = ['kick', 'mute', 'ban', 'forever', 'jail', 'announce'];
const DURATIONS = { '30m': 30 * 60000, '1h': 60 * 60000, forever: -1 };

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    return env.CITY.get(env.CITY.idFromName('irancity')).fetch(req);
  }
};

class Err extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const random = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const newCode = () => [...crypto.getRandomValues(new Uint8Array(6))].map(x => 'abcdefghjkmnpqrstuvwxyz'[x % 23]).join('');
async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 100000 }, key, 256));
}
const sha = async t => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)));
const active = p => !!p && (p.until === -1 || p.until > Date.now());
const num = v => (Number.isFinite(v) ? v : 0);

export class City {
  constructor(state) {
    this.db = state.storage;
    this.live = new Map();      // code -> { ws, login, user, pos, lastHit }
    this.fails = new Map();     // محدودیت حدس زدن رمز
    this.chat = [];
    this.rewarded = new Map();
  }

  /* ---------- ابزار ---------- */
  async mod() {
    if (!this._mod) this._mod = (await this.db.get('mod')) || { inspectors: {}, words: [], chatlock: false, audit: [], hits: [] };
    return this._mod;
  }
  saveMod() { return this.db.put('mod', this._mod); }
  async user(login) { return login ? this.db.get('u:' + login) : undefined; }
  put(u) {
    const s = this.live.get(u.code);
    if (s) s.user = u;
    return this.db.put('u:' + u.login, u);
  }
  /* اگر بازیکن آنلاین است همان شیء زنده برگردانده می‌شود تا دو نسخه روی هم ننویسند */
  async byCode(code) {
    const s = this.live.get(code);
    return s ? s.user : this.user(await this.db.get('c:' + code));
  }
  async auth(token) {
    const login = typeof token === 'string' && token && await this.db.get('t:' + token);
    let u = await this.user(login);
    if (!u || u.token !== token) throw new Err('دوباره وارد حسابت شو.', 401);
    u = this.live.get(u.code)?.user || u;
    if (active(u.ban)) throw new Err('حسابت مسدود است' + (u.ban.until === -1 ? ' (ابدی).' : '.'), 403);
    return u;
  }
  async role(u) {
    if (u.login === ADMIN_ID) return { role: 'owner', perms: PERMS };
    const p = (await this.mod()).inspectors[u.code];
    return p ? { role: 'inspector', perms: p } : { role: '', perms: [] };
  }
  async clean(text) {
    let t = String(text ?? '');
    for (const w of (await this.mod()).words) if (w) t = t.split(w).join('***');
    return t;
  }
  send(code, msg) { try { this.live.get(code)?.ws.send(JSON.stringify(msg)); } catch { } }
  sendAll(msg, except) { for (const c of this.live.keys()) if (c !== except) this.send(c, msg); }
  drop(code, msg) {
    const s = this.live.get(code);
    if (!s) return;
    this.send(code, msg);
    this.live.delete(code);
    this.sendAll({ type: 'presence', action: 'leave', id: code });
    try { s.ws.close(1000, 'bye'); } catch { }
  }
  throttle(key, max, ms) {
    const now = Date.now(), list = (this.fails.get(key) || []).filter(t => now - t < ms);
    this.fails.set(key, list);
    if (list.length >= max) throw new Err('تلاش زیاد بود؛ چند دقیقه بعد امتحان کن.', 429);
    return list;
  }

  /* ---------- حساب ---------- */
  async signup(d, ip) {
    const login = String(d.id || '').trim().toLowerCase(), password = String(d.password || '');
    const name = (await this.clean(String(d.name || '').replace(/[<>]/g, '').trim())).slice(0, 18);
    if (!name) throw new Err('اسمت را بنویس.');
    if (!/^@?[a-z0-9_.]{3,16}$/.test(login)) throw new Err('آیدی باید ۳ تا ۱۶ حرف انگلیسی، عدد، _ یا . باشد.');
    if (login === ADMIN_ID) {
      if (await this.user(login)) throw new Err('این آیدی قبلاً گرفته شده.');
      if (password !== ADMIN_FIRST_PASSWORD) throw new Err('این آیدی قابل ثبت نیست.');
    } else {
      if (password.length < 6 || password.length > 64) throw new Err('رمز عبور حداقل ۶ حرف باشد.');
      if (password.toLowerCase() === login) throw new Err('رمز نباید همان آیدی باشد.');
    }
    const day = 'ip:' + (await sha(ip)).slice(0, 16) + ':' + new Date().toISOString().slice(0, 10);
    if (((await this.db.get(day)) || 0) >= 5) throw new Err('امروز از این اینترنت حساب زیادی ساخته شده.', 429);
    const salt = random(16), hash = await hashPassword(password, salt);
    if (await this.user(login)) throw new Err('این آیدی قبلاً گرفته شده.');   // بعد از هش دوباره بررسی می‌شود
    let code = newCode();
    while (await this.db.get('c:' + code)) code = newCode();
    const u = { login, name, code, salt, hash, token: random(24), balance: 0, history: [], txs: [], police: false, weapons: {}, hp: MAX_HP, hurtAt: 0, jail: 0 };
    await this.db.put({ ['u:' + login]: u, ['c:' + code]: login, ['t:' + u.token]: login, [day]: ((await this.db.get(day)) || 0) + 1 });
    return this.session(u);
  }
  async login(d, ip) {
    const login = String(d.id || '').trim().toLowerCase();
    const a = this.throttle('id:' + login, 8, 600000), b = this.throttle('ip:' + ip, 20, 600000);
    let u = await this.user(login);
    const hash = await hashPassword(String(d.password || '').slice(0, 64), u?.salt || 'none');
    if (!u || u.hash !== hash) { a.push(Date.now()); b.push(Date.now()); throw new Err('آیدی یا رمز عبور اشتباه است.', 403); }
    u = this.live.get(u.code)?.user || u;
    if (active(u.ban)) throw new Err('این حساب مسدود است.', 403);
    this.drop(u.code, { type: 'replaced' });
    await this.db.delete('t:' + u.token);
    u.token = random(24);
    await this.db.put('t:' + u.token, login);
    await this.put(u);
    return this.session(u);
  }
  async session(u) {
    return { token: u.token, code: u.code, name: u.name, save: (await this.db.get('s:' + u.code)) || null, ...(await this.role(u)) };
  }

  /* ---------- درخواست‌های HTTP ---------- */
  async api(path, d, ip) {
    if (path === 'signup') return this.signup(d, ip);
    if (path === 'login') return this.login(d, ip);
    const u = await this.auth(d.token);
    if (path === 'save') {
      const text = JSON.stringify(d.save);
      if (!d.save || typeof d.save !== 'object' || text.length > 200000) throw new Err('ذخیره نامعتبر است.');
      await this.db.put('s:' + u.code, d.save);
      return { ok: true };
    }
    if (path === 'password') {
      const password = String(d.password || '');
      if (password.length < 6 || password.length > 64 || password.toLowerCase() === u.login) throw new Err('رمز جدید حداقل ۶ حرف باشد.');
      u.salt = random(16);
      u.hash = await hashPassword(password, u.salt);
      await this.put(u);
      return { ok: true };
    }
    if (path === 'me') return { id: u.code, name: u.name, balance: u.balance, history: u.history };
    if (path === 'lookup') {
      const to = await this.byCode(String(d.to));
      if (!to) throw new Err('چنین شناسه‌ای نیست.', 404);
      return { name: to.name };
    }
    if (['deposit', 'withdraw', 'transfer'].includes(path)) {
      const amount = d.amount, tx = String(d.tx || '').slice(0, 40);
      if (!Number.isSafeInteger(amount) || amount <= 0 || amount > 1e12 || !tx) throw new Err('مبلغ نامعتبر است.');
      if (u.txs.includes(tx)) return { ok: true, balance: u.balance };
      const to = path === 'transfer' ? await this.byCode(String(d.to)) : null;
      if (path === 'transfer' && (!to || to.code === u.code)) throw new Err('گیرنده نامعتبر است.');
      if (path !== 'deposit' && u.balance < amount) throw new Err('موجودی کافی نیست.');
      u.balance += path === 'deposit' ? amount : -amount;
      u.txs = [tx, ...u.txs].slice(0, 30);
      if (to) {
        to.balance += amount;
        this.history(u, 'out', amount, to.code, to.name);
        this.history(to, 'in', amount, u.code, u.name);
        await this.put(to);
        this.send(to.code, { type: 'notice', text: u.name + ' برایت ' + amount.toLocaleString('fa-IR') + ' سکه فرستاد.' });
      }
      await this.put(u);
      return { ok: true, balance: u.balance };
    }
    throw new Err('پیدا نشد.', 404);
  }
  history(u, dir, amount, peer, name) { u.history = [{ dir, amount, peer, name, at: Date.now() }, ...u.history].slice(0, 30); }

  async fetch(req) {
    const url = new URL(req.url), ip = req.headers.get('CF-Connecting-IP') || '?';
    if (req.headers.get('Upgrade') === 'websocket') {
      const pair = new WebSocketPair();
      pair[1].accept();
      this.accept(pair[1]);
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });
    if (req.method !== 'POST' || !url.pathname.startsWith('/api/')) return reply({ ok: true, game: 'irancity', version: 2 });
    try {
      const text = await req.text();
      if (text.length > 250000) throw new Err('درخواست خیلی بزرگ است.', 413);
      let d;
      try { d = JSON.parse(text); } catch { throw new Err('درخواست نامعتبر است.'); }
      return reply(await this.api(url.pathname.slice(5), d || {}, ip));
    } catch (e) {
      if (!e.status) console.log(e.stack);
      return reply({ error: e.status ? e.message : 'خطای سرور' }, e.status || 500);
    }
  }

  /* ---------- اتصال زنده ---------- */
  accept(ws) {
    let code = null, queue = Promise.resolve();
    ws.addEventListener('message', ev => {
      queue = queue.then(async () => {
        if (typeof ev.data !== 'string' || ev.data.length > 3000) return;
        const m = JSON.parse(ev.data);
        if (m.type === 'join') { code = await this.join(ws, m.token); return; }
        const s = this.live.get(code);
        if (!s || s.ws !== ws) return;
        if (m.type === 'broadcast' && m.event === 'state') await this.state(s, m.payload);
        else if (m.type === 'buy') await this.buy(s, m.item);
        else if (m.type === 'hit') await this.hit(s, String(m.target), m.weapon);
        else if (m.type === 'admin') await this.admin(s, m);
      }).catch(e => console.log(e.stack));
    });
    const gone = () => {
      if (this.live.get(code)?.ws !== ws) return;
      this.live.delete(code);
      this.sendAll({ type: 'presence', action: 'leave', id: code });
    };
    ws.addEventListener('close', gone);
    ws.addEventListener('error', gone);
  }
  async status(u) {
    return { type: 'status', police: u.police, weapons: u.weapons, hp: u.hp, jail: Math.max(0, u.jail - Date.now()) };
  }
  async join(ws, token) {
    let u;
    try { u = await this.auth(token); }
    catch (e) { ws.send(JSON.stringify({ type: e.status === 401 ? 'logout' : 'banned', until: -1 })); ws.close(1000, 'auth'); return null; }
    this.drop(u.code, { type: 'replaced' });
    this.live.set(u.code, { ws, user: u, pos: null, lastHit: 0 });
    const mod = await this.mod(), president = await this.user(ADMIN_ID);
    this.send(u.code, { type: 'welcome', code: u.code, president: president?.name || '', chatlock: mod.chatlock, ...(await this.role(u)) });
    this.send(u.code, await this.status(u));
    for (const [c, s] of this.live) if (c !== u.code && s.pos) this.send(u.code, { type: 'presence', action: 'join', id: c, payload: s.pos });
    return u.code;
  }
  async state(s, p) {
    const u = s.user, now = Date.now();
    if (!p || typeof p !== 'object') return;
    if (u.hp < MAX_HP && now - u.hurtAt > HEAL_MS) { u.hp = MAX_HP; await this.put(u); this.send(u.code, await this.status(u)); }
    const { role } = await this.role(u);
    const muted = active(u.mute) || (await this.mod()).chatlock && !role;
    let msg = muted ? '' : (await this.clean(p.m)).slice(0, 60);
    if (msg && p.mi !== s.mi) {
      s.mi = p.mi;
      this.chat = [...this.chat, { id: u.code, name: u.name, text: msg }].slice(-30);
    } else if (p.m && muted && p.mi !== s.mi) {
      s.mi = p.mi;
      this.send(u.code, { type: 'notice', text: active(u.mute) ? 'بی‌صدا هستی.' : 'چت بسته است.' });
    }
    const wear = {};
    for (const k of ['top', 'bottom', 'shoe', 'hat', 'glasses']) if (typeof p.w?.[k] === 'string') wear[k] = p.w[k].slice(0, 30);
    const jailed = u.jail > now;
    s.pos = {
      id: u.code, n: u.name, x: jailed ? -167 : num(p.x), y: num(p.y), z: num(p.z), r: num(p.r), a: num(p.a), j: p.j ? 1 : 0,
      s: num(p.s), w: wear, c: typeof p.c === 'string' ? p.c.slice(0, 30) : null, m: msg, mi: num(p.mi),
      h: p.h ? 1 : 0, role, police: u.police ? 1 : 0, hp: u.hp
    };
    this.sendAll({ type: 'broadcast', event: 'state', payload: s.pos }, u.code);
  }
  async buy(s, item) {
    const u = s.user;
    if (u.jail > Date.now()) return;
    if (item === 'police') u.police = true;
    else if (WEAPONS[item] && u.police) u.weapons[item] = true;
    else return this.send(u.code, { type: 'notice', text: 'اول باید پلیس شوی.' });
    await this.put(u);
    this.send(u.code, { type: 'bought', item });
    this.send(u.code, await this.status(u));
  }
  async hit(s, target, weapon) {
    const u = s.user, w = Object.hasOwn(WEAPONS, weapon) && WEAPONS[weapon], v = this.live.get(target), now = Date.now();
    const say = text => this.send(u.code, { type: 'notice', text });
    if (!w || !u.police || !u.weapons[weapon] || u.jail > now || now - s.lastHit < w.wait) return;
    if (!v || v === s || !v.pos || !s.pos || v.pos.h) return say('هدف در دسترس نیست.');
    const t = v.user;
    if (t.login === ADMIN_ID) return say('به رئیس‌جمهور نمی‌شود ضربه زد.');
    if (t.jail > now) return say('او در زندان است.');
    if (Math.hypot(s.pos.x - v.pos.x, s.pos.z - v.pos.z) > w.range || Math.abs(s.pos.y - v.pos.y) > 4) return say('خیلی دور است.');
    s.lastHit = now;
    if (now - t.hurtAt > HEAL_MS) t.hp = MAX_HP;
    t.hp = Math.max(0, t.hp - DAMAGE);
    t.hurtAt = now;
    const mod = await this.mod();
    mod.hits = [{ by: u.code, byName: u.name, to: t.code, toName: t.name, weapon, down: t.hp === 0, at: now }, ...mod.hits].slice(0, 60);
    if (t.hp === 0) {
      t.hp = MAX_HP;
      t.jail = now + JAIL_MS;
      const pair = u.code + '>' + t.code;
      if (now - (this.rewarded.get(pair) || 0) >= SAME_TARGET_MS) {
        this.rewarded.set(pair, now);
        u.balance += SALARY;
        this.history(u, 'in', SALARY, 'police', 'حقوق پلیس');
        await this.put(u);
        say('👮 ' + t.name + ' زندانی شد. حقوق ۳٬۰۰۰٬۰۰۰ سکه به حساب بانکی‌ات رفت.');
      } else say('👮 ' + t.name + ' زندانی شد. (برای یک نفر، هر ۱۰ دقیقه یک‌بار حقوق می‌گیری.)');
    }
    await this.put(t);
    await this.saveMod();
    this.send(t.code, { type: 'hurt', by: u.name });
    this.send(t.code, await this.status(t));
  }

  /* ---------- مدیریت ---------- */
  async admin(s, m) {
    const u = s.user, { role, perms } = await this.role(u), mod = await this.mod(), cmd = m.cmd;
    const result = x => this.send(u.code, { type: 'admin-result', cmd, ok: true, text: 'انجام شد.', ...x });
    const fail = error => this.send(u.code, { type: 'admin-result', cmd, ok: false, error });
    if (!role) return fail('دسترسی نداری.');
    const owner = role === 'owner', can = p => owner || perms.includes(p);
    const log = async text => { mod.audit = [{ by: u.name, text, at: Date.now() }, ...mod.audit].slice(0, 60); await this.saveMod(); };

    if (cmd === 'list') {
      const all = [...(await this.db.list({ prefix: 'u:' })).values()];
      const pick = k => all.filter(a => active(a[k])).map(a => ({ id: a.code, name: a.name, until: a[k].until }));
      const inspectors = [];
      for (const [id, p] of Object.entries(mod.inspectors)) inspectors.push({ id, perms: p, name: (await this.byCode(id))?.name || '?' });
      return result({ chat: this.chat, banned: pick('ban'), muted: pick('mute'), inspectors: owner ? inspectors : [], words: mod.words, audit: owner ? mod.audit : [], hits: mod.hits });
    }
    if (cmd === 'announce') {
      if (!can('announce')) return fail('دسترسی نداری.');
      const text = String(m.text || '').slice(0, 120);
      if (!text) return fail('متن خالی است.');
      this.sendAll({ type: 'announce', text });
      await log('اعلان: ' + text);
      return result();
    }
    if (cmd === 'chatlock' || cmd === 'words') {
      if (!owner) return fail('فقط رئیس‌جمهور.');
      if (cmd === 'chatlock') mod.chatlock = !mod.chatlock;
      else mod.words = String(m.text || '').split(/[,،]/).map(x => x.trim()).filter(Boolean).slice(0, 100);
      const text = cmd === 'words' ? 'کلمه‌ها ذخیره شد.' : mod.chatlock ? 'چت بسته شد.' : 'چت باز شد.';
      await log(text);
      return result({ text });
    }
    const id = String(m.target || '').trim().toLowerCase(), t = await this.byCode(id);
    if (!t) return fail('چنین شناسه‌ای نیست.');
    if (cmd === 'gift') {
      if (!owner) return fail('فقط رئیس‌جمهور.');
      if (!Number.isSafeInteger(m.amount) || m.amount <= 0 || m.amount > 1e12) return fail('مقدار نامعتبر است.');
      t.balance += m.amount;
      this.history(t, 'in', m.amount, 'gift', 'هدیهٔ رئیس‌جمهور');
      await this.put(t);
      this.send(t.code, { type: 'notice', text: '🎁 هدیهٔ رئیس‌جمهور به حساب بانکی‌ات واریز شد.' });
      await log('هدیه ' + m.amount + ' به ' + t.name);
      return result();
    }
    if (t.login === ADMIN_ID) return fail('روی رئیس‌جمهور نمی‌شود.');
    if (!owner && mod.inspectors[t.code]) return fail('روی بازرس دیگر نمی‌شود.');
    if (cmd === 'inspector') {
      if (!owner) return fail('فقط رئیس‌جمهور.');
      const list = Array.isArray(m.perms) ? m.perms.filter(p => PERMS.includes(p)) : [];
      if (list.length) mod.inspectors[t.code] = list; else delete mod.inspectors[t.code];
      this.send(t.code, { type: 'role', ...(await this.role(t)) });
      await log((list.length ? 'بازرس: ' : 'برکناری بازرس: ') + t.name);
      return result();
    }
    if (cmd === 'fire') {
      if (!owner) return fail('فقط رئیس‌جمهور.');
      t.police = false;
      t.weapons = {};
      await this.put(t);
      this.send(t.code, await this.status(t));
      await log('اخراج از پلیس: ' + t.name);
      return result();
    }
    const need = { kick: 'kick', mute: 'mute', unmute: 'mute', ban: 'ban', unban: 'ban', jail: 'jail', release: 'jail' }[cmd];
    if (!need || !can(need)) return fail('دسترسی نداری.');
    const timed = ['mute', 'ban', 'jail'].includes(cmd);
    const length = timed ? DURATIONS[m.duration] : 0;
    if (timed && !length) return fail('مدت نامعتبر است.');
    if (length === -1 && !can('forever')) return fail('مجازات ابدی مجاز نیست.');
    const until = length === -1 ? -1 : Date.now() + length, reason = String(m.reason || '').slice(0, 80);
    if (cmd === 'mute') t.mute = { until };
    if (cmd === 'unmute') delete t.mute;
    if (cmd === 'ban') t.ban = { until, reason };
    if (cmd === 'unban') delete t.ban;
    if (cmd === 'jail') t.jail = length === -1 ? 8640000000000000 : until;
    if (cmd === 'release') t.jail = 0;
    await this.put(t);
    if (cmd === 'jail' || cmd === 'release') this.send(t.code, await this.status(t));
    if (cmd === 'kick') this.drop(t.code, { type: 'kicked' });
    if (cmd === 'ban') this.drop(t.code, { type: 'banned', until, reason });
    const label = { kick: 'اخراج', mute: 'بی‌صدا', unmute: 'رفع بی‌صدایی', ban: 'مسدود', unban: 'رفع مسدودی', jail: 'زندان', release: 'آزادی' }[cmd];
    await log(label + ' ' + t.name + (timed ? ' (' + m.duration + ')' : '') + (reason ? ' — ' + reason : ''));
    return result();
  }
}
