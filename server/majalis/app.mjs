// خدمة «مجالس الإقراء» لسيرفر «مثاني».
// بلا مكتبات خارجية: node:http وnode:sqlite وnode:crypto.
// لكل نسخة بياناتها (ED: rd = العربية، idn = إندونيسيا)، والمسارات /api/<ed>/…
// الأرقام السرية مخزنة بصمةً (scrypt بملح)، والدخول يعطي رمز جلسة.
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DATA = process.env.DATA_DIR || '/data';
const PORT = +(process.env.PORT || 8080);
const ORIGINS = (process.env.ALLOW_ORIGINS || 'https://aszs111.github.io').split(',');
const EDS = ['rd', 'idn'];
const MAX_BODY = 16 * 1024 * 1024;   // التسجيلات وصورة الإجازة بترميز base64
const SESSION_DAYS = 30, OWNER_HOURS = 12;
fs.mkdirSync(path.join(DATA, 'media'), { recursive: true });
fs.mkdirSync(path.join(DATA, 'backups'), { recursive: true });

const db = new DatabaseSync(path.join(DATA, 'majalis.db'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS owner (ed TEXT PRIMARY KEY, pinH TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, ed TEXT, lv TEXT, no INTEGER, sec TEXT, name TEXT, pinH TEXT,
  status TEXT, data TEXT DEFAULT '{}', created TEXT, UNIQUE(ed, lv, no));
CREATE TABLE IF NOT EXISTS joins (ed TEXT, sid TEXT, tid TEXT, status TEXT, date TEXT, PRIMARY KEY (sid, tid));
CREATE TABLE IF NOT EXISTS subs (id TEXT PRIMARY KEY, ed TEXT, tid TEXT, sid TEXT, s INTEGER, a1 INTEGER, a2 INTEGER, date TEXT,
  status TEXT, audio TEXT, errs TEXT DEFAULT '[]', grade TEXT, note TEXT, voice TEXT);
CREATE TABLE IF NOT EXISTS rates (ed TEXT, tid TEXT, sid TEXT, stars INTEGER, text TEXT, date TEXT);
CREATE TABLE IF NOT EXISTS media (id TEXT PRIMARY KEY, ed TEXT, kind TEXT, ref TEXT, mime TEXT, size INTEGER);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, ed TEXT, lv TEXT, id TEXT, exp INTEGER);
CREATE TABLE IF NOT EXISTS events (ed TEXT, at INTEGER, sec TEXT, kind TEXT, a TEXT, b TEXT, x TEXT);
CREATE INDEX IF NOT EXISTS events_at ON events (ed, at);`);
// من صحّح التسميع إن لم يكن المقرئ نفسه (المشرف العام)
try { db.exec('ALTER TABLE subs ADD COLUMN rby TEXT'); } catch {}
// جلسة يفتحها صاحب المشروع على صفحة أحد المشاركين: للعرض فقط (ro = 1)
try { db.exec('ALTER TABLE sessions ADD COLUMN ro INTEGER DEFAULT 0'); } catch {}

// ---------- أدوات ----------
const now = () => Date.now();
const today = () => new Date().toISOString().slice(0, 10);
const uid = p => p + crypto.randomBytes(9).toString('base64url');
const latin = s => String(s ?? '').replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).trim();
const pinOk = p => /^\d{4,8}$/.test(latin(p));
function hashPin(pin) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + crypto.scryptSync(latin(pin), salt, 32).toString('hex'); }
function checkPin(pin, h) {
  if (!h) return false; const [s, x] = h.split(':');
  const y = crypto.scryptSync(latin(pin), Buffer.from(s, 'hex'), 32);
  return crypto.timingSafeEqual(y, Buffer.from(x, 'hex'));
}
const str = (v, n = 400) => String(v ?? '').trim().slice(0, n);
const all = (sql, ...a) => db.prepare(sql).all(...a);
const one = (sql, ...a) => db.prepare(sql).get(...a);
const run = (sql, ...a) => db.prepare(sql).run(...a);
const BASE = { teacher: { m: 1000, f: 2000 }, student: { m: 3000, f: 4000 }, committee: { m: 100, f: 200 }, supervisor: { all: 10 } };
// أرقام المشرفين متسلسلة من ١١ أيًّا كان قسمهم؛ وغيرهم لكل قسم بدايته
const nextNo = (ed, lv, sec) => lv === 'supervisor'
  ? Math.max(BASE.supervisor.all, one("SELECT MAX(no) n FROM accounts WHERE ed=? AND lv='supervisor'", ed)?.n || 0) + 1
  : Math.max(BASE[lv][sec], one('SELECT MAX(no) n FROM accounts WHERE ed=? AND lv=? AND sec=?', ed, lv, sec)?.n || 0) + 1;
// سجل المستجدات: يراه صاحب المشروع والمشرف العام (طلب صاحب التطبيق، ١٣ ديسمبر ٢٠٢٦)
const ev = (ed, sec, kind, a, b, x) => run('INSERT INTO events VALUES (?,?,?,?,?,?,?)', ed, now(), sec || 'all', kind, a || '', b || '', JSON.stringify(x || {}));
const events = (ed, secs, n = 60) => all(`SELECT at,sec,kind,a,b,x FROM events WHERE ed=?${secs ? ` AND sec IN ('all',${secs.map(() => '?').join(',')})` : ''} ORDER BY at DESC LIMIT ${n}`, ed, ...(secs || []))
  .map(e => ({ ...e, x: JSON.parse(e.x || '{}') }));
const acc = id => { const a = one('SELECT * FROM accounts WHERE id=?', id); if (a) a.data = JSON.parse(a.data || '{}'); return a; };
class E extends Error { constructor(code, st = 400) { super(code); this.code = code; this.st = st; } }

// ---------- التهيئة: الرقم السري لصاحب المشروع، والمقرئون التجريبيون ----------
if (process.env.OWNER_PIN && pinOk(process.env.OWNER_PIN)) {
  for (const ed of EDS) {
    const o = one('SELECT pinH FROM owner WHERE ed=?', ed);
    if (!o || !checkPin(process.env.OWNER_PIN, o.pinH)) run('INSERT OR REPLACE INTO owner VALUES (?,?)', ed, hashPin(process.env.OWNER_PIN));
  }
}
const SAMPLE = [
  ['m', 1001, 'الشيخ عبد الله بن سالم', 'حفص عن عاصم', 'إجازة في رواية حفص عن عاصم من طريق الشاطبية', 'يُعرض هنا سند الإجازة كما في صورتها، من المقرئ إلى النبي ﷺ.', 'بعد الفجر، وبعد العشاء', ['تصحيح التلاوة', 'مراجعة الحفظ'], 12],
  ['m', 1002, 'الشيخ محمد بن إبراهيم', 'القراءات العشر', 'إجازة في القراءات العشر من طريقي الشاطبية والدرة', 'يُعرض هنا سند الإجازة كما في صورتها.', 'بعد العصر', ['الختم للإجازة'], 4],
  ['m', 1003, 'الشيخ خالد بن عمر', 'ورش عن نافع', 'إجازة في رواية ورش عن نافع من طريق الأزرق', 'يُعرض هنا سند الإجازة كما في صورتها.', 'بعد المغرب', ['تصحيح التلاوة'], 8],
  ['f', 2001, 'الأستاذة فاطمة بنت أحمد', 'حفص عن عاصم', 'إجازة في رواية حفص عن عاصم من طريق الشاطبية', 'يُعرض هنا سند الإجازة كما في صورتها.', 'الضحى، وبعد العصر', ['تصحيح التلاوة', 'مراجعة الحفظ'], 10],
  ['f', 2002, 'الأستاذة مريم بنت عبد العزيز', 'شعبة عن عاصم', 'إجازة في روايتي حفص وشعبة عن عاصم', 'يُعرض هنا سند الإجازة كما في صورتها.', 'بعد المغرب', ['مراجعة الحفظ', 'الختم للإجازة'], 6],
];
const SAMPLE_RATES = [[1001, 5, 'صبور ودقيق في التصحيح، ويشرح سبب الخطأ.'], [1001, 4, 'ملاحظاته الصوتية واضحة.'], [1002, 5, 'متقن، والمتابعة منتظمة.'], [2001, 5, 'أسلوب لطيف وتصحيح دقيق.']];
for (const ed of EDS) {
  if (one("SELECT 1 x FROM accounts WHERE ed=? AND lv='teacher' LIMIT 1", ed)) continue;
  const demoH = hashPin('1234'), ids = {};
  for (const [sec, no, name, riwaya, ijaza, sanad, times, levels, seats] of SAMPLE) {
    const id = uid('t'); ids[no] = id;
    run('INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)', id, ed, 'teacher', no, sec, name, demoH, 'ok',
      JSON.stringify({ riwaya, ijaza, sanad, times, levels, seats, demo: true }), today());
  }
  for (const [no, stars, text] of SAMPLE_RATES) run('INSERT INTO rates VALUES (?,?,?,?,?,?)', ed, ids[no], null, stars, text, today());
}

// نسخة احتياطية يومية من القاعدة، ويبقى منها أربع عشرة
function backup() {
  const f = path.join(DATA, 'backups', `majalis-${today()}.db`);
  if (!fs.existsSync(f)) { try { db.exec(`VACUUM INTO '${f}'`); } catch (e) { console.error('backup', e.message); } }
  const old = fs.readdirSync(path.join(DATA, 'backups')).filter(x => x.endsWith('.db')).sort().slice(0, -14);
  old.forEach(x => fs.rmSync(path.join(DATA, 'backups', x), { force: true }));
  run('DELETE FROM sessions WHERE exp < ?', now());
  run('DELETE FROM events WHERE at < ?', now() - 180 * 864e5);
}
backup(); setInterval(backup, 6 * 3600e3);

// ---------- الوسائط (التسجيلات وصور الإجازات) ----------
const MIMES = /^(audio\/(webm|ogg|mp4|mpeg|aac|wav|x-m4a)|image\/(jpeg|png|webp|heic|heif))(;.*)?$/;
function saveMedia(ed, kind, ref, m) {
  if (!m || !m.b64) return null;
  const mime = str(m.mime, 80) || 'application/octet-stream';
  if (!MIMES.test(mime)) throw new E('bad_media');
  const buf = Buffer.from(m.b64, 'base64'); if (!buf.length || buf.length > 12 * 1024 * 1024) throw new E('bad_media');
  const id = uid('a'); fs.writeFileSync(path.join(DATA, 'media', id), buf);
  run('INSERT INTO media VALUES (?,?,?,?,?,?)', id, ed, kind, ref, mime, buf.length); return id;
}

// ---------- الجلسات ----------
function newSession(ed, lv, id) {
  const token = crypto.randomBytes(24).toString('base64url');
  run('INSERT INTO sessions (token,ed,lv,id,exp) VALUES (?,?,?,?,?)', token, ed, lv, id, now() + (lv === 'owner' ? OWNER_HOURS * 3600e3 : SESSION_DAYS * 864e5));
  return token;
}
function auth(req, ed, url, need) {
  const h = req.headers.authorization || '', t = h.startsWith('Bearer ') ? h.slice(7) : url.searchParams.get('t');
  const s = t && one('SELECT * FROM sessions WHERE token=? AND ed=? AND exp>?', t, ed, now());
  if (!s) throw new E('auth', 401);
  if (s.lv !== 'owner') { const a = acc(s.id); if (!a || (a.status !== 'ok' && !s.ro)) throw new E('auth', 401); s.acc = a; }
  // صفحة يعرضها صاحب المشروع: لا يُغيَّر منها شيء
  if (s.ro && req.method !== 'GET') throw new E('view_only', 403);
  if (need && !need.includes(s.lv)) throw new E('forbidden', 403);
  return s;
}
// محاولات الدخول الخاطئة: عشر في ربع ساعة لكل عنوان، ثم يُمنع مؤقتًا
const fails = new Map();
function guard(ip) { const f = fails.get(ip); if (f && f.n >= 10 && now() - f.t < 15 * 60e3) throw new E('rate', 429); }
function fail(ip) { const f = fails.get(ip); fails.set(ip, f && now() - f.t < 15 * 60e3 ? { n: f.n + 1, t: f.t } : { n: 1, t: now() }); }

// ---------- عرض البيانات ----------
const rateInfo = (ed, tid) => one('SELECT COUNT(*) n, AVG(stars) avg FROM rates WHERE ed=? AND tid=?', ed, tid);
function tPublic(t) {
  const r = rateInfo(t.ed, t.id), d = t.data;
  return { id: t.id, no: t.no, sec: t.sec, name: t.name, riwaya: d.riwaya, ijaza: d.ijaza, sanad: d.sanad, times: d.times,
    levels: d.levels || [], seats: d.seats, demo: !!d.demo, status: t.status, rates: r.n, avg: r.avg || 0 };
}
const okTeachers = (ed, sec) => all("SELECT * FROM accounts WHERE ed=? AND lv='teacher' AND status='ok'" + (sec ? ' AND sec=?' : '') + ' ORDER BY no', ...(sec ? [ed, sec] : [ed]))
  .map(t => (t.data = JSON.parse(t.data), tPublic(t)));
const subOut = (x, withNames) => ({ ...x, errs: JSON.parse(x.errs || '[]'),
  ...(withNames ? { sname: one('SELECT name FROM accounts WHERE id=?', x.sid)?.name, tname: one('SELECT name FROM accounts WHERE id=?', x.tid)?.name } : {}) });
const me = s => s.lv === 'owner' ? { lv: 'owner', name: 'صاحب المشروع' } : { lv: s.lv, id: s.acc.id, no: s.acc.no, sec: s.acc.sec, name: s.acc.name };

const secsOf = a => a.sec === 'all' ? ['m', 'f'] : [a.sec];
function toggle(a, by) {
  if (!['ok', 'off'].includes(a.status)) throw new E('not_found', 404);
  ev(a.ed, a.sec, 'tog', by, a.name, { lv: a.lv, off: a.status === 'ok' });
  run('UPDATE accounts SET status=? WHERE id=?', a.status === 'off' ? 'ok' : 'off', a.id);
  if (a.status === 'ok') run('DELETE FROM sessions WHERE id=?', a.id);
}
// حذف حساب نهائيًّا مع ما يخصه: جلساته، ووسائطه (ملفاتها على القرص)، وللطالب: تسميعاته وطلبات انضمامه وتقييماته،
// وللمقرئ: التسميعات المرسلة إليه وطلبات الانضمام إليه وتقييماته وتسجيل طلب اعتماده وصورة إجازته.
// النسخة الاحتياطية اليومية (١٤ يومًا) تبقى للتدارك.
function delAccount(a) {
  const subIds = a.lv === 'student' ? all('SELECT id FROM subs WHERE sid=?', a.id).map(x => x.id)
    : a.lv === 'teacher' ? all('SELECT id FROM subs WHERE tid=?', a.id).map(x => x.id) : [];
  const refs = [a.id, ...subIds];
  const media = refs.length ? all(`SELECT id FROM media WHERE ref IN (${refs.map(() => '?').join(',')})`, ...refs) : [];
  db.exec('BEGIN');
  try {
    for (const m of media) run('DELETE FROM media WHERE id=?', m.id);
    for (const id of subIds) run('DELETE FROM subs WHERE id=?', id);
    if (a.lv === 'student') { run('DELETE FROM joins WHERE sid=?', a.id); run('DELETE FROM rates WHERE sid=?', a.id); }
    if (a.lv === 'teacher') { run('DELETE FROM joins WHERE tid=?', a.id); run('DELETE FROM rates WHERE tid=?', a.id); }
    run('DELETE FROM sessions WHERE id=?', a.id);
    run('DELETE FROM accounts WHERE id=?', a.id);
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  for (const m of media) fs.rmSync(path.join(DATA, 'media', m.id), { force: true });
}
function overview(ed, secs) {
  const cnt = (sql, ...a) => one(sql, ...a).n, stat = {};
  for (const sec of secs) stat[sec] = {
    ok: cnt("SELECT COUNT(*) n FROM accounts WHERE ed=? AND lv='teacher' AND sec=? AND status='ok'", ed, sec),
    pending: cnt("SELECT COUNT(*) n FROM accounts WHERE ed=? AND lv='teacher' AND sec=? AND status='pending'", ed, sec),
    students: cnt("SELECT COUNT(*) n FROM accounts WHERE ed=? AND lv='student' AND sec=? AND status='ok'", ed, sec),
    subs: cnt("SELECT COUNT(*) n FROM subs x JOIN accounts t ON t.id=x.tid WHERE x.ed=? AND t.sec=?", ed, sec),
    committee: cnt("SELECT COUNT(*) n FROM accounts WHERE ed=? AND lv='committee' AND sec=?", ed, sec) };
  const inSec = `sec IN (${secs.map(() => '?').join(',')})`;
  return { stat,
    committee: all(`SELECT id,no,sec,name,status FROM accounts WHERE ed=? AND lv='committee' AND ${inSec} ORDER BY sec,no`, ed, ...secs),
    teachers: all(`SELECT * FROM accounts WHERE ed=? AND lv='teacher' AND status IN ('ok','off') AND ${inSec} ORDER BY sec,no`, ed, ...secs).map(t => (t.data = JSON.parse(t.data), tPublic(t))) };
}

// قوائم مشتركة بين صاحب المشروع والمشرف العام
const inSecs = (secs, col = 'sec') => `${col} IN (${secs.map(() => '?').join(',')})`;
const studentsOf = (ed, secs) => all(`SELECT a.id,a.no,a.sec,a.name,a.status,a.created, (SELECT COUNT(*) FROM subs x WHERE x.sid=a.id) nsubs, (SELECT COUNT(*) FROM subs x WHERE x.sid=a.id AND x.status='done') ndone, (SELECT t.name FROM joins j JOIN accounts t ON t.id=j.tid WHERE j.sid=a.id AND j.status='ok' LIMIT 1) tname FROM accounts a WHERE a.ed=? AND a.lv='student' AND a.status!='no' AND ${inSecs(secs, 'a.sec')} ORDER BY a.sec, a.no`, ed, ...secs);
const appsOf = (ed, secs) => all(`SELECT * FROM accounts WHERE ed=? AND lv='teacher' AND status='pending' AND ${inSecs(secs)} ORDER BY created DESC, no DESC`, ed, ...secs)
  .map(t => { const d = JSON.parse(t.data); return { ...tPublic({ ...t, data: d }), img: d.img || null, voice: d.voice || null, date: t.created }; });
// تسميع في نطاق المشرف (بقسم مقرئه)
function subIn(ed, id, secs) {
  const x = one('SELECT x.*, t.sec tsec FROM subs x JOIN accounts t ON t.id=x.tid WHERE x.id=? AND x.ed=?', id, ed);
  if (!x || (secs && !secs.includes(x.tsec))) throw new E('not_found', 404); delete x.tsec; return x;
}
function studentSubs(ed, sid, secs) {
  const st = acc(sid); if (!st || st.ed !== ed || st.lv !== 'student' || (secs && !secs.includes(st.sec))) throw new E('not_found', 404);
  return { student: { id: st.id, no: st.no, sec: st.sec, name: st.name }, subs: all('SELECT * FROM subs WHERE sid=? ORDER BY date DESC, rowid DESC', st.id).map(x => subOut(x, true)) };
}
// قبول طلب الانضمام أو الاعتذار عنه: للمقرئ نفسه، وللمشرف العام عنه
function decideJoin(ed, sid, tid, ok, by) {
  const j = one("SELECT * FROM joins WHERE sid=? AND tid=? AND status='pending'", sid, tid); if (!j) throw new E('not_found', 404);
  const st = acc(sid), t = acc(tid);
  if (ok) { run("UPDATE joins SET status='ok' WHERE sid=? AND tid=?", sid, tid); if (st.status === 'pending') run("UPDATE accounts SET status='ok' WHERE id=?", st.id); }
  else { run('DELETE FROM joins WHERE sid=? AND tid=?', sid, tid);
    if (st.status === 'pending' && !one('SELECT 1 x FROM joins WHERE sid=?', st.id)) run("UPDATE accounts SET status='no' WHERE id=?", st.id); }
  ev(ed, st.sec, 'join', by, st.name, { ok: !!ok, t: t.name });
  return { no: st.no };
}
// التصحيح: للمقرئ، وللمشرف العام عنه
function saveReview(ed, x, b, by, rby) {
  const voice = saveMedia(ed, 'rev', x.id, b.voice) || x.voice;
  const errs = (Array.isArray(b.errs) ? b.errs : []).filter(k => /^\d+:\d+:\d+$/.test(k)).slice(0, 2000);
  run("UPDATE subs SET status='done', errs=?, grade=?, note=?, voice=?, rby=? WHERE id=?", JSON.stringify(errs), str(b.grade, 40), str(b.note, 2000), voice, rby || null, x.id);
  const st = acc(x.sid); ev(ed, st?.sec, 'rev', by, st?.name, { s: x.s, a1: x.a1, a2: x.a2, grade: str(b.grade, 40) });
  return {};
}

// ---------- المسارات ----------
const routes = {
  // عام
  'GET teachers': (ed, b, req, url) => okTeachers(ed, url.searchParams.get('sec')),
  'GET teacher': (ed, b, req, url) => {
    const t = acc(url.searchParams.get('id')); if (!t || t.ed !== ed || t.lv !== 'teacher' || t.status !== 'ok') throw new E('not_found', 404);
    const out = { teacher: tPublic(t), rates: all('SELECT stars, text, date FROM rates WHERE ed=? AND tid=? ORDER BY rowid DESC', ed, t.id) };
    let s = null; try { s = auth(req, ed, url, ['student']); } catch {}
    if (s) { out.join = one('SELECT status FROM joins WHERE sid=? AND tid=?', s.id, t.id)?.status || null;
      out.rated = !!one('SELECT 1 x FROM rates WHERE tid=? AND sid=?', t.id, s.id); }
    return out;
  },
  'POST register': (ed, b) => {
    const sec = b.sec === 'f' ? 'f' : 'm', name = str(b.name, 80), t = acc(b.tid);
    if (!name || !pinOk(b.pin)) throw new E('bad_input');
    if (!t || t.ed !== ed || t.lv !== 'teacher' || t.status !== 'ok' || t.sec !== sec) throw new E('not_found', 404);
    const id = uid('u'), no = nextNo(ed, 'student', sec);
    run('INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)', id, ed, 'student', no, sec, name, hashPin(b.pin), 'pending', JSON.stringify({ note: str(b.note, 300) }), today());
    run('INSERT INTO joins VALUES (?,?,?,?,?)', ed, id, t.id, 'pending', today());
    ev(ed, sec, 'reg', name, t.name);
    return { no };
  },
  'POST apply': (ed, b) => {
    const sec = b.sec === 'f' ? 'f' : 'm', name = str(b.name, 80), ijaza = str(b.ijaza, 400);
    if (!name || !ijaza || !pinOk(b.pin)) throw new E('bad_input');
    const id = uid('t'), no = nextNo(ed, 'teacher', sec);
    const img = saveMedia(ed, 'app_img', id, b.img), voice = saveMedia(ed, 'app_voice', id, b.voice);
    run('INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)', id, ed, 'teacher', no, sec, name, hashPin(b.pin), 'pending',
      JSON.stringify({ riwaya: str(b.riwaya, 80), ijaza, sanad: str(b.sanad, 2000) || '—', times: str(b.times, 200) || '—',
        levels: (Array.isArray(b.levels) ? b.levels : []).map(x => str(x, 60)).slice(0, 6), seats: Math.min(500, Math.max(1, +latin(b.seats) || 10)), img, voice }), today());
    ev(ed, sec, 'apply', name);
    return { no };
  },
  'POST login': (ed, b, req) => {
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress; guard(ip);
    if (b.lv === 'owner') {
      const o = one('SELECT pinH FROM owner WHERE ed=?', ed); if (!o) throw new E('no_owner');
      if (!checkPin(b.pin, o.pinH)) { fail(ip); throw new E('bad_pin'); }
      return { token: newSession(ed, 'owner', 'owner'), me: { lv: 'owner', name: 'صاحب المشروع' } };
    }
    if (!['supervisor', 'committee', 'teacher', 'student'].includes(b.lv)) throw new E('bad_input');
    const a = one('SELECT * FROM accounts WHERE ed=? AND lv=? AND no=?', ed, b.lv, +latin(b.no));
    if (!a || !checkPin(b.pin, a.pinH)) { fail(ip); throw new E('bad_pin'); }
    if (a.status === 'pending') throw new E('pending');
    if (a.status !== 'ok') throw new E('off');
    return { token: newSession(ed, a.lv, a.id), me: { lv: a.lv, id: a.id, no: a.no, sec: a.sec, name: a.name } };
  },
  'POST logout': (ed, b, req) => { const h = req.headers.authorization || ''; if (h.startsWith('Bearer ')) run('DELETE FROM sessions WHERE token=? AND ed=?', h.slice(7), ed); return {}; },
  'GET me': (ed, b, req, url) => me(auth(req, ed, url)),
  // تغيير الرقم السري بنفسه (طلب صاحب التطبيق، ١١ ديسمبر ٢٠٢٦): لكل الحسابات ما عدا صاحب المشروع (رقمه في السر OWNER_PIN).
  // يُشترط الرقم الحالي، ويُخرَج الحساب من أجهزته الأخرى، وتبقى الجلسة الحالية.
  'POST mypin': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor', 'committee', 'teacher', 'student']);
    const ip = req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress; guard(ip);
    if (!pinOk(b.pin)) throw new E('bad_input');
    if (!checkPin(b.old, s.acc.pinH)) { fail(ip); throw new E('bad_old'); }
    run('UPDATE accounts SET pinH=? WHERE id=?', hashPin(b.pin), s.acc.id);
    run('DELETE FROM sessions WHERE id=? AND token!=?', s.acc.id, s.token);
    return {};
  },

  // صاحب المشروع: إشراف نظري، يرى كل شيء، ولا صلاحية له إلا تعيين المشرف العام وإيقافه (قرار صاحب التطبيق)
  'GET owner': (ed, b, req, url) => {
    auth(req, ed, url, ['owner']);
    return { ...overview(ed, ['m', 'f']), events: events(ed), apps: appsOf(ed, ['m', 'f']),
      supervisors: all("SELECT id,no,sec,name,status,created FROM accounts WHERE ed=? AND lv='supervisor' ORDER BY no", ed),
      students: studentsOf(ed, ['m', 'f']) };
  },
  'GET owner/subs': (ed, b, req, url) => { auth(req, ed, url, ['owner']); return studentSubs(ed, url.searchParams.get('sid')); },
  'GET owner/sub': (ed, b, req, url) => { auth(req, ed, url, ['owner']); return subOut(subIn(ed, url.searchParams.get('id')), true); },
  'POST owner/supervisor': (ed, b, req, url) => {
    auth(req, ed, url, ['owner']);
    const sec = ['m', 'f'].includes(b.sec) ? b.sec : 'all', name = str(b.name, 80); if (!name || !pinOk(b.pin)) throw new E('bad_input');
    const no = nextNo(ed, 'supervisor', 'all');
    run('INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)', uid('v'), ed, 'supervisor', no, sec, name, hashPin(b.pin), 'ok', '{}', today());
    ev(ed, sec, 'sv', '', name);
    return { no };
  },
  // حذف أي حساب (طلب صاحب التطبيق، ١١ ديسمبر ٢٠٢٦): المشرف وعضو اللجنة والمقرئ والطالب، ومعه كل ما يخصه
  'POST owner/delete': (ed, b, req, url) => {
    auth(req, ed, url, ['owner']); const a = acc(b.id);
    if (!a || a.ed !== ed) throw new E('not_found', 404);
    delAccount(a); ev(ed, a.sec, 'del', '', a.name, { lv: a.lv }); return {};
  },
  // الدخول إلى صفحة أي مشارك بلا رقمه السري، للعرض فقط (طلب صاحب التطبيق، ١٣ ديسمبر ٢٠٢٦)
  'POST owner/as': (ed, b, req, url) => {
    auth(req, ed, url, ['owner']); const a = acc(b.id);
    if (!a || a.ed !== ed || !['supervisor', 'committee', 'teacher', 'student'].includes(a.lv)) throw new E('not_found', 404);
    const token = crypto.randomBytes(24).toString('base64url');
    run('INSERT INTO sessions (token,ed,lv,id,exp,ro) VALUES (?,?,?,?,?,1)', token, ed, a.lv, a.id, now() + OWNER_HOURS * 3600e3);
    return { token, me: { lv: a.lv, id: a.id, no: a.no, sec: a.sec, name: a.name } };
  },
  'POST owner/toggle': (ed, b, req, url) => {
    auth(req, ed, url, ['owner']); const a = acc(b.id);
    if (!a || a.ed !== ed || a.lv !== 'supervisor') throw new E('not_found', 404);
    toggle(a, ''); return {};
  },

  // المشرف العام: الصلاحيات كاملة في قسمه (all = القسمان)، ومنها كل صلاحيات المقرئ واللجنة (طلب صاحب التطبيق، ١٣ ديسمبر ٢٠٢٦)
  'GET sup': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor']), secs = secsOf(s.acc);
    return { ...overview(ed, secs), apps: appsOf(ed, secs), events: events(ed, secs), students: studentsOf(ed, secs),
      reqs: all(`SELECT a.id,a.no,a.sec,a.name,a.data,t.id tid,t.name tname FROM joins j JOIN accounts a ON a.id=j.sid JOIN accounts t ON t.id=j.tid WHERE j.ed=? AND j.status='pending' AND a.status IN ('ok','pending') AND ${inSecs(secs, 't.sec')} ORDER BY j.date DESC`, ed, ...secs)
        .map(r => ({ id: r.id, no: r.no, sec: r.sec, name: r.name, tid: r.tid, tname: r.tname, note: JSON.parse(r.data).note || '' })),
      pend: all(`SELECT x.* FROM subs x JOIN accounts t ON t.id=x.tid WHERE x.ed=? AND x.status='new' AND ${inSecs(secs, 't.sec')} ORDER BY x.date DESC, x.rowid DESC`, ed, ...secs).map(x => subOut(x, true)) };
  },
  'GET sup/subs': (ed, b, req, url) => { const s = auth(req, ed, url, ['supervisor']); return studentSubs(ed, url.searchParams.get('sid'), secsOf(s.acc)); },
  'GET sup/sub': (ed, b, req, url) => { const s = auth(req, ed, url, ['supervisor']); return subOut(subIn(ed, url.searchParams.get('id'), secsOf(s.acc)), true); },
  'POST sup/tjoin': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor']), t = acc(b.tid);
    if (!t || t.ed !== ed || t.lv !== 'teacher' || !secsOf(s.acc).includes(t.sec)) throw new E('not_found', 404);
    return decideJoin(ed, b.sid, t.id, b.ok, s.acc.name);
  },
  'POST sup/review': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor']); return saveReview(ed, subIn(ed, b.id, secsOf(s.acc)), b, s.acc.name, s.acc.name);
  },
  'POST sup/committee': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor']);
    const sec = b.sec === 'f' ? 'f' : 'm', name = str(b.name, 80); if (!name || !pinOk(b.pin)) throw new E('bad_input');
    if (!secsOf(s.acc).includes(sec)) throw new E('forbidden', 403);
    const no = nextNo(ed, 'committee', sec);
    run('INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)', uid('c'), ed, 'committee', no, sec, name, hashPin(b.pin), 'ok', '{}', today());
    ev(ed, sec, 'cm', s.acc.name, name);
    return { no };
  },
  'POST sup/toggle': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor']), a = acc(b.id);
    if (!a || a.ed !== ed || !['committee', 'teacher'].includes(a.lv) || !secsOf(s.acc).includes(a.sec)) throw new E('not_found', 404);
    toggle(a, s.acc.name); return {};
  },
  'POST sup/decide': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['supervisor']), t = acc(b.id);
    if (!t || t.ed !== ed || t.lv !== 'teacher' || !secsOf(s.acc).includes(t.sec) || t.status !== 'pending') throw new E('not_found', 404);
    run('UPDATE accounts SET status=?, data=? WHERE id=?', b.ok ? 'ok' : 'no', JSON.stringify({ ...t.data, by: s.acc.id, okDate: today() }), t.id);
    ev(ed, t.sec, 'dec', s.acc.name, t.name, { ok: !!b.ok });
    return { no: t.no };
  },

  // اللجنة
  'GET committee': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['committee']);
    return all("SELECT * FROM accounts WHERE ed=? AND lv='teacher' AND sec=? AND json_extract(data,'$.demo') IS NULL ORDER BY created DESC, no DESC", ed, s.acc.sec)
      .map(t => { const d = JSON.parse(t.data); return { ...tPublic({ ...t, data: d }), img: d.img || null, voice: d.voice || null, date: t.created }; });
  },
  'POST committee/decide': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['committee']), t = acc(b.id);
    if (!t || t.ed !== ed || t.lv !== 'teacher' || t.sec !== s.acc.sec || t.status !== 'pending') throw new E('not_found', 404);
    const d = { ...t.data, by: s.acc.id, okDate: today() };
    run('UPDATE accounts SET status=?, data=? WHERE id=?', b.ok ? 'ok' : 'no', JSON.stringify(d), t.id);
    ev(ed, t.sec, 'dec', s.acc.name, t.name, { ok: !!b.ok });
    return { no: t.no };
  },

  // المقرئ
  'GET tdash': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['teacher']), tid = s.acc.id;
    const reqs = all("SELECT a.id,a.no,a.name,a.data FROM joins j JOIN accounts a ON a.id=j.sid WHERE j.tid=? AND j.status='pending' AND a.status IN ('ok','pending')", tid)
      .map(r => ({ id: r.id, no: r.no, name: r.name, note: JSON.parse(r.data).note || '' }));
    const subs = all('SELECT * FROM subs WHERE tid=? ORDER BY date DESC, rowid DESC', tid).map(x => subOut(x, true));
    const students = all("SELECT a.id,a.no,a.name FROM joins j JOIN accounts a ON a.id=j.sid WHERE j.tid=? AND j.status='ok' AND a.status='ok'", tid);
    const t = acc(tid);
    return { reqs, subs, students, me: tPublic(t) };
  },
  'POST tjoin': (ed, b, req, url) => { const s = auth(req, ed, url, ['teacher']); return decideJoin(ed, b.sid, s.acc.id, b.ok, s.acc.name); },
  'GET tsub': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['teacher']), x = one('SELECT * FROM subs WHERE id=? AND tid=?', url.searchParams.get('id'), s.acc.id);
    if (!x) throw new E('not_found', 404); return subOut(x, true);
  },
  'POST treview': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['teacher']), x = one('SELECT * FROM subs WHERE id=? AND tid=?', b.id, s.acc.id);
    if (!x) throw new E('not_found', 404);
    return saveReview(ed, x, b, s.acc.name, null);
  },

  // الطالب
  'GET sdash': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['student']);
    return { subs: all('SELECT * FROM subs WHERE sid=? ORDER BY date DESC, rowid DESC', s.acc.id).map(x => subOut(x, true)),
      joins: all('SELECT tid, status FROM joins WHERE sid=?', s.acc.id), teachers: okTeachers(ed, s.acc.sec) };
  },
  'POST sjoin': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['student']), t = acc(b.tid);
    if (!t || t.ed !== ed || t.lv !== 'teacher' || t.status !== 'ok' || t.sec !== s.acc.sec) throw new E('not_found', 404);
    run('INSERT OR IGNORE INTO joins VALUES (?,?,?,?,?)', ed, s.acc.id, t.id, 'pending', today()); return {};
  },
  'POST ssub': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['student']);
    if (!one("SELECT 1 x FROM joins WHERE sid=? AND tid=? AND status='ok'", s.acc.id, b.tid)) throw new E('forbidden', 403);
    const S = +b.s, a1 = +b.a1, a2 = +b.a2;
    if (!(S >= 1 && S <= 114 && a1 >= 1 && a2 >= a1 && a2 - a1 < 300)) throw new E('bad_input');
    const id = uid('s'), audio = saveMedia(ed, 'sub', id, b.audio); if (!audio) throw new E('bad_media');
    run('INSERT INTO subs (id,ed,tid,sid,s,a1,a2,date,status,audio) VALUES (?,?,?,?,?,?,?,?,?,?)', id, ed, b.tid, s.acc.id, S, a1, a2, today(), 'new', audio);
    ev(ed, s.acc.sec, 'sub', s.acc.name, acc(b.tid)?.name, { s: S, a1, a2 });
    return { id };
  },
  'GET ssub': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['student']), x = one('SELECT * FROM subs WHERE id=? AND sid=?', url.searchParams.get('id'), s.acc.id);
    if (!x) throw new E('not_found', 404); return subOut(x, true);
  },
  'POST srate': (ed, b, req, url) => {
    const s = auth(req, ed, url, ['student']), stars = Math.round(+b.stars);
    if (!one("SELECT 1 x FROM joins WHERE sid=? AND tid=? AND status='ok'", s.acc.id, b.tid)) throw new E('forbidden', 403);
    if (!(stars >= 1 && stars <= 5)) throw new E('bad_input');
    if (one('SELECT 1 x FROM rates WHERE tid=? AND sid=?', b.tid, s.acc.id)) throw new E('done');
    run('INSERT INTO rates VALUES (?,?,?,?,?,?)', ed, b.tid, s.acc.id, stars, str(b.text, 600) || '—', today());
    ev(ed, s.acc.sec, 'rate', s.acc.name, acc(b.tid)?.name, { stars }); return {};
  },
};

// الوسائط: لا تُعطى إلا لصاحبها ومن يحق له
function mediaAllowed(s, m) {
  if (s.lv === 'owner') return true;
  if (m.kind === 'sub' || m.kind === 'rev') {
    const x = one('SELECT x.tid, x.sid, t.sec FROM subs x JOIN accounts t ON t.id=x.tid WHERE x.id=?', m.ref);
    return !!x && (x.tid === s.id || x.sid === s.id || (s.lv === 'supervisor' && secsOf(s.acc).includes(x.sec)));
  }
  if (m.kind === 'app_img' || m.kind === 'app_voice') { const t = acc(m.ref); return !!t && ((s.lv === 'committee' && t.sec === s.acc.sec) || (s.lv === 'supervisor' && secsOf(s.acc).includes(t.sec))); }
  return false;
}

// ---------- الخادم ----------
function cors(req, res) {
  const o = req.headers.origin;
  if (o && ORIGINS.includes(o)) { res.setHeader('Access-Control-Allow-Origin', o); res.setHeader('Vary', 'Origin'); }
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Max-Age', '86400');
}
const send = (res, st, obj) => { res.writeHead(st, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };

http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/health') return send(res, 200, { ok: true });
  const m = url.pathname.match(/^\/api\/(rd|idn)\/(.+)$/);
  if (!m) return send(res, 404, { err: 'not_found' });
  const [, ed, p] = m;
  try {
    if (req.method === 'GET' && p.startsWith('media/')) {
      const s = auth(req, ed, url), md = one('SELECT * FROM media WHERE id=? AND ed=?', p.slice(6), ed);
      if (!md || !mediaAllowed(s, md)) throw new E('not_found', 404);
      const f = path.join(DATA, 'media', md.id), size = fs.statSync(f).size, range = req.headers.range;
      const h = { 'Content-Type': md.mime, 'Cache-Control': 'private, max-age=86400', 'Accept-Ranges': 'bytes' };
      const r = range && range.match(/bytes=(\d*)-(\d*)/);
      if (r) {
        const a = r[1] ? +r[1] : 0, z = r[2] ? Math.min(+r[2], size - 1) : size - 1;
        res.writeHead(206, { ...h, 'Content-Range': `bytes ${a}-${z}/${size}`, 'Content-Length': z - a + 1 });
        return fs.createReadStream(f, { start: a, end: z }).pipe(res);
      }
      res.writeHead(200, { ...h, 'Content-Length': size }); return fs.createReadStream(f).pipe(res);
    }
    const fn = routes[req.method + ' ' + p]; if (!fn) throw new E('not_found', 404);
    let body = {};
    if (req.method === 'POST') {
      const chunks = []; let n = 0;
      for await (const c of req) { n += c.length; if (n > MAX_BODY) throw new E('too_big', 413); chunks.push(c); }
      try { body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch { throw new E('bad_input'); }
    }
    send(res, 200, fn(ed, body, req, url) ?? {});
  } catch (e) {
    if (!(e instanceof E)) console.error(e);
    send(res, e instanceof E ? e.st : 500, { err: e instanceof E ? e.code : 'server' });
  }
}).listen(PORT, () => console.log('majalis on', PORT));
