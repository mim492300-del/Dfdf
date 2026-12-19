// Клип: сервер в стиле TikTok. Всё хранится в Postgres (Neon), включая видео.
// Нужная переменная окружения: DATABASE_URL (JWT_SECRET по желанию).
const express = require('express');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
if (!process.env.DATABASE_URL) console.error('ВНИМАНИЕ: не задана DATABASE_URL');
const SECRET = process.env.JWT_SECRET ||
  crypto.createHash('sha256').update(String(process.env.DATABASE_URL)).digest('hex');

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const q = (text, params) => pool.query(text, params);

async function initDb() {
  await q(`
CREATE TABLE IF NOT EXISTS users(
  id SERIAL PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS videos(
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id),
  mime TEXT NOT NULL,
  size INT NOT NULL,
  data BYTEA NOT NULL,
  caption TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS likes(
  user_id INT NOT NULL,
  video_id INT NOT NULL,
  PRIMARY KEY(user_id, video_id)
);
CREATE TABLE IF NOT EXISTS comments(
  id SERIAL PRIMARY KEY,
  video_id INT NOT NULL,
  user_id INT NOT NULL,
  text TEXT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages(
  id SERIAL PRIMARY KEY,
  from_id INT NOT NULL,
  to_id INT NOT NULL,
  text TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  is_read BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS messages_to_idx ON messages(to_id, is_read);
CREATE INDEX IF NOT EXISTS messages_pair_idx ON messages(from_id, to_id);
ALTER TABLE videos ADD COLUMN IF NOT EXISTS views INT NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar BYTEA;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_mime TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS inbox_seen BIGINT NOT NULL DEFAULT 0;
ALTER TABLE likes ADD COLUMN IF NOT EXISTS created_at BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS follows(
  follower INT NOT NULL,
  followee INT NOT NULL,
  PRIMARY KEY(follower, followee)
);`);
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 15 * 1024 * 1024 }, // 15 МБ
  fileFilter: (req, file, cb) =>
    file.mimetype.startsWith('video/') ? cb(null, true) : cb(new Error('Нужен видеофайл')),
});

const app = express();
app.use(express.json({ limit: '50kb' }));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

function auth(required) {
  return (req, res, next) => {
    const h = req.headers.authorization || '';
    if (h.startsWith('Bearer ')) {
      try { req.user = jwt.verify(h.slice(7), SECRET); } catch (e) { /* игнор */ }
    }
    if (required && !req.user) return res.status(401).json({ error: 'Нужно войти' });
    next();
  };
}
const sign = (u) => jwt.sign({ id: u.id, username: u.username }, SECRET, { expiresIn: '30d' });

// --- Аккаунты ---
app.post('/api/register', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || '')) return res.status(400).json({ error: 'Имя: 3–20 символов, латиница, цифры, _' });
  if (!password || password.length < 6) return res.status(400).json({ error: 'Пароль минимум 6 символов' });
  try {
    const r = await q('INSERT INTO users(username, pass_hash, created_at) VALUES($1,$2,$3) RETURNING id',
      [username, bcrypt.hashSync(password, 10), Date.now()]);
    const user = { id: r.rows[0].id, username };
    res.json({ token: sign(user), user });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Имя занято' });
    throw e;
  }
}));

app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const r = await q('SELECT * FROM users WHERE username = $1', [username || '']);
  const u = r.rows[0];
  if (!u || !bcrypt.compareSync(password || '', u.pass_hash)) return res.status(401).json({ error: 'Неверное имя или пароль' });
  res.json({ token: sign(u), user: { id: u.id, username: u.username } });
}));

// --- Лента ---
const VIDEO_SELECT = `
SELECT v.id, v.caption, v.views, ('/v/' || v.id) AS url, u.username, (u.avatar IS NOT NULL) AS has_avatar,
  (SELECT COUNT(*) FROM likes l WHERE l.video_id = v.id)::int AS likes,
  (SELECT COUNT(*) FROM comments c WHERE c.video_id = v.id)::int AS comments,
  EXISTS(SELECT 1 FROM likes l WHERE l.video_id = v.id AND l.user_id = $1) AS liked,
  EXISTS(SELECT 1 FROM follows f WHERE f.follower = $1 AND f.followee = v.user_id) AS following
FROM videos v JOIN users u ON u.id = v.user_id`;

app.get('/api/feed', auth(false), wrap(async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 10, 30);
  const before = parseInt(req.query.before) || 2147483647;
  const me = req.user ? req.user.id : 0;
  if (req.query.friends && !me) return res.json({ videos: [], next: null });
  const fr = req.query.friends ? ' AND v.user_id IN (SELECT followee FROM follows WHERE follower = $1)' : '';
  const r = await q(`${VIDEO_SELECT} WHERE v.id < $2${fr} ORDER BY v.id DESC LIMIT $3`, [me, before, limit]);
  res.json({ videos: r.rows, next: r.rows.length === limit ? r.rows[r.rows.length - 1].id : null });
}));

app.get('/api/users/:username', auth(false), wrap(async (req, res) => {
  const u = (await q('SELECT id, username FROM users WHERE username = $1', [req.params.username])).rows[0];
  if (!u) return res.status(404).json({ error: 'Не найден' });
  const me = req.user ? req.user.id : 0;
  const r = await q(`${VIDEO_SELECT} WHERE v.user_id = $2 ORDER BY v.id DESC LIMIT 50`, [me, u.id]);
  const st = (await q(`SELECT
    (SELECT COUNT(*) FROM follows WHERE followee = $1)::int AS followers,
    (SELECT COUNT(*) FROM follows WHERE follower = $1)::int AS following,
    (SELECT COUNT(*) FROM likes l JOIN videos v ON v.id = l.video_id WHERE v.user_id = $1)::int AS likes,
    (SELECT (avatar IS NOT NULL) FROM users WHERE id = $1) AS has_avatar`, [u.id])).rows[0];
  res.json({ user: { ...u, ...st }, videos: r.rows });
}));

// --- Просмотры: один зритель считается один раз в час на видео ---
const viewSeen = new Map();
app.post('/api/videos/:id/view', auth(false), wrap(async (req, res) => {
  const id = parseInt(req.params.id);
  if (!id) return res.sendStatus(400);
  const key = (req.user ? 'u' + req.user.id : 'i' + req.ip) + ':' + id, now = Date.now();
  if (viewSeen.size > 50000) viewSeen.clear();
  if (viewSeen.has(key) && now - viewSeen.get(key) < 3600000) return res.json({ ok: true });
  viewSeen.set(key, now);
  await q('UPDATE videos SET views = views + 1 WHERE id = $1', [id]);
  res.json({ ok: true });
}));

// --- Раздача видео из базы (с поддержкой перемотки, Range) ---
app.get('/v/:id', wrap(async (req, res) => {
  const id = parseInt(req.params.id);
  const m = (await q('SELECT mime, size FROM videos WHERE id = $1', [id])).rows[0];
  if (!m) return res.sendStatus(404);
  let start = 0, end = m.size - 1, status = 200;
  const r = req.headers.range && /bytes=(\d*)-(\d*)/.exec(req.headers.range);
  if (r) {
    if (r[1] !== '') { start = parseInt(r[1]); if (r[2] !== '') end = Math.min(parseInt(r[2]), end); }
    else if (r[2] !== '') start = Math.max(m.size - parseInt(r[2]), 0);
    if (start > end || start >= m.size) return res.status(416).set('Content-Range', 'bytes */' + m.size).end();
    status = 206;
  }
  const c = (await q('SELECT substring(data from $2::int for $3::int) AS c FROM videos WHERE id = $1',
    [id, start + 1, end - start + 1])).rows[0].c;
  res.status(status).set({
    'Content-Type': m.mime, 'Accept-Ranges': 'bytes', 'Content-Length': c.length,
    'Cache-Control': 'public, max-age=86400',
    ...(status === 206 ? { 'Content-Range': `bytes ${start}-${end}/${m.size}` } : {}),
  }).end(c);
}));

// --- Видео ---
app.post('/api/videos', auth(true), upload.single('video'), wrap(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Файл не получен' });
  const caption = String(req.body.caption || '').slice(0, 200);
  const r = await q('INSERT INTO videos(user_id, mime, size, data, caption, created_at) VALUES($1,$2,$3,$4,$5,$6) RETURNING id',
    [req.user.id, req.file.mimetype, req.file.size, req.file.buffer, caption, Date.now()]);
  res.json({ id: r.rows[0].id });
}));

app.delete('/api/videos/:id', auth(true), wrap(async (req, res) => {
  const v = (await q('SELECT * FROM videos WHERE id = $1', [req.params.id])).rows[0];
  if (!v) return res.status(404).json({ error: 'Не найдено' });
  if (v.user_id !== req.user.id) return res.status(403).json({ error: 'Это не твоё видео' });
  await q('DELETE FROM likes WHERE video_id = $1', [v.id]);
  await q('DELETE FROM comments WHERE video_id = $1', [v.id]);
  await q('DELETE FROM videos WHERE id = $1', [v.id]);
  res.json({ ok: true });
}));

// --- Аватарки ---
const avatarUp = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => (file.mimetype.startsWith('image/') ? cb(null, true) : cb(new Error('Нужна картинка'))),
});

app.post('/api/avatar', auth(true), avatarUp.single('avatar'), wrap(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Файл не получен' });
  await q('UPDATE users SET avatar = $1, avatar_mime = $2 WHERE id = $3', [req.file.buffer, req.file.mimetype, req.user.id]);
  res.json({ ok: true });
}));

app.get('/a/:username', wrap(async (req, res) => {
  const r = (await q('SELECT avatar, avatar_mime FROM users WHERE username = $1', [req.params.username])).rows[0];
  if (!r || !r.avatar) return res.sendStatus(404);
  res.set({ 'Content-Type': r.avatar_mime, 'Cache-Control': 'public, max-age=300' }).end(r.avatar);
}));

// --- Я и входящие ---
app.get('/api/me', auth(true), wrap(async (req, res) => {
  const me = (await q('SELECT username, (avatar IS NOT NULL) AS has_avatar, inbox_seen FROM users WHERE id = $1', [req.user.id])).rows[0];
  if (!me) return res.status(401).json({ error: 'Нужно войти' });
  const n = (await q(`SELECT
    (SELECT COUNT(*) FROM comments c JOIN videos v ON v.id = c.video_id WHERE v.user_id = $1 AND c.user_id <> $1 AND c.created_at > $2)::int +
    (SELECT COUNT(*) FROM likes l JOIN videos v ON v.id = l.video_id WHERE v.user_id = $1 AND l.user_id <> $1 AND l.created_at > $2)::int +
    (SELECT COUNT(*) FROM messages WHERE to_id = $1 AND NOT is_read)::int AS n`,
    [req.user.id, me.inbox_seen])).rows[0].n;
  res.json({ username: me.username, has_avatar: me.has_avatar, unread: n });
}));

app.get('/api/inbox', auth(true), wrap(async (req, res) => {
  const r = await q(`SELECT * FROM (
    SELECT 'like' AS type, u.username, l.created_at AS t, '' AS text
      FROM likes l JOIN videos v ON v.id = l.video_id JOIN users u ON u.id = l.user_id
      WHERE v.user_id = $1 AND l.user_id <> $1
    UNION ALL
    SELECT 'comment', u.username, c.created_at, c.text
      FROM comments c JOIN videos v ON v.id = c.video_id JOIN users u ON u.id = c.user_id
      WHERE v.user_id = $1 AND c.user_id <> $1
  ) x ORDER BY t DESC LIMIT 50`, [req.user.id]);
  await q('UPDATE users SET inbox_seen = $2 WHERE id = $1', [req.user.id, Date.now()]);
  res.json({ items: r.rows });
}));

// --- Личные сообщения (чат по нику) ---
const findUser = async (name) => (await q(
  'SELECT id, username, (avatar IS NOT NULL) AS has_avatar FROM users WHERE lower(username) = lower($1)',
  [String(name || '').trim().replace(/^@/, '').slice(0, 40)])).rows[0];

app.get('/api/dm', auth(true), wrap(async (req, res) => {
  const r = await q(`SELECT u.username, (u.avatar IS NOT NULL) AS has_avatar, m.text, m.created_at, (m.from_id = $1) AS mine,
    (SELECT COUNT(*) FROM messages x WHERE x.from_id = u.id AND x.to_id = $1 AND NOT x.is_read)::int AS unread
    FROM (SELECT DISTINCT ON (CASE WHEN from_id = $1 THEN to_id ELSE from_id END) *,
            CASE WHEN from_id = $1 THEN to_id ELSE from_id END AS peer
          FROM messages WHERE from_id = $1 OR to_id = $1
          ORDER BY CASE WHEN from_id = $1 THEN to_id ELSE from_id END, id DESC) m
    JOIN users u ON u.id = m.peer ORDER BY m.id DESC LIMIT 50`, [req.user.id]);
  res.json({ chats: r.rows });
}));

app.get('/api/dm/:username', auth(true), wrap(async (req, res) => {
  const p = await findUser(req.params.username);
  if (!p) return res.status(404).json({ error: 'Пользователь с таким ником не найден' });
  if (p.id === req.user.id) return res.status(400).json({ error: 'Это твой ник. Введи ник другого человека' });
  const after = parseInt(req.query.after) || 0;
  const r = await q(`SELECT * FROM (
      SELECT id, text, created_at, (from_id = $1) AS mine FROM messages
      WHERE id > $3 AND ((from_id = $1 AND to_id = $2) OR (from_id = $2 AND to_id = $1))
      ORDER BY id DESC LIMIT 100) t ORDER BY id`, [req.user.id, p.id, after]);
  await q('UPDATE messages SET is_read = true WHERE to_id = $1 AND from_id = $2 AND NOT is_read', [req.user.id, p.id]);
  res.json({ user: { username: p.username, has_avatar: p.has_avatar }, messages: r.rows });
}));

app.post('/api/dm/:username', auth(true), wrap(async (req, res) => {
  const p = await findUser(req.params.username);
  if (!p) return res.status(404).json({ error: 'Пользователь с таким ником не найден' });
  if (p.id === req.user.id) return res.status(400).json({ error: 'Нельзя писать самому себе' });
  const text = String((req.body || {}).text || '').trim().slice(0, 1000);
  if (!text) return res.status(400).json({ error: 'Пустое сообщение' });
  const now = Date.now();
  const r = await q('INSERT INTO messages(from_id, to_id, text, created_at) VALUES($1,$2,$3,$4) RETURNING id',
    [req.user.id, p.id, text, now]);
  res.json({ id: r.rows[0].id, text, created_at: now, mine: true });
}));

// --- Люди и подписки (друзья) ---
app.get('/api/users', auth(false), wrap(async (req, res) => {
  const me = req.user ? req.user.id : 0;
  const r = await q(`SELECT u.username, (u.avatar IS NOT NULL) AS has_avatar,
    EXISTS(SELECT 1 FROM follows f WHERE f.follower = $1 AND f.followee = u.id) AS following
    FROM users u WHERE u.id <> $1 ORDER BY u.id DESC LIMIT 100`, [me]);
  res.json({ users: r.rows });
}));

app.post('/api/users/:username/follow', auth(true), wrap(async (req, res) => {
  const t = (await q('SELECT id FROM users WHERE username = $1', [req.params.username])).rows[0];
  if (!t) return res.status(404).json({ error: 'Не найден' });
  if (t.id === req.user.id) return res.status(400).json({ error: 'Нельзя подписаться на себя' });
  const del = await q('DELETE FROM follows WHERE follower = $1 AND followee = $2', [req.user.id, t.id]);
  if (!del.rowCount) await q('INSERT INTO follows(follower, followee) VALUES($1,$2)', [req.user.id, t.id]);
  res.json({ following: !del.rowCount });
}));

// --- Лайки (переключатель) ---
app.post('/api/videos/:id/like', auth(true), wrap(async (req, res) => {
  const id = parseInt(req.params.id);
  if (!(await q('SELECT 1 FROM videos WHERE id = $1', [id])).rowCount) return res.status(404).json({ error: 'Не найдено' });
  const del = await q('DELETE FROM likes WHERE user_id = $1 AND video_id = $2', [req.user.id, id]);
  if (!del.rowCount) await q('INSERT INTO likes(user_id, video_id, created_at) VALUES($1,$2,$3)', [req.user.id, id, Date.now()]);
  const n = (await q('SELECT COUNT(*)::int AS n FROM likes WHERE video_id = $1', [id])).rows[0].n;
  res.json({ liked: !del.rowCount, likes: n });
}));

// --- Комментарии ---
app.get('/api/videos/:id/comments', wrap(async (req, res) => {
  const r = await q(`SELECT c.id, c.text, u.username, (u.avatar IS NOT NULL) AS has_avatar FROM comments c
    JOIN users u ON u.id = c.user_id WHERE c.video_id = $1 ORDER BY c.id DESC LIMIT 100`, [req.params.id]);
  res.json({ comments: r.rows });
}));

app.post('/api/videos/:id/comments', auth(true), wrap(async (req, res) => {
  const text = String((req.body || {}).text || '').trim().slice(0, 300);
  if (!text) return res.status(400).json({ error: 'Пустой комментарий' });
  if (!(await q('SELECT 1 FROM videos WHERE id = $1', [req.params.id])).rowCount) return res.status(404).json({ error: 'Не найдено' });
  const r = await q('INSERT INTO comments(video_id, user_id, text, created_at) VALUES($1,$2,$3,$4) RETURNING id',
    [req.params.id, req.user.id, text, Date.now()]);
  res.json({ id: r.rows[0].id, text, username: req.user.username });
}));

app.use((err, req, res, next) => {
  console.error(err);
  const code = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
  res.status(code).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'Видео больше 15 МБ' : err.message });
});

initDb().then(() => app.listen(PORT, () => console.log('Сервер запущен на порту ' + PORT)))
  .catch((e) => { console.error('Не удалось подключиться к базе:', e.message); process.exit(1); });
