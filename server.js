require('dotenv').config();
const http = require('http');
const path = require('path');
const fs = require('fs');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret_in_production';

// Connection pool tuned for ~1,000 concurrent users
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 30,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000
});

const app = express();
app.use(helmet({ contentSecurityPolicy: false, xFrameOptions: false, crossOriginResourcePolicy: false }));
app.use(express.static(__dirname));
app.use(cors({ origin: process.env.CORS_ORIGIN || '*' }));
app.use(express.json({ limit: '512kb' }));

// Rate limiter to protect against spam/bursts
const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 1200, standardHeaders: true, legacyHeaders: false });
app.use('/api/', apiLimiter);

// In-memory cache for leaderboards (10s TTL) -> zero DB bottleneck at 1,000 CCU
const lbCache = { xp: { ts: 0, data: [] }, exam: { ts: 0, data: [] } };

function authMiddleware(req, res, next) {
  const hdr = req.headers.authorization || '';
  const token = hdr.startsWith('Bearer ') ? hdr.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// 0. Health & Frontend Entry
const httpHeartbeats = new Map(); // userId -> lastSeenMs
function getActiveOnlineCount() {
  const now = Date.now();
  const ids = new Set(onlineSockets.keys());
  for (const [uid, ts] of httpHeartbeats.entries()) {
    if (now - ts <= 25000) ids.add(uid);
    else httpHeartbeats.delete(uid);
  }
  return ids.size;
}
app.get('/api/health', (req, res) => res.json({ ok: true, online: getActiveOnlineCount() }));
app.post('/api/heartbeat', authMiddleware, (req, res) => {
  httpHeartbeats.set(req.user.id, Date.now());
  pool.query('UPDATE users SET last_seen_at = NOW() WHERE id = $1', [req.user.id]).catch(() => {});
  res.json({ ok: true, online: getActiveOnlineCount() });
});
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'giai_tich_1_ch1.html')));

// 1. Auth: Register & Login
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password || password.length < 6) {
      return res.status(400).json({ error: 'Tên tài khoản và mật khẩu tối thiểu 6 ký tự.' });
    }
    if (!/[A-Z]/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
      return res.status(400).json({ error: 'Mật khẩu phải có chữ IN HOA và ký tự đặc biệt.' });
    }
    const cleanUser = String(username).trim();
    const hash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      `INSERT INTO users (username, password_hash, display_name)
       VALUES ($1, $2, $1) RETURNING id, username, role, display_name, xp, coins`,
      [cleanUser, hash]
    );
    const u = rows[0];
    await pool.query('INSERT INTO user_states (user_id, state_json) VALUES ($1, $2)', [u.id, {}]);
    const token = jwt.sign({ id: u.id, username: u.username, role: u.role }, JWT_SECRET, { expiresIn: '14d' });
    broadcastWS({ type: 'admin_update' });
    res.json({ token, user: u });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Tên tài khoản đã tồn tại.' });
    res.status(500).json({ error: 'Lỗi server khi đăng ký.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const { rows } = await pool.query('SELECT * FROM users WHERE LOWER(username) = LOWER($1)', [String(username || '').trim()]);
    const u = rows[0];
    if (!u || !(await bcrypt.compare(String(password || ''), u.password_hash))) {
      return res.status(401).json({ error: 'Sai tên tài khoản hoặc mật khẩu.' });
    }
    if (u.banned) {
      return res.status(403).json({ error: 'Tài khoản này đã bị Admin cấm truy cập cho đến khi được bỏ cấm!' });
    }
    const token = jwt.sign({ id: u.id, username: u.username, role: u.role }, JWT_SECRET, { expiresIn: '14d' });
    res.json({
      token,
      user: { id: u.id, username: u.username, role: u.role, display_name: u.display_name, xp: u.xp, coins: u.role === 'admin' ? 999999 : u.coins }
    });
  } catch {
    res.status(500).json({ error: 'Lỗi server khi đăng nhập.' });
  }
});

// 1b. Guest Auth: Create Guestxxxx & Auto-delete on exit
app.post('/api/auth/guest', async (req, res) => {
  try {
    let guestUser = null;
    for (let i = 0; i < 20; i++) {
      const candidate = `Guest${Math.floor(1000 + Math.random() * 9000)}`;
      const { rows: existing } = await pool.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1)', [candidate]);
      if (existing.length === 0) {
        const hash = await bcrypt.hash(`guest_${Date.now()}_${Math.random()}`, 6);
        const { rows } = await pool.query(
          `INSERT INTO users (username, password_hash, role, display_name)
           VALUES ($1, $2, 'guest', $1) RETURNING id, username, role, display_name, xp, coins`,
          [candidate, hash]
        );
        guestUser = rows[0];
        await pool.query('INSERT INTO user_states (user_id, state_json) VALUES ($1, $2)', [guestUser.id, {}]);
        break;
      }
    }
    if (!guestUser) return res.status(503).json({ error: 'Không thể tạo tài khoản Khách lúc này.' });
    const token = jwt.sign({ id: guestUser.id, username: guestUser.username, role: 'guest' }, JWT_SECRET, { expiresIn: '1d' });
    broadcastWS({ type: 'admin_update' });
    res.json({ token, user: guestUser });
  } catch {
    res.status(500).json({ error: 'Lỗi server khi tạo tài khoản Khách.' });
  }
});

app.post('/api/auth/guest-logout', async (req, res) => {
  try {
    const hdr = req.headers.authorization || '';
    const token = hdr.startsWith('Bearer ') ? hdr.slice(7) : (req.body && req.body.token);
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role === 'guest' || /^Guest\d{4}$/i.test(decoded.username)) {
      httpHeartbeats.delete(decoded.id);
      if (onlineSockets.has(decoded.id)) {
        onlineSockets.get(decoded.id).forEach(s => { try { s.close(); } catch {} });
        onlineSockets.delete(decoded.id);
      }
      await pool.query("DELETE FROM users WHERE id = $1 AND role = 'guest'", [decoded.id]);
      broadcastOnlineCount();
    }
    res.json({ ok: true, deleted: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa tài khoản Khách.' });
  }
});

// 2. User State Sync
app.get('/api/state', authMiddleware, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT state_json FROM user_states WHERE user_id = $1', [req.user.id]);
    res.json({ state: rows[0]?.state_json || {} });
  } catch {
    res.status(500).json({ error: 'Không thể tải dữ liệu.' });
  }
});

app.put('/api/state', authMiddleware, async (req, res) => {
  try {
    const { state, xp, coins, examScoreCh1, duelWins, displayName, bio } = req.body || {};
    await pool.query('UPDATE user_states SET state_json = $1, updated_at = NOW() WHERE user_id = $2', [state || {}, req.user.id]);
    await pool.query(
      `UPDATE users SET xp = COALESCE($1, xp), coins = COALESCE($2, coins),
       exam_score_ch1 = COALESCE($3, exam_score_ch1), duel_wins = COALESCE($4, duel_wins),
       display_name = COALESCE($5, display_name), bio = COALESCE($6, bio), last_seen_at = NOW()
       WHERE id = $7`,
      [xp, coins, examScoreCh1, duelWins, displayName, bio, req.user.id]
    );
    lbCache.xp.ts = 0; lbCache.exam.ts = 0;
    broadcastWS({ type: 'leaderboard_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể lưu dữ liệu.' });
  }
});

// 2a. Online Real Users List (for Friend Requests)
app.get('/api/online-users', authMiddleware, async (req, res) => {
  try {
    const now = Date.now();
    const ids = new Set(onlineSockets.keys());
    for (const [uid, ts] of httpHeartbeats.entries()) {
      if (now - ts <= 25000) ids.add(uid);
    }
    ids.delete(req.user.id);
    if (ids.size === 0) return res.json({ users: [] });
    const { rows } = await pool.query(
      'SELECT id, username, role, display_name, xp FROM users WHERE id = ANY($1::bigint[]) AND banned = FALSE ORDER BY xp DESC LIMIT 100',
      [Array.from(ids)]
    );
    res.json({ users: rows });
  } catch {
    res.status(500).json({ error: 'Lỗi tải danh sách người dùng online.' });
  }
});

// 2b. Admin Server Management Endpoints
app.get('/api/admin/accounts', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền.' });
  try {
    const now = Date.now();
    const { rows } = await pool.query(
      `SELECT u.id, u.username, u.role, u.display_name, u.xp, u.coins, u.banned, u.exam_score_ch1, u.duel_wins, u.last_seen_at, us.state_json
       FROM users u LEFT JOIN user_states us ON us.user_id = u.id
       ORDER BY u.id DESC LIMIT 500`
    );
    const list = rows.map(r => {
      const hbTs = httpHeartbeats.get(r.id) || 0;
      const isOnline = onlineSockets.has(r.id) || (now - hbTs <= 25000);
      return { ...r, online: isOnline };
    });
    res.json({ accounts: list, onlineCount: getActiveOnlineCount() });
  } catch {
    res.status(500).json({ error: 'Lỗi tải danh sách tài khoản.' });
  }
});

app.post('/api/admin/ban', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền.' });
  try {
    const { userId, banned } = req.body || {};
    await pool.query("UPDATE users SET banned = $1 WHERE id = $2 AND role <> 'admin'", [Boolean(banned), Number(userId)]);
    if (banned && onlineSockets.has(Number(userId))) {
      onlineSockets.get(Number(userId)).forEach(s => { try { s.close(4003, 'Banned'); } catch {} });
      onlineSockets.delete(Number(userId));
      httpHeartbeats.delete(Number(userId));
      broadcastOnlineCount();
    }
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể cập nhật trạng thái cấm.' });
  }
});

app.post('/api/admin/resources', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền.' });
  try {
    const { userId, coins, xp, stateJson } = req.body || {};
    await pool.query('UPDATE users SET coins = COALESCE($1, coins), xp = COALESCE($2, xp) WHERE id = $3', [coins, xp, Number(userId)]);
    if (stateJson) {
      await pool.query(
        'INSERT INTO user_states (user_id, state_json) VALUES ($1, $2) ON CONFLICT (user_id) DO UPDATE SET state_json = $2, updated_at = NOW()',
        [Number(userId), stateJson]
      );
    }
    lbCache.xp.ts = 0; lbCache.exam.ts = 0;
    broadcastWS({ type: 'admin_update', targetUserId: Number(userId) });
    broadcastWS({ type: 'leaderboard_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể cập nhật tài nguyên.' });
  }
});

app.delete('/api/admin/accounts/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền.' });
  try {
    const uid = Number(req.params.id);
    httpHeartbeats.delete(uid);
    if (onlineSockets.has(uid)) {
      onlineSockets.get(uid).forEach(s => { try { s.close(); } catch {} });
      onlineSockets.delete(uid);
      broadcastOnlineCount();
    }
    await pool.query("DELETE FROM users WHERE id = $1 AND role <> 'admin'", [uid]);
    broadcastWS({ type: 'admin_update' });
    broadcastWS({ type: 'leaderboard_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa tài khoản.' });
  }
});

// 2c. Community Feedback & Ratings Endpoints
app.get('/api/feedbacks', async (_req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, username, stars, category, comment, created_at FROM feedbacks ORDER BY id DESC LIMIT 200'
    );
    res.json({ feedbacks: rows });
  } catch {
    res.status(500).json({ error: 'Lỗi tải danh sách đánh giá.' });
  }
});

app.post('/api/feedbacks', authMiddleware, async (req, res) => {
  try {
    const { stars, category, comment } = req.body || {};
    const st = Math.max(1, Math.min(5, Number(stars) || 5));
    const cat = String(category || 'Chung').slice(0, 48);
    const txt = String(comment || '').trim().slice(0, 1000);
    if (!txt) return res.status(400).json({ error: 'Nội dung đánh giá không được trống.' });
    const { rows } = await pool.query(
      'INSERT INTO feedbacks (username, stars, category, comment) VALUES ($1, $2, $3, $4) RETURNING id, username, stars, category, comment, created_at',
      [req.user.username, st, cat, txt]
    );
    broadcastWS({ type: 'feedback_update' });
    res.json({ feedback: rows[0] });
  } catch {
    res.status(500).json({ error: 'Không thể gửi đánh giá.' });
  }
});

app.delete('/api/feedbacks/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền xóa đánh giá.' });
  try {
    await pool.query('DELETE FROM feedbacks WHERE id = $1', [Number(req.params.id)]);
    broadcastWS({ type: 'feedback_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa đánh giá.' });
  }
});

// 2d. Synced Q&A with Emoji Reactions
app.get('/api/qa', async (_req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT q.id, u.username AS author_username, q.is_anon, q.anon_label, q.question, q.answers_json, q.reactions_json, q.created_at
       FROM qa_posts q LEFT JOIN users u ON u.id = q.author_id
       ORDER BY q.id DESC LIMIT 100`
    );
    res.json({ posts: rows });
  } catch {
    res.status(500).json({ error: 'Lỗi tải Hỏi đáp.' });
  }
});

app.post('/api/qa', authMiddleware, async (req, res) => {
  try {
    const { question, isAnon, anonLabel } = req.body || {};
    const q = String(question || '').trim().slice(0, 1000);
    if (!q) return res.status(400).json({ error: 'Nội dung câu hỏi trống.' });
    const { rows } = await pool.query(
      `INSERT INTO qa_posts (author_id, is_anon, anon_label, question, answers_json, reactions_json)
       VALUES ($1, $2, $3, $4, '[]'::jsonb, '{}'::jsonb)
       RETURNING id, is_anon, anon_label, question, answers_json, reactions_json, created_at`,
      [req.user.id, Boolean(isAnon), isAnon ? String(anonLabel || 'Ẩn danh') : req.user.username, q]
    );
    broadcastWS({ type: 'qa_update' });
    res.json({ post: { ...rows[0], author_username: req.user.username } });
  } catch {
    res.status(500).json({ error: 'Không thể đăng câu hỏi.' });
  }
});

app.post('/api/qa/:id/answer', authMiddleware, async (req, res) => {
  try {
    const text = String((req.body && req.body.text) || '').trim().slice(0, 1000);
    if (!text) return res.status(400).json({ error: 'Nội dung trả lời trống.' });
    const pid = Number(req.params.id);
    const { rows } = await pool.query('SELECT answers_json FROM qa_posts WHERE id = $1', [pid]);
    if (!rows[0]) return res.status(404).json({ error: 'Không tìm thấy bài.' });
    const ans = Array.isArray(rows[0].answers_json) ? rows[0].answers_json : [];
    ans.push({ author: req.user.username, text, votes: 0, verified: false, reactions: {} });
    await pool.query('UPDATE qa_posts SET answers_json = $1 WHERE id = $2', [JSON.stringify(ans), pid]);
    broadcastWS({ type: 'qa_update' });
    res.json({ ok: true, answers: ans });
  } catch {
    res.status(500).json({ error: 'Không thể gửi trả lời.' });
  }
});

app.delete('/api/qa/all', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền xóa toàn bộ câu hỏi.' });
  try {
    await pool.query('DELETE FROM qa_posts');
    broadcastWS({ type: 'qa_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa lịch sử câu hỏi.' });
  }
});

app.delete('/api/qa/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền xóa câu hỏi.' });
  try {
    await pool.query('DELETE FROM qa_posts WHERE id = $1', [Number(req.params.id)]);
    broadcastWS({ type: 'qa_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa câu hỏi.' });
  }
});

app.post('/api/qa/:id/react', authMiddleware, async (req, res) => {
  try {
    const pid = Number(req.params.id);
    const { emoji, ansIdx } = req.body || {};
    const allowed = ['👍', '❤️', '😄', '🔥'];
    if (!allowed.includes(emoji)) return res.status(400).json({ error: 'Emoji không hợp lệ.' });
    const { rows } = await pool.query('SELECT reactions_json, answers_json FROM qa_posts WHERE id = $1', [pid]);
    if (!rows[0]) return res.status(404).json({ error: 'Không tìm thấy bài.' });
    const uname = req.user.username;
    if (typeof ansIdx === 'number' && ansIdx >= 0) {
      const ans = Array.isArray(rows[0].answers_json) ? rows[0].answers_json : [];
      if (!ans[ansIdx]) return res.status(404).json({ error: 'Không tìm thấy bình luận.' });
      ans[ansIdx].reactions = ans[ansIdx].reactions || {};
      const list = Array.isArray(ans[ansIdx].reactions[emoji]) ? ans[ansIdx].reactions[emoji] : [];
      const idx = list.indexOf(uname);
      if (idx >= 0) list.splice(idx, 1); else list.push(uname);
      ans[ansIdx].reactions[emoji] = list;
      await pool.query('UPDATE qa_posts SET answers_json = $1 WHERE id = $2', [JSON.stringify(ans), pid]);
    } else {
      const rx = rows[0].reactions_json || {};
      const list = Array.isArray(rx[emoji]) ? rx[emoji] : [];
      const idx = list.indexOf(uname);
      if (idx >= 0) list.splice(idx, 1); else list.push(uname);
      rx[emoji] = list;
      await pool.query('UPDATE qa_posts SET reactions_json = $1 WHERE id = $2', [JSON.stringify(rx), pid]);
    }
    broadcastWS({ type: 'qa_update' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Lỗi thả cảm xúc.' });
  }
});

// 2e. Synced Chat (Global Server + Squad Channels)
app.get('/api/chat', async (req, res) => {
  try {
    const ch = String(req.query.channel || 'global').slice(0, 64);
    const { rows } = await pool.query(
      'SELECT id, channel, sender, is_anon, message, reactions_json, created_at FROM chat_messages WHERE channel = $1 ORDER BY id DESC LIMIT 80',
      [ch]
    );
    res.json({ messages: rows.reverse() });
  } catch {
    res.status(500).json({ error: 'Lỗi tải tin nhắn.' });
  }
});

app.post('/api/chat', authMiddleware, async (req, res) => {
  try {
    const ch = String((req.body && req.body.channel) || 'global').slice(0, 64);
    const isAnon = Boolean(req.body && req.body.isAnon);
    const msg = String((req.body && req.body.message) || '').trim().slice(0, 800);
    if (!msg) return res.status(400).json({ error: 'Tin nhắn trống.' });
    const sender = isAnon ? `Ẩn danh #${(req.user.id * 73) % 899 + 100}` : req.user.username;
    const { rows } = await pool.query(
      'INSERT INTO chat_messages (channel, sender, is_anon, message) VALUES ($1, $2, $3, $4) RETURNING *',
      [ch, sender, isAnon, msg]
    );
    const payload = JSON.stringify({ type: 'chat_msg', channel: ch, message: rows[0] });
    wss.clients.forEach(c => { if (c.readyState === 1) c.send(payload); });
    res.json({ message: rows[0] });
  } catch {
    res.status(500).json({ error: 'Không thể gửi tin nhắn.' });
  }
});

app.delete('/api/chat/global', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền xóa lịch sử chat.' });
  try {
    await pool.query("DELETE FROM chat_messages WHERE channel = 'global'");
    broadcastWS({ type: 'chat_clear', channel: 'global' });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa lịch sử chat toàn server.' });
  }
});

app.post('/api/chat/:id/react', authMiddleware, async (req, res) => {
  try {
    const cid = Number(req.params.id);
    const { emoji } = req.body || {};
    const allowed = ['👍', '❤️', '😄', '🔥'];
    if (!allowed.includes(emoji)) return res.status(400).json({ error: 'Emoji không hợp lệ.' });
    const { rows } = await pool.query('SELECT channel, reactions_json FROM chat_messages WHERE id = $1', [cid]);
    if (!rows[0]) return res.status(404).json({ error: 'Không tìm thấy tin nhắn.' });
    const rx = rows[0].reactions_json || {};
    const list = Array.isArray(rx[emoji]) ? rx[emoji] : [];
    const uname = req.user.username;
    const idx = list.indexOf(uname);
    if (idx >= 0) list.splice(idx, 1); else list.push(uname);
    rx[emoji] = list;
    await pool.query('UPDATE chat_messages SET reactions_json = $1 WHERE id = $2', [JSON.stringify(rx), cid]);
    const payload = JSON.stringify({ type: 'chat_react', channel: rows[0].channel, msgId: cid, reactions: rx });
    wss.clients.forEach(c => { if (c.readyState === 1) c.send(payload); });
    res.json({ ok: true, reactions: rx });
  } catch {
    res.status(500).json({ error: 'Lỗi thả cảm xúc chat.' });
  }
});

// 2f. Synced Direct Messages (1-1 between Real Users)
app.get('/api/dm', authMiddleware, async (req, res) => {
  try {
    const other = String(req.query.with || '').trim();
    if (!other) return res.json({ messages: [] });
    const me = req.user.username;
    const { rows } = await pool.query(
      `SELECT id, sender_username, receiver_username, message, created_at FROM direct_messages
       WHERE (LOWER(sender_username) = LOWER($1) AND LOWER(receiver_username) = LOWER($2))
          OR (LOWER(sender_username) = LOWER($2) AND LOWER(receiver_username) = LOWER($1))
       ORDER BY id DESC LIMIT 80`,
      [me, other]
    );
    res.json({ messages: rows.reverse() });
  } catch {
    res.status(500).json({ error: 'Lỗi tải tin nhắn riêng.' });
  }
});

app.post('/api/dm', authMiddleware, async (req, res) => {
  try {
    const to = String((req.body && req.body.to) || '').trim();
    const message = String((req.body && req.body.message) || '').trim().slice(0, 800);
    if (!to || !message) return res.status(400).json({ error: 'Thiếu người nhận hoặc nội dung.' });
    const { rows } = await pool.query(
      'INSERT INTO direct_messages (sender_username, receiver_username, message) VALUES ($1, $2, $3) RETURNING *',
      [req.user.username, to, message]
    );
    const payload = JSON.stringify({ type: 'dm_msg', from: req.user.username, to, message: rows[0] });
    wss.clients.forEach(c => { if (c.readyState === 1) c.send(payload); });
    res.json({ message: rows[0] });
  } catch {
    res.status(500).json({ error: 'Không thể gửi tin nhắn riêng.' });
  }
});

// 2g. Full Synced Leaderboard Data (All chapters & topics)
app.get('/api/leaderboard/all', async (_req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT u.id, u.username, u.display_name, u.xp, u.duel_wins, us.state_json
       FROM users u LEFT JOIN user_states us ON us.user_id = u.id
       WHERE u.banned = FALSE AND u.role <> 'npc'
       ORDER BY u.xp DESC LIMIT 100`
    );
    res.json({ users: rows });
  } catch {
    res.status(500).json({ error: 'Lỗi tải bảng xếp hạng.' });
  }
});

// 3. Cached Leaderboard (Top 50 real accounts)
app.get('/api/leaderboard', async (req, res) => {
  try {
    const type = req.query.type === 'exam' ? 'exam' : 'xp';
    const now = Date.now();
    if (now - lbCache[type].ts < 10000 && lbCache[type].data.length) {
      return res.json({ rows: lbCache[type].data, cached: true });
    }
    const orderCol = type === 'exam' ? 'exam_score_ch1 DESC, xp DESC' : 'xp DESC';
    const { rows } = await pool.query(
      `SELECT id, username, display_name, xp, exam_score_ch1, duel_wins
       FROM users ORDER BY ${orderCol} LIMIT 50`
    );
    lbCache[type] = { ts: now, data: rows };
    res.json({ rows, cached: false });
  } catch {
    res.status(500).json({ error: 'Lỗi tải bảng xếp hạng.' });
  }
});

// 4. WebSocket Server for 1,000+ Concurrent Online Presence & Real-time Duels/Chat
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const onlineSockets = new Map(); // userId -> Set<ws>

function broadcastWS(obj) {
  const payload = JSON.stringify(obj);
  wss.clients.forEach((client) => {
    if (client.readyState === 1) client.send(payload);
  });
}

function broadcastOnlineCount() {
  const payload = JSON.stringify({ type: 'online_count', count: getActiveOnlineCount() });
  wss.clients.forEach((client) => {
    if (client.readyState === 1) client.send(payload);
  });
}

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const token = url.searchParams.get('token');
  let user = null;
  try { user = jwt.verify(token, JWT_SECRET); } catch { ws.close(4001, 'Unauthorized'); return; }

  ws.userId = user.id;
  ws.isAlive = true;
  if (!onlineSockets.has(user.id)) onlineSockets.set(user.id, new Set());
  onlineSockets.get(user.id).add(ws);
  broadcastOnlineCount();

  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('message', (raw) => {
    try {
      const msg = JSON.parse(raw.toString());
      if (msg.type === 'ping') ws.send(JSON.stringify({ type: 'pong', online: onlineSockets.size }));
      if (msg.type === 'dm' && msg.toUserId && onlineSockets.has(msg.toUserId)) {
        const out = JSON.stringify({ type: 'dm', fromUserId: user.id, fromName: user.username, text: String(msg.text || '').slice(0, 500) });
        onlineSockets.get(msg.toUserId).forEach(s => { if (s.readyState === 1) s.send(out); });
      }
    } catch {}
  });

  ws.on('close', () => {
    const set = onlineSockets.get(user.id);
    if (set) {
      set.delete(ws);
      if (set.size === 0) onlineSockets.delete(user.id);
    }
    broadcastOnlineCount();
  });
});

// Heartbeat cleanup every 30s to drop dead sockets cleanly
setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

app.get('/health', (_req, res) => res.json({ status: 'ok', onlineUsers: onlineSockets.size }));

async function initSchema() {
  try {
    const sqlPath = path.join(__dirname, 'schema.sql');
    if (fs.existsSync(sqlPath) && process.env.DATABASE_URL) {
      const sql = fs.readFileSync(sqlPath, 'utf8');
      await pool.query(sql);
      await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS banned BOOLEAN NOT NULL DEFAULT FALSE');
      await pool.query('ALTER TABLE qa_posts ADD COLUMN IF NOT EXISTS reactions_json JSONB NOT NULL DEFAULT \'{}\'::jsonb');
      await pool.query(`
        CREATE TABLE IF NOT EXISTS chat_messages (
          id BIGSERIAL PRIMARY KEY,
          channel VARCHAR(64) NOT NULL,
          sender VARCHAR(64) NOT NULL,
          is_anon BOOLEAN NOT NULL DEFAULT FALSE,
          message TEXT NOT NULL,
          reactions_json JSONB NOT NULL DEFAULT '{}'::jsonb,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await pool.query('CREATE INDEX IF NOT EXISTS idx_chat_channel_id ON chat_messages (channel, id DESC)');
      await pool.query(`
        CREATE TABLE IF NOT EXISTS direct_messages (
          id BIGSERIAL PRIMARY KEY,
          sender_username VARCHAR(64) NOT NULL,
          receiver_username VARCHAR(64) NOT NULL,
          message TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await pool.query('CREATE INDEX IF NOT EXISTS idx_dm_pair ON direct_messages (sender_username, receiver_username, id DESC)');
      await pool.query(`
        CREATE TABLE IF NOT EXISTS feedbacks (
          id BIGSERIAL PRIMARY KEY,
          username VARCHAR(64) NOT NULL,
          stars SMALLINT NOT NULL CHECK (stars >= 1 AND stars <= 5),
          category VARCHAR(48) NOT NULL,
          comment TEXT NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      const adminHash = await bcrypt.hash('123456789', 10);
      const { rows: admRows } = await pool.query(
        `INSERT INTO users (username, password_hash, role, display_name, coins)
         VALUES ('Admin', $1, 'admin', 'Admin', 999999)
         ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = 'admin'
         RETURNING id`,
        [adminHash]
      );
      if (admRows[0]) {
        await pool.query('INSERT INTO user_states (user_id, state_json) VALUES ($1, $2) ON CONFLICT DO NOTHING', [admRows[0].id, {}]);
      }
      console.log('Database schema initialized & Admin seeded.');
    }
  } catch (err) {
    console.error('Schema init warning:', err.message);
  }
}
initSchema();

server.listen(PORT, () => {
  console.log(`CalcQuest MI1111 server listening on port ${PORT}`);
});
