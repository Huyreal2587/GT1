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
const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 120, standardHeaders: true, legacyHeaders: false });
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
app.get('/api/health', (req, res) => res.json({ ok: true, online: typeof onlineSockets !== 'undefined' ? onlineSockets.size : 0 }));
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
    res.json({ token, user: guestUser });
  } catch {
    res.status(500).json({ error: 'Lỗi server khi tạo tài khoản Khách.' });
  }
});

app.post('/api/auth/guest-logout', authMiddleware, async (req, res) => {
  try {
    if (req.user.role === 'guest' || /^Guest\d{4}$/i.test(req.user.username)) {
      await pool.query("DELETE FROM users WHERE id = $1 AND role = 'guest'", [req.user.id]);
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
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể lưu dữ liệu.' });
  }
});

// 2b. Admin Server Management Endpoints
app.get('/api/admin/accounts', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền.' });
  try {
    const { rows } = await pool.query(
      `SELECT id, username, role, display_name, xp, coins, exam_score_ch1, duel_wins, last_seen_at
       FROM users ORDER BY id DESC LIMIT 500`
    );
    const list = rows.map(r => ({ ...r, online: onlineSockets.has(r.id) }));
    res.json({ accounts: list, onlineCount: onlineSockets.size });
  } catch {
    res.status(500).json({ error: 'Lỗi tải danh sách tài khoản.' });
  }
});

app.delete('/api/admin/accounts/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Chỉ Admin mới có quyền.' });
  try {
    await pool.query("DELETE FROM users WHERE id = $1 AND role <> 'admin'", [Number(req.params.id)]);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: 'Không thể xóa tài khoản.' });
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

function broadcastOnlineCount() {
  const payload = JSON.stringify({ type: 'online_count', count: onlineSockets.size });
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
      console.log('Database schema initialized.');
    }
  } catch (err) {
    console.error('Schema init warning:', err.message);
  }
}
initSchema();

server.listen(PORT, () => {
  console.log(`CalcQuest MI1111 server listening on port ${PORT}`);
});
