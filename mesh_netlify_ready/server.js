
// server.js - MESH://PROTOCOL::ZERO Backend
// Features: Profiles (avatar/bio), Single Admin, Moderation, Password tools,
// Votes/Reputation ("Signal"), Online status (lastActive), Rank progression rules

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs').promises;
const path = require('path');

// Netlify note:
// - Netlify Functions are serverless, so writing to local disk won't persist across requests/deploys.
// - For deploys on Netlify, we store JSON "files" in Netlify Blobs (a KV store) instead.
// - Locally (node server.js), we keep using ./data/*.json on disk.
let _blobStore = null;
function isNetlifyRuntime() {
  return Boolean(process.env.NETLIFY || process.env.NETLIFY_DEV);
}
function getBlobStore() {
  if (_blobStore) return _blobStore;
  // Lazy-require so local usage still works even if blobs isn't available at runtime.
  const { getStore } = require('@netlify/blobs');
  // One site-wide store for all JSON data.
  _blobStore = getStore({ name: 'protocol-zero', consistency: 'strong' });
  return _blobStore;
}

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key-in-production';

// Allow avatar uploads as base64 data URLs
app.use(express.json({ limit: '6mb' }));
app.use(cors());
app.use(express.static('public'));

const DATA_DIR = './data';
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const POSTS_FILE = path.join(DATA_DIR, 'posts.json');
const VISITORS_FILE = path.join(DATA_DIR, 'visitors.json');
const PROFILES_FILE = path.join(DATA_DIR, 'profiles.json');
const FLAGS_FILE = path.join(DATA_DIR, 'flags.json');
const RANK_RULES_FILE = path.join(DATA_DIR, 'rank_rules.json');
const RULES_FILE = path.join(DATA_DIR, 'rules.json');

const ONLY_ADMIN_USERNAME = 'wdblack';
const ONLY_ADMIN_PASSWORD = 'Xorbitx328!';

const ALLOWED_BADGES = new Set(['none','rocket','antenna','bolt','satellite','skull','duck','star','fox']);
const ALLOWED_TITLES = new Set(['Rookie','Operator','Relay Runner','Packet Wizard','Night Shift','Cyber Wanderer']);
const ALLOWED_FRAMES = new Set(['none','neon','glitch','plasma']);

function nowISO() { return new Date().toISOString(); }


// ==================== Anti-Spam / Rate Limits ====================
const RATE_LIMIT = {
  post: { windowMs: 10 * 60 * 1000, max: 5 },
  comment: { windowMs: 10 * 60 * 1000, max: 20 },
  report: { windowMs: 10 * 60 * 1000, max: 15 }
};
const rl = { post: new Map(), comment: new Map(), report: new Map() };

function hitLimit(kind, key) {
  const cfg = RATE_LIMIT[kind];
  const now = Date.now();
  const map = rl[kind];
  const arr = map.get(key) || [];
  const fresh = arr.filter(t => now - t < cfg.windowMs);
  fresh.push(now);
  map.set(key, fresh);
  return fresh.length > cfg.max;
}

function countUrls(text) {
  const m = String(text||'').match(/https?:\/\/\S+/gi);
  return m ? m.length : 0;
}

function validateContent(title, content) {
  if (title && title.length > 120) return 'Title too long (max 120)';
  if (content && content.length > 6000) return 'Content too long (max 6000)';
  const links = countUrls((title||'') + ' ' + (content||''));
  if (links > 3) return 'Too many links (max 3)';
  return null;
}
async function readJSON(file) {
  const base = path.basename(file);
  const defaultValue = (base === 'posts.json' || base === 'flags.json') ? [] : {};
  try {
    if (isNetlifyRuntime()) {
      const store = getBlobStore();
      const raw = await store.get(base);
      if (!raw || !String(raw).trim()) {
        await writeJSON(file, defaultValue);
        return defaultValue;
      }
      return JSON.parse(String(raw));
    } else {
      const data = await fs.readFile(file, 'utf8');
      if (!data || !data.trim()) {
        // Heal empty file (common after an interrupted write)
        await writeJSON(file, defaultValue);
        return defaultValue;
      }
      return JSON.parse(data);
    }
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err instanceof SyntaxError)) {
      // Heal missing/corrupt JSON by recreating it
      await writeJSON(file, defaultValue);
      return defaultValue;
    }
    throw err;
  }
}
async function writeJSON(file, data) {
  const base = path.basename(file);
  const payload = JSON.stringify(data, null, 2);
  if (isNetlifyRuntime()) {
    const store = getBlobStore();
    await store.set(base, payload);
    return;
  }
  await fs.writeFile(file, payload);
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}
function requireAdmin(req, res, next) {
  if (!req.user.isAdmin) return res.status(403).json({ error: 'Admin access required' });
  next();
}

async function initDataDir() {
  // In Netlify runtime we don't create ./data on disk (ephemeral).
  if (!isNetlifyRuntime()) {
    await fs.mkdir(DATA_DIR, { recursive: true });
  }

  const defaults = [
    [USERS_FILE, {}],
    [POSTS_FILE, []],
    [VISITORS_FILE, { totalVisitors: 0, totalSessions: 0, currentOnline: 0, visitors: [] }],
    [PROFILES_FILE, {}],
    [RULES_FILE, { relay: { minPosts: 3, minComments: 5 }, gateway: { minPosts: 10, minComments: 20 } }],
  ];

  for (const [file, value] of defaults) {
    if (isNetlifyRuntime()) {
      // Ensure blobs exist
      const base = path.basename(file);
      const store = getBlobStore();
      const existing = await store.get(base);
      if (!existing || !String(existing).trim()) await store.set(base, JSON.stringify(value, null, 2));
    } else {
      try { await fs.access(file); } catch { await writeJSON(file, value); }
    }
  }
}

async function getRules() {
  const rules = await readJSON(RULES_FILE);
  if (!rules.relay) rules.relay = { minPosts: 3, minComments: 5 };
  if (!rules.gateway) rules.gateway = { minPosts: 10, minComments: 20 };
  return rules;
}

function computeRankForUser(username, profile, rules) {
  if (username === ONLY_ADMIN_USERNAME) return 'Admin';
  const posts = Number(profile.postsCount || 0);
  const comments = Number(profile.commentsCount || 0);

  if (posts >= Number(rules.gateway.minPosts) && comments >= Number(rules.gateway.minComments)) return 'Gateway';
  if (posts >= Number(rules.relay.minPosts) && comments >= Number(rules.relay.minComments)) return 'Relay';
  return 'Operator';
}

async function ensureProfile(username, force = {}) {
  const profiles = await readJSON(PROFILES_FILE);
  if (!profiles[username]) {
    profiles[username] = {
      username,
      displayName: username,
      bio: '',
      avatarDataUrl: '',
      rank: 'Operator',
      reputation: 0,
      postsCount: 0,
      commentsCount: 0,
      badge: 'none',
      loadout: { title: 'Rookie', frame: 'none' },
      createdAt: nowISO(),
      ...force
    };
    await writeJSON(PROFILES_FILE, profiles);
  } else if (Object.keys(force).length) {
    profiles[username] = { ...profiles[username], ...force };
    await writeJSON(PROFILES_FILE, profiles);
  }
  return profiles[username] || force;
}

async function recomputeAllRanks() {
  const rules = await getRules();
  const profiles = await readJSON(PROFILES_FILE);
  for (const username of Object.keys(profiles)) {
    profiles[username].rank = computeRankForUser(username, profiles[username], rules);
  }
  await writeJSON(PROFILES_FILE, profiles);
}

async function enforceSingleAdmin() {
  const users = await readJSON(USERS_FILE);

  // Remove any admin accounts except wdblack; clear flags for others
  for (const username of Object.keys(users)) {
    if (username !== ONLY_ADMIN_USERNAME && users[username]?.isAdmin) {
      delete users[username];
    } else if (username !== ONLY_ADMIN_USERNAME) {
      users[username].isAdmin = false;
    }
  }

  // Ensure wdblack exists
  if (!users[ONLY_ADMIN_USERNAME]) {
    users[ONLY_ADMIN_USERNAME] = {
      password: await bcrypt.hash(ONLY_ADMIN_PASSWORD, 10),
      joined: nowISO(),
      isAdmin: true,
      lastActive: nowISO()
    };
    console.log(`✅ ADMIN CREATED: ${ONLY_ADMIN_USERNAME} / ${ONLY_ADMIN_PASSWORD}`);
  } else {
    users[ONLY_ADMIN_USERNAME].isAdmin = true;
  }

  await writeJSON(USERS_FILE, users);

  // Ensure admin profile
  await ensureProfile(ONLY_ADMIN_USERNAME, {
    rank: 'Admin',
    reputation: 9001,
    displayName: 'wdblack'
  });
}

async function touchUser(username) {
  try {
    const users = await readJSON(USERS_FILE);
    if (users[username]) {
      users[username].lastActive = nowISO();
      await writeJSON(USERS_FILE, users);
    }
  } catch {}
}

// Touch lastActive for any request carrying a valid token
app.use(async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return next();

  jwt.verify(token, JWT_SECRET, async (err, user) => {
    if (!err && user?.username) await touchUser(user.username);
    return next();
  });
});

// ==================== AUTH ====================

app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
    if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });

    const users = await readJSON(USERS_FILE);
    if (users[username]) return res.status(409).json({ error: 'Username already exists' });

    users[username] = {
      password: await bcrypt.hash(password, 10),
      joined: nowISO(),
      isAdmin: false,
      lastActive: nowISO()
    };
    await writeJSON(USERS_FILE, users);

    await ensureProfile(username, { displayName: username });

    // rank by rules
    await recomputeAllRanks();

    res.status(201).json({ message: 'User registered successfully' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to register user' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

    const users = await readJSON(USERS_FILE);
    const user = users[username];
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    users[username].lastActive = nowISO();
    await writeJSON(USERS_FILE, users);

    await ensureProfile(username, { displayName: username });

    const token = jwt.sign({ username, isAdmin: !!user.isAdmin }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, username, isAdmin: !!user.isAdmin, message: 'Login successful' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to login' });
  }
});

app.get('/api/verify', authenticateToken, (req, res) => {
  res.json({ username: req.user.username, isAdmin: !!req.user.isAdmin });
});

// User changes own password
app.post('/api/change-password', authenticateToken, async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body;
    if (!oldPassword || !newPassword) return res.status(400).json({ error: 'Old and new password required' });
    if (newPassword.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters' });

    const users = await readJSON(USERS_FILE);
    const user = users[req.user.username];
    if (!user) return res.status(404).json({ error: 'User not found' });

    const ok = await bcrypt.compare(oldPassword, user.password);
    if (!ok) return res.status(401).json({ error: 'Old password incorrect' });

    user.password = await bcrypt.hash(newPassword, 10);
    await writeJSON(USERS_FILE, users);
    res.json({ message: 'Password changed successfully' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to change password' });
  }
});

// Admin sets any user's password
app.post('/api/admin/users/:username/password', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const username = req.params.username;
    const { newPassword } = req.body;
    if (!newPassword) return res.status(400).json({ error: 'New password required' });
    if (newPassword.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters' });

    const users = await readJSON(USERS_FILE);
    const target = users[username];
    if (!target) return res.status(404).json({ error: 'User not found' });

    target.password = await bcrypt.hash(newPassword, 10);
    await writeJSON(USERS_FILE, users);
    res.json({ message: `Password updated for ${username}` });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to set password' });
  }
});

// ==================== PROFILES ====================

app.get('/api/me/profile', authenticateToken, async (req, res) => {
  try {
    await ensureProfile(req.user.username);
    const profiles = await readJSON(PROFILES_FILE);
    res.json(profiles[req.user.username]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to get profile' });
  }
});

app.put('/api/me/profile', authenticateToken, async (req, res) => {
  try {
    const { displayName, bio, avatarDataUrl, badge, loadout } = req.body;
    const profiles = await readJSON(PROFILES_FILE);
    const p = profiles[req.user.username] || await ensureProfile(req.user.username);

    if (typeof displayName === 'string') p.displayName = displayName.slice(0, 40);
    if (typeof bio === 'string') p.bio = bio.slice(0, 280);
    if (typeof badge === 'string') {
      const b = badge.trim();
      if (!ALLOWED_BADGES.has(b)) return res.status(400).json({ error: 'Invalid badge' });
      p.badge = b;
    }

    if (loadout && typeof loadout === 'object') {
      const title = typeof loadout.title === 'string' ? loadout.title.trim() : '';
      const frame = typeof loadout.frame === 'string' ? loadout.frame.trim() : '';
      if (title && !ALLOWED_TITLES.has(title)) return res.status(400).json({ error: 'Invalid title' });
      if (frame && !ALLOWED_FRAMES.has(frame)) return res.status(400).json({ error: 'Invalid frame' });
      p.loadout = { ...(p.loadout||{}), ...(title?{title}:{}) , ...(frame?{frame}:{}) };
    }

    if (typeof avatarDataUrl === 'string') {
      if (avatarDataUrl === '' || avatarDataUrl.startsWith('data:image/')) {
        if (avatarDataUrl.length > 1_500_000) return res.status(400).json({ error: 'Avatar too large' });
        p.avatarDataUrl = avatarDataUrl;
      } else {
        return res.status(400).json({ error: 'Invalid avatar format' });
      }
    }

    p.updatedAt = nowISO();
    profiles[req.user.username] = p;
    await writeJSON(PROFILES_FILE, profiles);
    res.json({ message: 'Profile updated', profile: p });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

app.get('/api/profile/:username', async (req, res) => {
  try {
    const username = req.params.username;
    const profiles = await readJSON(PROFILES_FILE);
    const users = await readJSON(USERS_FILE);
    const p = profiles[username];
    if (!p) return res.status(404).json({ error: 'Profile not found' });

    const lastActive = users[username]?.lastActive ? new Date(users[username].lastActive) : null;
    const isOnline = lastActive ? (Date.now() - lastActive.getTime() < 5 * 60 * 1000) : false;

    res.json({
      username: p.username,
      displayName: p.displayName,
      bio: p.bio,
      avatarDataUrl: p.avatarDataUrl,
      rank: p.rank,
      reputation: p.reputation,
      postsCount: p.postsCount || 0,
      commentsCount: p.commentsCount || 0,
      badge: p.badge || 'none',
      isOnline,
      lastActive: users[username]?.lastActive || null
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to get public profile' });
  }
});


// Public rank rules (used for client-side progress UI)
app.get('/api/rank-rules', async (req, res) => {
  try {
    const rules = await readJSON(RANK_RULES_FILE);
    res.json(rules);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to load rank rules' });
  }
});


// ==================== POSTS + COMMENTS + VOTES ====================

app.get('/api/posts', async (req, res) => {
  try { res.json(await readJSON(POSTS_FILE)); }
  catch { res.status(500).json({ error: 'Failed to get posts' }); }
});

app.post('/api/posts', authenticateToken, async (req, res) => {
  try {
    const { title, content } = req.body;

    if (hitLimit('post', req.user.username)) { return res.status(429).json({ error: 'Posting too fast. Try again later.' }); }
    const vErr = validateContent(title, content);
    if (vErr) return res.status(400).json({ error: vErr });

    if (!title || !content) return res.status(400).json({ error: 'Title and content required' });

    await ensureProfile(req.user.username);

    // Progression: increment post count + recompute rank
    const rules = await getRules();
    const profiles = await readJSON(PROFILES_FILE);
    profiles[req.user.username].postsCount = Number(profiles[req.user.username].postsCount || 0) + 1;
    profiles[req.user.username].rank = computeRankForUser(req.user.username, profiles[req.user.username], rules);
    profiles[req.user.username].updatedAt = nowISO();
    await writeJSON(PROFILES_FILE, profiles);

    const posts = await readJSON(POSTS_FILE);
    const post = {
      id: Date.now(),
      author: req.user.username,
      title,
      content,
      timestamp: nowISO(),
      comments: [],
      score: 0,
      voters: {}
    };

    posts.unshift(post);
    await writeJSON(POSTS_FILE, posts);
    res.status(201).json(post);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to create post' });
  }
});

app.put('/api/posts/:id', authenticateToken, async (req, res) => {
  try {
    const postId = parseInt(req.params.id);
    const { title, content } = req.body;
    const posts = await readJSON(POSTS_FILE);
    const idx = posts.findIndex(p => p.id === postId);
    if (idx === -1) return res.status(404).json({ error: 'Post not found' });

    if (posts[idx].author !== req.user.username && !req.user.isAdmin) {
      return res.status(403).json({ error: 'You can only edit your own posts' });
    }

    if (title && title.trim()) posts[idx].title = title.trim();
    if (content && content.trim()) posts[idx].content = content.trim();
    posts[idx].updatedAt = nowISO();

    await writeJSON(POSTS_FILE, posts);
    res.json({ message: 'Post updated successfully', post: posts[idx] });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to edit post' });
  }
});

app.delete('/api/posts/:id', authenticateToken, async (req, res) => {
  try {
    const postId = parseInt(req.params.id);
    const posts = await readJSON(POSTS_FILE);
    const idx = posts.findIndex(p => p.id === postId);
    if (idx === -1) return res.status(404).json({ error: 'Post not found' });

    if (posts[idx].author !== req.user.username && !req.user.isAdmin) {
      return res.status(403).json({ error: 'You can only delete your own posts' });
    }

    posts.splice(idx, 1);
    await writeJSON(POSTS_FILE, posts);
    res.json({ message: 'Post deleted successfully' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to delete post' });
  }
});

app.post('/api/posts/:id/comments', authenticateToken, async (req, res) => {
  try {
    const postId = parseInt(req.params.id);
    const { text } = req.body;

    if (hitLimit('comment', req.user.username)) { return res.status(429).json({ error: 'Commenting too fast. Try again later.' }); }
    const vErr2 = validateContent('', text);
    if (vErr2) return res.status(400).json({ error: vErr2 });

    if (!text) return res.status(400).json({ error: 'Comment text required' });

    const posts = await readJSON(POSTS_FILE);
    const post = posts.find(p => p.id === postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });

    const comment = {
      id: Date.now(),
      author: req.user.username,
      text,
      timestamp: nowISO()
    };

    post.comments.push(comment);
    await writeJSON(POSTS_FILE, posts);

    // Progression: increment comment count + recompute rank
    await ensureProfile(req.user.username);
    const rules = await getRules();
    const profiles = await readJSON(PROFILES_FILE);
    profiles[req.user.username].commentsCount = Number(profiles[req.user.username].commentsCount || 0) + 1;
    profiles[req.user.username].rank = computeRankForUser(req.user.username, profiles[req.user.username], rules);
    profiles[req.user.username].updatedAt = nowISO();
    await writeJSON(PROFILES_FILE, profiles);

    res.status(201).json(comment);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to add comment' });
  }
});

// Admin only delete any comment
app.delete('/api/posts/:postId/comments/:commentId', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const postId = parseInt(req.params.postId);
    const commentId = parseInt(req.params.commentId);
    const posts = await readJSON(POSTS_FILE);

    const post = posts.find(p => p.id === postId);
    if (!post) return res.status(404).json({ error: 'Post not found' });

    const idx = post.comments.findIndex(c => c.id === commentId);
    if (idx === -1) return res.status(404).json({ error: 'Comment not found' });

    post.comments.splice(idx, 1);
    await writeJSON(POSTS_FILE, posts);
    res.json({ message: 'Comment deleted successfully' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to delete comment' });
  }
});

// Vote on post: { value: 1 } or { value: -1 } or { value: 0 } to clear
app.post('/api/posts/:id/vote', authenticateToken, async (req, res) => {
  try {
    const postId = parseInt(req.params.id);
    const value = Number(req.body.value);
    if (![1, -1, 0].includes(value)) return res.status(400).json({ error: 'Invalid vote' });

    const posts = await readJSON(POSTS_FILE);
    const idx = posts.findIndex(p => p.id === postId);
    if (idx === -1) return res.status(404).json({ error: 'Post not found' });

    const post = posts[idx];
    post.voters = post.voters || {};
    post.score = post.score || 0;

    const voter = req.user.username;
    const prev = Number(post.voters[voter] || 0);
    const delta = value - prev;

    if (delta !== 0) {
      post.score += delta;
      if (value === 0) delete post.voters[voter];
      else post.voters[voter] = value;

      await ensureProfile(post.author);
      const profiles = await readJSON(PROFILES_FILE);
      profiles[post.author].reputation = Number(profiles[post.author].reputation || 0) + delta;
      profiles[post.author].updatedAt = nowISO();
      await writeJSON(PROFILES_FILE, profiles);
    }

    await writeJSON(POSTS_FILE, posts);
    res.json({ message: 'Vote recorded', score: post.score, yourVote: value });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to vote' });
  }
});



// ==================== REPORT / MODERATION QUEUE ====================
app.post('/api/report', authenticateToken, async (req, res) => {
  try {
    const { kind, postId, commentId, reason } = req.body || {};
    if (!['post','comment'].includes(kind)) return res.status(400).json({ error: 'Invalid report kind' });
    if (hitLimit('report', req.user.username)) return res.status(429).json({ error: 'Too many reports, slow down.' });

    const flags = await readJSON(FLAGS_FILE);
    flags.unshift({
      id: Date.now(),
      kind,
      postId: Number(postId)||null,
      commentId: Number(commentId)||null,
      reason: String(reason||'').slice(0,240),
      reporter: req.user.username,
      timestamp: nowISO()
    });
    await writeJSON(FLAGS_FILE, flags);
    res.status(201).json({ message: 'Report submitted' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to report' });
  }
});

app.get('/api/admin/flags', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const flags = await readJSON(FLAGS_FILE);
    res.json(flags.slice(0,200));
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to load flags' });
  }
});

app.delete('/api/admin/flags/:id', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const flags = await readJSON(FLAGS_FILE);
    const idx = flags.findIndex(f => f.id === id);
    if (idx === -1) return res.status(404).json({ error: 'Flag not found' });
    flags.splice(idx,1);
    await writeJSON(FLAGS_FILE, flags);
    res.json({ message: 'Flag cleared' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to clear flag' });
  }
});

// ==================== ADMIN USER MANAGEMENT ====================

app.get('/api/admin/users', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const users = await readJSON(USERS_FILE);
    const profiles = await readJSON(PROFILES_FILE);
    const list = Object.keys(users).map(username => ({
      username,
      joined: users[username].joined,
      isAdmin: !!users[username].isAdmin,
      lastActive: users[username].lastActive || null,
      rank: profiles[username]?.rank || 'Operator',
      reputation: profiles[username]?.reputation || 0,
      postsCount: profiles[username]?.postsCount || 0,
      commentsCount: profiles[username]?.commentsCount || 0
    }));
    res.json(list);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to get users' });
  }
});

app.delete('/api/admin/users/:username', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const usernameToDelete = req.params.username;

    if (usernameToDelete === req.user.username) {
      return res.status(400).json({ error: 'Cannot delete your own account' });
    }
    if (usernameToDelete === ONLY_ADMIN_USERNAME) {
      return res.status(400).json({ error: 'Cannot delete the only admin account' });
    }

    const users = await readJSON(USERS_FILE);
    if (!users[usernameToDelete]) return res.status(404).json({ error: 'User not found' });

    delete users[usernameToDelete];
    await writeJSON(USERS_FILE, users);

    const profiles = await readJSON(PROFILES_FILE);
    delete profiles[usernameToDelete];
    await writeJSON(PROFILES_FILE, profiles);

    const posts = await readJSON(POSTS_FILE);
    const updated = posts.filter(p => p.author !== usernameToDelete);
    await writeJSON(POSTS_FILE, updated);

    res.json({ message: 'User and their posts deleted successfully' });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

app.get('/api/admin/stats', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const users = await readJSON(USERS_FILE);
    const posts = await readJSON(POSTS_FILE);
    const totalComments = posts.reduce((sum, p) => sum + ((p.comments || []).length), 0);
    res.json({ totalUsers: Object.keys(users).length, totalPosts: posts.length, totalComments });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to get stats' });
  }
});

// ==================== ADMIN: RANK RULES ====================

app.get('/api/admin/rank-rules', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const rules = await getRules();
    res.json(rules);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to get rank rules' });
  }
});

app.put('/api/admin/rank-rules', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const { relay, gateway } = req.body || {};
    const rules = await getRules();

    if (relay) {
      rules.relay.minPosts = Math.max(0, Number(relay.minPosts || 0));
      rules.relay.minComments = Math.max(0, Number(relay.minComments || 0));
    }
    if (gateway) {
      rules.gateway.minPosts = Math.max(0, Number(gateway.minPosts || 0));
      rules.gateway.minComments = Math.max(0, Number(gateway.minComments || 0));
    }

    await writeJSON(RULES_FILE, rules);
    await recomputeAllRanks();

    res.json({ message: 'Rank rules updated', rules });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Failed to update rank rules' });
  }
});

// ==================== START ====================

let _bootstrapped = false;
async function bootstrap() {
  if (_bootstrapped) return;
  await initDataDir();
  await enforceSingleAdmin();
  try { await applyRankProgression(); } catch (e) {}
  try { await getRules(); await recomputeAllRanks(); } catch (e) {}
  _bootstrapped = true;
}

async function start() {
  await bootstrap();
  app.listen(PORT, () => {
    console.log(`
╔═══════════════════════════════════════════════════╗
║  MESH://PROTOCOL::ZERO Backend Server             ║
║  http://localhost:${PORT}                          ║
║                                                   ║
║  ONLY ADMIN: ${ONLY_ADMIN_USERNAME}                 ║
║  PASSWORD: ${ONLY_ADMIN_PASSWORD}                  ║
╚═══════════════════════════════════════════════════╝
    `);
  });
}

// Run as a normal Node server when executed directly.
if (require.main === module) {
  start();
}

// Export for Netlify Functions.
module.exports = { app, bootstrap };
