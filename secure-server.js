// secure-server.js
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.warn('WARNING: JWT_SECRET is not set. Set it in .env for production!');
}

const ISSUER = process.env.JWT_ISSUER || 'secure-lab.example';
const AUDIENCE = process.env.JWT_AUDIENCE || 'secure-lab-client';

// --- Database (uses existing users.db if present) ---
const dbPath = path.join(__dirname, 'users.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Failed to open users.db:', err.message);
  } else {
    console.log('Connected to users.db');
  }
});

// Simple users table check (if not exists create for lab)
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password_hash TEXT,
    role TEXT
  );`);
});

// --- Security middlewares ---
app.use(helmet());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// Rate limiter
const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 60, // limit each IP to 60 requests per windowMs
});
app.use(limiter);

// --- In-memory token blacklist (for logout/revocation demo) ---
const tokenBlacklist = new Set();

// --- Helpers ---
const signAccessToken = (user) => {
  const payload = {
    sub: String(user.id),
    username: user.username,
    role: user.role || 'user'
  };
  // expiresIn short for demo; in real world use short access tokens + refresh rotation
  return jwt.sign(payload, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: '15m',
    issuer: ISSUER,
    audience: AUDIENCE,
  });
};

const verifyTokenMiddleware = (req, res, next) => {
  // Accept token from HttpOnly cookie or Authorization header
  const token = req.cookies.token || (req.headers.authorization && req.headers.authorization.split(' ')[1]);
  if (!token) return res.status(401).json({ error: 'No token provided' });

  if (tokenBlacklist.has(token)) return res.status(401).json({ error: 'Token revoked' });

  try {
    // Verify with explicit options: algorithms, issuer, audience
    const decoded = jwt.verify(token, JWT_SECRET, {
      algorithms: ['HS256'],
      issuer: ISSUER,
      audience: AUDIENCE,
    });
    req.user = decoded;
    next();
  } catch (err) {
    console.warn('Token verify error:', err.message);
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

// --- Routes ---

// Register
app.post('/register', async (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });

  try {
    const saltRounds = 12;
    const password_hash = await bcrypt.hash(password, saltRounds);

    const stmt = db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)');
    stmt.run(username, password_hash, role || 'user', function (err) {
      if (err) {
        if (err.code === 'SQLITE_CONSTRAINT') {
          return res.status(409).json({ error: 'Username already taken' });
        }
        console.error(err);
        return res.status(500).json({ error: 'DB error' });
      }
      return res.status(201).json({ message: 'User created', userId: this.lastID });
    });
    stmt.finalize();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });

  db.get('SELECT id, username, password_hash, role FROM users WHERE username = ?', [username], async (err, row) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'DB error' });
    }
    if (!row) return res.status(401).json({ error: 'Invalid credentials' });

    const match = await bcrypt.compare(password, row.password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    const token = signAccessToken(row);

    // Set HttpOnly cookie
    const isProd = process.env.NODE_ENV === 'production';
    res.cookie('token', token, {
      httpOnly: true,
      secure: isProd,            // only over HTTPS in production
      sameSite: 'Strict',
      maxAge: 15 * 60 * 1000,    // 15 minutes in ms
    });

    // Also return minimal info in body
    res.json({ message: 'Logged in', user: { id: row.id, username: row.username, role: row.role } });
  });
});

// Protected route
app.get('/protected', verifyTokenMiddleware, (req, res) => {
  // req.user is the decoded JWT payload
  res.json({ message: 'Protected data', user: req.user });
});

// Logout (revoke token)
app.post('/logout', (req, res) => {
  const token = req.cookies.token || (req.headers.authorization && req.headers.authorization.split(' ')[1]);
  if (token) {
    tokenBlacklist.add(token);
  }
  // Clear cookie
  res.clearCookie('token');
  res.json({ message: 'Logged out' });
});

// Simple health
app.get('/', (req, res) => res.send('Secure JWT server running'));

// Start
app.listen(PORT, () => {
  console.log(`Secure server listening on port ${PORT}`);
});
