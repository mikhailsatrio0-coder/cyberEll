/**
 * IP Tracker — AI Proxy Backend
 * Node.js + Express server that:
 * - Provides POST /api/ai endpoint for frontend to request AI responses
 * - Stores multiple provider API keys encrypted at rest (AES-256-GCM)
 * - Implements auto-rotate / selection strategy and usage counting
 * - Exposes admin endpoints to add/list/revoke keys (protected by admin token)
 * - Demonstrates error handling and key-failover logic
 *
 * Security notes (read README section at bottom):
 * - Requires a strong MASTER_KEY in environment (32 bytes recommended)
 * - Keys stored in ./data/keys.json (encrypted values)
 * - Use HTTPS in production and protect admin token
 *
 * Usage:
 * 1) Install dependencies: npm install express node-fetch dotenv uuid
 * 2) Create .env (see .env.example below)
 * 3) Run: node backend-iptracker-ai-server.js
 *
 * This is a single-file example for clarity. For production split into modules,
 * use a proper DB (Postgres/Redis), add monitoring, and run behind a process manager.
 */

// -----------------------------
// Imports & setup
// -----------------------------
import express from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import fetch from 'node-fetch';
import dotenv from 'dotenv';
import { v4 as uuidv4 } from 'uuid';

dotenv.config();

const app = express();
app.use(express.static(path.join(process.cwd(), '..', 'frontend')));
// SPA fallback
app.get('/', (req, res) => res.sendFile(path.join(process.cwd(), '..', 'frontend', 'index.html')));

app.use(express.json({ limit: '200kb' })); // limit request size

// -----------------------------
// Configuration (from .env)
// -----------------------------
const PORT = process.env.PORT || 3000;
const MASTER_KEY = process.env.MASTER_KEY || process.env.MASTER_KEY_BASE64; // must be 32 bytes (or base64 encoded 32 bytes)
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'change-me-admin-token'; // protect admin endpoints
// Upstream AI provider configuration (example: OpenAI ChatCompletions)
const PROVIDER_API_BASE = process.env.PROVIDER_API_BASE || 'https://api.openai.com/v1/chat/completions';
const PROVIDER_MODEL = process.env.PROVIDER_MODEL || 'gpt-4o-mini';

if (!MASTER_KEY) {
  console.error('FATAL: MASTER_KEY not set in environment. See README in this file.');
  process.exit(1);
}

// Accept both raw 32-byte string or base64
let MASTER_KEY_BUFFER;
try{
  if (MASTER_KEY.match(/^[A-Za-z0-9_\-]+=*$/) && MASTER_KEY.length > 40) {
    // likely base64
    MASTER_KEY_BUFFER = Buffer.from(MASTER_KEY, 'base64');
  } else {
    MASTER_KEY_BUFFER = Buffer.from(MASTER_KEY, 'utf8');
  }
} catch (e) {
  console.error('Failed to parse MASTER_KEY:', e.message);
  process.exit(1);
}
if (MASTER_KEY_BUFFER.length < 16) {
  console.error('MASTER_KEY must be at least 16 bytes (prefer 32).');
  process.exit(1);
}

const DATA_DIR = path.join(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
const KEYS_FILE = path.join(DATA_DIR, 'keys.json');

// -----------------------------
// Encryption helpers (AES-256-GCM)
// -----------------------------
function encryptSecret(plainText) {
  const iv = crypto.randomBytes(12); // 96-bit nonce recommended for GCM
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(MASTER_KEY_BUFFER), iv);
  const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  // store iv + tag + ciphertext in base64
  return Buffer.concat([iv, tag, encrypted]).toString('base64');
}

function decryptSecret(encryptedB64) {
  const data = Buffer.from(encryptedB64, 'base64');
  const iv = data.slice(0, 12);
  const tag = data.slice(12, 28);
  const ciphertext = data.slice(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', deriveKey(MASTER_KEY_BUFFER), iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

function deriveKey(masterBuf) {
  // Derive 32-byte key via HKDF-SHA256 for AES-256. Using a static salt/context is acceptable here
  // but in production use dedicated KMS or rotate derivation salt.
  const salt = Buffer.alloc(16, 0); // constant salt (ok if master key is strong), production: use KMS
  return crypto.hkdfSync('sha256', masterBuf, salt, Buffer.from('iptracker-key-derivation'), 32);
}

// -----------------------------
// Key storage helpers
// -----------------------------
function loadKeysFile() {
  if (!fs.existsSync(KEYS_FILE)) return { keys: [] };
  const raw = fs.readFileSync(KEYS_FILE, 'utf8');
  try { return JSON.parse(raw); } catch (e) { return { keys: [] }; }
}

function saveKeysFile(obj) {
  fs.writeFileSync(KEYS_FILE, JSON.stringify(obj, null, 2), 'utf8');
}

function addProviderKey(apiKeyPlain, meta = {}) {
  const db = loadKeysFile();
  const id = uuidv4();
  const enc = encryptSecret(apiKeyPlain);
  const item = {
    id,
    secret: enc,
    createdAt: new Date().toISOString(),
    uses: 0,
    disabled: false,
    meta: meta
  };
  db.keys.push(item);
  saveKeysFile(db);
  return id;
}

function listKeysPublic() {
  const db = loadKeysFile();
  return db.keys.map(k => ({ id: k.id, createdAt: k.createdAt, uses: k.uses, disabled: k.disabled, meta: k.meta }));
}

function revokeKey(id) {
  const db = loadKeysFile();
  const idx = db.keys.findIndex(k => k.id === id);
  if (idx === -1) return false;
  db.keys[idx].disabled = true;
  saveKeysFile(db);
  return true;
}

function incrementUsage(id) {
  const db = loadKeysFile();
  const item = db.keys.find(k => k.id === id);
  if (!item) return;
  item.uses = (item.uses || 0) + 1;
  item.lastUsed = new Date().toISOString();
  saveKeysFile(db);
}

// Select best key: choose enabled key with smallest uses
function selectKey() {
  const db = loadKeysFile();
  const candidates = db.keys.filter(k => !k.disabled && k.secret);
  if (candidates.length === 0) return null;
  candidates.sort((a, b) => (a.uses || 0) - (b.uses || 0));
  return candidates[0];
}

// Mark key disabled when provider returns auth error
function disableKey(id, reason) {
  const db = loadKeysFile();
  const item = db.keys.find(k => k.id === id);
  if (!item) return false;
  item.disabled = true;
  item.disabledReason = reason || 'disabled by system';
  item.disabledAt = new Date().toISOString();
  saveKeysFile(db);
  return true;
}

// -----------------------------
// Middleware: simple client-token check for frontend
// -----------------------------
// In production use proper session auth / JWT
function requireClientToken(req, res, next) {
  const client = req.header('x-client-token') || req.query.client_token;
  if (!client) return res.status(401).json({ error: 'Missing client token' });
  // For demo accept any token; you can validate token here
  next();
}

// Admin auth
function requireAdmin(req, res, next) {
  const token = req.header('x-admin-token');
  if (!token || token !== ADMIN_TOKEN) return res.status(403).json({ error: 'Forbidden. Invalid admin token' });
  next();
}

// -----------------------------
// Core: /api/ai endpoint
// -----------------------------
app.post('/api/ai', requireClientToken, async (req, res) => {
  const userPrompt = (req.body && req.body.prompt) ? String(req.body.prompt) : null;
  if (!userPrompt) return res.status(400).json({ error: 'Missing prompt in body' });

  // Select key and attempt request. If it fails due to auth, disable key and try next.
  let attempts = 0;
  const triedIds = new Set();
  while (attempts < 5) {
    const candidate = selectKey();
    if (!candidate) return res.status(503).json({ error: 'No provider API key available. Add keys via admin endpoint.' });
    if (triedIds.has(candidate.id)) break; // avoid infinite loop
    triedIds.add(candidate.id);

    const providerKeyPlain = (() => { try { return decryptSecret(candidate.secret); } catch (e) { console.error('Decrypt failed for key', candidate.id, e.message); disableKey(candidate.id, 'decrypt_failed'); return null; }})();
    if (!providerKeyPlain) { attempts++; continue; }

    try {
      // Example: call OpenAI Chat Completions endpoint (adjust to provider API)
      const payload = {
        model: PROVIDER_MODEL,
        messages: [ { role: 'user', content: userPrompt } ],
        max_tokens: 800,
      };

      const response = await fetch(PROVIDER_API_BASE, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${providerKeyPlain}`
        },
        body: JSON.stringify(payload),
        timeout: 15000
      });

      if (response.status === 401 || response.status === 403) {
        // Auth error: mark key disabled and try next
        console.warn('Provider auth failed for key', candidate.id);
        disableKey(candidate.id, `auth_error:${response.status}`);
        attempts++;
        continue;
      }

      if (!response.ok) {
        const text = await response.text();
        // For non-auth transient error: we may retry same or different key
        console.warn('Provider returned error', response.status, text);
        attempts++;
        // if 429 (rate limit), try next key
        if (response.status === 429) { disableKey(candidate.id, 'rate_limited'); continue; }
        return res.status(502).json({ error: 'Upstream provider error', status: response.status, body: text });
      }

      const data = await response.json();
      incrementUsage(candidate.id);

      // Map provider response to simple reply string (adjust per provider)
      let reply = '';
      if (data.choices && data.choices[0] && data.choices[0].message) {
        reply = data.choices[0].message.content;
      } else if (data.choices && data.choices[0] && data.choices[0].text) {
        reply = data.choices[0].text;
      } else if (data.reply) {
        reply = data.reply;
      } else {
        reply = JSON.stringify(data);
      }

      return res.json({ ok: true, providerKeyId: candidate.id, reply });

    } catch (err) {
      console.error('Error calling provider for key', candidate.id, err && err.message);
      // If network error, try next key (but don't disable immediately)
      attempts++;
      continue;
    }
  }

  return res.status(502).json({ error: 'All provider keys failed or were rate-limited' });
});

// -----------------------------
// Admin endpoints
// -----------------------------
// Add a provider API key (body: { key: 'sk-...', meta: {desc:'...'} })
app.post('/admin/keys', requireAdmin, (req, res) => {
  const key = req.body && req.body.key;
  const meta = req.body && req.body.meta ? req.body.meta : {};
  if (!key) return res.status(400).json({ error: 'Missing key in body' });
  const id = addProviderKey(key, meta);
  res.json({ ok: true, id });
});

// List keys (public metadata only)
app.get('/admin/keys', requireAdmin, (req, res) => {
  res.json({ keys: listKeysPublic() });
});

// Revoke key
app.post('/admin/keys/:id/revoke', requireAdmin, (req, res) => {
  const id = req.params.id; if (!id) return res.status(400).json({ error: 'Missing id' });
  const ok = revokeKey(id);
  res.json({ ok });
});

// Health check
app.get('/admin/health', requireAdmin, (req, res) => {
  const db = loadKeysFile();
  res.json({ ok: true, keys: db.keys.length });
});

// -----------------------------
// Bootstrap: create sample keys file if not present
// -----------------------------
(function bootstrap() {
  if (!fs.existsSync(KEYS_FILE)) {
    console.log('No keys.json found — creating an empty keys container. Add keys via admin endpoint.');
    saveKeysFile({ keys: [] });
  }
})();

// -----------------------------
// Start
// -----------------------------
app.listen(PORT, () => {
  console.log(`AI proxy server listening on http://localhost:${PORT}`);
});


/**
 * -----------------------------
 * .env.example
 * -----------------------------
 * PORT=3000
 * MASTER_KEY=base64_or_raw_master_key_32bytes
 * ADMIN_TOKEN=super-secret-admin-token
 * PROVIDER_API_BASE=https://api.openai.com/v1/chat/completions
 * PROVIDER_MODEL=gpt-4o-mini
 *
 * -----------------------------
 * README / Security Notes
 * -----------------------------
 * 1) MASTER_KEY: this value protects your provider API keys at rest. Do NOT commit it to source control.
 *    Use environment variables, or better, use a KMS (AWS KMS / GCP KMS / Azure Key Vault) to store and provide the key.
 *
 * 2) Storage: this example stores encrypted provider keys in ./data/keys.json. For production use a database (Postgres, DynamoDB).
 *
 * 3) Admin protection: ADMIN_TOKEN should be a long random secret and communicated securely. Consider adding TLS client certs, 2FA, or IP allowlist.
 *
 * 4) Auto-rotate / strategy: this sample chooses the key with least uses and will disable keys on auth errors.
 *    You can extend it with scheduled rotation (cron job) to replace keys, or to fetch new keys from a secret manager.
 *
 * 5) Rate-limit: add rate limiting (e.g. express-rate-limit) to protect provider quota and avoid abuse from clients.
 *
 * 6) HTTPS: in production run behind a TLS-terminating proxy (nginx, load balancer) or enable HTTPS.
 *
 * 7) Logging & monitoring: integrate with a logging backend and alerting for rapid detection of failed keys.
 *
 * 8) Client usage: your frontend should call /api/ai with header x-client-token set to a valid client token, and body { prompt: '...' }.
 *
 * 9) To add a provider key (example using curl):
 *    curl -X POST http://localhost:3000/admin/keys -H "Content-Type: application/json" -H "x-admin-token: YOUR_ADMIN_TOKEN" -d '{"key":"sk-...","meta":{"desc":"openai main"}}'
 *
 * 10) To call AI endpoint:
 *    curl -X POST http://localhost:3000/api/ai -H "Content-Type: application/json" -H "x-client-token: demo-client-1" -d '{"prompt":"Halo AI, jelaskan IP geolocation"}'
 *
 * 11) Improvements: rotate MASTER_KEY periodically by using KMS to re-encrypt secrets; implement key versioning; move secrets storage to secrets manager.
 */

