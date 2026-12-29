import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { SESSION_SECRET, TOKEN_TTL_MS } from './config.js';
import { getDb } from './db.js';
import type { AdminCredentialDoc } from './db.js';

export interface AuthSession {
  username: string;
  exp: number;
}

export interface AuthenticatedRequest extends Request {
  adminUser?: string;
}

// In-memory fallback for first-run claimed admin hash if MongoDB is not yet connected
let memoryAdminCred: AdminCredentialDoc | null = null;

const loginAttempts = new Map<string, { count: number; resetAt: number }>();
const MAX_FAILED_ATTEMPTS = 10;
const LOCK_WINDOW_MS = 15 * 60 * 1000;

export function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const record = loginAttempts.get(ip);
  if (!record) return true;
  if (record.resetAt <= now) {
    loginAttempts.delete(ip);
    return true;
  }
  return record.count < MAX_FAILED_ATTEMPTS;
}

export function recordFailedLogin(ip: string): void {
  const now = Date.now();
  if (loginAttempts.size > 1000) {
    for (const [key, entry] of loginAttempts.entries()) {
      if (entry.resetAt <= now) loginAttempts.delete(key);
    }
  }
  const record = loginAttempts.get(ip);
  if (!record || record.resetAt <= now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + LOCK_WINDOW_MS });
  } else {
    record.count += 1;
  }
}

export function clearFailedLogin(ip: string): void {
  loginAttempts.delete(ip);
}

export function getEnvAdminCredentials(): { username: string; password: string } | null {
  const username = (process.env.ADMIN_USERNAME || '').trim();
  const password = process.env.ADMIN_PASSWORD || '';
  if (username.length > 0 && password.length > 0) {
    return { username, password };
  }
  return null;
}

export function safeEqualText(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function hashPassword(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

export function verifyPasswordHash(password: string, salt: string, expectedHex: string): boolean {
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export async function getStoredAdminCredential(): Promise<AdminCredentialDoc | null> {
  const db = await getDb();
  if (db) {
    const doc = await db
      .collection<AdminCredentialDoc>('admin_config')
      .findOne({ _id: 'primary_admin' });
    if (doc) return doc;
  }
  return memoryAdminCred;
}

export function setMemoryAdminCredential(cred: AdminCredentialDoc): void {
  memoryAdminCred = cred;
}

export function signToken(username: string): string {
  const payload: AuthSession = {
    username,
    exp: Date.now() + TOKEN_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyToken(token: string): AuthSession | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');

  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as AuthSession;
    if (!decoded || typeof decoded.username !== 'string' || typeof decoded.exp !== 'number') {
      return null;
    }
    if (Date.now() > decoded.exp) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function extractBearerToken(req: Request): string {
  const header = req.headers.authorization || '';
  if (typeof header === 'string' && header.startsWith('Bearer ')) {
    return header.slice(7).trim();
  }
  return '';
}

export function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const session = verifyToken(token);
  if (!session) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  req.adminUser = session.username;
  next();
}
