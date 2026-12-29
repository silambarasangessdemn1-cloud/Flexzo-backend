import { Router } from 'express';
import type { Request, Response } from 'express';
import {
  checkRateLimit,
  clearFailedLogin,
  extractBearerToken,
  getEnvAdminCredentials,
  getStoredAdminCredential,
  hashPassword,
  recordFailedLogin,
  requireAdmin,
  safeEqualText,
  setMemoryAdminCredential,
  signToken,
  verifyPasswordHash,
  verifyToken,
} from '../auth.js';
import type { AuthenticatedRequest } from '../auth.js';
import { getDb, getLastDbError, isMongoConfigured } from '../db.js';
import type { AdminCredentialDoc, CallbackDoc, DProfDoc } from '../db.js';
import { ALLOWED_STATUSES, asCleanString, isValidRecordId } from '../validation.js';

export const adminRouter = Router();

// Public: Check admin auth status & DB readiness
adminRouter.get('/auth-status', async (req: Request, res: Response) => {
  const db = await getDb();
  const envCreds = getEnvAdminCredentials();
  const storedCred = envCreds ? null : await getStoredAdminCredential();
  const session = verifyToken(extractBearerToken(req));

  res.json({
    envConfigured: Boolean(envCreds),
    needsSetup: !envCreds && !storedCred,
    authenticated: Boolean(session),
    username: session?.username || null,
    dbConfigured: isMongoConfigured(),
    dbConnected: Boolean(db),
    dbError: db ? null : getLastDbError(),
  });
});

// Public one-time first-run admin setup
adminRouter.post('/setup', async (req: Request, res: Response) => {
  const envCreds = getEnvAdminCredentials();
  if (envCreds) {
    res.status(403).json({
      error: 'Admin credentials are already configured via environment variables.',
    });
    return;
  }

  const existing = await getStoredAdminCredential();
  if (existing) {
    res.status(403).json({
      error: 'Admin account is already set up. Please sign in.',
    });
    return;
  }

  const body =
    req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const username = asCleanString(body.username, 64);
  const password = typeof body.password === 'string' ? body.password : '';

  if (username.length < 3) {
    res.status(400).json({ error: 'Username must be at least 3 characters.' });
    return;
  }
  if (password.length < 6 || password.length > 128) {
    res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
    return;
  }

  const { salt, hash } = hashPassword(password);
  const credDoc: AdminCredentialDoc = {
    _id: 'primary_admin',
    username,
    salt,
    passwordHash: hash,
    createdAt: new Date().toISOString(),
  };

  const db = await getDb();
  if (db) {
    try {
      await db.collection<AdminCredentialDoc>('admin_config').insertOne(credDoc);
    } catch {
      res.status(403).json({ error: 'Admin account is already set up. Please sign in.' });
      return;
    }
  } else {
    setMemoryAdminCredential(credDoc);
  }

  const token = signToken(username);
  res.status(201).json({ token, username });
});

// Public: Admin Sign In
adminRouter.post('/login', async (req: Request, res: Response) => {
  const clientIp = req.ip || 'unknown';
  if (!checkRateLimit(clientIp)) {
    res.status(429).json({
      error: 'Too many failed attempts. Please wait 15 minutes and try again.',
    });
    return;
  }

  const body =
    req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const username = asCleanString(body.username, 64);
  const password = typeof body.password === 'string' ? body.password : '';

  if (!username || !password) {
    res.status(400).json({ error: 'Username and password are required.' });
    return;
  }

  const envCreds = getEnvAdminCredentials();
  let authenticated = false;
  let resolvedUsername = username;

  if (envCreds) {
    const userMatch = safeEqualText(username, envCreds.username);
    const passMatch = safeEqualText(password, envCreds.password);
    authenticated = userMatch && passMatch;
    resolvedUsername = envCreds.username;
  } else {
    const stored = await getStoredAdminCredential();
    if (!stored) {
      res.status(409).json({
        error: 'No admin account configured yet. Complete first-time setup first.',
        needsSetup: true,
      });
      return;
    }
    const userMatch = safeEqualText(username, stored.username);
    const passMatch = verifyPasswordHash(password, stored.salt, stored.passwordHash);
    authenticated = userMatch && passMatch;
    resolvedUsername = stored.username;
  }

  if (!authenticated) {
    recordFailedLogin(clientIp);
    res.status(401).json({ error: 'Invalid username or password.' });
    return;
  }

  clearFailedLogin(clientIp);
  const token = signToken(resolvedUsername);
  res.json({ token, username: resolvedUsername });
});

// Protected: List all submissions
adminRouter.get('/submissions', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  if (!db) {
    res.json({
      callbacks: [],
      nominations: [],
      dbConfigured: isMongoConfigured(),
      dbConnected: false,
      dbError: getLastDbError(),
    });
    return;
  }

  try {
    const [callbacks, nominations] = await Promise.all([
      db
        .collection<CallbackDoc>('callback_submissions')
        .find({}, { projection: { _id: 0 } })
        .sort({ submittedAt: -1 })
        .limit(500)
        .toArray(),
      db
        .collection<DProfDoc>('dprof_submissions')
        .find({}, { projection: { _id: 0 } })
        .sort({ submittedAt: -1 })
        .limit(500)
        .toArray(),
    ]);

    res.json({
      callbacks,
      nominations,
      dbConfigured: true,
      dbConnected: true,
      dbError: null,
    });
  } catch {
    res.status(500).json({ error: 'Failed to load submissions from MongoDB.' });
  }
});

// Protected: Update callback submission status
adminRouter.patch('/callbacks/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const body =
    req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const status = asCleanString(body.status, 32);

  if (!isValidRecordId(id)) {
    res.status(400).json({ error: 'Invalid submission ID.' });
    return;
  }
  if (!ALLOWED_STATUSES.has(status)) {
    res.status(400).json({ error: 'Invalid status value.' });
    return;
  }

  const db = await getDb();
  if (!db) {
    res.status(503).json({ error: getLastDbError() || 'Database not connected.' });
    return;
  }

  try {
    const result = await db
      .collection<CallbackDoc>('callback_submissions')
      .updateOne({ id }, { $set: { status: status as CallbackDoc['status'] } });
    if (result.matchedCount === 0) {
      res.status(404).json({ error: 'Submission not found.' });
      return;
    }
    res.json({ ok: true, id, status });
  } catch {
    res.status(500).json({ error: 'Failed to update status.' });
  }
});

// Protected: Delete callback submission
adminRouter.delete('/callbacks/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  if (!isValidRecordId(id)) {
    res.status(400).json({ error: 'Invalid submission ID.' });
    return;
  }

  const db = await getDb();
  if (!db) {
    res.status(503).json({ error: getLastDbError() || 'Database not connected.' });
    return;
  }

  try {
    await db.collection<CallbackDoc>('callback_submissions').deleteOne({ id });
    res.json({ ok: true, id });
  } catch {
    res.status(500).json({ error: 'Failed to delete submission.' });
  }
});

// Protected: Update D.Prof. nomination status
adminRouter.patch('/dprof/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  const body =
    req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const status = asCleanString(body.status, 32);

  if (!isValidRecordId(id)) {
    res.status(400).json({ error: 'Invalid nomination ID.' });
    return;
  }
  if (!ALLOWED_STATUSES.has(status)) {
    res.status(400).json({ error: 'Invalid status value.' });
    return;
  }

  const db = await getDb();
  if (!db) {
    res.status(503).json({ error: getLastDbError() || 'Database not connected.' });
    return;
  }

  try {
    const result = await db
      .collection<DProfDoc>('dprof_submissions')
      .updateOne({ id }, { $set: { status: status as DProfDoc['status'] } });
    if (result.matchedCount === 0) {
      res.status(404).json({ error: 'Nomination not found.' });
      return;
    }
    res.json({ ok: true, id, status });
  } catch {
    res.status(500).json({ error: 'Failed to update status.' });
  }
});

// Protected: Delete D.Prof. nomination
adminRouter.delete('/dprof/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { id } = req.params;
  if (!isValidRecordId(id)) {
    res.status(400).json({ error: 'Invalid nomination ID.' });
    return;
  }

  const db = await getDb();
  if (!db) {
    res.status(503).json({ error: getLastDbError() || 'Database not connected.' });
    return;
  }

  try {
    await db.collection<DProfDoc>('dprof_submissions').deleteOne({ id });
    res.json({ ok: true, id });
  } catch {
    res.status(500).json({ error: 'Failed to delete nomination.' });
  }
});
