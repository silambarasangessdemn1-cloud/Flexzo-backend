import crypto from 'node:crypto';
import { Router } from 'express';
import type { Request, Response } from 'express';
import { getDb, getLastDbError } from '../db.js';
import type { CallbackDoc, DProfDoc } from '../db.js';
import {
  ALLOWED_CATEGORIES,
  EMAIL_RE,
  asCleanString,
  isSafeHttpUrl,
  makeId,
} from '../validation.js';

export const submissionsRouter = Router();

// Public: Submit Callback / Syllabus / Masterclass / Lead form
submissionsRouter.post('/callbacks', async (req: Request, res: Response) => {
  const body =
    req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const category = asCleanString(body.category, 32);
  const name = asCleanString(body.name, 120);
  const email = asCleanString(body.email, 180);
  const phone = asCleanString(body.phone, 40);
  const context = asCleanString(body.context, 240);

  if (!ALLOWED_CATEGORIES.has(category)) {
    res.status(400).json({ error: 'Invalid request category.' });
    return;
  }
  if (name.length < 2) {
    res.status(400).json({ error: 'Please enter your full name.' });
    return;
  }
  if (!EMAIL_RE.test(email)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (phone.replace(/\D/g, '').length < 8) {
    res.status(400).json({ error: 'Please enter a valid phone number.' });
    return;
  }

  const db = await getDb();
  if (!db) {
    res.status(503).json({
      error: getLastDbError() || 'Database is not connected yet.',
      code: 'DB_UNAVAILABLE',
    });
    return;
  }

  const entry: CallbackDoc = {
    id: makeId('cb'),
    category: category as CallbackDoc['category'],
    name,
    email,
    phone,
    ...(context ? { context } : {}),
    status: 'New',
    submittedAt: new Date().toISOString(),
  };

  try {
    await db.collection<CallbackDoc>('callback_submissions').insertOne(entry);
    res.status(201).json({ item: entry });
  } catch {
    res.status(500).json({ error: 'Failed to save your request. Please try again.' });
  }
});

// Public: Submit D.Prof. Nomination form
submissionsRouter.post('/dprof', async (req: Request, res: Response) => {
  const body =
    req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const fullName = asCleanString(body.fullName, 140);
  const email = asCleanString(body.email, 180);
  const phone = asCleanString(body.phone, 40);
  const age = asCleanString(body.age, 10);
  const experience = asCleanString(body.experience, 60) || '5–10 years';
  const currentRole = asCleanString(body.currentRole, 160);
  const organization = asCleanString(body.organization, 160);
  const selectedArea = asCleanString(body.selectedArea, 120);
  const achievement = asCleanString(body.achievement, 4000);
  const profileUrl = asCleanString(body.profileUrl, 300);

  const rawDocs = Array.isArray(body.checkedDocs) ? body.checkedDocs : [];
  const checkedDocs = [0, 1, 2, 3].map((idx) => rawDocs[idx] === true);

  const rawFiles = Array.isArray(body.uploadedFiles) ? body.uploadedFiles : [];
  const uploadedFiles = rawFiles
    .filter((f): f is string => typeof f === 'string')
    .map((f) => f.trim().slice(0, 160))
    .filter(Boolean)
    .slice(0, 6);

  if (fullName.length < 2) {
    res.status(400).json({ error: 'Please enter your full name.' });
    return;
  }
  if (!EMAIL_RE.test(email)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (phone.replace(/\D/g, '').length < 8) {
    res.status(400).json({ error: 'Please enter a valid WhatsApp / mobile number.' });
    return;
  }
  if (!currentRole) {
    res.status(400).json({ error: 'Please enter your current role or designation.' });
    return;
  }
  if (!selectedArea) {
    res.status(400).json({ error: 'Please choose an area of recognition.' });
    return;
  }
  if (achievement.length < 20) {
    res
      .status(400)
      .json({ error: 'Please describe at least one key achievement (minimum 20 characters).' });
    return;
  }
  if (!isSafeHttpUrl(profileUrl)) {
    res.status(400).json({ error: 'Please enter a valid http/https profile URL.' });
    return;
  }

  const db = await getDb();
  if (!db) {
    res.status(503).json({
      error: getLastDbError() || 'Database is not connected yet.',
      code: 'DB_UNAVAILABLE',
    });
    return;
  }

  const rawRef = asCleanString(body.referenceId, 40);
  const referenceId = /^DPF-\d{4}-\d{4,6}$/.test(rawRef)
    ? rawRef
    : `DPF-${new Date().getFullYear()}-${crypto.randomInt(1000, 9999)}`;

  const entry: DProfDoc = {
    id: makeId('dpf'),
    referenceId,
    fullName,
    email,
    phone,
    ...(age ? { age } : {}),
    experience,
    currentRole,
    ...(organization ? { organization } : {}),
    selectedArea,
    achievement,
    ...(profileUrl ? { profileUrl } : {}),
    checkedDocs,
    uploadedFiles,
    status: 'New',
    submittedAt: new Date().toISOString(),
  };

  try {
    await db.collection<DProfDoc>('dprof_submissions').insertOne(entry);
    res.status(201).json({ item: entry });
  } catch {
    res.status(500).json({ error: 'Failed to save your nomination. Please try again.' });
  }
});
