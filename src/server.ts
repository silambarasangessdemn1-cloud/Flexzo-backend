import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { ALLOWED_ORIGINS, IS_PROD, PORT, ROOT_DIST_DIR } from './config.js';
import { closeDb, getDb, isMongoConfigured } from './db.js';
import { adminRouter } from './routes/admin.js';
import { submissionsRouter } from './routes/submissions.js';

function createApp() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  // Basic security headers
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // CORS for separated frontend dev server / external origins
  app.use((req: Request, res: Response, next: NextFunction) => {
    const rawOrigin = req.headers.origin;
    const origin = typeof rawOrigin === 'string' ? rawOrigin.trim().replace(/\/+$/, '') : '';
    if (origin && ALLOWED_ORIGINS.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
      res.setHeader('Access-Control-Max-Age', '86400');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // Health check
  app.get('/api/health', async (_req: Request, res: Response) => {
    const db = await getDb();
    res.json({
      ok: true,
      dbConfigured: isMongoConfigured(),
      dbConnected: Boolean(db),
    });
  });

  // API routes
  app.use('/api/submissions', submissionsRouter);
  app.use('/api/admin', adminRouter);

  // Return 404 JSON for unknown /api routes
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  // Serve built frontend in production if dist/ exists
  if (IS_PROD && fs.existsSync(ROOT_DIST_DIR)) {
    app.use(express.static(ROOT_DIST_DIR));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(ROOT_DIST_DIR, 'index.html'));
    });
  }

  return app;
}

const app = createApp();
const server = app.listen(PORT, '0.0.0.0', () => {
  console.log(`Backend API listening on http://0.0.0.0:${PORT}`);
  void getDb();
});

const shutdown = async () => {
  server.close();
  await closeDb();
  process.exit(0);
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
