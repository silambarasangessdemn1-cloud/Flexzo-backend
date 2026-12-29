import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load .env from backend/.env first if present, then fall back to repo root .env
dotenv.config({ path: path.resolve(__dirname, '../.env') });
dotenv.config({ path: path.resolve(__dirname, '../../.env') });

export const PORT = Number(process.env.PORT) || 3000;
export const DB_NAME = (process.env.MONGODB_DB_NAME || 'flexzo').trim() || 'flexzo';
export const IS_PROD = process.env.NODE_ENV === 'production';

export const SESSION_SECRET =
  (process.env.SESSION_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');

export const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

const DEFAULT_ORIGINS = [
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  'https://flexzo-frontend.vercel.app',
];

const ENV_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

export const ALLOWED_ORIGINS = Array.from(new Set([...DEFAULT_ORIGINS, ...ENV_ORIGINS]));

export const ROOT_DIST_DIR = path.resolve(__dirname, '../../frontend/dist');
