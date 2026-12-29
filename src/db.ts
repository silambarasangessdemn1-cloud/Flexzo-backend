import { MongoClient, ServerApiVersion } from 'mongodb';
import type { Db } from 'mongodb';
import { DB_NAME } from './config.js';

export interface AdminCredentialDoc {
  _id: string;
  username: string;
  salt: string;
  passwordHash: string;
  createdAt: string;
}

export interface CallbackDoc {
  id: string;
  category: 'callback' | 'syllabus' | 'masterclass' | 'lead';
  name: string;
  email: string;
  phone: string;
  context?: string;
  status: 'New' | 'Contacted' | 'In Review' | 'Approved' | 'Archived';
  submittedAt: string;
}

export interface DProfDoc {
  id: string;
  referenceId: string;
  fullName: string;
  email: string;
  phone: string;
  age?: string;
  experience: string;
  currentRole: string;
  organization?: string;
  selectedArea: string;
  achievement: string;
  profileUrl?: string;
  checkedDocs: boolean[];
  uploadedFiles: string[];
  status: 'New' | 'Contacted' | 'In Review' | 'Approved' | 'Archived';
  submittedAt: string;
}

let mongoClient: MongoClient | null = null;
let mongoDb: Db | null = null;
let connectPromise: Promise<Db | null> | null = null;
let lastDbError: string | null = null;

export function isMongoConfigured(): boolean {
  const uri = (process.env.MONGODB_URI || '').trim();
  return uri.length > 0 && !uri.includes('<db_password>') && /^mongodb(\+srv)?:\/\//.test(uri);
}

export function getLastDbError(): string | null {
  return lastDbError;
}

export async function getDb(): Promise<Db | null> {
  if (!isMongoConfigured()) {
    const raw = (process.env.MONGODB_URI || '').trim();
    lastDbError = raw.includes('<db_password>')
      ? 'MONGODB_URI still contains the <db_password> placeholder.'
      : 'MONGODB_URI is not configured yet.';
    return null;
  }
  if (mongoDb) {
    return mongoDb;
  }
  if (connectPromise) {
    return connectPromise;
  }

  connectPromise = (async () => {
    try {
      const uri = (process.env.MONGODB_URI || '').trim();
      const client = new MongoClient(uri, {
        serverApi: {
          version: ServerApiVersion.v1,
          strict: true,
          deprecationErrors: true,
        },
        serverSelectionTimeoutMS: 5000,
        maxPoolSize: 10,
      });
      await client.connect();
      const db = client.db(DB_NAME);
      await db.command({ ping: 1 });
      mongoClient = client;
      mongoDb = db;
      lastDbError = null;
      console.log(`MongoDB connected (database: ${DB_NAME})`);
      return db;
    } catch (err) {
      const msg = err instanceof Error ? err.message.toLowerCase() : '';
      const name = err instanceof Error ? err.name : '';
      if (msg.includes('authentication failed') || msg.includes('bad auth')) {
        const rawUri = (process.env.MONGODB_URI || '').trim();
        const hints: string[] = [];
        if (/^["']|["']$/.test(rawUri)) hints.push('remove surrounding quotes');
        if (rawUri.includes('<') || rawUri.includes('>')) hints.push('remove < and > brackets around the password');
        if ((rawUri.match(/@/g) || []).length > 1) hints.push('your password contains an unencoded @ (replace @ with %40)');
        if (!rawUri.includes('authSource=')) hints.push('try appending ?authSource=admin if needed');
        lastDbError =
          hints.length > 0
            ? `MongoDB authentication failed (${hints.join('; ')}).`
            : 'MongoDB authentication failed. The username or password in MONGODB_URI was rejected by Atlas—try copying a fresh password from Database Access and wait ~30s after updating.';
      } else if (
        msg.includes('enotfound') ||
        msg.includes('querysrv') ||
        msg.includes('invalid scheme') ||
        msg.includes('uri')
      ) {
        lastDbError = 'MongoDB URI or cluster address could not be resolved. Check MONGODB_URI formatting.';
      } else if (
        name === 'MongoServerSelectionError' ||
        msg.includes('timed out') ||
        msg.includes('ssl') ||
        msg.includes('tls')
      ) {
        lastDbError =
          'MongoDB Atlas blocked or timed out the connection. In Atlas -> Network Access, add 0.0.0.0/0 and confirm the cluster is active.';
      } else {
        lastDbError = 'Unable to reach MongoDB. Check MONGODB_URI and Atlas network access.';
      }
      console.error(`MongoDB connection failed: ${lastDbError}`);
      mongoDb = null;
      mongoClient = null;
      return null;
    } finally {
      connectPromise = null;
    }
  })();

  return connectPromise;
}

export async function closeDb(): Promise<void> {
  if (mongoClient) {
    await mongoClient.close().catch(() => undefined);
    mongoClient = null;
    mongoDb = null;
  }
}
