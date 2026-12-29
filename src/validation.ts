import crypto from 'node:crypto';

export const ALLOWED_CATEGORIES = new Set(['callback', 'syllabus', 'masterclass', 'lead']);
export const ALLOWED_STATUSES = new Set(['New', 'Contacted', 'In Review', 'Approved', 'Archived']);
export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function asCleanString(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

export function isSafeHttpUrl(url: string): boolean {
  if (!url) return true;
  try {
    const normalized = /^https?:\/\//i.test(url) ? url : `https://${url}`;
    const parsed = new URL(normalized);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function isValidRecordId(id: unknown): id is string {
  return typeof id === 'string' && /^[a-zA-Z0-9_-]{4,64}$/.test(id);
}

export function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}
