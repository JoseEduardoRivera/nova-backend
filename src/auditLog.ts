import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { RedactionType } from './sanitizer.js';

export type AuditStatus = 'ok' | 'fallback' | 'ai_error';

export interface EncryptedBlob {
  iv: string; // base64, 12 bytes, unique per record
  tag: string; // base64, GCM auth tag
  data: string; // base64 ciphertext
}

export interface AuditRecord {
  id: string;
  timestamp: string;
  userId: string;
  requestId: string;
  status: AuditStatus;
  redactions: Record<RedactionType, number>;
  /** Original message, AES-256-GCM encrypted. */
  originalMessageEncrypted: EncryptedBlob;
  /** Redacted message, plaintext. */
  redactedMessage: string;
}

export interface AuditInput {
  userId: string;
  requestId: string;
  status: AuditStatus;
  redactions: Record<RedactionType, number>;
  originalMessage: string;
  redactedMessage: string;
}

/** Binds the ciphertext to its record so encrypted blobs cannot be swapped between records. */
const aad = (id: string, userId: string, timestamp: string) => Buffer.from(`${id}|${userId}|${timestamp}`);

export function encrypt(plain: string, key: Buffer, aadBytes: Buffer): EncryptedBlob {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aadBytes);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return { iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') };
}

export function decryptRecord(record: AuditRecord, key: Buffer): string {
  const { iv, tag, data } = record.originalMessageEncrypted;
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
  decipher.setAAD(aad(record.id, record.userId, record.timestamp));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
}

/**
 * Mock database: a JSON array on disk. Writes are serialized through a promise chain
 * (no lost updates under concurrency) and atomic (temp file + rename, no torn files).
 */
export class AuditLog {
  private chain: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly file: string,
    private readonly key: Buffer,
  ) {}

  append(input: AuditInput): Promise<AuditRecord> {
    const run = this.chain.then(() => this.write(input));
    this.chain = run.catch(() => undefined); // keep the queue alive after a failure
    return run;
  }

  async readAll(): Promise<AuditRecord[]> {
    try {
      return JSON.parse(await readFile(this.file, 'utf8')) as AuditRecord[];
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw err;
    }
  }

  private async write(input: AuditInput): Promise<AuditRecord> {
    const id = randomUUID();
    const timestamp = new Date().toISOString();
    const record: AuditRecord = {
      id,
      timestamp,
      userId: input.userId,
      requestId: input.requestId,
      status: input.status,
      redactions: input.redactions,
      originalMessageEncrypted: encrypt(input.originalMessage, this.key, aad(id, input.userId, timestamp)),
      redactedMessage: input.redactedMessage,
    };

    const records = await this.readAll();
    records.push(record);

    await mkdir(dirname(this.file), { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    await writeFile(tmp, JSON.stringify(records, null, 2), { encoding: 'utf8', mode: 0o600 });
    await rename(tmp, this.file);
    return record;
  }
}
