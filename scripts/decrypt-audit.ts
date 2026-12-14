// Usage: npm run audit:decrypt            (reads AUDIT_FILE + AUDIT_ENCRYPTION_KEY from env)
//        node --env-file=.env --import tsx scripts/decrypt-audit.ts
import { readFile } from 'node:fs/promises';
import { decryptRecord, type AuditRecord } from '../src/auditLog.js';

const file = process.env.AUDIT_FILE ?? './data/audit.json';
const key = Buffer.from(process.env.AUDIT_ENCRYPTION_KEY ?? '', 'base64');
if (key.length !== 32) {
  console.error('AUDIT_ENCRYPTION_KEY missing or invalid (run with --env-file=.env)');
  process.exit(1);
}

const records = JSON.parse(await readFile(file, 'utf8')) as AuditRecord[];
for (const r of records) {
  console.log(`${r.timestamp}  [${r.status}]  user=${r.userId}`);
  console.log(`  original (decrypted): ${decryptRecord(r, key)}`);
  console.log(`  redacted (stored)   : ${r.redactedMessage}\n`);
}
