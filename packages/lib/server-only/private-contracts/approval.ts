import { createHash } from 'node:crypto';

import { PrismaClient } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';

const positive = z.number().int().positive();
const uuid = z.string().uuid();
const evidence = z.string().regex(/^[0-9a-f]{64}$/);
const policy = z.object({
  service: uuid,
  environment: uuid,
  project: uuid,
  database: z.string().regex(/^ml_preview_[a-z0-9_]{8,48}$/),
  databaseHost: z.string().regex(/^[a-z0-9-]+\.railway\.internal$/),
  origin: z.string().regex(/^https:\/\/[a-z0-9-]+\.up\.railway\.app$/),
  build: z.string().regex(/^[0-9a-f]{40}$/),
  teamId: positive,
  userId: positive,
  apiTokenId: positive,
  issuanceKeyHash: evidence,
  emails: z.array(z.string().email()).min(2).max(6),
  expiresAt: z.string().datetime(),
  protocol: z.literal('private-contracts-preview-v1'),
  receiptMinPoints: z.literal(12),
  providerMailDisabled: z.literal(true),
  nativeRecoveryVerified: z.literal(true),
  httpsOnlyIngressVerified: z.literal(true).optional(),
}).strict();

const expected = (ok: unknown) => {
  if (!ok) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Private signing service unavailable',
    });
  }
};

const client = (url: string) => new PrismaClient({
  datasourceUrl: url,
  transactionOptions: {
    timeout: 10000,
  },
});

let clients: {
  issue: PrismaClient;
  register: PrismaClient;
  receipt: PrismaClient;
} | undefined;

export const approvedPreview = () => {
  const env = process.env;
  const record = env.ML_PRIVATE_PREVIEW_CONFIG;
  if (!record && !env.ML_PRIVATE_PREVIEW_ONLY && !env.ML_PRIVATE_ISSUE_DATABASE_URL &&
      !env.ML_PRIVATE_REGISTER_DATABASE_URL && !env.ML_PRIVATE_RECEIPT_DATABASE_URL) {
    return null;
  }
  expected(record && env.ML_PRIVATE_PREVIEW_ONLY === '1');
  const config = record ?? '';
  const seal = policy.parse(JSON.parse(config));
  const guardProof = createHash('sha256').update(config).digest('hex');
  const emails = new Set(seal.emails);
  expected(Date.parse(seal.expiresAt) > Date.now() && seal.environment === env.RAILWAY_ENVIRONMENT_ID &&
    seal.project === env.RAILWAY_PROJECT_ID && seal.service === env.RAILWAY_SERVICE_ID &&
    seal.build === env.RAILWAY_GIT_COMMIT_SHA && env.RAILWAY_ENVIRONMENT_NAME === 'contratos-preview' &&
    seal.origin === 'https://' + env.RAILWAY_PUBLIC_DOMAIN && seal.origin === env.NEXT_PUBLIC_WEBAPP_URL &&
    seal.origin !== 'https://documenso-production-2654.up.railway.app' &&
    !env.NEXT_PRIVATE_DATABASE_REPLICA_URLS && !env.NEXT_PUBLIC_BASE_PATH &&
    seal.emails.length === emails.size && seal.emails.every((address) => address === address.toLowerCase()));
  const connection = (url: string | undefined, role: string) => {
    const parsed = new URL(url ?? '');
    expected(parsed.protocol === 'postgresql:' && parsed.hostname === seal.databaseHost &&
      parsed.pathname === '/' + seal.database && parsed.username === role && parsed.password &&
      (!parsed.port || parsed.port === '5432') && !parsed.hash &&
      (parsed.search === '?sslmode=require' || parsed.search === '?sslmode=require&pgbouncer=true'));
    return parsed.href;
  };
  connection(env.NEXT_PRIVATE_DATABASE_URL, 'sign17_runtime');
  const issue = connection(env.ML_PRIVATE_ISSUE_DATABASE_URL, 'sign17_issue');
  const register = connection(env.ML_PRIVATE_REGISTER_DATABASE_URL, 'sign17_register');
  const receipt = connection(env.ML_PRIVATE_RECEIPT_DATABASE_URL, 'sign17_receipt');
  clients ??= {
    issue: client(issue),
    register: client(register),
    receipt: client(receipt),
  };
  return {
    ...seal,
    ...clients,
    guardProof,
    emails,
  };
};

export type ApprovedPreview = NonNullable<ReturnType<typeof approvedPreview>>;
