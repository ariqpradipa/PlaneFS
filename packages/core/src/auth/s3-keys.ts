// Envelope-encrypted S3 SigV4 Access Keys linked to Better Auth user / organization + scoped IAM evaluator
import type { S3KeyScopeRule } from "@planefs/contracts";
import { and, eq, isNull } from "drizzle-orm";
import { bytesToBase64, randomBytes, randomHex } from "../crypto/hash.js";
import { decryptSecretString, encryptSecretString, normalizeMasterKey } from "../crypto/pfenc.js";
import * as schema from "../db/schema.sqlite.js";

export interface ResolvedS3Credential {
  accessKeyId: string;
  secretAccessKey: string;
  label: string;
  ownerType: "user" | "organization";
  userId: string;
  userRole: string;
  organizationId: string | null;
  scopes: S3KeyScopeRule[];
}

export function generateAccessKeyId(): string {
  // AWS-compatible 20-char uppercase alphanumeric starting with PFSA
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = randomBytes(16);
  let suffix = "";
  for (let i = 0; i < 16; i++) {
    suffix += alphabet[bytes[i]! % alphabet.length];
  }
  return `PFSA${suffix}`;
}

export function generateSecretAccessKey(): string {
  // 40-char URL-safe base64 secret key
  return bytesToBase64(randomBytes(30)).replace(/\+/g, "A").replace(/\//g, "B").slice(0, 40);
}

export async function createS3AccessKeyRecord(params: {
  db: any;
  masterEncryptionKey: string;
  userId: string;
  ownerType: "user" | "organization";
  organizationId?: string | null;
  label: string;
  scopes: S3KeyScopeRule[];
  expiresAt?: number | null;
}) {
  const accessKeyId = generateAccessKeyId();
  const secretAccessKey = generateSecretAccessKey();
  const masterKey = await normalizeMasterKey(params.masterEncryptionKey);
  const encSecretKey = await encryptSecretString(masterKey, secretAccessKey, 1);
  const now = Date.now();

  await params.db.insert(schema.s3AccessKeys).values({
    accessKeyId,
    encSecretKey,
    label: params.label,
    ownerType: params.ownerType,
    userId: params.userId,
    organizationId: params.ownerType === "organization" ? params.organizationId ?? null : null,
    scopesJson: JSON.stringify(params.scopes),
    suspendedByBan: false,
    enabled: true,
    expiresAt: params.expiresAt ?? null,
    createdAt: now,
  });

  return {
    accessKeyId,
    secretAccessKey, // returned ONCE at creation!
    label: params.label,
    ownerType: params.ownerType,
    organizationId: params.ownerType === "organization" ? params.organizationId ?? null : null,
    scopes: params.scopes,
    expiresAt: params.expiresAt ?? null,
    createdAt: now,
  };
}

export async function resolveS3Credential(params: {
  db: any;
  masterEncryptionKey: string;
  accessKeyId: string;
}): Promise<ResolvedS3Credential | null> {
  const rows = await params.db
    .select({
      key: schema.s3AccessKeys,
      ownerUser: schema.user,
    })
    .from(schema.s3AccessKeys)
    .innerJoin(schema.user, eq(schema.s3AccessKeys.userId, schema.user.id))
    .where(and(eq(schema.s3AccessKeys.accessKeyId, params.accessKeyId), isNull(schema.s3AccessKeys.revokedAt)))
    .limit(1);

  if (rows.length === 0) return null;
  const row = rows[0]!;
  const k = row.key;
  const u = row.ownerUser;

  if (!k.enabled || k.suspendedByBan) return null;
  if (k.expiresAt && k.expiresAt < Date.now()) return null;

  // Enforce live Better Auth ban check for user-owned keys
  if (k.ownerType === "user" && u.banned) {
    const expired = u.banExpires && Number(u.banExpires) < Date.now();
    if (!expired) return null;
  }

  const masterKey = await normalizeMasterKey(params.masterEncryptionKey);
  const secretAccessKey = await decryptSecretString(masterKey, k.encSecretKey);

  let scopes: S3KeyScopeRule[] = [];
  try {
    scopes = JSON.parse(k.scopesJson);
  } catch {
    scopes = [];
  }

  return {
    accessKeyId: k.accessKeyId,
    secretAccessKey,
    label: k.label,
    ownerType: k.ownerType as "user" | "organization",
    userId: k.userId,
    userRole: u.role ?? "user",
    organizationId: k.organizationId ?? null,
    scopes,
  };
}

function globMatch(pattern: string, value: string): boolean {
  if (pattern === "*" || pattern === "") return true;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`).test(value);
}

export type S3ActionKind = "read" | "write" | "delete" | "list" | "admin";

export function isS3ActionAllowedByScopes(
  scopes: S3KeyScopeRule[],
  bucketName: string,
  objectKey: string,
  action: S3ActionKind,
): boolean {
  for (const rule of scopes) {
    const bucketOk = globMatch(rule.bucket, bucketName);
    const rawPrefix = rule.prefix || "*";
    const normalizedPrefix = !rawPrefix.includes("*") && rawPrefix.endsWith("/") ? `${rawPrefix}*` : rawPrefix;
    const prefixOk = globMatch(normalizedPrefix, objectKey);
    const actionOk = rule.actions.includes("admin") || rule.actions.includes(action);
    if (bucketOk && prefixOk && actionOk) return true;
  }
  return false;
}

export function generateRequestId(): string {
  return randomHex(8).toUpperCase();
}
