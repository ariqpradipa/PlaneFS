import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  createS3AccessKeyRecord,
  createPlanefsApp,
  MemoryTelegramTransport,
  resolveS3Credential,
  sqliteSchema,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const AUTH_SECRET = "test-better-auth-secret-minimum-32-characters-long";

function createTestInstance() {
  const sqlite = new Database(":memory:");
  applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
  const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
  const transport = new MemoryTelegramTransport();

  const { app, auth, engine } = createPlanefsApp({
    db,
    dialect: "sqlite",
    authSchema: sqliteSchema.authSchemaSqlite,
    baseURL: "http://localhost:9101",
    authSecret: AUTH_SECRET,
    masterEncryptionKey: MASTER_KEY,
    deploymentProfile: "docker",
    capabilities: {
      hasD1: false,
      hasDurableObjects: false,
      hasKv: false,
      hasR2: false,
      hasQueues: true,
      hasWorkflows: true,
      hasContainers: false,
      hasExternalProcessor: false,
      hasTurnstile: false,
      hasTelegramOidc: false,
      hasCfAccess: false,
      maxSingleRequestBytes: 100 * 1024 * 1024,
      recommendedPartSizeBytes: 16 * 1024 * 1024,
      databaseDialect: "sqlite",
      transportMode: "memory",
    },
    transport,
  });

  return { app, auth, engine, db, sqlite, transport };
}

describe("Better Auth Multi-User, Bootstrap, Registration Modes, Organizations & Ban Cascade", () => {
  it("promotes first registered user to Super Admin, enforces invite-only, and cascades bans to S3 keys", async () => {
    const { app, db } = createTestInstance();

    // 1. First user registers -> automatically promoted to Super Admin with wrapped TKEK!
    const signup1 = await app.request("http://localhost:9101/_planefs/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Alice Admin",
        email: "alice@planefs.dev",
        password: "SuperSecurePassword123!",
      }),
    });
    expect(signup1.status).toBe(200);
    const adminCookie = signup1.headers.get("set-cookie") ?? "";
    expect(adminCookie).toContain("better-auth.session_token");

    const [aliceRow] = await db.select().from(sqliteSchema.user).where(eq(sqliteSchema.user.email, "alice@planefs.dev"));
    expect(aliceRow?.role).toBe("admin");
    expect(aliceRow?.wrappedTkek?.startsWith("pfk2:1:mlkem768-aes256gcm:")).toBe(true);

    // 2. Uninvited second user MUST be blocked by default invite_only mode!
    const signupBlocked = await app.request("http://localhost:9101/_planefs/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Bob Uninvited",
        email: "bob@planefs.dev",
        password: "AnotherPassword123!",
      }),
    });
    expect(signupBlocked.status).toBe(403);

    // 3. Super Admin creates a system invitation for Bob via Management API
    const invRes = await app.request("http://localhost:9101/_planefs/api/v1/admin/invitations", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        cookie: adminCookie,
      },
      body: JSON.stringify({ email: "bob@planefs.dev", role: "user" }),
    });
    expect(invRes.status).toBe(201);

    // 4. Now Bob can register cleanly as a regular user!
    const signupBob = await app.request("http://localhost:9101/_planefs/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Bob User",
        email: "bob@planefs.dev",
        password: "AnotherPassword123!",
      }),
    });
    expect(signupBob.status).toBe(200);
    const [bobRow] = await db.select().from(sqliteSchema.user).where(eq(sqliteSchema.user.email, "bob@planefs.dev"));
    expect(bobRow?.role).toBe("user");

    // 5. Create an S3 Access Key for Bob -> resolves cleanly while active
    const bobKey = await createS3AccessKeyRecord({
      db,
      masterEncryptionKey: MASTER_KEY,
      userId: bobRow!.id,
      ownerType: "user",
      label: "Bob rclone key",
      scopes: [{ bucket: "*", prefix: "*", actions: ["read", "write", "delete", "list"] }],
    });
    const resolvedBeforeBan = await resolveS3Credential({
      db,
      masterEncryptionKey: MASTER_KEY,
      accessKeyId: bobKey.accessKeyId,
    });
    expect(resolvedBeforeBan?.secretAccessKey).toBe(bobKey.secretAccessKey);

    // 6. Super Admin bans Bob via Better Auth Admin API -> instant cascade suspends Bob's S3 key!
    const banRes = await app.request("http://localhost:9101/_planefs/api/auth/admin/ban-user", {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ userId: bobRow!.id, banReason: "Abuse" }),
    });
    expect(banRes.status).toBe(200);

    const resolvedAfterBan = await resolveS3Credential({
      db,
      masterEncryptionKey: MASTER_KEY,
      accessKeyId: bobKey.accessKeyId,
    });
    expect(resolvedAfterBan).toBeNull();

    // 7. Unbanning Bob restores S3 access!
    const unbanRes = await app.request("http://localhost:9101/_planefs/api/auth/admin/unban-user", {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ userId: bobRow!.id }),
    });
    expect(unbanRes.status).toBe(200);
    const resolvedAfterUnban = await resolveS3Credential({
      db,
      masterEncryptionKey: MASTER_KEY,
      accessKeyId: bobKey.accessKeyId,
    });
    expect(resolvedAfterUnban?.accessKeyId).toBe(bobKey.accessKeyId);

    // 8. Admin creates an Organization -> automatically wraps org TKEK!
    const orgRes = await app.request("http://localhost:9101/_planefs/api/auth/organization/create", {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "Acme Storage", slug: "acme-storage" }),
    });
    expect(orgRes.status).toBe(200);
    const [orgRow] = await db
      .select()
      .from(sqliteSchema.organization)
      .where(eq(sqliteSchema.organization.slug, "acme-storage"));
    expect(orgRow?.name).toBe("Acme Storage");
    expect(orgRow?.wrappedTkek?.startsWith("pfk2:1:mlkem768-aes256gcm:")).toBe(true);

    // 9. Admin rotates Master KEK -> re-wraps ALL user TKEKs, org TKEKs, and S3 keys to v2 PQC pfk2!
    const rotRes = await app.request("http://localhost:9101/_planefs/api/v1/admin/rotate-kek", {
      method: "POST",
      headers: { cookie: adminCookie },
    });
    expect(rotRes.status).toBe(200);
    const rotJson = (await rotRes.json()) as { ok: boolean; kekVersion: number; rotated: number; envelopeScheme: string };
    expect(rotJson.ok).toBe(true);
    expect(rotJson.kekVersion).toBe(2);
    expect(rotJson.rotated).toBeGreaterThanOrEqual(4); // Alice, Bob, Acme org, Bob S3 key
    expect(rotJson.envelopeScheme).toBe("pfk2:mlkem768-aes256gcm");

    // Re-wrapped S3 key STILL resolves identically after PQC KEK rotation!
    const resolvedAfterRotation = await resolveS3Credential({
      db,
      masterEncryptionKey: MASTER_KEY,
      accessKeyId: bobKey.accessKeyId,
    });
    expect(resolvedAfterRotation?.secretAccessKey).toBe(bobKey.secretAccessKey);

    // 10. Tamper-evident ML-DSA-65 Audit Log Chain verifies 100% intact over HTTP!
    const verifyRes = await app.request("http://localhost:9101/_planefs/api/v1/admin/audit-logs/verify", {
      headers: { cookie: adminCookie },
    });
    expect(verifyRes.status).toBe(200);
    const verifyJson = (await verifyRes.json()) as { ok: boolean; signedEntries: number; brokenLinks: number; invalidSignatures: number };
    expect(verifyJson.ok).toBe(true);
    expect(verifyJson.signedEntries).toBeGreaterThanOrEqual(3);
    expect(verifyJson.brokenLinks).toBe(0);
    expect(verifyJson.invalidSignatures).toBe(0);

    // 11. Better Auth JWKS endpoint returns valid public keys for Rust planefs-engine verification!
    const jwksRes = await app.request("http://localhost:9101/_planefs/api/auth/jwks");
    expect(jwksRes.status).toBe(200);
    const jwksJson = (await jwksRes.json()) as { keys: unknown[] };
    expect(Array.isArray(jwksJson.keys)).toBe(true);
  });
});
