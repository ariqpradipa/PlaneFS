// Enterprise Security-by-Default & Post-Quantum Cryptography (PQC) Verification Suite
// Tests:
// 1. NIST FIPS 203 ML-KEM-768 + AES-256-GCM hybrid key wrapping (`pfk2`), tamper rejection, and legacy `pfk1` migration
// 2. NIST FIPS 204 ML-DSA-65 digital signatures for tamper-evident audit chains & Telegram DR manifest snapshots
// 3. Fail-closed secret validation, SSRF cloud IMDS/scheme blocking, CSRF cross-origin blocking, and strict HTTP security headers

import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  appendSignedAuditLog,
  applySqliteSchemaSync,
  assertStrongRuntimeSecrets,
  createPlanefsApp,
  generateRandomKeyBytes,
  getPqcPublicKeyFingerprints,
  getWrappedKeyScheme,
  MemoryTelegramTransport,
  normalizeMasterKey,
  RustEngineTransport,
  signPqcMlDsa65,
  sqliteSchema,
  unwrapKeyBytes,
  validateOutboundUrlForSsrf,
  verifyAuditLogChain,
  verifyPqcMlDsa65,
  wrapKeyBytes,
  wrapKeyBytesClassical,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const TEST_MASTER_KEY = "c4e7a901f2b83d465a7e19c30b8d4f2a617395b2d4e8f0a1c3b5d7e9f1a2b3c4";
const TEST_AUTH_SECRET = "9f8e7d6c5b4a392817162534435261708998a7b6c5d4e3f20112233445566778";

describe("Post-Quantum Cryptography (NIST FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65)", () => {
  it("wraps keys in PQC Hybrid pfk2 by default, rejects tampering, and transparently unwraps legacy pfk1", async () => {
    const masterKey = await normalizeMasterKey(TEST_MASTER_KEY);
    const dek = generateRandomKeyBytes();

    // Default wrapKeyBytes MUST use NIST FIPS 203 ML-KEM-768 + AES-256-GCM (`pfk2`)
    const pqcWrapped = await wrapKeyBytes(masterKey, dek, 1);
    expect(pqcWrapped.startsWith("pfk2:1:mlkem768-aes256gcm:")).toBe(true);
    expect(getWrappedKeyScheme(pqcWrapped)).toBe("pqc-hybrid-pfk2");

    // Round-trip unwrap matches bit-for-bit
    const unwrapped = await unwrapKeyBytes(masterKey, pqcWrapped);
    expect(unwrapped).toEqual(dek);

    // Wrong master key MUST fail decryption
    const wrongKey = await normalizeMasterKey("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    await expect(unwrapKeyBytes(wrongKey, pqcWrapped)).rejects.toThrow();

    // Tampered ML-KEM-768 ciphertext MUST fail authentication (AAD binds SHA-256 of kemCt!)
    const parts = pqcWrapped.split(":");
    const tamperedKem = `${parts[0]}:${parts[1]}:${parts[2]}:AAAA${parts[3]!.slice(4)}:${parts[4]}:${parts[5]}`;
    await expect(unwrapKeyBytes(masterKey, tamperedKem)).rejects.toThrow();

    // Backward compatibility: legacy `pfk1` classical envelope still unwraps seamlessly
    const legacyWrapped = await wrapKeyBytesClassical(masterKey, dek, 1);
    expect(legacyWrapped.startsWith("pfk1:1:")).toBe(true);
    expect(getWrappedKeyScheme(legacyWrapped)).toBe("classical-pfk1");
    expect(await unwrapKeyBytes(masterKey, legacyWrapped)).toEqual(dek);
  });

  it("signs and verifies canonical payloads with NIST FIPS 204 ML-DSA-65 and exposes deterministic PK fingerprints", async () => {
    const masterKey = await normalizeMasterKey(TEST_MASTER_KEY);
    const msg = "PLANEFS-MANIFEST-V1|deadbeef";
    const sig = await signPqcMlDsa65(masterKey, msg);
    expect(sig.length).toBeGreaterThan(4000); // ML-DSA-65 signature is 3,309 raw bytes (~4,412 b64 chars)

    expect(await verifyPqcMlDsa65(masterKey, msg, sig)).toBe(true);
    expect(await verifyPqcMlDsa65(masterKey, `${msg}-tampered`, sig)).toBe(false);

    const fp1 = await getPqcPublicKeyFingerprints(masterKey);
    const fp2 = await getPqcPublicKeyFingerprints(masterKey);
    expect(fp1.kemPublicKeySha256).toBe(fp2.kemPublicKeySha256);
    expect(fp1.dsaPublicKeySha256).toBe(fp2.dsaPublicKeySha256);
    expect(fp1.kemPublicKeySha256).toHaveLength(64);
    expect(fp1.dsaPublicKeySha256).toHaveLength(64);
  });
});

describe("Defense-in-Depth Security Controls (Secrets, SSRF, CSRF, Security Headers, Signed Audit Chain & Manifest DR)", () => {
  let sqlite: Database;
  let db: any;
  let server: ReturnType<typeof Bun.serve>;
  let baseURL: string;
  let engine: ReturnType<typeof createPlanefsApp>["engine"];

  beforeAll(() => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });

    const transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });
    server = Bun.serve({
      port: 0,
      fetch: (req) => appRef.fetch(req),
    });
    baseURL = `http://127.0.0.1:${server.port}`;

    const created = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL,
      authSecret: TEST_AUTH_SECRET,
      masterEncryptionKey: TEST_MASTER_KEY,
      deploymentProfile: "docker",
      capabilities: {
        hasD1: false,
        hasDurableObjects: false,
        hasKv: false,
        hasR2: false,
        hasQueues: false,
        hasWorkflows: false,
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
    appRef = created.app;
    engine = created.engine;
  });

  let appRef: ReturnType<typeof createPlanefsApp>["app"];

  afterAll(() => {
    server.stop(true);
    sqlite.close();
  });

  it("enforces fail-closed runtime secret validation against missing, short, or known default secrets", () => {
    expect(() =>
      assertStrongRuntimeSecrets({
        authSecret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        masterEncryptionKey: TEST_MASTER_KEY,
      }),
    ).toThrow(/SECURITY FATAL/);

    expect(() =>
      assertStrongRuntimeSecrets({
        authSecret: TEST_AUTH_SECRET,
        masterEncryptionKey: "short-key",
      }),
    ).toThrow(/SECURITY FATAL/);

    expect(() =>
      assertStrongRuntimeSecrets({
        authSecret: TEST_AUTH_SECRET,
        masterEncryptionKey: TEST_MASTER_KEY,
      }),
    ).not.toThrow();
  });

  it("blocks cloud IMDS, link-local, obfuscated IP, and insecure public HTTP SSRF processor URLs", () => {
    expect(validateOutboundUrlForSsrf("http://169.254.169.254/latest/meta-data/").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("http://metadata.google.internal/computeMetadata/v1/").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("http://100.100.100.200/latest/").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("http://0.0.0.0:8080").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("http://2852039166/").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("file:///etc/passwd").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("https://user:pass@engine.example.com").ok).toBe(false);
    expect(validateOutboundUrlForSsrf("http://public-vps.example.com:8080").ok).toBe(false);

    // Legitimate deployments pass cleanly
    expect(validateOutboundUrlForSsrf("https://engine-eu.yourdomain.com").ok).toBe(true);
    expect(validateOutboundUrlForSsrf("http://127.0.0.1:8090").ok).toBe(true);
    expect(validateOutboundUrlForSsrf("http://planefs-engine:8080").ok).toBe(true);
  });

  it("attaches strict HTTP security headers, exposes PQC posture, and blocks cross-origin cookie CSRF", async () => {
    const statusRes = await fetch(`${baseURL}/_planefs/api/v1/system/status`);
    expect(statusRes.status).toBe(200);
    expect(statusRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(statusRes.headers.get("x-frame-options")).toBe("DENY");
    expect(statusRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(statusRes.headers.get("cache-control")).toContain("no-store");

    const status = (await statusRes.json()) as any;
    expect(status.securityPosture.pqcReady).toBe(true);
    expect(status.securityPosture.kemAlgorithm).toContain("ML-KEM-768");
    expect(status.securityPosture.signatureAlgorithm).toContain("ML-DSA-65");
    expect(status.securityPosture.kemPublicKeyFingerprint).toBeTruthy();

    // Cross-origin POST to Management API without Bearer/API-Key MUST be blocked with 403 CSRF!
    const csrfRes = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil-attacker.example",
      },
      body: JSON.stringify({ name: "csrf-bucket" }),
    });
    expect(csrfRes.status).toBe(403);
    expect(await csrfRes.text()).toContain("CSRF");
  });

  it("maintains an ML-DSA-65 signed tamper-evident audit chain and detects DB row tampering", async () => {
    const masterKey = await normalizeMasterKey(TEST_MASTER_KEY);
    await appendSignedAuditLog({ db, masterKey, actorEmail: "admin@planefs.dev", action: "test:event_1", target: "t1" });
    await appendSignedAuditLog({ db, masterKey, actorEmail: "admin@planefs.dev", action: "test:event_2", target: "t2" });
    const third = await appendSignedAuditLog({
      db,
      masterKey,
      actorEmail: "admin@planefs.dev",
      action: "test:event_3",
      target: "t3",
    });

    const okCheck = await verifyAuditLogChain({ db, masterKey });
    expect(okCheck.ok).toBe(true);
    expect(okCheck.signedEntries).toBeGreaterThanOrEqual(3);
    expect(okCheck.brokenLinks).toBe(0);
    expect(okCheck.invalidSignatures).toBe(0);

    // Simulate an attacker silently altering an audit log row in SQLite!
    await db
      .update(sqliteSchema.auditLogs)
      .set({ target: "tampered-target" })
      .where(eq(sqliteSchema.auditLogs.id, third.id));

    const tamperedCheck = await verifyAuditLogChain({ db, masterKey });
    expect(tamperedCheck.ok).toBe(false);
    expect(tamperedCheck.brokenLinks).toBeGreaterThanOrEqual(1);
    expect(tamperedCheck.firstBrokenId).toBe(third.id);
  });

  it("signs portable metadata exports with ML-DSA-65 and rejects forged imports", async () => {
    const exported = await engine.exportPortableMetadata();
    expect(exported.pqcIntegrity.signatureAlgorithm).toBe("ML-DSA-65");
    expect(exported.pqcIntegrity.signature.length).toBeGreaterThan(4000);

    // Valid import passes PQC signature check
    const okImport = await engine.importPortableMetadata(exported);
    expect(okImport.pqcVerified).toBe(true);

    // Tampered manifest payload MUST be rejected!
    const forged = {
      ...exported,
      buckets: [{ id: "evil", name: "forged-bucket" }],
    };
    await expect(engine.importPortableMetadata(forged)).rejects.toThrow(/digest mismatch/i);
  });

  it("automatically mints Better Auth EdDSA JWKS JWTs for RustEngineTransport and sanitizes redundant bot prefix", async () => {
    const localSqlite = new Database(":memory:");
    applySqliteSchemaSync((s) => localSqlite.exec(s));
    const localDb = drizzle(localSqlite, { schema: sqliteSchema.fullSchemaSqlite });

    let capturedAuthHeader = "";
    let capturedBotTokenHeader = "";
    const fakeFetcher = (async (_url: string | URL | Request, init?: RequestInit) => {
      const h = new Headers(init?.headers);
      capturedAuthHeader = h.get("authorization") ?? "";
      capturedBotTokenHeader = h.get("x-planefs-bot-token") ?? "";
      return new Response(
        JSON.stringify({ ok: true, bot_id: "123456", username: "planefs_test_bot", first_name: "PlaneFS" }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;

    const transport = new RustEngineTransport({
      baseUrl: "http://127.0.0.1:18080",
      fetcher: fakeFetcher,
    });

    const { app } = createPlanefsApp({
      db: localDb,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL: "http://127.0.0.1:19000",
      authSecret: TEST_AUTH_SECRET,
      masterEncryptionKey: TEST_MASTER_KEY,
      deploymentProfile: "docker",
      capabilities: {
        hasD1: false,
        hasDurableObjects: false,
        hasKv: false,
        hasR2: false,
        hasQueues: false,
        hasWorkflows: false,
        hasContainers: true,
        hasExternalProcessor: true,
        hasTurnstile: false,
        hasTelegramOidc: false,
        hasCfAccess: false,
        maxSingleRequestBytes: 100 * 1024 * 1024,
        recommendedPartSizeBytes: 16 * 1024 * 1024,
        databaseDialect: "sqlite",
        transportMode: "telegram",
      },
      transport,
    });

    try {
      expect(transport.hasAuthTokenProvider()).toBe(true);
      const probe = await transport.testBot("bot123456:SECRET_TEST_TOKEN");
      expect(probe.ok).toBe(true);
      expect(probe.username).toBe("planefs_test_bot");
      expect(probe.firstName).toBe("PlaneFS");
      expect(capturedBotTokenHeader).toBe("123456:SECRET_TEST_TOKEN");
      expect(capturedAuthHeader.startsWith("Bearer ")).toBe(true);

      // Verify minted JWT header kid matches live Better Auth /_planefs/api/auth/jwks endpoint!
      const jwtToken = capturedAuthHeader.slice("Bearer ".length);
      const headerJson = JSON.parse(Buffer.from(jwtToken.split(".")[0]!, "base64url").toString("utf8")) as {
        alg: string;
        kid?: string;
      };
      expect(headerJson.alg).toBe("EdDSA");
      const jwksResp = await app.fetch(new Request("http://127.0.0.1:19000/_planefs/api/auth/jwks"));
      expect(jwksResp.status).toBe(200);
      const jwks = (await jwksResp.json()) as { keys: Array<{ kid?: string; crv?: string }> };
      expect(jwks.keys.some((k) => k.kid === headerJson.kid && k.crv === "Ed25519")).toBe(true);
    } finally {
      localSqlite.close();
    }
  });
});
