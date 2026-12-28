// Multi-Protocol Gateway Control Plane Test Suite (FUSE, NFSv4.1, SMB3, iSCSI)
// Verifies RFC 1320 MD4 / NTLM NT-Hash vectors, pfk2 hybrid PQC wrapping, zero plaintext storage,
// CRUD + workspace isolation + RBAC, O(1) CoW snapshots, exclusive single-writer lease fencing (409),
// live Better Auth ban stripping from /gateways/sync-bundle, all 6 scoped MCP tools, and ML-DSA-65 audit chain.

import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  computeNtHashHex,
  createPlanefsApp,
  decryptSecretString,
  md4Bytes,
  md4Hex,
  MemoryTelegramTransport,
  normalizeMasterKey,
  sqliteSchema,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1";
const AUTH_SECRET = "protocol-gateways-control-plane-better-auth-secret-32-chars-min!!";

function createTestSecondaryStorage() {
  const store = new Map<string, string>();
  const counters = new Map<string, number>();
  return {
    get: (key: string) => store.get(key) ?? null,
    set: (key: string, value: string) => {
      store.set(key, value);
    },
    delete: (key: string) => {
      store.delete(key);
      counters.delete(key);
    },
    getAndDelete: (key: string) => {
      const val = store.get(key) ?? null;
      store.delete(key);
      return val;
    },
    increment: (key: string) => {
      const next = (counters.get(key) ?? 0) + 1;
      counters.set(key, next);
      return next;
    },
  };
}

async function mcpRpc(
  baseURL: string,
  token: string | null,
  method: string,
  params?: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
) {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...(extraHeaders ?? {}),
  };
  const res = await fetch(`${baseURL}/_planefs/mcp`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params ? { params } : {}) }),
  });
  const body = res.status === 202 ? null : await res.json();
  return { status: res.status, headers: res.headers, body };
}

describe("Pure-TS RFC 1320 MD4 & NTLM NT-Hash Crypto Vectors", () => {
  it("matches all official RFC 1320 MD4 test vectors", () => {
    expect(md4Hex("")).toBe("31d6cfe0d16ae931b73c59d7e0c089c0");
    expect(md4Hex("a")).toBe("bde52cb31de33e46245e05fbdbd6fb24");
    expect(md4Hex("abc")).toBe("a448017aaf21d8525fc10ae87aa6729d");
    expect(md4Hex("message digest")).toBe("d9130a8164549fe818874806e1c7014b");
    expect(md4Hex("abcdefghijklmnopqrstuvwxyz")).toBe("d79e1c308aa5bbcdeea8ed63df412da9");
    expect(md4Hex("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")).toBe(
      "043f8582f241db351ce627e153e7f0e4",
    );
    expect(
      md4Hex("12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
    ).toBe("e33b4ddc9c38f2199c3e7b164fcc0536");
    expect(md4Bytes(new Uint8Array(0)).length).toBe(16);
  });

  it("matches official MS-NLMP / NTLMv2 NT-Hash test vectors", () => {
    expect(computeNtHashHex("")).toBe("31D6CFE0D16AE931B73C59D7E0C089C0");
    expect(computeNtHashHex("Password")).toBe("A4F49C406510BDCAB6824EE7C30FD852");
    expect(computeNtHashHex("SecREt01")).toBe("CD06CA7C7E10C99B1D33B7485A2ED808");
    // Non-ASCII UTF-16LE stability
    const unicodeHash = computeNtHashHex("Pässwörd-2026!");
    expect(unicodeHash).toMatch(/^[0-9A-F]{32}$/);
    expect(computeNtHashHex("Pässwörd-2026!")).toBe(unicodeHash);
  });
});

describe("PlaneFS Multi-Protocol Gateway Control Plane (FUSE, NFSv4.1, SMB3, iSCSI)", () => {
  let sqlite: Database;
  let db: any;
  let server: ReturnType<typeof Bun.serve>;
  let baseURL: string;

  let adminCookie = "";
  let aliceCookie = "";
  let bobCookie = "";
  let carolCookie = "";
  let daveCookie = "";
  let eveCookie = "";

  let aliceId = "";
  let eveId = "";
  let orgAId = "";
  let orgBId = "";

  let instanceAdminMcpToken = "";
  let wsAdminAMcpToken = "";
  let wsAdminBMcpToken = "";
  let carolReadOnlyMcpToken = "";

  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    const transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });

    let appRef: ReturnType<typeof createPlanefsApp>["app"];
    server = Bun.serve({ port: 0, fetch: (req) => appRef.fetch(req) });
    baseURL = `http://127.0.0.1:${server.port}`;

    const created = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL,
      authSecret: AUTH_SECRET,
      masterEncryptionKey: MASTER_KEY,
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
      secondaryStorage: createTestSecondaryStorage(),
    });
    appRef = created.app;

    // 1. Bootstrap Super Admin
    let signupIdx = 1;
    const signupHeaders = () => ({
      "content-type": "application/json",
      "x-forwarded-for": `10.250.0.${signupIdx++}`,
    });

    const adminSignup = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: signupHeaders(),
      body: JSON.stringify({ name: "Root Admin", email: "root@planefs.dev", password: "RootPassword2026!" }),
    });
    expect(adminSignup.status).toBe(200);
    adminCookie = (adminSignup.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Open registration for test user seeding
    const openRes = await fetch(`${baseURL}/_planefs/api/v1/admin/settings`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ registrationMode: "open" }),
    });
    expect(openRes.status).toBe(200);

    const registerUser = async (name: string, email: string) => {
      const r = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
        method: "POST",
        headers: signupHeaders(),
        body: JSON.stringify({ name, email, password: "UserPassword2026!" }),
      });
      expect(r.status).toBe(200);
      const data = (await r.json()) as { user: { id: string } };
      return { id: data.user.id, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0]! };
    };

    const alice = await registerUser("Alice OrgAdmin", "alice@acme.dev");
    aliceId = alice.id;
    aliceCookie = alice.cookie;
    const bob = await registerUser("Bob Uploader", "bob@acme.dev");
    bobCookie = bob.cookie;
    const carol = await registerUser("Carol Readonly", "carol@acme.dev");
    carolCookie = carol.cookie;
    const dave = await registerUser("Dave BetaAdmin", "dave@beta.dev");
    daveCookie = dave.cookie;
    const eve = await registerUser("Eve DirectBan", "eve@acme.dev");
    eveId = eve.id;
    eveCookie = eve.cookie;

    // 2. Create Workspace A (Acme) & Workspace B (Beta)
    const wsARes = await fetch(`${baseURL}/_planefs/api/v1/workspaces`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "Acme Corp", slug: "acme-corp" }),
    });
    expect(wsARes.status).toBe(201);
    orgAId = ((await wsARes.json()) as { id: string }).id;

    const wsBRes = await fetch(`${baseURL}/_planefs/api/v1/workspaces`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "Beta Labs", slug: "beta-labs" }),
    });
    expect(wsBRes.status).toBe(201);
    orgBId = ((await wsBRes.json()) as { id: string }).id;

    const addMember = async (orgId: string, email: string, role: string) => {
      const r = await fetch(`${baseURL}/_planefs/api/v1/workspaces/${orgId}/members`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({ email, role }),
      });
      expect(r.status).toBe(201);
    };
    await addMember(orgAId, "alice@acme.dev", "admin");
    await addMember(orgAId, "eve@acme.dev", "admin");
    await addMember(orgAId, "bob@acme.dev", "uploader");
    await addMember(orgAId, "carol@acme.dev", "readonly");
    await addMember(orgBId, "dave@beta.dev", "admin");

    // Seed workspace buckets
    const bktA = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "acme-storage", ownerType: "organization", organizationId: orgAId }),
    });
    expect(bktA.status).toBe(201);

    const bktB = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "beta-storage", ownerType: "organization", organizationId: orgBId }),
    });
    expect(bktB.status).toBe(201);

    // 3. Mint scoped MCP tokens
    const mintToken = async (cookie: string, payload: Record<string, unknown>) => {
      const r = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify(payload),
      });
      expect(r.status).toBe(201);
      return ((await r.json()) as { secret: string }).secret;
    };

    instanceAdminMcpToken = await mintToken(adminCookie, {
      name: "Root Gateway MCP",
      kind: "mcp",
      tier: "instance_admin",
    });
    wsAdminAMcpToken = await mintToken(aliceCookie, {
      name: "Alice Acme Gateway MCP",
      kind: "mcp",
      tier: "workspace_admin",
      organizationId: orgAId,
    });
    wsAdminBMcpToken = await mintToken(daveCookie, {
      name: "Dave Beta Gateway MCP",
      kind: "mcp",
      tier: "workspace_admin",
      organizationId: orgBId,
    });
    carolReadOnlyMcpToken = await mintToken(carolCookie, {
      name: "Carol Readonly Gateway MCP",
      kind: "mcp",
      tier: "member",
      organizationId: orgAId,
      readOnly: true,
    });
  });

  afterAll(() => {
    server.stop(true);
    sqlite.close();
  });

  it("exposes deployment-profile-aware availability matrix (Docker native vs Cloudflare Free requires_vps_or_docker) and OpenAPI 3.1 gateway routes", async () => {
    // OpenAPI 3.1 documents all gateway endpoints
    const openapiRes = await fetch(`${baseURL}/_planefs/api/v1/openapi.json`);
    expect(openapiRes.status).toBe(200);
    const spec = (await openapiRes.json()) as any;
    expect(spec.paths["/gateways/summary"]).toBeDefined();
    expect(spec.paths["/gateways/credentials"]).toBeDefined();
    expect(spec.paths["/gateways/sync-bundle"]).toBeDefined();
    expect(spec.paths["/gateways/nfs/exports"]).toBeDefined();
    expect(spec.paths["/gateways/iscsi/luns"]).toBeDefined();
    expect(spec.paths["/gateways/iscsi/luns/{id}/snapshots"]).toBeDefined();
    expect(spec.paths["/gateways/iscsi/luns/{id}/lease"]).toBeDefined();

    // Docker profile summary (FUSE client_side, NFS/SMB/iSCSI native)
    const sumRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/summary`, {
      headers: { cookie: carolCookie, "x-planefs-workspace": orgAId },
    });
    expect(sumRes.status).toBe(200);
    const sum = (await sumRes.json()) as any;
    expect(sum.deploymentProfile).toBe("docker");
    expect(sum.protocols).toHaveLength(5);
    const byProto = Object.fromEntries(sum.protocols.map((p: any) => [p.protocol, p]));
    expect(byProto.fuse.supported).toBe("client_side");
    expect(byProto.fuse.requiresVpsOrDocker).toBe(false);
    expect(byProto.fuse.defaultPort).toBeNull();
    expect(byProto.webdav.supported).toBe("native");
    expect(byProto.webdav.requiresVpsOrDocker).toBe(false);
    expect(byProto.webdav.requiresLocalNvmeWal).toBe(false);
    expect(byProto.webdav.defaultPort).toBe(443);
    expect(byProto.webdav.transportHint).toBe("HTTPS (/_planefs/dav/*)");
    expect(byProto.nfs.supported).toBe("native");
    expect(byProto.nfs.defaultPort).toBe(2049);
    expect(byProto.smb.supported).toBe("native");
    expect(byProto.smb.defaultPort).toBe(445);
    expect(byProto.iscsi.supported).toBe("native");
    expect(byProto.iscsi.requiresLocalNvmeWal).toBe(true);
    expect(byProto.iscsi.defaultPort).toBe(3260);

    // Verify Cloudflare Free profile marks NFS/SMB/iSCSI as requires_vps_or_docker while FUSE remains client_side
    const cfSqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => cfSqlite.exec(stmt));
    const cfDb = drizzle(cfSqlite, { schema: sqliteSchema.fullSchemaSqlite });
    let cfAppRef: ReturnType<typeof createPlanefsApp>["app"];
    const cfServer = Bun.serve({ port: 0, fetch: (req) => cfAppRef.fetch(req) });
    const cfBaseURL = `http://127.0.0.1:${cfServer.port}`;
    try {
      const cfCreated = createPlanefsApp({
        db: cfDb,
        dialect: "sqlite",
        authSchema: sqliteSchema.authSchemaSqlite,
        baseURL: cfBaseURL,
        authSecret: AUTH_SECRET,
        masterEncryptionKey: MASTER_KEY,
        deploymentProfile: "cloudflare-free",
        capabilities: {
          hasD1: true,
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
          maxSingleRequestBytes: 10 * 1024 * 1024,
          recommendedPartSizeBytes: 8 * 1024 * 1024,
          databaseDialect: "sqlite",
          transportMode: "memory",
        },
        transport: new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 }),
        secondaryStorage: createTestSecondaryStorage(),
      });
      cfAppRef = cfCreated.app;
      const su = await fetch(`${cfBaseURL}/_planefs/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "10.250.1.1" },
        body: JSON.stringify({ name: "CF Admin", email: "cf@planefs.dev", password: "CfPassword2026!" }),
      });
      const cfCookie = (su.headers.get("set-cookie") ?? "").split(";")[0]!;
      const cfSumRes = await fetch(`${cfBaseURL}/_planefs/api/v1/gateways/summary`, {
        headers: { cookie: cfCookie },
      });
      expect(cfSumRes.status).toBe(200);
      const cfSum = (await cfSumRes.json()) as any;
      expect(cfSum.deploymentProfile).toBe("cloudflare-free");
      const cfMap = Object.fromEntries(cfSum.protocols.map((p: any) => [p.protocol, p]));
      expect(cfMap.fuse.supported).toBe("client_side");
      expect(cfMap.webdav.supported).toBe("native");
      expect(cfMap.webdav.requiresVpsOrDocker).toBe(false);
      expect(cfMap.webdav.defaultPort).toBe(443);
      expect(cfMap.nfs.supported).toBe("requires_vps_or_docker");
      expect(cfMap.smb.supported).toBe("requires_vps_or_docker");
      expect(cfMap.iscsi.supported).toBe("requires_vps_or_docker");
    } finally {
      cfServer.stop(true);
      cfSqlite.close();
    }
  });

  it("wraps SMB NT hashes & iSCSI Mutual CHAP secrets with pfk2 (zero plaintext in DB), validates CIDRs/fingerprints/prefixes, and enforces CRUD", async () => {
    const masterKey = await normalizeMasterKey(MASTER_KEY);

    // Reject invalid CIDR, empty bucket, empty prefix, traversal prefix, bad NFS mTLS fingerprint
    const badCidr = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "smb",
        label: "Bad CIDR",
        bucket: "acme-storage",
        prefix: "shares/",
        allowedCidrs: ["999.1.1.1/24"],
      }),
    });
    expect(badCidr.status).toBe(400);

    const badPrefix = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "smb",
        label: "Traversal",
        bucket: "acme-storage",
        prefix: "../secret",
      }),
    });
    expect(badPrefix.status).toBe(400);

    const emptyPrefix = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "smb",
        label: "Empty Prefix",
        bucket: "acme-storage",
        prefix: "",
      }),
    });
    expect(emptyPrefix.status).toBe(400);

    const badMtls = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "nfs_mtls",
        label: "Bad FP",
        bucket: "acme-storage",
        certFingerprintSha256: "not-64-hex",
      }),
    });
    expect(badMtls.status).toBe(400);

    // 1. Create SMB credential as Workspace A Admin (Alice)
    const smbRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "smb",
        label: "Alice macOS Finder",
        username: "alice_smb",
        bucket: "acme-storage",
        prefix: "shared/",
        allowedCidrs: ["10.0.0.0/24", "fd00:1::/64"],
      }),
    });
    expect(smbRes.status).toBe(201);
    const smbBody = (await smbRes.json()) as any;
    expect(smbBody.secret).toHaveLength(32);
    expect(smbBody.credential.username).toBe("alice_smb");
    expect(smbBody.credential.organizationId).toBe(orgAId);
    expect(smbBody.credential.allowedCidrs).toEqual(["10.0.0.0/24", "fd00:1::/64"]);

    // Verify raw DB row: pfk2 envelope ONLY, plaintext secret NEVER stored, raw NT hash NEVER stored!
    const [rawSmbRow] = await db
      .select()
      .from(sqliteSchema.gatewayCredentials)
      .where(eq(sqliteSchema.gatewayCredentials.id, smbBody.credential.id));
    expect(rawSmbRow.encSecretMaterial.startsWith("pfk2:1:mlkem768-aes256gcm:")).toBe(true);
    expect(rawSmbRow.encSecretMaterial).not.toContain(smbBody.secret);
    const expectedNtHash = computeNtHashHex(smbBody.secret);
    expect(rawSmbRow.encSecretMaterial).not.toContain(expectedNtHash);
    const decryptedNtHash = await decryptSecretString(masterKey, rawSmbRow.encSecretMaterial);
    expect(decryptedNtHash).toBe(expectedNtHash);

    // 2. Create iSCSI Mutual CHAP credential
    const chapRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "iscsi_chap",
        label: "Proxmox Cluster CHAP",
        username: "acme_proxmox_chap",
        bucket: "acme-storage",
        prefix: "iscsi/",
        allowedCidrs: ["192.168.10.0/24"],
      }),
    });
    expect(chapRes.status).toBe(201);
    const chapBody = (await chapRes.json()) as any;
    expect(chapBody.targetSecret).toHaveLength(24);
    expect(chapBody.initiatorSecret).toHaveLength(24);
    expect(chapBody.targetSecret).not.toBe(chapBody.initiatorSecret);

    const [rawChapRow] = await db
      .select()
      .from(sqliteSchema.gatewayCredentials)
      .where(eq(sqliteSchema.gatewayCredentials.id, chapBody.credential.id));
    expect(rawChapRow.encSecretMaterial.startsWith("pfk2:1:mlkem768-aes256gcm:")).toBe(true);
    expect(rawChapRow.encSecretMaterial).not.toContain(chapBody.targetSecret);
    expect(rawChapRow.encSecretMaterial).not.toContain(chapBody.initiatorSecret);
    const decryptedChap = JSON.parse(await decryptSecretString(masterKey, rawChapRow.encSecretMaterial));
    expect(decryptedChap).toEqual({
      targetSecret: chapBody.targetSecret,
      initiatorSecret: chapBody.initiatorSecret,
    });

    // 3. Create NFS mTLS credential
    const validFp = "A".repeat(64);
    const mtlsRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "nfs_mtls",
        label: "Linux Worker mTLS",
        bucket: "acme-storage",
        certFingerprintSha256: validFp,
      }),
    });
    expect(mtlsRes.status).toBe(201);
    const mtlsBody = (await mtlsRes.json()) as any;
    expect(mtlsBody.credential.certFingerprintSha256).toBe("a".repeat(64));
    expect(mtlsBody.secret).toBeUndefined();

    // GET /gateways/credentials never exposes wrapped secrets
    const listRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      headers: { cookie: aliceCookie, "x-planefs-workspace": orgAId },
    });
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as any;
    expect(listBody.credentials.length).toBe(3);
    for (const c of listBody.credentials) {
      expect(c.encSecretMaterial).toBeUndefined();
      expect(c.secret).toBeUndefined();
    }

    // PATCH + soft-revoke credential
    const patchRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials/${mtlsBody.credential.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ readOnly: true, allowedCidrs: ["10.20.0.0/16"] }),
    });
    expect(patchRes.status).toBe(200);
    const patched = (await patchRes.json()) as any;
    expect(patched.credential.readOnly).toBe(true);
    expect(patched.credential.allowedCidrs).toEqual(["10.20.0.0/16"]);

    const delRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials/${mtlsBody.credential.id}`, {
      method: "DELETE",
      headers: { cookie: aliceCookie, "x-planefs-workspace": orgAId },
    });
    expect(delRes.status).toBe(200);

    // Updating a revoked credential fails with 409
    const patchRevoked = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials/${mtlsBody.credential.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ enabled: true }),
    });
    expect(patchRevoked.status).toBe(409);

    // Uploader / Readonly members CANNOT create credentials for workspace bucket!
    const bobBlocked = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: bobCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ kind: "smb", label: "Bob Evil", bucket: "acme-storage" }),
    });
    expect(bobBlocked.status).toBe(403);

    // Even without x-planefs-workspace header, Bob STILL cannot bind a cred to orgA's bucket!
    const bobBlockedNoHeader = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: bobCookie },
      body: JSON.stringify({ kind: "smb", label: "Bob Sneaky", bucket: "acme-storage" }),
    });
    expect(bobBlockedNoHeader.status).toBe(403);

    // Workspace A admin CANNOT create a credential targeting Workspace B's bucket!
    const crossWsCred = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ kind: "smb", label: "Cross WS", bucket: "beta-storage" }),
    });
    expect([403, 404]).toContain(crossWsCred.status);
  });

  it("enforces NFS exports CRUD, iSCSI LUNs CRUD, O(1) CoW generation snapshots, and exclusive single-writer lease 409 conflict", async () => {
    // --- NFS EXPORTS ---
    const badPath = await fetch(`${baseURL}/_planefs/api/v1/gateways/nfs/exports`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ name: "Bad", exportPath: "no-leading-slash", bucket: "acme-storage" }),
    });
    expect(badPath.status).toBe(400);

    const nfsCreate = await fetch(`${baseURL}/_planefs/api/v1/gateways/nfs/exports`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        name: "Acme Media Export",
        exportPath: "/exports/acme-media",
        bucket: "acme-storage",
        prefix: "media/",
        allowedCidrs: ["10.0.0.0/8"],
        squashMode: "root_squash",
        requireTls: true,
      }),
    });
    expect(nfsCreate.status).toBe(201);
    const nfsExp = ((await nfsCreate.json()) as any).export;
    expect(nfsExp.exportPath).toBe("/exports/acme-media");
    expect(nfsExp.organizationId).toBe(orgAId);

    // Duplicate exportPath -> 409
    const nfsDup = await fetch(`${baseURL}/_planefs/api/v1/gateways/nfs/exports`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ name: "Dup", exportPath: "/exports/acme-media", bucket: "acme-storage" }),
    });
    expect(nfsDup.status).toBe(409);

    // Workspace B admin (Dave) cannot see or mutate Workspace A's NFS export!
    const daveNfsList = await fetch(`${baseURL}/_planefs/api/v1/gateways/nfs/exports`, {
      headers: { cookie: daveCookie, "x-planefs-workspace": orgBId },
    });
    expect(((await daveNfsList.json()) as any).exports).toHaveLength(0);

    const daveNfsPatch = await fetch(`${baseURL}/_planefs/api/v1/gateways/nfs/exports/${nfsExp.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: daveCookie, "x-planefs-workspace": orgBId },
      body: JSON.stringify({ readOnly: true }),
    });
    expect(daveNfsPatch.status).toBe(403);

    // Alice updates her NFS export
    const nfsPatch = await fetch(`${baseURL}/_planefs/api/v1/gateways/nfs/exports/${nfsExp.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ readOnly: true, portmapCompat: true }),
    });
    expect(nfsPatch.status).toBe(200);
    expect(((await nfsPatch.json()) as any).export.portmapCompat).toBe(true);

    // --- iSCSI LUNs ---
    // Reject LUN smaller than 16 MiB
    const tooSmall = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        name: "Tiny Disk",
        bucket: "acme-storage",
        sizeBytes: 4 * 1024 * 1024,
      }),
    });
    expect(tooSmall.status).toBe(400);

    // Create RW LUN -> auto-generates RFC 7143 IQN & enforces walRequired = true
    const lunCreate = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        name: "Proxmox VM Disk 01",
        bucket: "acme-storage",
        prefix: "iscsi/vm01/",
        sizeBytes: 1024 * 1024 * 1024, // 1 GiB
        allowedInitiatorIqns: [
          "iqn.2026-12.dev.proxmox:node-1",
          "iqn.2026-12.dev.proxmox:node-2",
        ],
        allowedCidrs: ["192.168.10.0/24"],
      }),
    });
    expect(lunCreate.status).toBe(201);
    const lun = ((await lunCreate.json()) as any).lun;
    expect(lun.iqn).toBe("iqn.2026-12.dev.planefs:acme-corp:proxmox-vm-disk-01");
    expect(lun.walRequired).toBe(true);
    expect(lun.readOnly).toBe(false);
    expect(lun.generation).toBe(1);
    expect(lun.telemetry.totalSlabs).toBe(256);

    // Create RO LUN -> walRequired defaults to false
    const roLunRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        name: "Immutable ISO Image",
        bucket: "acme-storage",
        sizeBytes: 64 * 1024 * 1024,
        readOnly: true,
      }),
    });
    expect(roLunRes.status).toBe(201);
    const roLun = ((await roLunRes.json()) as any).lun;
    expect(roLun.walRequired).toBe(false);

    // --- O(1) CoW SNAPSHOTS ---
    const snap1Res = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/snapshots`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ name: "pre-upgrade" }),
    });
    expect(snap1Res.status).toBe(201);
    const snap1 = (await snap1Res.json()) as any;
    expect(snap1.snapshot.generation).toBe(1);
    expect(snap1.lunGeneration).toBe(2);

    const snap2Res = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/snapshots`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({ name: "post-upgrade" }),
    });
    expect(snap2Res.status).toBe(201);
    const snap2 = (await snap2Res.json()) as any;
    expect(snap2.snapshot.generation).toBe(2);
    expect(snap2.lunGeneration).toBe(3);

    const snapListRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/snapshots`, {
      headers: { cookie: aliceCookie, "x-planefs-workspace": orgAId },
    });
    expect(snapListRes.status).toBe(200);
    expect(((await snapListRes.json()) as any).snapshots).toHaveLength(2);

    const delSnap = await fetch(
      `${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/snapshots/${snap1.snapshot.id}`,
      {
        method: "DELETE",
        headers: { cookie: aliceCookie, "x-planefs-workspace": orgAId },
      },
    );
    expect(delSnap.status).toBe(200);

    // --- EXCLUSIVE SINGLE-WRITER LEASE FENCING (409 Conflict!) ---
    // Unlisted initiator -> 403
    const unlistedLease = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "acquire",
        initiatorIqn: "iqn.2026-12.evil:rogue-node",
        ttlSeconds: 120,
      }),
    });
    expect(unlistedLease.status).toBe(403);

    // Node 1 acquires RW lease with WAL telemetry -> 200
    const lease1 = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "acquire",
        initiatorIqn: "iqn.2026-12.dev.proxmox:node-1",
        ttlSeconds: 120,
        telemetry: { dirtyBytes: 8_388_608, walUtilizationPct: 12.5, flushLagSecs: 1.2, liveBlocks: 4096 },
      }),
    });
    expect(lease1.status).toBe(200);
    const lease1Body = (await lease1.json()) as any;
    expect(lease1Body.lun.activeInitiatorIqn).toBe("iqn.2026-12.dev.proxmox:node-1");
    expect(lease1Body.lun.telemetry.dirtyBytes).toBe(8_388_608);

    // Node 2 attempts acquire while Node 1 holds RW lease -> STRICT 409 Conflict!
    const conflictLease = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "acquire",
        initiatorIqn: "iqn.2026-12.dev.proxmox:node-2",
        ttlSeconds: 120,
      }),
    });
    expect(conflictLease.status).toBe(409);
    expect(((await conflictLease.json()) as any).code).toBe("LEASE_CONFLICT");

    // Node 2 cannot release Node 1's lease (as non-instance-admin) -> 409!
    const stealRelease = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "release",
        initiatorIqn: "iqn.2026-12.dev.proxmox:node-2",
      }),
    });
    expect(stealRelease.status).toBe(409);

    // Node 1 renews lease -> 200
    const renew1 = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "renew",
        initiatorIqn: "iqn.2026-12.dev.proxmox:node-1",
        ttlSeconds: 180,
      }),
    });
    expect(renew1.status).toBe(200);

    // Node 1 releases lease -> Node 2 can immediately acquire!
    const rel1 = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "release",
        initiatorIqn: "iqn.2026-12.dev.proxmox:node-1",
      }),
    });
    expect(rel1.status).toBe(200);
    expect(((await rel1.json()) as any).lun.activeInitiatorIqn).toBeNull();

    const lease2 = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${lun.id}/lease`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        action: "acquire",
        initiatorIqn: "iqn.2026-12.dev.proxmox:node-2",
        ttlSeconds: 60,
      }),
    });
    expect(lease2.status).toBe(200);
    expect(((await lease2.json()) as any).lun.activeInitiatorIqn).toBe("iqn.2026-12.dev.proxmox:node-2");

    // Delete RO LUN cleanly
    const delRoLun = await fetch(`${baseURL}/_planefs/api/v1/gateways/iscsi/luns/${roLun.id}`, {
      method: "DELETE",
      headers: { cookie: aliceCookie, "x-planefs-workspace": orgAId },
    });
    expect(delRoLun.status).toBe(200);
  });

  it("enforces all 6 scoped gateway MCP tools across Instance Admin, Workspace Admin (isolated to org A), and Read-Only Member", async () => {
    // 1. Instance Admin sees all 6 gateway MCP tools
    const adminToolsRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/list");
    const adminToolNames = (adminToolsRes.body.result.tools as any[]).map((t) => t.name);
    for (const expectedTool of [
      "planefs_get_gateway_summary",
      "planefs_list_gateway_credentials",
      "planefs_create_gateway_credential",
      "planefs_revoke_gateway_credential",
      "planefs_manage_nfs_exports",
      "planefs_manage_iscsi_luns",
    ]) {
      expect(adminToolNames).toContain(expectedTool);
    }

    // 2. Workspace Admin A sees all 6 gateway MCP tools
    const wsAToolsRes = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/list");
    const wsAToolNames = (wsAToolsRes.body.result.tools as any[]).map((t) => t.name);
    expect(wsAToolNames).toContain("planefs_get_gateway_summary");
    expect(wsAToolNames).toContain("planefs_list_gateway_credentials");
    expect(wsAToolNames).toContain("planefs_create_gateway_credential");
    expect(wsAToolNames).toContain("planefs_revoke_gateway_credential");
    expect(wsAToolNames).toContain("planefs_manage_nfs_exports");
    expect(wsAToolNames).toContain("planefs_manage_iscsi_luns");

    // 3. Read-Only Member (Carol) ONLY sees planefs_get_gateway_summary; mutating & workspace_admin tools are hidden & forbidden!
    const carolToolsRes = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/list");
    const carolToolNames = (carolToolsRes.body.result.tools as any[]).map((t) => t.name);
    expect(carolToolNames).toContain("planefs_get_gateway_summary");
    expect(carolToolNames).not.toContain("planefs_list_gateway_credentials");
    expect(carolToolNames).not.toContain("planefs_create_gateway_credential");
    expect(carolToolNames).not.toContain("planefs_revoke_gateway_credential");
    expect(carolToolNames).not.toContain("planefs_manage_nfs_exports");
    expect(carolToolNames).not.toContain("planefs_manage_iscsi_luns");

    // Carol CAN call planefs_get_gateway_summary
    const carolSummary = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/call", {
      name: "planefs_get_gateway_summary",
      arguments: {},
    });
    expect(carolSummary.body.result.isError).toBe(false);
    expect(carolSummary.body.result.structuredContent.protocols).toHaveLength(5);

    // Carol gets -32003 Forbidden if calling mutating or admin gateway tools directly!
    for (const blockedTool of [
      { name: "planefs_list_gateway_credentials", arguments: {} },
      { name: "planefs_create_gateway_credential", arguments: { kind: "smb", label: "Hack", bucket: "acme-storage" } },
      { name: "planefs_manage_nfs_exports", arguments: { action: "create", name: "Hack", exportPath: "/hack", bucket: "acme-storage" } },
      { name: "planefs_manage_iscsi_luns", arguments: { action: "create", name: "Hack", bucket: "acme-storage", sizeBytes: 33554432 } },
    ]) {
      const res = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/call", blockedTool);
      expect(res.body.error.code).toBe(-32003);
    }

    // 4. Workspace Admin B (Dave) seeds a Beta credential & export via MCP
    const daveCred = await mcpRpc(baseURL, wsAdminBMcpToken, "tools/call", {
      name: "planefs_create_gateway_credential",
      arguments: { kind: "smb", label: "Beta SMB", username: "beta_smb", bucket: "beta-storage" },
    });
    expect(daveCred.body.result.isError).toBe(false);
    const betaCredId = daveCred.body.result.structuredContent.credential.id;

    const daveNfs = await mcpRpc(baseURL, wsAdminBMcpToken, "tools/call", {
      name: "planefs_manage_nfs_exports",
      arguments: { action: "create", name: "Beta NFS", exportPath: "/exports/beta-only", bucket: "beta-storage" },
    });
    expect(daveNfs.body.result.isError).toBe(false);

    // 5. Workspace Admin A (Alice) uses all gateway MCP tools within Workspace A
    const mcpCred = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_create_gateway_credential",
      arguments: { kind: "smb", label: "Acme MCP SMB", username: "acme_mcp_smb", bucket: "acme-storage", prefix: "mcp/" },
    });
    expect(mcpCred.body.result.isError).toBe(false);
    const mcpCredId = mcpCred.body.result.structuredContent.credential.id;

    const mcpListCreds = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_list_gateway_credentials",
      arguments: {},
    });
    const aliceCredUsernames = (mcpListCreds.body.result.structuredContent.credentials as any[]).map((c) => c.username);
    expect(aliceCredUsernames).toContain("acme_mcp_smb");
    expect(aliceCredUsernames).not.toContain("beta_smb"); // Strict workspace isolation!

    // Alice creates NFS export + iSCSI LUN + CoW snapshot via MCP
    const mcpNfs = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_nfs_exports",
      arguments: { action: "create", name: "Acme MCP NFS", exportPath: "/exports/acme-mcp", bucket: "acme-storage" },
    });
    expect(mcpNfs.body.result.isError).toBe(false);
    const mcpNfsId = mcpNfs.body.result.structuredContent.export.id;

    const mcpLun = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_iscsi_luns",
      arguments: { action: "create", name: "Acme MCP LUN", bucket: "acme-storage", sizeBytes: 64 * 1024 * 1024 },
    });
    expect(mcpLun.body.result.isError).toBe(false);
    const mcpLunId = mcpLun.body.result.structuredContent.lun.id;

    const mcpSnap = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_iscsi_luns",
      arguments: { action: "snapshot", lunId: mcpLunId, name: "mcp-snap-1" },
    });
    expect(mcpSnap.body.result.isError).toBe(false);
    expect(mcpSnap.body.result.structuredContent.snapshot.generation).toBe(1);
    expect(mcpSnap.body.result.structuredContent.lunGeneration).toBe(2);

    // Alice CANNOT create credential/export/LUN targeting Workspace B's bucket OR revoke Workspace B's credential!
    const crossCred = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_create_gateway_credential",
      arguments: { kind: "smb", label: "Cross Escape", bucket: "beta-storage" },
    });
    expect(crossCred.body.error.code).toBe(-32003);

    const crossRevoke = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_revoke_gateway_credential",
      arguments: { credentialId: betaCredId },
    });
    expect(crossRevoke.body.error.code).toBe(-32003);

    // Clean up Alice's MCP-created cred/export/LUN
    const revokeOwn = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_revoke_gateway_credential",
      arguments: { credentialId: mcpCredId },
    });
    expect(revokeOwn.body.result.structuredContent.ok).toBe(true);

    const delMcpNfs = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_nfs_exports",
      arguments: { action: "delete", exportId: mcpNfsId },
    });
    expect(delMcpNfs.body.result.structuredContent.ok).toBe(true);

    const delMcpLun = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_iscsi_luns",
      arguments: { action: "delete", lunId: mcpLunId },
    });
    expect(delMcpLun.body.result.structuredContent.ok).toBe(true);
  });

  it("enforces instance_admin-only /gateways/sync-bundle, PQC KEK rotation, instant Better Auth ban stripping, and unbroken ML-DSA-65 audit chain", async () => {
    // Create an SMB credential for Eve so we can also test direct live Better Auth DB ban enforcement!
    const eveCredRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: eveCookie, "x-planefs-workspace": orgAId },
      body: JSON.stringify({
        kind: "smb",
        label: "Eve LiveBan SMB",
        username: "eve_live_smb",
        bucket: "acme-storage",
      }),
    });
    expect(eveCredRes.status).toBe(201);
    const eveCredBody = (await eveCredRes.json()) as any;
    const eveExpectedNt = computeNtHashHex(eveCredBody.secret);

    // Non-admin CANNOT call /gateways/sync-bundle -> 403!
    const aliceSyncDenied = await fetch(`${baseURL}/_planefs/api/v1/gateways/sync-bundle`, {
      headers: { cookie: aliceCookie, "x-planefs-workspace": orgAId },
    });
    expect(aliceSyncDenied.status).toBe(403);

    // Instance Admin fetches sync-bundle -> includes Alice, Eve, Beta SMB users with decrypted NT hashes + active NFS exports + iSCSI LUNs with Mutual CHAP!
    const syncBeforeRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/sync-bundle`, {
      headers: { cookie: adminCookie },
    });
    expect(syncBeforeRes.status).toBe(200);
    const syncBefore = (await syncBeforeRes.json()) as any;
    const smbNamesBefore = syncBefore.smbUsers.map((u: any) => u.username);
    expect(smbNamesBefore).toContain("alice_smb");
    expect(smbNamesBefore).toContain("eve_live_smb");
    expect(smbNamesBefore).toContain("beta_smb");
    expect(smbNamesBefore).not.toContain("acme_mcp_smb"); // revoked earlier -> excluded!

    const eveEntry = syncBefore.smbUsers.find((u: any) => u.username === "eve_live_smb");
    expect(eveEntry.ntHashHex).toBe(eveExpectedNt);

    // Active iSCSI LUN carries decrypted Mutual CHAP credentials!
    const acmeLun = syncBefore.iscsiLuns.find((l: any) => l.name === "Proxmox VM Disk 01");
    expect(acmeLun).toBeDefined();
    expect(acmeLun.chapCredentials.length).toBeGreaterThanOrEqual(1);
    expect(acmeLun.chapCredentials[0].username).toBe("acme_proxmox_chap");
    expect(acmeLun.chapCredentials[0].targetSecret).toHaveLength(24);
    expect(acmeLun.chapCredentials[0].initiatorSecret).toHaveLength(24);

    // Rotate PQC ML-KEM-768 KEK -> gateway_credentials re-wrapped cleanly to v2 & still decrypt identically!
    const rotRes = await fetch(`${baseURL}/_planefs/api/v1/admin/rotate-kek`, {
      method: "POST",
      headers: { cookie: adminCookie },
    });
    expect(rotRes.status).toBe(200);
    const syncAfterRotate = (await (
      await fetch(`${baseURL}/_planefs/api/v1/gateways/sync-bundle`, { headers: { cookie: adminCookie } })
    ).json()) as any;
    expect(syncAfterRotate.smbUsers.find((u: any) => u.username === "eve_live_smb").ntHashHex).toBe(eveExpectedNt);

    // 1. Ban Alice via POST /_planefs/api/v1/admin/users/:id/ban -> Alice's SMB & iSCSI CHAP creds IMMEDIATELY stripped!
    const banAlice = await fetch(`${baseURL}/_planefs/api/v1/admin/users/${aliceId}/ban`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ reason: "Leaked SMB laptop" }),
    });
    expect(banAlice.status).toBe(200);

    // 2. Simulate direct Better Auth ban of Eve (without touching gateway_credentials.suspendedByBan) -> live join STILL strips Eve immediately!
    await db.update(sqliteSchema.user).set({ banned: true, banReason: "Direct Better Auth ban" }).where(eq(sqliteSchema.user.id, eveId));

    const syncAfterBanRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/sync-bundle`, {
      headers: { cookie: adminCookie },
    });
    expect(syncAfterBanRes.status).toBe(200);
    const syncAfterBan = (await syncAfterBanRes.json()) as any;
    const smbNamesAfterBan = syncAfterBan.smbUsers.map((u: any) => u.username);
    expect(smbNamesAfterBan).not.toContain("alice_smb");
    expect(smbNamesAfterBan).not.toContain("eve_live_smb");
    expect(smbNamesAfterBan).toContain("beta_smb"); // Unbanned Dave's credential unaffected!

    const chapNamesAfterBan = syncAfterBan.iscsiChapCredentials.map((c: any) => c.username);
    expect(chapNamesAfterBan).not.toContain("acme_proxmox_chap");

    // Verify entire ML-DSA-65 signed audit chain across all gateway & admin operations!
    const verifyRes = await fetch(`${baseURL}/_planefs/api/v1/admin/audit-logs/verify`, {
      headers: { cookie: adminCookie },
    });
    expect(verifyRes.status).toBe(200);
    const verify = (await verifyRes.json()) as any;
    expect(verify.ok).toBe(true);
    expect(verify.brokenLinks).toBe(0);
    expect(verify.invalidSignatures).toBe(0);
    expect(verify.signedEntries).toBeGreaterThanOrEqual(10);
  });
});

describe("Instant O(1) Folder Rename, Zero-Download Chunk-Spliced Partial Updates & MCP Folder Move", () => {
  it("performs O(1) zero-Telegram-traffic non-empty folder rename and zero-download chunk-spliced partial update, append, sparse-extend & truncate", async () => {
    const sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });

    // Force 64 KiB max Telegram chunk size so a 200 KiB file spans 4 distinct PFENC1 encrypted chunks!
    const transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });

    let baseURL = "";
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (req) => appRef.fetch(req),
    });
    baseURL = `http://127.0.0.1:${server.port}`;

    const { app, engine } = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL,
      authSecret: AUTH_SECRET,
      masterEncryptionKey: MASTER_KEY,
      s3Region: "us-east-1",
      s3BaseDomains: [`127.0.0.1:${server.port}`],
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
      secondaryStorage: createTestSecondaryStorage(),
    });
    const appRef = app;

    try {
      // Bootstrap Super Admin + default Telegram pool + bucket
      const boot = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "10.251.0.1" },
        body: JSON.stringify({
          name: "Root",
          email: "root@splice.test",
          password: "SuperStrongPassword#2026!",
        }),
      });
      expect(boot.status).toBe(200);
      const cookie = (boot.headers.get("set-cookie") || "").split(";")[0]!;

      const bRes = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({ name: "media-vault" }),
      });
      expect(bRes.status).toBe(201);
      const bucketRow = (await db.select().from(sqliteSchema.buckets).where(eq(sqliteSchema.buckets.name, "media-vault")))[0]!;

      // Upload a 200 KiB multi-chunk encrypted file (spans 4 x 64 KiB PFENC1 chunks!) + a nested sibling
      const original = new Uint8Array(200 * 1024);
      for (let i = 0; i < original.length; i++) original[i] = (i * 17 + 13) & 0xff;
      await engine.putObject({
        bucket: bucketRow,
        key: "movies/scifi/film.bin",
        body: original,
        contentType: "application/octet-stream",
      });
      await engine.putObject({
        bucket: bucketRow,
        key: "movies/scifi/notes.txt",
        body: new TextEncoder().encode("director notes"),
        contentType: "text/plain",
      });

      const chunksBeforeRename = (await db.select().from(sqliteSchema.chunks)).length;
      const replicasBeforeRename = (await db.select().from(sqliteSchema.chunkReplicas)).length;
      expect(chunksBeforeRename).toBe(4); // 200 KiB / 64 KiB = 4 chunks (notes.txt is inline)

      // 1. Instant O(1) non-empty folder rename via REST API: movies/ -> archive/2026/movies/
      const selfMove = await fetch(`${baseURL}/_planefs/api/v1/buckets/media-vault/prefix-rename`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({ sourcePrefix: "movies/", destPrefix: "movies/sub/" }),
      });
      expect(selfMove.status).toBe(400); // Moving folder into descendant rejected!

      const renameRes = await fetch(`${baseURL}/_planefs/api/v1/buckets/media-vault/prefix-rename`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({ sourcePrefix: "movies/", destPrefix: "archive/2026/movies/" }),
      });
      expect(renameRes.status).toBe(200);
      const renameJson = (await renameRes.json()) as any;
      expect(renameJson.movedCount).toBe(2);
      expect(renameJson.totalBytes).toBe(original.length + "director notes".length);

      // ZERO new Telegram chunks or replicas created during non-empty folder move!
      expect((await db.select().from(sqliteSchema.chunks)).length).toBe(chunksBeforeRename);
      expect((await db.select().from(sqliteSchema.chunkReplicas)).length).toBe(replicasBeforeRename);

      // Old keys gone, new keys readable byte-for-byte
      expect(await engine.getObjectVersion(bucketRow.id, "movies/scifi/film.bin")).toBeNull();
      const movedVer = await engine.getObjectVersion(bucketRow.id, "archive/2026/movies/scifi/film.bin");
      expect(movedVer).not.toBeNull();
      const { body: movedBytes } = await engine.readObjectData({ bucket: bucketRow, version: movedVer! });
      expect(movedBytes).toEqual(original);

      // 2. Also verify MCP tool `planefs_rename_folder` works cleanly!
      const tokRes = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({ name: "MCP Admin", kind: "mcp", tier: "instance_admin" }),
      });
      expect(tokRes.status).toBe(201);
      const { secret: mcpTok } = (await tokRes.json()) as any;

      const mcpMove = await mcpRpc(baseURL, mcpTok, "tools/call", {
        name: "planefs_rename_folder",
        arguments: {
          bucket: "media-vault",
          sourcePrefix: "archive/2026/movies/",
          destPrefix: "vault/",
        },
      });
      expect(mcpMove.status).toBe(200);
      expect(mcpMove.body.result.isError).not.toBe(true);
      expect(await engine.getObjectVersion(bucketRow.id, "vault/scifi/film.bin")).not.toBeNull();

      // 3. Zero-download chunk-spliced partial update in the middle of chunk #1 (offset 80_000, len 1024)!
      const patch1 = new Uint8Array(1024).fill(0xee);
      const patchRes1 = await fetch(`${baseURL}/_planefs/api/v1/buckets/media-vault/object-patch`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({
          key: "vault/scifi/film.bin",
          newSize: original.length,
          patches: [{ offset: 80_000, dataBase64: Buffer.from(patch1).toString("base64") }],
        }),
      });
      expect(patchRes1.status).toBe(200);
      const p1 = (await patchRes1.json()) as any;
      expect(p1.reusedChunks).toBe(5); // chunk 0 + left of chunk 1 + right of chunk 1 + chunk 2 + chunk 3!
      expect(p1.uploadedChunks).toBe(1);
      expect(p1.uploadedBytes).toBe(1024);

      const expectedAfterP1 = new Uint8Array(original);
      expectedAfterP1.set(patch1, 80_000);
      const verAfterP1 = (await engine.getObjectVersion(bucketRow.id, "vault/scifi/film.bin"))!;
      const { body: fullAfterP1 } = await engine.readObjectData({ bucket: bucketRow, version: verAfterP1 });
      expect(fullAfterP1).toEqual(expectedAfterP1);

      // Verify HTTP Range read directly straddling left-slice + patched-chunk + right-slice boundary!
      const straddleStream = await engine.readObjectStream({
        bucket: bucketRow,
        version: verAfterP1,
        range: { start: 79_500, endInclusive: 81_500 },
      });
      const straddleChunks: Uint8Array[] = [];
      const rdr = straddleStream.stream.getReader();
      while (true) {
        const { done, value } = await rdr.read();
        if (done) break;
        if (value) straddleChunks.push(value);
      }
      const straddleActual = Buffer.concat(straddleChunks);
      expect(new Uint8Array(straddleActual)).toEqual(expectedAfterP1.subarray(79_500, 81_501));

      // 4. Sparse extend + append 2048 bytes past EOF (200 KiB -> 208 KiB, with 4 KiB zeros + 2 KiB data + 2 KiB zeros)
      const tailData = new Uint8Array(2048).fill(0x77);
      const patchRes2 = await fetch(`${baseURL}/_planefs/api/v1/buckets/media-vault/object-patch`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({
          key: "vault/scifi/film.bin",
          newSize: 208 * 1024,
          patches: [{ offset: 204 * 1024, dataBase64: Buffer.from(tailData).toString("base64") }],
        }),
      });
      expect(patchRes2.status).toBe(200);
      const p2 = (await patchRes2.json()) as any;
      expect(p2.reusedChunks).toBe(6); // All 6 existing links reused untouched!
      expect(p2.size).toBe(208 * 1024);

      const expectedAfterP2 = new Uint8Array(208 * 1024);
      expectedAfterP2.set(expectedAfterP1, 0);
      expectedAfterP2.set(tailData, 204 * 1024);
      const verAfterP2 = (await engine.getObjectVersion(bucketRow.id, "vault/scifi/film.bin"))!;
      const { body: fullAfterP2 } = await engine.readObjectData({ bucket: bucketRow, version: verAfterP2 });
      expect(fullAfterP2).toEqual(expectedAfterP2);

      // 5. Pure metadata truncate from 208 KiB down to 90_000 bytes -> ZERO bytes uploaded!
      const truncRes = await fetch(`${baseURL}/_planefs/api/v1/buckets/media-vault/object-patch`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({
          key: "vault/scifi/film.bin",
          newSize: 90_000,
          patches: [],
        }),
      });
      expect(truncRes.status).toBe(200);
      const p3 = (await truncRes.json()) as any;
      expect(p3.uploadedChunks).toBe(0);
      expect(p3.uploadedBytes).toBe(0);
      expect(p3.size).toBe(90_000);

      const verAfterP3 = (await engine.getObjectVersion(bucketRow.id, "vault/scifi/film.bin"))!;
      const { body: fullAfterP3 } = await engine.readObjectData({ bucket: bucketRow, version: verAfterP3 });
      expect(fullAfterP3).toEqual(expectedAfterP2.subarray(0, 90_000));

      // 6. Delete the patched object and confirm ZERO chunk refCount leaks (every chunk drops to refCount = 0 / pending_gc)!
      await engine.deleteObject({ bucket: bucketRow, key: "vault/scifi/film.bin" });
      const allChunksAfterDelete = await db.select().from(sqliteSchema.chunks);
      for (const ch of allChunksAfterDelete) {
        expect(ch.refCount).toBe(0);
        expect(ch.status).toBe("pending_gc");
      }
    } finally {
      server.stop();
      sqlite.close();
    }
  });
});
