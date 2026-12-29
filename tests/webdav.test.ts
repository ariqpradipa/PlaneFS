// Comprehensive Native WebDAV (RFC 4918 Class 2 + RFC 4331 + RFC 5397 + RFC 8144) Compliance,
// OS/Media Client Compatibility, and Enterprise Security Test Suite
// Covers:
//   - litmus-grade RFC 4918 Class 2 methods (OPTIONS, PROPFIND, PROPPATCH, MKCOL, GET, HEAD, PUT, DELETE, COPY, MOVE, LOCK, UNLOCK)
//   - Windows MiniRedir, macOS Finder, Infuse/VLC/Kodi (CF Free sliding window + Range/If-Range), and Zotero flows
//   - Zero-plaintext pfk2 verifier + KEK rotation survival, XXE/DOCTYPE 400, >64 KiB XML 413,
//     Destination foreign host 502 / traversal 400 / cross-tenant 403, read-only DAV: 1 & 403,
//     CIDR allowlist, live Better Auth ban 401, plain-HTTP Basic 426, S3 key Basic & MCP Bearer auth.

import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  createPlanefsApp,
  decryptSecretString,
  MemoryTelegramTransport,
  normalizeMasterKey,
  sqliteSchema,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const AUTH_SECRET = "planefs-native-webdav-rfc4918-class2-test-secret-32-chars-minimum!";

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

function basicHeader(username: string, password: string): string {
  return `Basic ${Buffer.from(`${username}:${password}`, "utf8").toString("base64")}`;
}

async function mcpRpc(baseURL: string, token: string, method: string, params?: Record<string, unknown>) {
  const res = await fetch(`${baseURL}/_planefs/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params ? { params } : {}) }),
  });
  return { status: res.status, body: (await res.json()) as any };
}

class CountingMemoryTransport extends MemoryTelegramTransport {
  uploadCalls = 0;
  override async uploadChunk(params: Parameters<MemoryTelegramTransport["uploadChunk"]>[0]) {
    this.uploadCalls++;
    return await super.uploadChunk(params);
  }
}

describe("PlaneFS Native WebDAV (RFC 4918 Class 2 + RFC 4331 + OS/Media + Security)", () => {
  let sqlite: Database;
  let db: any;
  let transport: CountingMemoryTransport;
  let app: ReturnType<typeof createPlanefsApp>["app"];
  let engine: ReturnType<typeof createPlanefsApp>["engine"];
  let server: ReturnType<typeof Bun.serve>;
  let baseURL: string;

  let adminCookie = "";
  let aliceCookie = "";
  let bobCookie = "";
  let aliceId = "";
  let bobId = "";

  // Credentials
  let aliceDavUser = "";
  let aliceDavPass = "";
  let aliceDavCredId = "";
  let aliceRoDavUser = "";
  let aliceRoDavPass = "";
  let alicePrefixDavUser = "";
  let alicePrefixDavPass = "";
  let aliceCidrDavUser = "";
  let aliceCidrDavPass = "";
  let aliceS3AccessKey = "";
  let aliceS3SecretKey = "";
  let aliceMcpToken = "";
  let bobDavUser = "";
  let bobDavPass = "";

  const BUCKET_A = "alice-dav-drive";
  const BUCKET_B = "bob-private-drive";

  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    transport = new CountingMemoryTransport({ maxChunkBytes: 64 * 1024 });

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
        maxSingleRequestBytes: 100 * 1024 * 1024,
        recommendedPartSizeBytes: 16 * 1024 * 1024,
        databaseDialect: "sqlite",
        transportMode: "memory",
      },
      transport,
      secondaryStorage: createTestSecondaryStorage(),
    });
    app = created.app;
    engine = created.engine;
    appRef = created.app;

    // 1. Bootstrap Super Admin & enable open signup
    let ipCounter = 1;
    const signupHeaders = () => ({
      "content-type": "application/json",
      "x-forwarded-for": `10.220.0.${ipCounter++}`,
    });

    const adminSu = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: signupHeaders(),
      body: JSON.stringify({ name: "Admin", email: "admin@planefs.dev", password: "AdminPassword2026!" }),
    });
    expect(adminSu.status).toBe(200);
    adminCookie = (adminSu.headers.get("set-cookie") ?? "").split(";")[0]!;

    const openRes = await fetch(`${baseURL}/_planefs/api/v1/admin/settings`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ registrationMode: "open" }),
    });
    expect(openRes.status).toBe(200);

    // 2. Register Alice & Bob (two isolated personal tenants)
    const aliceSu = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: signupHeaders(),
      body: JSON.stringify({ name: "Alice", email: "alice@planefs.dev", password: "AlicePassword2026!" }),
    });
    expect(aliceSu.status).toBe(200);
    aliceCookie = (aliceSu.headers.get("set-cookie") ?? "").split(";")[0]!;
    aliceId = ((await aliceSu.json()) as any).user.id;

    const bobSu = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: signupHeaders(),
      body: JSON.stringify({ name: "Bob", email: "bob@planefs.dev", password: "BobPassword2026!" }),
    });
    expect(bobSu.status).toBe(200);
    bobCookie = (bobSu.headers.get("set-cookie") ?? "").split(";")[0]!;
    bobId = ((await bobSu.json()) as any).user.id;

    // 3. Create Buckets (inline threshold 16 KiB default)
    const bA = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie },
      body: JSON.stringify({ name: BUCKET_A, inlineThresholdBytes: 16384 }),
    });
    expect(bA.status).toBe(201);

    const bB = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: bobCookie },
      body: JSON.stringify({ name: BUCKET_B, inlineThresholdBytes: 16384 }),
    });
    expect(bB.status).toBe(201);

    // 4. Create WebDAV credentials via Management API
    const mkCred = async (cookie: string, body: Record<string, unknown>) => {
      const r = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify(body),
      });
      expect(r.status).toBe(201);
      return (await r.json()) as { credential: any; secret: string };
    };

    const aliceRw = await mkCred(aliceCookie, { kind: "webdav", label: "Alice Main WebDAV", bucket: BUCKET_A });
    aliceDavCredId = aliceRw.credential.id;
    aliceDavUser = aliceRw.credential.username;
    aliceDavPass = aliceRw.secret;

    const aliceRo = await mkCred(aliceCookie, {
      kind: "webdav",
      label: "Alice ReadOnly WebDAV",
      bucket: BUCKET_A,
      readOnly: true,
    });
    aliceRoDavUser = aliceRo.credential.username;
    aliceRoDavPass = aliceRo.secret;

    const alicePref = await mkCred(aliceCookie, {
      kind: "webdav",
      label: "Alice Sandbox Prefix",
      bucket: BUCKET_A,
      prefix: "sandbox/",
    });
    alicePrefixDavUser = alicePref.credential.username;
    alicePrefixDavPass = alicePref.secret;

    const aliceCidr = await mkCred(aliceCookie, {
      kind: "webdav",
      label: "Alice Office CIDR",
      bucket: BUCKET_A,
      allowedCidrs: ["198.51.100.0/24", "2001:db8:abcd::/48"],
    });
    aliceCidrDavUser = aliceCidr.credential.username;
    aliceCidrDavPass = aliceCidr.secret;

    const bobRw = await mkCred(bobCookie, { kind: "webdav", label: "Bob Main WebDAV", bucket: BUCKET_B });
    bobDavUser = bobRw.credential.username;
    bobDavPass = bobRw.secret;

    // 5. Mint S3 key & Scoped MCP Bearer token for Alice to verify alternative auth paths
    const s3Res = await fetch(`${baseURL}/_planefs/api/v1/s3-keys`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie },
      body: JSON.stringify({
        label: "Alice S3 WebDAV Key",
        scopes: [{ bucket: BUCKET_A, prefix: "*", actions: ["read", "write", "delete", "list"] }],
      }),
    });
    expect(s3Res.status).toBe(201);
    const s3Json = (await s3Res.json()) as any;
    aliceS3AccessKey = s3Json.accessKeyId;
    aliceS3SecretKey = s3Json.secretAccessKey;

    const mcpTokRes = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie },
      body: JSON.stringify({
        name: "Alice WebDAV MCP Token",
        kind: "mcp",
        tier: "member",
        allowedBuckets: [BUCKET_A],
        permissions: ["buckets:read", "objects:read", "objects:write", "objects:delete"],
      }),
    });
    expect(mcpTokRes.status).toBe(201);
    aliceMcpToken = ((await mcpTokRes.json()) as any).secret;
  });

  afterAll(() => {
    server.stop(true);
    sqlite.close();
  });

  // ==========================================================================
  // 1. Control Plane, Zero-Plaintext pfk2 Verifier, KEK Rotation & MCP Parity
  // ==========================================================================
  describe("Control Plane, Zero-Plaintext pfk2 Verifier & KEK Rotation", () => {
    it("exposes native WebDAV on Cloudflare Free ($0/mo) in gateway summary & OpenAPI", async () => {
      const sumRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/summary`, {
        headers: { cookie: aliceCookie },
      });
      expect(sumRes.status).toBe(200);
      const sum = (await sumRes.json()) as any;
      expect(sum.deploymentProfile).toBe("cloudflare-free");
      const davProto = sum.protocols.find((p: any) => p.protocol === "webdav");
      expect(davProto).toBeDefined();
      expect(davProto.supported).toBe("native");
      expect(davProto.requiresVpsOrDocker).toBe(false);
      expect(davProto.requiresLocalNvmeWal).toBe(false);
      expect(davProto.defaultPort).toBe(443);
      expect(davProto.transportHint).toBe("HTTPS (/_planefs/dav/*)");

      const openapiRes = await fetch(`${baseURL}/_planefs/api/v1/openapi.json`);
      expect(openapiRes.status).toBe(200);
      const spec = (await openapiRes.json()) as any;
      expect(spec["x-planefs-webdav"].endpoint).toBe(`${baseURL}/_planefs/dav/`);
    });

    it("stores zero plaintext in DB (pfk2-wrapped salted SHA-256 verifier) and survives KEK rotation", async () => {
      expect(aliceDavUser).toMatch(/^pfs_dav_[0-9a-f]{12}$/);
      expect(aliceDavPass.length).toBe(32);

      // Verify raw DB row has pfk2 envelope and never stores plaintext password
      const [row] = await db
        .select()
        .from(sqliteSchema.gatewayCredentials)
        .where(eq(sqliteSchema.gatewayCredentials.id, aliceDavCredId))
        .limit(1);
      expect(row).toBeDefined();
      expect(row.encSecretMaterial).toStartWith("pfk2:1:mlkem768-aes256gcm:");
      expect(row.encSecretMaterial).not.toContain(aliceDavPass);

      const masterKey = await normalizeMasterKey(MASTER_KEY);
      const unwrapped = await decryptSecretString(masterKey, row.encSecretMaterial);
      expect(unwrapped).toStartWith("sha256:v1:");
      expect(unwrapped).not.toContain(aliceDavPass);

      // List filtered by kind=webdav
      const listRes = await fetch(`${baseURL}/_planefs/api/v1/gateways/credentials?kind=webdav`, {
        headers: { cookie: aliceCookie },
      });
      expect(listRes.status).toBe(200);
      const listData = (await listRes.json()) as any;
      expect(listData.credentials.length).toBeGreaterThanOrEqual(4);
      expect(listData.credentials.every((c: any) => c.kind === "webdav")).toBe(true);

      // Rotate PQC KEK to v2 and confirm WebDAV Basic Auth STILL succeeds seamlessly!
      const rotRes = await fetch(`${baseURL}/_planefs/api/v1/admin/rotate-kek`, {
        method: "POST",
        headers: { cookie: adminCookie },
      });
      expect(rotRes.status).toBe(200);

      const [rotatedRow] = await db
        .select()
        .from(sqliteSchema.gatewayCredentials)
        .where(eq(sqliteSchema.gatewayCredentials.id, aliceDavCredId))
        .limit(1);
      expect(rotatedRow.encSecretMaterial).toStartWith("pfk2:2:mlkem768-aes256gcm:");

      const probe = await fetch(`${baseURL}/_planefs/dav/`, {
        method: "PROPFIND",
        headers: { authorization: basicHeader(aliceDavUser, aliceDavPass), depth: "0" },
      });
      expect(probe.status).toBe(207);
    });

    it("supports creating & listing kind='webdav' credentials via MCP tools", async () => {
      const adminTokRes = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({ name: "Admin MCP", kind: "mcp", tier: "instance_admin" }),
      });
      expect(adminTokRes.status).toBe(201);
      const adminMcpTok = ((await adminTokRes.json()) as any).secret;

      const created = await mcpRpc(baseURL, adminMcpTok, "tools/call", {
        name: "planefs_create_gateway_credential",
        arguments: { kind: "webdav", label: "MCP Created WebDAV", bucket: BUCKET_A },
      });
      expect(created.status).toBe(200);
      expect(created.body.result.isError).toBe(false);
      expect(created.body.result.structuredContent.credential.kind).toBe("webdav");
      expect(created.body.result.structuredContent.secret).toHaveLength(32);

      const listed = await mcpRpc(baseURL, adminMcpTok, "tools/call", {
        name: "planefs_list_gateway_credentials",
        arguments: { kind: "webdav" },
      });
      expect(listed.body.result.isError).toBe(false);
      expect(
        listed.body.result.structuredContent.credentials.some((c: any) => c.label === "MCP Created WebDAV"),
      ).toBe(true);
    });
  });

  // ==========================================================================
  // 2. litmus-Grade RFC 4918 Class 2 + RFC 4331 + RFC 5397 + RFC 8144
  // ==========================================================================
  describe("RFC 4918 / 4331 / 5397 / 8144 Core WebDAV Compliance", () => {
    it("handles exact /_planefs/dav (no redirect!) and OPTIONS Class 2 headers + CORS", async () => {
      // Exact /_planefs/dav without trailing slash must NOT 302 redirect (which would strip Authorization!)
      const optExact = await fetch(`${baseURL}/_planefs/dav`, {
        method: "OPTIONS",
        redirect: "manual",
        headers: {
          authorization: basicHeader(aliceDavUser, aliceDavPass),
          origin: "https://webdav-client.example",
        },
      });
      expect(optExact.status).toBe(200);
      expect(optExact.headers.get("dav")).toBe("1, 2");
      expect(optExact.headers.get("ms-author-via")).toBe("DAV");
      expect(optExact.headers.get("accept-ranges")).toBe("bytes");
      expect(optExact.headers.get("allow")).toContain("LOCK");
      expect(optExact.headers.get("allow")).toContain("PROPPATCH");
      expect(optExact.headers.get("access-control-allow-origin")).toBe("https://webdav-client.example");

      const propExact = await fetch(`${baseURL}/_planefs/dav`, {
        method: "PROPFIND",
        redirect: "manual",
        headers: {
          authorization: basicHeader(aliceDavUser, aliceDavPass),
          depth: "1",
        },
      });
      expect(propExact.status).toBe(207);
      const xml = await propExact.text();
      expect(xml).toContain(`/_planefs/dav/${BUCKET_A}/`);
      expect(xml).not.toContain(BUCKET_B);
    });

    it("enforces PROPFIND Depth 0/1, rejects Depth: infinity with 403 <propfind-finite-depth/>, supports Prefer: return=minimal & RFC 4331 quotas", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      // Seed a virtual folder directly via engine (no explicit folder marker!) + special-char filename
      const [bucketRow] = await db
        .select()
        .from(sqliteSchema.buckets)
        .where(eq(sqliteSchema.buckets.name, BUCKET_A))
        .limit(1);
      await engine.putObject({
        bucket: bucketRow,
        key: "virtual dir/sub folder/hello world#1.txt",
        body: new TextEncoder().encode("virtual folder test"),
        contentType: "text/plain",
      });

      // Depth: infinity -> 403 Forbidden with <D:propfind-finite-depth/>
      const infRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "infinity" },
      });
      expect(infRes.status).toBe(403);
      expect(await infRes.text()).toContain("propfind-finite-depth");

      // Depth: 0 on bucket root with empty body (treated as allprop)
      const d0 = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0" },
      });
      expect(d0.status).toBe(207);
      const d0Xml = await d0.text();
      expect(d0Xml).toContain(`<D:href>/_planefs/dav/${BUCKET_A}/</D:href>`);
      expect(d0Xml).toContain("<D:collection/>");
      expect(d0Xml).toContain("<D:quota-available-bytes>");
      expect(d0Xml).toContain("<D:quota-used-bytes>");
      expect(d0Xml).not.toContain("virtual%20dir");

      // Depth: 1 discovers synthesized virtual folder with RFC 3986 encoded href + trailing '/'
      const d1 = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "1" },
      });
      expect(d1.status).toBe(207);
      const d1Xml = await d1.text();
      expect(d1Xml).toContain(`/_planefs/dav/${BUCKET_A}/virtual%20dir/`);

      // Depth: 1 inside nested virtual folder encodes space & '#' properly with NO trailing '/' on file
      const nested = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/virtual%20dir/sub%20folder/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "1" },
      });
      expect(nested.status).toBe(207);
      const nestedXml = await nested.text();
      expect(nestedXml).toContain(`/_planefs/dav/${BUCKET_A}/virtual%20dir/sub%20folder/hello%20world%231.txt</D:href>`);

      // Explicit <D:prop> with missing prop + RFC 8144 Prefer: return=minimal + RFC 5397 current-user-principal
      const propBody = `<?xml version="1.0" encoding="utf-8"?>
        <D:propfind xmlns:D="DAV:">
          <D:prop>
            <D:displayname/>
            <D:quota-available-bytes/>
            <D:quota-used-bytes/>
            <D:current-user-principal/>
            <D:nonexistent-prop/>
          </D:prop>
        </D:propfind>`;

      const normalProp = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0", "content-type": "application/xml" },
        body: propBody,
      });
      expect(normalProp.status).toBe(207);
      const normalXml = await normalProp.text();
      expect(normalXml).toContain("404 Not Found");
      expect(normalXml).toContain("<D:nonexistent-prop/>");
      expect(normalXml).toContain("<D:current-user-principal>");

      const minimalProp = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: {
          authorization: auth,
          depth: "0",
          prefer: "return=minimal",
          "content-type": "application/xml",
        },
        body: propBody,
      });
      expect(minimalProp.status).toBe(207);
      expect(minimalProp.headers.get("preference-applied")).toBe("return=minimal");
      const minimalXml = await minimalProp.text();
      expect(minimalXml).not.toContain("404 Not Found");
      expect(minimalXml).not.toContain("nonexistent-prop");
      expect(minimalXml).toContain("<D:quota-available-bytes>");

      // <D:propname/>
      const propnameRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0", "content-type": "application/xml" },
        body: `<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>`,
      });
      expect(propnameRes.status).toBe(207);
      expect(await propnameRes.text()).toContain("<D:resourcetype/>");
    });

    it("enforces MKCOL (201, 405 exists, 409 missing parent, 415 non-empty body), PUT (201/204/405/409/507), and DELETE (204/404/400)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      // MKCOL with non-empty body -> 415
      const mkBody = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/bad-mkcol`, {
        method: "MKCOL",
        headers: { authorization: auth, "content-type": "text/plain" },
        body: "unexpected payload",
      });
      expect(mkBody.status).toBe(415);

      // MKCOL with missing parent -> 409
      const mkNoParent = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/does-not-exist/child`, {
        method: "MKCOL",
        headers: { authorization: auth },
      });
      expect(mkNoParent.status).toBe(409);

      // MKCOL valid -> 201
      const mkOk = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs`, {
        method: "MKCOL",
        headers: { authorization: auth },
      });
      expect(mkOk.status).toBe(201);

      // Duplicate MKCOL -> 405
      const mkDup = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs`, {
        method: "MKCOL",
        headers: { authorization: auth },
      });
      expect(mkDup.status).toBe(405);

      // PUT onto missing parent -> 409
      const putNoParent = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/ghost/file.txt`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "nope",
      });
      expect(putNoParent.status).toBe(409);

      // PUT onto existing collection -> 405
      const putOnColl = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "nope",
      });
      expect(putOnColl.status).toBe(405);

      // PUT new file -> 201; overwrite -> 204
      const putNew = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/readme.txt`, {
        method: "PUT",
        headers: { authorization: auth, "content-type": "text/plain" },
        body: "v1 content",
      });
      expect(putNew.status).toBe(201);
      expect(putNew.headers.get("etag")).toBeTruthy();

      const putOverwrite = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/readme.txt`, {
        method: "PUT",
        headers: { authorization: auth, "content-type": "text/plain" },
        body: "v2 updated content",
      });
      expect(putOverwrite.status).toBe(204);

      const getUpdated = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/readme.txt`, {
        headers: { authorization: auth },
      });
      expect(getUpdated.status).toBe(200);
      expect(await getUpdated.text()).toBe("v2 updated content");

      // DELETE missing -> 404
      const delMissing = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/nope.txt`, {
        method: "DELETE",
        headers: { authorization: auth },
      });
      expect(delMissing.status).toBe(404);

      // DELETE collection with explicit Depth: 0 or Depth: 1 -> 400
      const delBadDepth = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/`, {
        method: "DELETE",
        headers: { authorization: auth, depth: "0" },
      });
      expect(delBadDepth.status).toBe(400);

      // Recursive DELETE collection -> 204 & removes nested children
      const delColl = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/`, {
        method: "DELETE",
        headers: { authorization: auth },
      });
      expect(delColl.status).toBe(204);

      const getGone = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/docs/readme.txt`, {
        headers: { authorization: auth },
      });
      expect(getGone.status).toBe(404);

      // Quota exceeded -> 507 Insufficient Storage (and restores quota cleanly)
      await fetch(`${baseURL}/_planefs/api/v1/admin/quotas`, {
        method: "PUT",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({
          ownerType: "user",
          ownerId: aliceId,
          maxTelegramBytes: 1024,
          maxR2CacheBytes: 1024,
          maxBuckets: 10,
          maxDailyEgressBytes: 1024 * 1024,
        }),
      });
      const overQuota = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/too-big.bin`, {
        method: "PUT",
        headers: { authorization: auth },
        body: new Uint8Array(2048),
      });
      expect(overQuota.status).toBe(507);

      // Restore generous quota for subsequent tests
      await fetch(`${baseURL}/_planefs/api/v1/admin/quotas`, {
        method: "PUT",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({
          ownerType: "user",
          ownerId: aliceId,
          maxTelegramBytes: 10 * 1024 * 1024 * 1024,
          maxR2CacheBytes: 512 * 1024 * 1024,
          maxBuckets: 100,
          maxDailyEgressBytes: 50 * 1024 * 1024 * 1024,
        }),
      });
    });

    it("executes O(1) zero-copy COPY & MOVE (0 Telegram uploads!) with Overwrite: F -> 412 and lock cleanup", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      // Upload a 150 KiB multi-chunk file (> 64 KiB maxChunkBytes -> 3 Telegram chunks!)
      const payload = new Uint8Array(150 * 1024);
      for (let i = 0; i < payload.length; i++) payload[i] = (i * 31) & 0xff;

      const uploadsBeforePut = transport.uploadCalls;
      const putBig = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-source.bin`, {
        method: "PUT",
        headers: { authorization: auth, "content-type": "application/octet-stream" },
        body: payload,
      });
      expect(putBig.status).toBe(201);
      const uploadsAfterPut = transport.uploadCalls;
      expect(uploadsAfterPut - uploadsBeforePut).toBe(3);

      // Zero-copy COPY -> 201 with ZERO Telegram uploads!
      const copyRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-source.bin`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/big-copy.bin`,
        },
      });
      expect(copyRes.status).toBe(201);
      expect(transport.uploadCalls).toBe(uploadsAfterPut);

      // COPY with Overwrite: F onto existing destination -> 412 Precondition Failed
      const copyNoOverwrite = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-source.bin`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/big-copy.bin`,
          overwrite: "F",
        },
      });
      expect(copyNoOverwrite.status).toBe(412);

      // COPY with Overwrite: T -> 204
      const copyOverwrite = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-source.bin`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/big-copy.bin`,
          overwrite: "T",
        },
      });
      expect(copyOverwrite.status).toBe(204);
      expect(transport.uploadCalls).toBe(uploadsAfterPut);

      // Lock big-copy.bin, then MOVE it with If header -> 201 and source lock cleaned!
      const lockRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-copy.bin`, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`,
      });
      expect(lockRes.status).toBe(200);
      const lockTokenHeader = lockRes.headers.get("lock-token")!;

      const moveRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-copy.bin`, {
        method: "MOVE",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/big-moved.bin`,
          if: `(${lockTokenHeader})`,
        },
      });
      expect(moveRes.status).toBe(201);
      expect(transport.uploadCalls).toBe(uploadsAfterPut);

      // Verify byte-for-byte integrity of moved file and disappearance of source
      const getMoved = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-moved.bin`, {
        headers: { authorization: auth },
      });
      expect(getMoved.status).toBe(200);
      const movedBytes = new Uint8Array(await getMoved.arrayBuffer());
      expect(movedBytes.length).toBe(payload.length);
      expect(movedBytes[0]).toBe(payload[0]);
      expect(movedBytes[70000]).toBe(payload[70000]);
      expect(movedBytes[payload.length - 1]).toBe(payload[payload.length - 1]);

      const getOld = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/big-copy.bin`, {
        headers: { authorization: auth },
      });
      expect(getOld.status).toBe(404);
    });

    it("supports PROPPATCH Win32 + custom dead props and atomic 403/424 rollback on protected live props", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      const put = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/props-target.txt`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "prop test",
      });
      expect(put.status).toBe(201);

      // Set Win32 + custom namespace dead props
      const patchOk = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/props-target.txt`, {
        method: "PROPPATCH",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<?xml version="1.0" encoding="utf-8"?>
          <D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:" xmlns:C="http://example.com/ns">
            <D:set>
              <D:prop>
                <Z:Win32LastModifiedTime>Mon, 28 Dec 2026 12:00:00 GMT</Z:Win32LastModifiedTime>
                <Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>
                <C:author>Alice &amp; Team</C:author>
              </D:prop>
            </D:set>
          </D:propertyupdate>`,
      });
      expect(patchOk.status).toBe(207);
      const patchOkXml = await patchOk.text();
      expect(patchOkXml).toContain("200 OK");

      // Atomic rollback test: attempt to modify protected DAV:getetag + valid custom prop in same PROPPATCH!
      const patchAtomicFail = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/props-target.txt`, {
        method: "PROPPATCH",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<?xml version="1.0" encoding="utf-8"?>
          <D:propertyupdate xmlns:D="DAV:" xmlns:C="http://example.com/ns">
            <D:set>
              <D:prop>
                <C:shouldNotPersist>rolled-back</C:shouldNotPersist>
                <D:getetag>"forged-etag"</D:getetag>
              </D:prop>
            </D:set>
          </D:propertyupdate>`,
      });
      expect(patchAtomicFail.status).toBe(207);
      const failXml = await patchAtomicFail.text();
      expect(failXml).toContain("403 Forbidden");
      expect(failXml).toContain("cannot-modify-protected-property");
      expect(failXml).toContain("424 Failed Dependency");
      expect(failXml).toContain("shouldNotPersist");

      // Verify persisted props exist AND rolled-back prop was NOT persisted
      const verifyProp = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/props-target.txt`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0", "content-type": "application/xml" },
        body: `<D:propfind xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:" xmlns:C="http://example.com/ns">
          <D:prop>
            <Z:Win32LastModifiedTime/>
            <C:author/>
            <C:shouldNotPersist/>
          </D:prop>
        </D:propfind>`,
      });
      expect(verifyProp.status).toBe(207);
      const verifyXml = await verifyProp.text();
      expect(verifyXml).toContain("Mon, 28 Dec 2026 12:00:00 GMT");
      expect(verifyXml).toContain("Alice &amp; Team");
      expect(verifyXml).not.toContain("rolled-back");
    });

    it("enforces RFC 4918 Class 2 LOCK (existing 200, unmapped 201, refresh, 423 conflict, tagged If header) & UNLOCK (204/409)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      // 1. Unmapped URL LOCK creates 0-byte L0 file + 201 Created!
      const lockUnmapped = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml", timeout: "Second-600" },
        body: `<D:lockinfo xmlns:D="DAV:">
          <D:lockscope><D:exclusive/></D:lockscope>
          <D:locktype><D:write/></D:locktype>
          <D:owner><D:href>mailto:alice@planefs.dev</D:href></D:owner>
        </D:lockinfo>`,
      });
      expect(lockUnmapped.status).toBe(201);
      const tokHdr = lockUnmapped.headers.get("lock-token")!;
      expect(tokHdr).toMatch(/^<urn:uuid:[0-9a-f-]+>$/i);
      const lockXml = await lockUnmapped.text();
      expect(lockXml).toContain("mailto:alice@planefs.dev");

      // 2. Conflicting second LOCK -> 423 Locked
      const lockConflict = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`,
      });
      expect(lockConflict.status).toBe(423);

      // 3. PUT without If token -> 423 Locked
      const putLocked = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "blocked write",
      });
      expect(putLocked.status).toBe(423);

      // 4. PUT with wrong If token -> 412 Precondition Failed
      const putWrongIf = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "PUT",
        headers: { authorization: auth, if: "(<urn:uuid:00000000-0000-0000-0000-000000000000>)" },
        body: "wrong token",
      });
      expect(putWrongIf.status).toBe(412);

      // 5. PUT with tagged If header matching lock token -> 204 No Content!
      const putTaggedIf = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "PUT",
        headers: {
          authorization: auth,
          if: `<${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt> (${tokHdr})`,
        },
        body: "unlocked via tagged If",
      });
      expect(putTaggedIf.status).toBe(204);

      // 6. Lock refresh via empty body + If header -> 200 OK
      const refreshRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "LOCK",
        headers: { authorization: auth, if: `(${tokHdr})`, timeout: "Second-1800" },
      });
      expect(refreshRes.status).toBe(200);
      expect(await refreshRes.text()).toContain("Second-");

      // 7. UNLOCK with wrong token -> 409 Conflict
      const unlockWrong = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "UNLOCK",
        headers: { authorization: auth, "lock-token": "<urn:uuid:11111111-1111-1111-1111-111111111111>" },
      });
      expect(unlockWrong.status).toBe(409);

      // 8. UNLOCK with valid token -> 204 No Content
      const unlockOk = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "UNLOCK",
        headers: { authorization: auth, "lock-token": tokHdr },
      });
      expect(unlockOk.status).toBe(204);

      // 9. Subsequent PUT without token now succeeds!
      const putAfterUnlock = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/unmapped-lock.txt`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "freely writable again",
      });
      expect(putAfterUnlock.status).toBe(204);

      // 10. Shared locks coexist; exclusive lock conflicts with shared lock
      await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/shared-lock.txt`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "shared",
      });
      const sh1 = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/shared-lock.txt`, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`,
      });
      expect(sh1.status).toBe(200);
      const sh2 = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/shared-lock.txt`, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`,
      });
      expect(sh2.status).toBe(200);
      const exclConflict = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/shared-lock.txt`, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`,
      });
      expect(exclConflict.status).toBe(423);

      // 11. Collection Depth: infinity lock protects nested files; (Not <DAV:no-lock>) alone still 423; tagged parent lock token allows write!
      expect(
        (await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir`, { method: "MKCOL", headers: { authorization: auth } }))
          .status,
      ).toBe(201);
      const collLock = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/`, {
        method: "LOCK",
        headers: { authorization: auth, depth: "infinity", "content-type": "application/xml" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`,
      });
      expect(collLock.status).toBe(200);
      const collTok = collLock.headers.get("lock-token")!;

      // Nested PUT without token -> 423
      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/nested.txt`, {
            method: "PUT",
            headers: { authorization: auth },
            body: "blocked",
          })
        ).status,
      ).toBe(423);

      // (Not <DAV:no-lock>) alone passes If condition but does NOT submit real lock token -> 423!
      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/nested.txt`, {
            method: "PUT",
            headers: { authorization: auth, if: "(Not <DAV:no-lock>)" },
            body: "still blocked",
          })
        ).status,
      ).toBe(423);

      // Submitting parent lock token via tagged If allows nested PUT -> 201!
      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/nested.txt`, {
            method: "PUT",
            headers: {
              authorization: auth,
              if: `<${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/> (${collTok})`,
            },
            body: "allowed under collection lock",
          })
        ).status,
      ).toBe(201);

      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/`, {
            method: "UNLOCK",
            headers: { authorization: auth, "lock-token": collTok },
          })
        ).status,
      ).toBe(204);

      // 12. Recursive collection COPY & shallow Depth: 0 COPY + PROPPATCH <D:remove> & > 8 KiB dead-prop cap
      const copyTree = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/copied-tree/`,
        },
      });
      expect(copyTree.status).toBe(201);
      const copiedChild = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/copied-tree/nested.txt`, {
        headers: { authorization: auth },
      });
      expect(copiedChild.status).toBe(200);
      expect(await copiedChild.text()).toBe("allowed under collection lock");

      const copyShallow = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/locked-dir/`, {
        method: "COPY",
        headers: {
          authorization: auth,
          depth: "0",
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/copied-shallow/`,
        },
      });
      expect(copyShallow.status).toBe(201);
      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/copied-shallow/nested.txt`, {
            headers: { authorization: auth },
          })
        ).status,
      ).toBe(404);

      // PROPPATCH <D:remove> & oversized > 8 KiB cap
      const rmProp = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/props-target.txt`, {
        method: "PROPPATCH",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:propertyupdate xmlns:D="DAV:" xmlns:C="http://example.com/ns"><D:remove><D:prop><C:author/></D:prop></D:remove></D:propertyupdate>`,
      });
      expect(rmProp.status).toBe(207);
      const hugeDeadProp = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/props-target.txt`, {
        method: "PROPPATCH",
        headers: { authorization: auth, "content-type": "application/xml" },
        body: `<D:propertyupdate xmlns:D="DAV:" xmlns:C="http://example.com/ns"><D:set><D:prop><C:blob>${"x".repeat(9000)}</C:blob></D:prop></D:set></D:propertyupdate>`,
      });
      expect(hugeDeadProp.status).toBe(207);
      expect(await hugeDeadProp.text()).toContain("507 Insufficient Storage");
    });
  });

  // ==========================================================================
  // 3. Real-World OS & Media Client Workflows
  // ==========================================================================
  describe("OS & Media Client Workflows (Windows MiniRedir, macOS Finder, Infuse/VLC, Zotero)", () => {
    it("completes the full Windows MiniRedir sequence (OPTIONS / -> 0-byte PUT -> LOCK -> PUT -> PROPPATCH Win32* -> UNLOCK)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      // Step 1: Root probes (without S3 auth)
      const rootOpt = await fetch(`${baseURL}/`, { method: "OPTIONS" });
      expect(rootOpt.status).toBe(200);
      expect(rootOpt.headers.get("dav")).toBe("1, 2");
      expect(rootOpt.headers.get("ms-author-via")).toBe("DAV");

      const planefsOpt = await fetch(`${baseURL}/_planefs/`, { method: "OPTIONS" });
      expect(planefsOpt.status).toBe(200);
      expect(planefsOpt.headers.get("dav")).toBe("1, 2");

      const rootProp = await fetch(`${baseURL}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0" },
      });
      expect(rootProp.status).toBe(207);
      expect(await rootProp.text()).toContain("/_planefs/dav/");

      // Step 2: 0-byte PUT -> LOCK -> real PUT -> PROPPATCH Win32* -> UNLOCK
      const fileUrl = `${baseURL}/_planefs/dav/${BUCKET_A}/quarterly-report.docx`;
      expect((await fetch(fileUrl, { method: "PUT", headers: { authorization: auth }, body: "" })).status).toBe(201);

      const lockRes = await fetch(fileUrl, {
        method: "LOCK",
        headers: { authorization: auth, "content-type": "application/xml", timeout: "Second-3600" },
        body: `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>DESKTOP-WIN11\\Alice</D:href></D:owner></D:lockinfo>`,
      });
      expect(lockRes.status).toBe(200);
      const token = lockRes.headers.get("lock-token")!;

      const putData = await fetch(fileUrl, {
        method: "PUT",
        headers: { authorization: auth, if: `(${token})` },
        body: "PK\x03\x04win-office-docx-body",
      });
      expect(putData.status).toBe(204);

      const patchWin = await fetch(fileUrl, {
        method: "PROPPATCH",
        headers: { authorization: auth, if: `(${token})`, "content-type": "application/xml" },
        body: `<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">
          <D:set><D:prop>
            <Z:Win32CreationTime>Mon, 28 Dec 2026 10:00:00 GMT</Z:Win32CreationTime>
            <Z:Win32LastAccessTime>Mon, 28 Dec 2026 10:05:00 GMT</Z:Win32LastAccessTime>
            <Z:Win32LastModifiedTime>Mon, 28 Dec 2026 10:05:00 GMT</Z:Win32LastModifiedTime>
            <Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>
          </D:prop></D:set>
        </D:propertyupdate>`,
      });
      expect(patchWin.status).toBe(207);

      const unlockRes = await fetch(fileUrl, {
        method: "UNLOCK",
        headers: { authorization: auth, "lock-token": token },
      });
      expect(unlockRes.status).toBe(204);

      const checkBody = await fetch(fileUrl, { headers: { authorization: auth } });
      expect(checkBody.status).toBe(200);
      expect(await checkBody.text()).toBe("PK\x03\x04win-office-docx-body");
    });

    it("handles macOS Finder AppleDouble (._* & .DS_Store L0 inline with 0 Telegram calls) + chunked streaming PUT", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      const beforeApple = transport.uploadCalls;
      const adPut = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/._photo.jpg`, {
        method: "PUT",
        headers: { authorization: auth },
        body: new Uint8Array(4096), // 4 KiB <= 16 KiB inline threshold
      });
      expect(adPut.status).toBe(201);

      const dsPut = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/.DS_Store`, {
        method: "PUT",
        headers: { authorization: auth },
        body: new Uint8Array(2048),
      });
      expect(dsPut.status).toBe(201);
      // Zero Telegram API calls for Finder sidecar metadata!
      expect(transport.uploadCalls).toBe(beforeApple);

      // Chunked streaming PUT without Content-Length (> 64 KiB)
      const partA = new Uint8Array(40 * 1024).fill(0x41);
      const partB = new Uint8Array(40 * 1024).fill(0x42);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(partA);
          controller.enqueue(partB);
          controller.close();
        },
      });
      const streamReq = new Request(`${baseURL}/_planefs/dav/${BUCKET_A}/finder-stream.bin`, {
        method: "PUT",
        headers: { authorization: auth },
        body: stream,
      });
      const streamRes = await app.fetch(streamReq);
      expect(streamRes.status).toBe(201);

      const verify = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/finder-stream.bin`, {
        headers: { authorization: auth },
      });
      expect(verify.status).toBe(200);
      const got = new Uint8Array(await verify.arrayBuffer());
      expect(got.length).toBe(80 * 1024);
      expect(got[0]).toBe(0x41);
      expect(got[40 * 1024]).toBe(0x42);
    });

    it("supports Infuse/VLC Range + If-Range seeking, 304 Not Modified, 416, and security headers (CORP, sandbox CSP, no no-store)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      const videoBytes = new Uint8Array(96 * 1024);
      for (let i = 0; i < videoBytes.length; i++) videoBytes[i] = i & 0xff;

      const put = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/movie.mp4`, {
        method: "PUT",
        headers: { authorization: auth, "content-type": "video/mp4" },
        body: videoBytes,
      });
      expect(put.status).toBe(201);
      const etag = put.headers.get("etag")!;

      // Open-ended Range: bytes=0- -> 206 Partial Content + security headers
      const r0 = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/movie.mp4`, {
        headers: { authorization: auth, range: "bytes=0-" },
      });
      expect(r0.status).toBe(206);
      expect(r0.headers.get("accept-ranges")).toBe("bytes");
      expect(r0.headers.get("content-range")).toBe(`bytes 0-${videoBytes.length - 1}/${videoBytes.length}`);
      expect(r0.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
      expect(r0.headers.get("x-content-type-options")).toBe("nosniff");
      expect(r0.headers.get("content-security-policy")).toContain("sandbox");
      expect(r0.headers.get("cache-control") ?? "").not.toContain("no-store");

      // Seek with matching If-Range -> 206 exact slice
      const seek = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/movie.mp4`, {
        headers: { authorization: auth, range: "bytes=1000-1999", "if-range": etag },
      });
      expect(seek.status).toBe(206);
      expect(seek.headers.get("content-range")).toBe(`bytes 1000-1999/${videoBytes.length}`);
      const slice = new Uint8Array(await seek.arrayBuffer());
      expect(slice.length).toBe(1000);
      expect(slice[0]).toBe(1000 & 0xff);
      expect(slice[999]).toBe(1999 & 0xff);

      // Seek with mismatched If-Range -> falls back to full 200 OK
      const staleSeek = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/movie.mp4`, {
        headers: { authorization: auth, range: "bytes=1000-1999", "if-range": '"stale-etag"' },
      });
      expect(staleSeek.status).toBe(200);
      expect((await staleSeek.arrayBuffer()).byteLength).toBe(videoBytes.length);

      // If-None-Match -> 304 Not Modified
      const notMod = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/movie.mp4`, {
        headers: { authorization: auth, "if-none-match": etag },
      });
      expect(notMod.status).toBe(304);

      // Out-of-bounds Range -> 416 Range Not Satisfiable
      const badRange = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/movie.mp4`, {
        headers: { authorization: auth, range: `bytes=${videoBytes.length + 100}-` },
      });
      expect(badRange.status).toBe(416);
      expect(badRange.headers.get("content-range")).toBe(`bytes */${videoBytes.length}`);

      // Verify S3 CORS preflight on `/` (with Access-Control-Request-Method) is NOT hijacked by MiniRedir hook
      const s3Preflight = await fetch(`${baseURL}/`, {
        method: "OPTIONS",
        headers: { origin: "https://app.example", "access-control-request-method": "PUT" },
      });
      expect(s3Preflight.headers.get("ms-author-via")).toBeNull();
    });

    it("supports Zotero sync probe (GET nonexistent.prop -> 404)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);
      expect(
        (await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/zotero`, { method: "MKCOL", headers: { authorization: auth } }))
          .status,
      ).toBe(201);

      const probeMissing = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/zotero/nonexistent.prop`, {
        headers: { authorization: auth },
      });
      expect(probeMissing.status).toBe(404);
    });
  });

  // ==========================================================================
  // 4. Enterprise Security Hardening & Multi-Auth Tests
  // ==========================================================================
  describe("Enterprise Security Hardening & Multi-Auth", () => {
    it("blocks XXE/DOCTYPE XML (400) and > 64 KiB XML bombs (413)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      const xxeRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0", "content-type": "application/xml" },
        body: `<?xml version="1.0"?>
          <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
          <D:propfind xmlns:D="DAV:"><D:prop><D:displayname>&xxe;</D:displayname></D:prop></D:propfind>`,
      });
      expect(xxeRes.status).toBe(400);

      const hugeXml = `<D:propfind xmlns:D="DAV:"><D:prop>${"<D:displayname/>".repeat(5000)}</D:prop></D:propfind>`;
      expect(hugeXml.length).toBeGreaterThan(65536);
      const bombRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "0", "content-type": "application/xml" },
        body: hugeXml,
      });
      expect(bombRes.status).toBe(413);
    });

    it("blocks Destination foreign host (502), traversal (400), and cross-tenant escape (403)", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);
      await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/sec-src.txt`, {
        method: "PUT",
        headers: { authorization: auth },
        body: "secret",
      });

      // Foreign host -> 502 Bad Gateway
      const foreign = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/sec-src.txt`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `https://attacker.evil.example/_planefs/dav/${BUCKET_A}/stolen.txt`,
        },
      });
      expect(foreign.status).toBe(502);

      // Traversal in Destination -> 400 Bad Request
      const traversal = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/sec-src.txt`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `/_planefs/dav/${BUCKET_A}/%2e%2e/${BUCKET_B}/pwned.txt`,
        },
      });
      expect(traversal.status).toBe(400);

      // Cross-tenant Destination bucket -> 403 Forbidden
      const crossTenant = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/sec-src.txt`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_B}/leaked.txt`,
        },
      });
      expect(crossTenant.status).toBe(403);
    });

    it("enforces read-only credential (DAV: 1 & mutation 403), prefix sandbox (403), and CIDR allowlist (403)", async () => {
      const roAuth = basicHeader(aliceRoDavUser, aliceRoDavPass);

      const roOpt = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "OPTIONS",
        headers: { authorization: roAuth },
      });
      expect(roOpt.status).toBe(200);
      expect(roOpt.headers.get("dav")).toBe("1");
      expect(roOpt.headers.get("allow")).not.toContain("PUT");

      for (const [method, path] of [
        ["PUT", `/_planefs/dav/${BUCKET_A}/ro-fail.txt`],
        ["MKCOL", `/_planefs/dav/${BUCKET_A}/ro-dir`],
        ["DELETE", `/_planefs/dav/${BUCKET_A}/sec-src.txt`],
        ["LOCK", `/_planefs/dav/${BUCKET_A}/sec-src.txt`],
      ] as const) {
        const res = await fetch(`${baseURL}${path}`, {
          method,
          headers: { authorization: roAuth },
          ...(method === "PUT" ? { body: "nope" } : {}),
        });
        expect(res.status).toBe(403);
      }

      // Prefix sandbox enforcement
      const prefAuth = basicHeader(alicePrefixDavUser, alicePrefixDavPass);
      const rwAuth = basicHeader(aliceDavUser, aliceDavPass);
      await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/sandbox`, { method: "MKCOL", headers: { authorization: rwAuth } });

      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/sandbox/ok.txt`, {
            method: "PUT",
            headers: { authorization: prefAuth },
            body: "inside sandbox",
          })
        ).status,
      ).toBe(201);

      expect(
        (
          await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/outside.txt`, {
            method: "PUT",
            headers: { authorization: prefAuth },
            body: "escape attempt",
          })
        ).status,
      ).toBe(403);

      // CIDR allowlist enforcement
      const cidrAuth = basicHeader(aliceCidrDavUser, aliceCidrDavPass);
      const cidrAllowed = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: cidrAuth, depth: "0", "x-forwarded-for": "198.51.100.42" },
      });
      expect(cidrAllowed.status).toBe(207);

      const cidrBlocked = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: { authorization: cidrAuth, depth: "0", "x-forwarded-for": "203.0.113.9" },
      });
      expect(cidrBlocked.status).toBe(403);
    });

    it("rejects Basic Auth over plain non-loopback HTTP with 426 Upgrade Required", async () => {
      const plainHttpReq = new Request(`http://dav.planefs.example/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: {
          host: "dav.planefs.example",
          authorization: basicHeader(aliceDavUser, aliceDavPass),
          depth: "0",
        },
      });
      const res = await app.fetch(plainHttpReq);
      expect(res.status).toBe(426);
      expect(res.headers.get("upgrade")).toContain("TLS");

      // Same non-loopback host over HTTPS succeeds!
      const httpsReq = new Request(`https://dav.planefs.example/_planefs/dav/${BUCKET_A}/`, {
        method: "PROPFIND",
        headers: {
          host: "dav.planefs.example",
          authorization: basicHeader(aliceDavUser, aliceDavPass),
          depth: "0",
        },
      });
      const httpsRes = await app.fetch(httpsReq);
      expect(httpsRes.status).toBe(207);
    });

    it("authenticates S3 Access Keys (PFSA* Basic Auth) and Bearer MCP tokens (pfs_mcp_*)", async () => {
      // S3 Access Key via Basic Auth
      const s3Put = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/via-s3-key.txt`, {
        method: "PUT",
        headers: { authorization: basicHeader(aliceS3AccessKey, aliceS3SecretKey) },
        body: "uploaded via S3 Basic Auth",
      });
      expect(s3Put.status).toBe(201);

      // Scoped MCP Bearer Token
      const mcpGet = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/via-s3-key.txt`, {
        headers: { authorization: `Bearer ${aliceMcpToken}` },
      });
      expect(mcpGet.status).toBe(200);
      expect(await mcpGet.text()).toBe("uploaded via S3 Basic Auth");

      // MCP Bearer token cannot access Bob's bucket
      const mcpForbidden = await fetch(`${baseURL}/_planefs/dav/${BUCKET_B}/`, {
        method: "PROPFIND",
        headers: { authorization: `Bearer ${aliceMcpToken}`, depth: "0" },
      });
      expect(mcpForbidden.status).toBe(403);
    });

    it("enforces live Better Auth user ban with immediate 401 Unauthorized", async () => {
      const bobAuth = basicHeader(bobDavUser, bobDavPass);

      const beforeBan = await fetch(`${baseURL}/_planefs/dav/${BUCKET_B}/`, {
        method: "PROPFIND",
        headers: { authorization: bobAuth, depth: "0" },
      });
      expect(beforeBan.status).toBe(207);

      // Ban Bob via Admin API
      const banRes = await fetch(`${baseURL}/_planefs/api/v1/admin/users/${bobId}/ban`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({ reason: "Compromised WebDAV client" }),
      });
      expect(banRes.status).toBe(200);

      // Immediate 401 with WWW-Authenticate!
      const afterBan = await fetch(`${baseURL}/_planefs/dav/${BUCKET_B}/`, {
        method: "PROPFIND",
        headers: { authorization: bobAuth, depth: "0" },
      });
      expect(afterBan.status).toBe(401);
      expect(afterBan.headers.get("www-authenticate")).toContain('Basic realm="PlaneFS WebDAV"');
    });

    it("handles underscore (_), percent (%), bang (!), case-sensitivity, and Unicode prefixes identically across WebDAV, S3, Management API, and MCP", async () => {
      const auth = basicHeader(aliceDavUser, aliceDavPass);

      // 1. Create folders with `_`, case sibling `Dir_a/`, `%`/`!`, and emoji Unicode `📁_media/`
      for (const dir of ["dir_a", "Dir_a", "dir_b", "100%_test!folder", "📁_media"]) {
        const mk = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/${encodeURIComponent(dir)}/`, {
          method: "MKCOL",
          headers: { authorization: auth },
        });
        expect(mk.status).toBe(201);
      }

      const files: Array<[string, string]> = [
        ["dir_a/locktest.txt", "lower-dir-a"],
        ["Dir_a/upper.txt", "upper-dir-a"],
        ["dir_b/f1_moved.bin", "payload-dir-b"],
        ["100%_test!folder/spec_file.txt", "percent-and-bang"],
        ["📁_media/clip_01.txt", "emoji-underscore"],
      ];
      for (const [key, body] of files) {
        const encoded = key.split("/").map(encodeURIComponent).join("/");
        const put = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/${encoded}`, {
          method: "PUT",
          headers: { authorization: auth, "content-type": "text/plain" },
          body,
        });
        expect(put.status).toBe(201);
      }

      // 2. WebDAV PROPFIND Depth: 1 on `dir_a/` lists `locktest.txt` and MUST NOT leak `Dir_a/upper.txt`
      const pfLower = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_a/`, {
        method: "PROPFIND",
        headers: { authorization: auth, depth: "1" },
      });
      expect(pfLower.status).toBe(207);
      const pfLowerXml = await pfLower.text();
      expect(pfLowerXml).toContain("locktest.txt");
      expect(pfLowerXml).not.toContain("upper.txt");

      // WebDAV PROPFIND on `%`/`!` and Unicode emoji+underscore folders
      const pfSpecial = await fetch(
        `${baseURL}/_planefs/dav/${BUCKET_A}/${encodeURIComponent("100%_test!folder")}/`,
        { method: "PROPFIND", headers: { authorization: auth, depth: "1" } },
      );
      expect(pfSpecial.status).toBe(207);
      expect(await pfSpecial.text()).toContain("spec_file.txt");

      const pfEmoji = await fetch(
        `${baseURL}/_planefs/dav/${BUCKET_A}/${encodeURIComponent("📁_media")}/`,
        { method: "PROPFIND", headers: { authorization: auth, depth: "1" } },
      );
      expect(pfEmoji.status).toBe(207);
      expect(await pfEmoji.text()).toContain("clip_01.txt");

      // 3. WebDAV COPY & MOVE on underscore folder `dir_b/`
      const copyRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b/`, {
        method: "COPY",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_copied/`,
          depth: "infinity",
        },
      });
      expect(copyRes.status).toBe(201);
      const copiedGet = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_copied/f1_moved.bin`, {
        headers: { authorization: auth },
      });
      expect(copiedGet.status).toBe(200);
      expect(await copiedGet.text()).toBe("payload-dir-b");

      const moveRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b/`, {
        method: "MOVE",
        headers: {
          authorization: auth,
          destination: `${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_renamed/`,
        },
      });
      expect(moveRes.status).toBe(201);
      expect(
        (await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_renamed/f1_moved.bin`, { headers: { authorization: auth } }))
          .status,
      ).toBe(200);
      expect(
        (await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b/f1_moved.bin`, { headers: { authorization: auth } })).status,
      ).toBe(404);

      // 4. WebDAV Depth: infinity LOCK + recursive DELETE on `dir_b_renamed/` leaves ZERO orphans
      const lockRes = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_renamed/`, {
        method: "LOCK",
        headers: { authorization: auth, depth: "infinity", "content-type": "application/xml" },
        body: `<?xml version="1.0"?><d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype></d:lockinfo>`,
      });
      expect(lockRes.status).toBe(200);
      const lockToken = lockRes.headers.get("lock-token")!;
      expect(lockToken).toBeTruthy();

      const delRenamed = await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_renamed/`, {
        method: "DELETE",
        headers: { authorization: auth, if: `(${lockToken})` },
      });
      expect(delRenamed.status).toBe(204);
      expect(
        (await fetch(`${baseURL}/_planefs/dav/${BUCKET_A}/dir_b_renamed/f1_moved.bin`, { headers: { authorization: auth } }))
          .status,
      ).toBe(404);

      // 5. Management API `GET /buckets/:name/objects` (used by Console, FUSE, NFS, SMB!)
      const mgmtDirA = await fetch(
        `${baseURL}/_planefs/api/v1/buckets/${BUCKET_A}/objects?prefix=${encodeURIComponent("dir_a/")}&delimiter=/`,
        { headers: { authorization: `Bearer ${aliceMcpToken}` } },
      );
      expect(mgmtDirA.status).toBe(200);
      const mgmtDirABody = (await mgmtDirA.json()) as { objects: Array<{ key: string }> };
      expect(mgmtDirABody.objects.map((o) => o.key)).toContain("dir_a/locktest.txt");
      expect(mgmtDirABody.objects.map((o) => o.key)).not.toContain("Dir_a/upper.txt");

      const mgmtPrefix = await fetch(
        `${baseURL}/_planefs/api/v1/buckets/${BUCKET_A}/objects?prefix=${encodeURIComponent("dir_")}&delimiter=/`,
        { headers: { authorization: `Bearer ${aliceMcpToken}` } },
      );
      expect(mgmtPrefix.status).toBe(200);
      const mgmtPrefixBody = (await mgmtPrefix.json()) as { folders: Array<{ prefix: string }> };
      expect(mgmtPrefixBody.folders.map((f) => f.prefix)).toContain("dir_a/");
      expect(mgmtPrefixBody.folders.map((f) => f.prefix)).toContain("dir_b_copied/");
      expect(mgmtPrefixBody.folders.map((f) => f.prefix)).not.toContain("Dir_a/");

      // 6. MCP `planefs_list_objects` with `prefix: "dir_a/"` and `prefix: "dir_"`
      const mcpList = await fetch(`${baseURL}/_planefs/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${aliceMcpToken}`,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: {
            name: "planefs_list_objects",
            arguments: { bucket: BUCKET_A, prefix: "dir_" },
          },
        }),
      });
      expect(mcpList.status).toBe(200);
      const mcpJson = (await mcpList.json()) as any;
      const mcpKeys: string[] = mcpJson.result.structuredContent.objects.map((o: any) => o.key);
      expect(mcpKeys).toContain("dir_a/locktest.txt");
      expect(mcpKeys).toContain("dir_b_copied/f1_moved.bin");
      expect(mcpKeys).not.toContain("Dir_a/upper.txt");

      // 7. S3 `ListObjectsV2` via `@aws-sdk/client-s3` with `Prefix: "dir_a/"` and `Prefix: "100%_"`
      const { S3Client, ListObjectsV2Command } = await import("@aws-sdk/client-s3");
      const s3 = new S3Client({
        region: "us-east-1",
        endpoint: baseURL,
        forcePathStyle: true,
        credentials: { accessKeyId: aliceS3AccessKey, secretAccessKey: aliceS3SecretKey },
      });
      const s3Lower = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET_A, Prefix: "dir_a/" }));
      const s3LowerKeys = (s3Lower.Contents ?? []).map((c) => c.Key);
      expect(s3LowerKeys).toContain("dir_a/locktest.txt");
      expect(s3LowerKeys).not.toContain("Dir_a/upper.txt");

      const s3Pct = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET_A, Prefix: "100%_" }));
      const s3PctKeys = (s3Pct.Contents ?? []).map((c) => c.Key);
      expect(s3PctKeys).toContain("100%_test!folder/spec_file.txt");
    });

    it("rejects truncated WebDAV PUT streams with 400 IncompleteBody instead of committing partial objects", async () => {
      const makeShortStream = (bytes: Uint8Array) =>
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(bytes);
            controller.close();
          },
        });

      // 1. Inline-sized premature EOF: declares Content-Length: 4096, stream closes after 128 B
      const truncatedInline = await app.fetch(
        new Request(`http://localhost/_planefs/dav/${BUCKET_A}/truncated-inline.bin`, {
          method: "PUT",
          headers: {
            authorization: basicHeader(aliceDavUser, aliceDavPass),
            "content-length": "4096",
            "content-type": "application/octet-stream",
          },
          body: makeShortStream(new Uint8Array(128).fill(0xaa)),
        }),
      );
      expect(truncatedInline.status).toBe(400);

      const verifyInline = await app.fetch(
        new Request(`http://localhost/_planefs/dav/${BUCKET_A}/truncated-inline.bin`, {
          method: "GET",
          headers: { authorization: basicHeader(aliceDavUser, aliceDavPass) },
        }),
      );
      expect(verifyInline.status).toBe(404);

      // 2. Multi-chunk premature EOF: declares Content-Length: 128 KiB, stream closes after 32 KiB
      const truncatedChunked = await app.fetch(
        new Request(`http://localhost/_planefs/dav/${BUCKET_A}/truncated-stream.bin`, {
          method: "PUT",
          headers: {
            authorization: basicHeader(aliceDavUser, aliceDavPass),
            "content-length": String(128 * 1024),
            "content-type": "application/octet-stream",
          },
          body: makeShortStream(new Uint8Array(32 * 1024).fill(0xbb)),
        }),
      );
      expect(truncatedChunked.status).toBe(400);

      const verifyStream = await app.fetch(
        new Request(`http://localhost/_planefs/dav/${BUCKET_A}/truncated-stream.bin`, {
          method: "GET",
          headers: { authorization: basicHeader(aliceDavUser, aliceDavPass) },
        }),
      );
      expect(verifyStream.status).toBe(404);
    });
  });
});
