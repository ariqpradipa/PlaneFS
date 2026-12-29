// End-to-end backend pagination & server-side search tests across Audit Logs, Objects,
// Buckets, S3 Keys, Scoped Tokens, Admin Users/Invitations/Quotas/Nodes, Snapshots & Gateways.

import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  createPlanefsApp,
  MemoryTelegramTransport,
  sqliteSchema,
} from "@planefs/core";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "a7c9e1f3b5d7092b4d6f8a0c2e4a6c8ea7c9e1f3b5d7092b4d6f8a0c2e4a6c8e";
const AUTH_SECRET = "pagination-test-better-auth-secret-minimum-32-chars-ok";

describe("Backend SQL pagination, filtering & zero-N+1 batching", () => {
  let sqlite: Database;
  let db: ReturnType<typeof drizzle>;
  let server: ReturnType<typeof Bun.serve>;
  let baseURL = "";
  let cookie = "";

  const mgmt = (path: string, init?: RequestInit) =>
    fetch(`${baseURL}/_planefs/api/v1${path}`, {
      ...init,
      headers: {
        "content-type": "application/json",
        cookie,
        origin: baseURL,
        ...(init?.headers ?? {}),
      },
    });

  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    const transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });

    let appRef: ReturnType<typeof createPlanefsApp>["app"];
    server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (req) => appRef.fetch(req) });
    baseURL = `http://127.0.0.1:${server.port}`;

    appRef = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL,
      authSecret: AUTH_SECRET,
      masterEncryptionKey: MASTER_KEY,
      s3Region: "us-east-1",
      deploymentProfile: "systemd",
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
        transportMode: "memory",
        databaseDialect: "sqlite",
      },
      transport,
    }).app;

    // Sign up first user (claims Super Admin); use distinct RFC 5737 test IP so Better Auth's
    // module-global in-memory rate limiter stays isolated from other test files in the same process.
    const signUp = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: baseURL,
        "x-forwarded-for": "198.51.100.42",
      },
      body: JSON.stringify({
        name: "Pagination Admin",
        email: "admin@pagination.local",
        password: "PaginationTestPassword123!",
      }),
    });
    expect(signUp.status).toBe(200);
    cookie = (signUp.headers.get("set-cookie") ?? "").split(";")[0] ?? "";

    // Complete setup wizard with memory pool
    const setupRes = await mgmt("/setup/complete", {
      method: "POST",
      body: JSON.stringify({
        registrationMode: "open",
        useDemoMemoryPool: true,
        firstBucketName: "bucket-00",
      }),
    });
    expect(setupRes.status).toBe(200);
  });

  afterAll(() => {
    server?.stop(true);
    sqlite?.close();
  });

  it("paginates Audit Logs with SQL COUNT/LIMIT/OFFSET, status filter, literal underscore search, and legacy limit/offset", async () => {
    const baseTs = Date.now() - 100_000;
    const rows = Array.from({ length: 30 }, (_, i) => ({
      id: `aud_pg_${String(i).padStart(2, "0")}`,
      actorUserId: "u_admin",
      actorEmail: i % 2 === 0 ? "alice@planefs.test" : "bob@planefs.test",
      organizationId: null,
      action: i < 6 ? `probe_special_${i}` : i < 12 ? `probeXspecial_${i}` : `s3:put_object_${i}`,
      target: `bucket/key-${i}`,
      status: i % 5 === 0 ? "error" : i % 3 === 0 ? "warn" : "ok",
      detailsJson: JSON.stringify({ seq: i }),
      createdAt: baseTs + i * 1000,
    }));
    await db.insert(sqliteSchema.auditLogs).values(rows);

    const p1Res = await mgmt("/admin/audit-logs?page=1&pageSize=10");
    expect(p1Res.status).toBe(200);
    const p1 = (await p1Res.json()) as any;
    expect(p1.logs).toHaveLength(10);
    expect(p1.pagination.page).toBe(1);
    expect(p1.pagination.pageSize).toBe(10);
    expect(p1.pagination.total).toBeGreaterThanOrEqual(30);
    expect(p1.pagination.hasPrev).toBe(false);
    expect(p1.pagination.hasNext).toBe(true);

    const p2Res = await mgmt("/admin/audit-logs?page=2&pageSize=10");
    const p2 = (await p2Res.json()) as any;
    expect(p2.logs).toHaveLength(10);
    expect(p2.pagination.hasPrev).toBe(true);

    // Strictly disjoint pages in descending timestamp order
    const p1Ids = new Set(p1.logs.map((l: any) => l.id));
    for (const row of p2.logs) {
      expect(p1Ids.has(row.id)).toBe(false);
    }
    expect(p1.logs[p1.logs.length - 1].createdAt).toBeGreaterThanOrEqual(p2.logs[0].createdAt);

    // Literal underscore search must match ONLY `probe_special_*` (6 rows), NOT `probeXspecial_*`!
    const underRes = await mgmt("/admin/audit-logs?search=probe_special&page=1&pageSize=4");
    const under = (await underRes.json()) as any;
    expect(under.pagination.total).toBe(6);
    expect(under.pagination.totalPages).toBe(2);
    expect(under.logs).toHaveLength(4);
    expect(under.logs.every((l: any) => l.action.startsWith("probe_special_"))).toBe(true);

    const underP2 = (await (await mgmt("/admin/audit-logs?search=probe_special&page=2&pageSize=4")).json()) as any;
    expect(underP2.logs).toHaveLength(2);
    expect(underP2.pagination.hasNext).toBe(false);

    // Status filter
    const errRes = await mgmt("/admin/audit-logs?status=error&page=1&pageSize=20");
    const errBody = (await errRes.json()) as any;
    expect(errBody.pagination.total).toBeGreaterThanOrEqual(6);
    expect(errBody.logs.every((l: any) => l.status === "error")).toBe(true);

    // Legacy ?limit=5&offset=5 backwards compatibility
    const legRes = await mgmt("/admin/audit-logs?limit=5&offset=5");
    const legBody = (await legRes.json()) as any;
    expect(legBody.logs).toHaveLength(5);
    expect(legBody.pagination.page).toBe(2);
    expect(legBody.pagination.pageSize).toBe(5);
  });

  it("paginates Object Browser folders + objects deterministically with batched chunk lookups and literal underscore search", async () => {
    const bRes = await mgmt("/buckets", { method: "POST", body: JSON.stringify({ name: "obj-page-bkt" }) });
    expect(bRes.status).toBe(201);

    // Create 3 folders + 10 objects (mix of inline small & multi-chunk > 16 KiB)
    for (const folder of ["alpha/", "beta_dir/", "gamma/"]) {
      expect((await mgmt("/buckets/obj-page-bkt/folder", { method: "POST", body: JSON.stringify({ prefix: folder }) })).status).toBe(201);
    }
    for (let i = 0; i < 10; i++) {
      const key = i < 4 ? `item_${String(i).padStart(2, "0")}.txt` : `itemX${String(i).padStart(2, "0")}.bin`;
      // Make items >= 6 exceed 16 KiB inline threshold so object_chunks batching is exercised!
      const content = i >= 6 ? "A".repeat(20 * 1024) : `hello-${i}`;
      const r = await mgmt("/buckets/obj-page-bkt/object-content", {
        method: "PUT",
        body: JSON.stringify({ key, content, contentType: "text/plain" }),
      });
      expect(r.status).toBe(201);
    }

    // Total entries = 3 folders + 10 objects = 13 -> pageSize=5 gives 3 pages (5, 5, 3)
    const p1 = (await (await mgmt("/buckets/obj-page-bkt/objects?page=1&pageSize=5")).json()) as any;
    expect(p1.totalFolders).toBe(3);
    expect(p1.totalObjects).toBe(10);
    expect(p1.pagination).toEqual({
      page: 1,
      pageSize: 5,
      total: 13,
      totalPages: 3,
      hasNext: true,
      hasPrev: false,
    });
    expect(p1.folders).toHaveLength(3);
    expect(p1.objects).toHaveLength(2);

    const p2 = (await (await mgmt("/buckets/obj-page-bkt/objects?page=2&pageSize=5")).json()) as any;
    expect(p2.folders).toHaveLength(0);
    expect(p2.objects).toHaveLength(5);
    expect(p2.pagination.hasPrev).toBe(true);
    expect(p2.pagination.hasNext).toBe(true);

    const p3 = (await (await mgmt("/buckets/obj-page-bkt/objects?page=3&pageSize=5")).json()) as any;
    expect(p3.folders).toHaveLength(0);
    expect(p3.objects).toHaveLength(3);
    expect(p3.pagination.hasNext).toBe(false);

    // Union of all 3 pages = 10 unique objects, with batched chunkCount verified on non-inline >16 KiB objects
    const allObjs = [...p1.objects, ...p2.objects, ...p3.objects];
    expect(new Set(allObjs.map((o: any) => o.key)).size).toBe(10);
    const largeObjs = allObjs.filter((o: any) => o.size >= 20 * 1024);
    expect(largeObjs).toHaveLength(4);
    for (const obj of largeObjs) {
      expect(obj.isInline).toBe(false);
      expect(obj.chunkCount).toBeGreaterThanOrEqual(1);
    }

    // Search with literal underscore matches ONLY item_00..item_03 (4 items), NOT itemX*
    const sRes = (await (await mgmt("/buckets/obj-page-bkt/objects?search=item_&page=1&pageSize=2")).json()) as any;
    expect(sRes.pagination.total).toBe(4);
    expect(sRes.pagination.totalPages).toBe(2);
    expect(sRes.objects).toHaveLength(2);
    expect(sRes.objects.every((o: any) => o.key.startsWith("item_"))).toBe(true);
  });

  it("paginates Buckets, S3 Keys, Scoped Tokens, Invitations, Users, and Gateway lists cleanly", async () => {
    // 1. Buckets (create 5 more buckets -> total >= 7)
    for (let i = 1; i <= 5; i++) {
      expect((await mgmt("/buckets", { method: "POST", body: JSON.stringify({ name: `pag-bkt-${i}` }) })).status).toBe(201);
    }
    const bPage1 = (await (await mgmt("/buckets?search=pag-bkt&page=1&pageSize=2")).json()) as any;
    expect(bPage1.buckets).toHaveLength(2);
    expect(bPage1.pagination.total).toBe(5);
    expect(bPage1.pagination.totalPages).toBe(3);

    // 2. S3 Keys (create 4 keys -> paginated cleanly and internal signer keys excluded in SQL)
    for (let i = 1; i <= 4; i++) {
      expect(
        (
          await mgmt("/s3-keys", {
            method: "POST",
            body: JSON.stringify({
              label: `backup-key-${i}`,
              scopes: [{ bucket: "*", prefix: "*", actions: ["read", "list"] }],
            }),
          })
        ).status,
      ).toBe(201);
    }
    const kPage1 = (await (await mgmt("/s3-keys?search=backup-key&page=1&pageSize=2")).json()) as any;
    expect(kPage1.keys).toHaveLength(2);
    expect(kPage1.pagination.total).toBe(4);
    expect(kPage1.pagination.totalPages).toBe(2);

    // 3. Scoped MCP Tokens (create 3 tokens)
    for (let i = 1; i <= 3; i++) {
      expect(
        (
          await mgmt("/tokens", {
            method: "POST",
            body: JSON.stringify({ name: `mcp-bot-${i}`, kind: "mcp", tier: "member" }),
          })
        ).status,
      ).toBe(201);
    }
    const tPage1 = (await (await mgmt("/tokens?search=mcp-bot&page=1&pageSize=2")).json()) as any;
    expect(tPage1.tokens).toHaveLength(2);
    expect(tPage1.pagination.total).toBe(3);
    expect(tPage1.pagination.totalPages).toBe(2);

    // 4. System Invitations (create 3 invitations)
    for (let i = 1; i <= 3; i++) {
      expect(
        (
          await mgmt("/admin/invitations", {
            method: "POST",
            body: JSON.stringify({ email: `invitee${i}@example.com`, role: "user" }),
          })
        ).status,
      ).toBe(201);
    }
    const invPage1 = (await (await mgmt("/admin/invitations?page=1&pageSize=2")).json()) as any;
    expect(invPage1.invitations).toHaveLength(2);
    expect(invPage1.pagination.total).toBe(3);
    expect(invPage1.pagination.hasNext).toBe(true);

    // 5. Admin Users pagination
    const uPage1 = (await (await mgmt("/admin/users?search=pagination.local&page=1&pageSize=10")).json()) as any;
    expect(uPage1.users).toHaveLength(1);
    expect(uPage1.pagination.total).toBe(1);

    // 6. Protocol Gateway Credentials (kind=webdav) + NFS Exports + iSCSI LUNs pagination
    for (let i = 1; i <= 3; i++) {
      expect(
        (
          await mgmt("/gateways/credentials", {
            method: "POST",
            body: JSON.stringify({ kind: "webdav", label: `dav-client-${i}`, bucket: "pag-bkt-1" }),
          })
        ).status,
      ).toBe(201);
      expect(
        (
          await mgmt("/gateways/nfs/exports", {
            method: "POST",
            body: JSON.stringify({ name: `nfs-exp-${i}`, exportPath: `/exp-${i}`, bucket: "pag-bkt-1" }),
          })
        ).status,
      ).toBe(201);
      expect(
        (
          await mgmt("/gateways/iscsi/luns", {
            method: "POST",
            body: JSON.stringify({
              name: `lun-${i}`,
              bucket: "pag-bkt-1",
              sizeBytes: 32 * 1024 * 1024,
              readOnly: true,
            }),
          })
        ).status,
      ).toBe(201);
    }

    const davP1 = (await (await mgmt("/gateways/credentials?kind=webdav&page=1&pageSize=2")).json()) as any;
    expect(davP1.credentials).toHaveLength(2);
    expect(davP1.pagination.total).toBe(3);

    const nfsP1 = (await (await mgmt("/gateways/nfs/exports?page=1&pageSize=2")).json()) as any;
    expect(nfsP1.exports).toHaveLength(2);
    expect(nfsP1.pagination.total).toBe(3);

    const lunP1 = (await (await mgmt("/gateways/iscsi/luns?page=1&pageSize=2")).json()) as any;
    expect(lunP1.luns).toHaveLength(2);
    expect(lunP1.pagination.total).toBe(3);

    // 7. Telegram Snapshots endpoint returns clean pagination metadata
    const snapRes = (await (await mgmt("/telegram/snapshots?page=1&pageSize=10")).json()) as any;
    expect(Array.isArray(snapRes.snapshots)).toBe(true);
    expect(snapRes.pagination.page).toBe(1);
    expect(snapRes.pagination.pageSize).toBe(10);
  });
});
