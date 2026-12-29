// Enterprise Management REST API + Scoped Streamable HTTP MCP Server + 3-Tier Zero-Trust RBAC Suite
import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  createPlanefsApp,
  MemoryTelegramTransport,
  sqliteSchema,
} from "@planefs/core";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const AUTH_SECRET = "mcp-rbac-enterprise-test-better-auth-secret-32-chars-minimum-9999";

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

describe("Management REST API, Scoped Streamable HTTP MCP Server, & Three-Tier Zero-Trust RBAC", () => {
  let sqlite: Database;
  let db: any;
  let server: ReturnType<typeof Bun.serve>;
  let baseURL: string;

  let adminCookie = "";
  let aliceCookie = "";
  let bobCookie = "";
  let carolCookie = "";
  let daveCookie = "";

  let aliceId = "";
  let bobId = "";
  let carolId = "";

  let orgAId = "";
  let orgBId = "";

  let instanceAdminMcpToken = "";
  let wsAdminAMcpToken = "";
  let wsAdminBMcpToken = "";
  let bobUploaderMcpToken = "";
  let bobSandboxedMcpToken = "";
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
    });
    appRef = created.app;

    // 1. Bootstrap Super Admin
    const adminSignup = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Root Admin", email: "root@planefs.dev", password: "RootPassword2026!" }),
    });
    expect(adminSignup.status).toBe(200);
    adminCookie = (adminSignup.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Switch registration to open briefly to seed Alice, Bob, Carol, Dave cleanly
    const openRes = await fetch(`${baseURL}/_planefs/api/v1/admin/settings`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ registrationMode: "open" }),
    });
    expect(openRes.status).toBe(200);

    const registerUser = async (name: string, email: string) => {
      const r = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
        method: "POST",
        headers: { "content-type": "application/json" },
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
    bobId = bob.id;
    bobCookie = bob.cookie;
    const carol = await registerUser("Carol Readonly", "carol@acme.dev");
    carolId = carol.id;
    carolCookie = carol.cookie;
    const dave = await registerUser("Dave BetaAdmin", "dave@beta.dev");
    daveCookie = dave.cookie;

    // 2. Create Workspace A (Acme) & Workspace B (Beta) via Management REST API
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

    // Assign members: Alice=admin(A), Bob=uploader(A), Carol=readonly(A), Dave=admin(B)
    const addMember = async (orgId: string, email: string, role: string) => {
      const r = await fetch(`${baseURL}/_planefs/api/v1/workspaces/${orgId}/members`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({ email, role }),
      });
      expect(r.status).toBe(201);
    };
    await addMember(orgAId, "alice@acme.dev", "admin");
    await addMember(orgAId, "bob@acme.dev", "uploader");
    await addMember(orgAId, "carol@acme.dev", "readonly");
    await addMember(orgBId, "dave@beta.dev", "admin");

    // Seed one bucket in Workspace B to test strict cross-workspace isolation
    const bktB = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "beta-secrets", ownerType: "organization", organizationId: orgBId }),
    });
    expect(bktB.status).toBe(201);
    const putB = await fetch(`${baseURL}/_planefs/api/v1/buckets/beta-secrets/object-content`, {
      method: "PUT",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ key: "roadmap.txt", content: "BETA TOP SECRET" }),
    });
    expect(putB.status).toBe(201);

    // 3. Mint Scoped MCP tokens for every tier!
    const mintToken = async (cookie: string, payload: Record<string, unknown>) => {
      const r = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify(payload),
      });
      return { status: r.status, body: (await r.json()) as any };
    };

    const tRoot = await mintToken(adminCookie, { name: "Root MCP", kind: "mcp", tier: "instance_admin" });
    expect(tRoot.status).toBe(201);
    expect(tRoot.body.secret.startsWith("pfs_mcp_")).toBe(true);
    expect(tRoot.body.mcpConfig.mcpUrl).toBe(`${baseURL}/_planefs/mcp`);
    instanceAdminMcpToken = tRoot.body.secret;

    const tAlice = await mintToken(aliceCookie, {
      name: "Alice Acme Admin MCP",
      kind: "mcp",
      tier: "workspace_admin",
      organizationId: orgAId,
    });
    expect(tAlice.status).toBe(201);
    wsAdminAMcpToken = tAlice.body.secret;

    const tDave = await mintToken(daveCookie, {
      name: "Dave Beta Admin MCP",
      kind: "mcp",
      tier: "workspace_admin",
      organizationId: orgBId,
    });
    expect(tDave.status).toBe(201);
    wsAdminBMcpToken = tDave.body.secret;

    const tBob = await mintToken(bobCookie, {
      name: "Bob Acme Uploader MCP",
      kind: "mcp",
      tier: "member",
      organizationId: orgAId,
    });
    expect(tBob.status).toBe(201);
    bobUploaderMcpToken = tBob.body.secret;

    const tBobSandboxed = await mintToken(bobCookie, {
      name: "Bob Sandboxed Prefix MCP",
      kind: "mcp",
      tier: "member",
      organizationId: orgAId,
      allowedBuckets: ["acme-media"],
      allowedPrefixes: ["uploads/"],
    });
    expect(tBobSandboxed.status).toBe(201);
    bobSandboxedMcpToken = tBobSandboxed.body.secret;

    const tCarol = await mintToken(carolCookie, {
      name: "Carol Readonly MCP",
      kind: "mcp",
      tier: "member",
      organizationId: orgAId,
      readOnly: true,
    });
    expect(tCarol.status).toBe(201);
    carolReadOnlyMcpToken = tCarol.body.secret;
  });

  afterAll(() => {
    server.stop(true);
    sqlite.close();
  });

  it("blocks privilege escalation when non-admins or cross-workspace admins attempt to mint higher-scoped tokens", async () => {
    // Member trying to mint instance_admin token -> 403!
    const esc1 = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: bobCookie },
      body: JSON.stringify({ name: "Evil Root", kind: "mcp", tier: "instance_admin" }),
    });
    expect(esc1.status).toBe(403);

    // Uploader member trying to mint workspace_admin token -> 403!
    const esc2 = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: bobCookie },
      body: JSON.stringify({ name: "Evil WS Admin", kind: "mcp", tier: "workspace_admin", organizationId: orgAId }),
    });
    expect(esc2.status).toBe(403);

    // Workspace A admin trying to mint workspace_admin token for Workspace B -> 403!
    const esc3 = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie },
      body: JSON.stringify({ name: "Cross WS", kind: "mcp", tier: "workspace_admin", organizationId: orgBId }),
    });
    expect(esc3.status).toBe(403);

    // Readonly member trying to mint token with objects:write -> 403!
    const esc4 = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: carolCookie },
      body: JSON.stringify({
        name: "Readonly Esc",
        kind: "mcp",
        tier: "member",
        organizationId: orgAId,
        permissions: ["objects:write"],
      }),
    });
    expect(esc4.status).toBe(403);
  });

  it("exposes OpenAPI 3.1 + MCP discovery, rejects unauthenticated MCP calls, and negotiates MCP 2025-03-26", async () => {
    const openapi = await fetch(`${baseURL}/_planefs/api/v1/openapi.json`);
    expect(openapi.status).toBe(200);
    const spec = (await openapi.json()) as any;
    expect(spec.openapi).toBe("3.1.0");
    expect(spec["x-planefs-mcp"].endpoint).toBe(`${baseURL}/_planefs/mcp`);

    // Unauthenticated MCP call -> 401 + WWW-Authenticate
    const unauth = await mcpRpc(baseURL, null, "initialize");
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("www-authenticate")).toContain("Bearer");

    // Authenticated initialize + notification + ping
    const init = await mcpRpc(baseURL, instanceAdminMcpToken, "initialize", {
      protocolVersion: "2025-03-26",
      clientInfo: { name: "test-client", version: "1.0" },
    });
    expect(init.status).toBe(200);
    expect(init.body.result.protocolVersion).toBe("2025-03-26");
    expect(init.body.result.serverInfo.name).toBe("planefs-mcp");
    expect(init.body.result.instructions).toContain("instance_admin");

    const notif = await fetch(`${baseURL}/_planefs/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${instanceAdminMcpToken}` },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    expect(notif.status).toBe(202);

    const ping = await mcpRpc(baseURL, instanceAdminMcpToken, "ping");
    expect(ping.status).toBe(200);
    expect(ping.body.result).toEqual({});
  });

  it("enforces full Instance Admin capabilities over MCP & Management API (users, workspaces, settings, SSRF, PQC audit)", async () => {
    const listTools = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/list");
    const toolNames = (listTools.body.result.tools as Array<{ name: string }>).map((t) => t.name);
    expect(toolNames).toContain("planefs_list_users");
    expect(toolNames).toContain("planefs_manage_user");
    expect(toolNames).toContain("planefs_get_system_status");
    expect(toolNames).toContain("planefs_list_telegram_pools");
    expect(toolNames).toContain("planefs_manage_processor_nodes");
    expect(toolNames).toContain("planefs_run_maintenance");

    // List all users via MCP
    const usersRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_list_users",
      arguments: {},
    });
    expect(usersRes.body.result.isError).toBe(false);
    expect(usersRes.body.result.structuredContent.users.length).toBeGreaterThanOrEqual(5);

    // Inspect system status + PQC security posture
    const statusRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_get_system_status",
      arguments: {},
    });
    expect(statusRes.body.result.structuredContent.securityPosture.pqcReady).toBe(true);
    expect(statusRes.body.result.structuredContent.counts.workspaces).toBe(2);

    // SSRF guard MUST block cloud metadata URLs via MCP too!
    const ssrfRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_manage_processor_nodes",
      arguments: { action: "add", name: "Evil IMDS", kind: "vps", baseUrl: "http://169.254.169.254/latest" },
    });
    expect(ssrfRes.body.result.isError).toBe(true);
    expect(ssrfRes.body.result.content[0].text).toContain("SSRF");

    // Resources include planefs://system/status for instance admin
    const resList = await mcpRpc(baseURL, instanceAdminMcpToken, "resources/list");
    expect((resList.body.result.resources as any[]).map((r) => r.uri)).toContain("planefs://system/status");
  });

  it("strictly confines Workspace Admin MCP & REST access to their pinned workspace (no global admin, no cross-workspace escape)", async () => {
    const toolsRes = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/list");
    const toolNames = (toolsRes.body.result.tools as Array<{ name: string }>).map((t) => t.name);

    // Allowed workspace admin tools
    expect(toolNames).toContain("planefs_create_bucket");
    expect(toolNames).toContain("planefs_list_workspace_members");
    expect(toolNames).toContain("planefs_manage_workspace_member");
    expect(toolNames).toContain("planefs_list_audit_logs");
    expect(toolNames).toContain("planefs_create_token");

    // MUST NOT advertise instance admin tools
    expect(toolNames).not.toContain("planefs_list_users");
    expect(toolNames).not.toContain("planefs_manage_user");
    expect(toolNames).not.toContain("planefs_update_system_settings");
    expect(toolNames).not.toContain("planefs_manage_telegram_pool");
    expect(toolNames).not.toContain("planefs_run_maintenance");
    expect(toolNames).not.toContain("planefs_create_workspace");

    // Alice creates bucket `acme-media` inside Workspace A via MCP!
    const createBkt = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_create_bucket",
      arguments: { name: "acme-media" },
    });
    expect(createBkt.body.result.isError).toBe(false);
    expect(createBkt.body.result.structuredContent.ownerOrgId).toBe(orgAId);

    // Seed a private file inside `acme-media` (outside `uploads/` prefix) for sandbox tests
    const seedPrivate = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_upload_object",
      arguments: { bucket: "acme-media", key: "private/payroll.txt", content: "CONFIDENTIAL PAYROLL" },
    });
    expect(seedPrivate.body.result.isError).toBe(false);

    // Alice CAN list Workspace A members & invite a new member to Workspace A
    const memList = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_list_workspace_members",
      arguments: {},
    });
    expect(memList.body.result.structuredContent.members.length).toBe(4); // root(owner), alice, bob, carol

    const inviteRes = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_workspace_member",
      arguments: { action: "add_or_invite", email: "newbie@acme.dev", role: "uploader" },
    });
    expect(inviteRes.body.result.structuredContent.status).toBe("invited");

    // Non-owner admin Alice CANNOT invite/promote someone to `owner`!
    const ownerEsc = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_workspace_member",
      arguments: { action: "add_or_invite", email: "evil-owner@acme.dev", role: "owner" },
    });
    expect(ownerEsc.body.error.code).toBe(-32003);

    // Direct call to hidden instance-admin tool -> -32003 Forbidden!
    const blockedGlobal = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_list_users",
      arguments: {},
    });
    expect(blockedGlobal.body.error.code).toBe(-32003);

    // Cross-workspace escape attempts (Workspace A admin trying to inspect Workspace B or read `beta-secrets`) -> DENIED!
    const crossWs = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_get_workspace",
      arguments: { organizationId: orgBId },
    });
    expect(crossWs.body.error.code).toBe(-32003);

    const crossBucket = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_read_object",
      arguments: { bucket: "beta-secrets", key: "roadmap.txt" },
    });
    expect(crossBucket.body.error.code).toBe(-32003);

    // Even trying to spoof `x-planefs-workspace: <orgBId>` header CANNOT override a workspace-pinned token!
    const spoofHeader = await mcpRpc(
      baseURL,
      wsAdminAMcpToken,
      "tools/call",
      { name: "planefs_list_buckets", arguments: {} },
      { "x-planefs-workspace": orgBId },
    );
    const listedNames = (spoofHeader.body.result.structuredContent.buckets as any[]).map((b) => b.name);
    expect(listedNames).toContain("acme-media");
    expect(listedNames).not.toContain("beta-secrets");

    // Confirm Dave (Workspace B admin) ONLY sees `beta-secrets`, NEVER `acme-media`!
    const daveBuckets = await mcpRpc(baseURL, wsAdminBMcpToken, "tools/call", {
      name: "planefs_list_buckets",
      arguments: {},
    });
    const daveNames = (daveBuckets.body.result.structuredContent.buckets as any[]).map((b) => b.name);
    expect(daveNames).toEqual(["beta-secrets"]);
  });

  it("enforces Member MCP capabilities (upload, read, presigned URL, stream URL, integrity) + strict prefix sandbox & readonly lock", async () => {
    // 1. Bob (workspace uploader) tool catalog: file/media ops YES, bucket/workspace/user admin NO!
    const bobTools = await mcpRpc(baseURL, bobUploaderMcpToken, "tools/list");
    const bobNames = (bobTools.body.result.tools as any[]).map((t) => t.name);
    expect(bobNames).toContain("planefs_upload_object");
    expect(bobNames).toContain("planefs_read_object");
    expect(bobNames).toContain("planefs_create_presigned_url");
    expect(bobNames).toContain("planefs_create_stream_url");
    expect(bobNames).toContain("planefs_verify_object_integrity");
    expect(bobNames).not.toContain("planefs_create_bucket");
    expect(bobNames).not.toContain("planefs_delete_bucket");
    expect(bobNames).not.toContain("planefs_manage_workspace_member");
    expect(bobNames).not.toContain("planefs_list_users");

    // 2. Bob uploads a PNG image (base64) + reads it back + creates working S3 presigned URL + streaming URL!
    const pngBytes = Uint8Array.from([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 31, 21,
      196, 137, 0, 0, 0, 10, 73, 68, 65, 84, 120, 156, 99, 0, 1, 0, 0, 5, 0, 1, 13, 10, 45, 180, 0, 0, 0, 0, 73, 69,
      78, 68, 174, 66, 96, 130,
    ]);
    const uploadRes = await mcpRpc(baseURL, bobUploaderMcpToken, "tools/call", {
      name: "planefs_upload_object",
      arguments: {
        bucket: "acme-media",
        key: "uploads/banner.png",
        content: Buffer.from(pngBytes).toString("base64"),
        encoding: "base64",
      },
    });
    expect(uploadRes.body.result.isError).toBe(false);
    expect(uploadRes.body.result.structuredContent.contentType).toBe("image/png");

    // Create presigned GET URL via MCP & actually download the PNG through S3!
    const presignRes = await mcpRpc(baseURL, bobUploaderMcpToken, "tools/call", {
      name: "planefs_create_presigned_url",
      arguments: { bucket: "acme-media", key: "uploads/banner.png", method: "GET", expiresSeconds: 300 },
    });
    expect(presignRes.body.result.isError).toBe(false);
    const s3Fetch = await fetch(presignRes.body.result.structuredContent.url);
    expect(s3Fetch.status).toBe(200);
    expect(s3Fetch.headers.get("content-type")).toBe("image/png");
    expect(new Uint8Array(await s3Fetch.arrayBuffer())).toEqual(pngBytes);

    // Create streaming + thumbnail URL via MCP & verify thumbnail endpoint!
    const streamRes = await mcpRpc(baseURL, bobUploaderMcpToken, "tools/call", {
      name: "planefs_create_stream_url",
      arguments: { bucket: "acme-media", key: "uploads/banner.png" },
    });
    expect(streamRes.body.result.isError).toBe(false);
    const thumbFetch = await fetch(streamRes.body.result.structuredContent.thumbnailUrl);
    expect(thumbFetch.status).toBe(200);
    expect(thumbFetch.headers.get("content-type")).toBe("image/png");

    // Verify integrity via MCP
    const verifyRes = await mcpRpc(baseURL, bobUploaderMcpToken, "tools/call", {
      name: "planefs_verify_object_integrity",
      arguments: { bucket: "acme-media", key: "uploads/banner.png" },
    });
    expect(verifyRes.body.result.structuredContent.ok).toBe(true);

    // 3. Prefix-sandboxed token (`uploads/` ONLY): CAN read `uploads/banner.png`, CANNOT read `private/payroll.txt`!
    const sandboxOk = await mcpRpc(baseURL, bobSandboxedMcpToken, "tools/call", {
      name: "planefs_read_object",
      arguments: { bucket: "acme-media", key: "uploads/banner.png", encoding: "base64" },
    });
    expect(sandboxOk.body.result.isError).toBe(false);

    const sandboxBlockedMcp = await mcpRpc(baseURL, bobSandboxedMcpToken, "tools/call", {
      name: "planefs_read_object",
      arguments: { bucket: "acme-media", key: "private/payroll.txt" },
    });
    expect(sandboxBlockedMcp.body.error.code).toBe(-32003);

    // Sandbox ALSO enforced on direct `/_planefs/stream/*` endpoint (zero bypass)!
    const sandboxBlockedStream = await fetch(`${baseURL}/_planefs/stream/acme-media/private/payroll.txt`, {
      headers: { authorization: `Bearer ${bobSandboxedMcpToken}` },
    });
    expect(sandboxBlockedStream.status).toBe(401);

    // 4. Carol (readonly member + readOnly token): CAN read & presign GET, CANNOT upload or presign PUT!
    const carolTools = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/list");
    const carolNames = (carolTools.body.result.tools as any[]).map((t) => t.name);
    expect(carolNames).toContain("planefs_read_object");
    expect(carolNames).toContain("planefs_create_presigned_url");
    expect(carolNames).not.toContain("planefs_upload_object");
    expect(carolNames).not.toContain("planefs_delete_objects");

    const carolRead = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/call", {
      name: "planefs_read_object",
      arguments: { bucket: "acme-media", key: "private/payroll.txt" },
    });
    expect(carolRead.body.result.structuredContent.content).toBe("CONFIDENTIAL PAYROLL");

    const carolBlockedUpload = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/call", {
      name: "planefs_upload_object",
      arguments: { bucket: "acme-media", key: "uploads/hack.txt", content: "nope" },
    });
    expect(carolBlockedUpload.body.error.code).toBe(-32003);

    const carolBlockedPutPresign = await mcpRpc(baseURL, carolReadOnlyMcpToken, "tools/call", {
      name: "planefs_create_presigned_url",
      arguments: { bucket: "acme-media", key: "uploads/hack.txt", method: "PUT" },
    });
    expect(carolBlockedPutPresign.body.error.code).toBe(-32003);

    // Carol's cookie session ALSO cannot write via Management REST API!
    const carolRestUpload = await fetch(`${baseURL}/_planefs/api/v1/buckets/acme-media/object-content`, {
      method: "PUT",
      headers: { "content-type": "application/json", cookie: carolCookie },
      body: JSON.stringify({ key: "uploads/nope.txt", content: "blocked" }),
    });
    expect(carolRestUpload.status).toBe(403);
  });

  it("exposes complete OpenAPI 3.1 discovery, reverse-proxy JWKS URL, and full MCP parity for Telegram pools, Local Bot API nodes, logout_cloud, and KEK rotation", async () => {
    // 1. OpenAPI 3.1 discovery advertises all Telegram, upload, and processor routes and honors forwarded HTTPS origin
    const openapiRes = await fetch(`${baseURL}/_planefs/api/v1/openapi.json`, {
      headers: {
        "x-forwarded-proto": "https",
        "x-forwarded-host": "storage.example.com",
      },
    });
    expect(openapiRes.status).toBe(200);
    const openapi = (await openapiRes.json()) as any;
    expect(openapi.servers[0].url).toBe("https://storage.example.com/_planefs/api/v1");
    expect(openapi["x-planefs-mcp"].endpoint).toBe("https://storage.example.com/_planefs/mcp");
    for (const expectedPath of [
      "/uploads/initiate",
      "/uploads/presign-parts",
      "/uploads/complete",
      "/uploads/abort",
      "/telegram/pools",
      "/telegram/pools/{id}",
      "/telegram/bots/logout-cloud",
      "/telegram/channels/{id}/probe",
      "/admin/processor-nodes/{id}/probe",
      "/admin/processor-nodes/{id}",
      "/events",
    ]) {
      expect(openapi.paths[expectedPath]).toBeDefined();
    }

    // 2. GET /admin/processor-nodes returns reverse-proxy-aware HTTPS jwksUrl
    const procListRes = await fetch(`${baseURL}/_planefs/api/v1/admin/processor-nodes`, {
      headers: {
        cookie: adminCookie,
        "x-forwarded-proto": "https",
        "x-forwarded-host": "storage.example.com",
      },
    });
    expect(procListRes.status).toBe(200);
    const procList = (await procListRes.json()) as { jwksUrl: string };
    expect(procList.jwksUrl).toBe("https://storage.example.com/_planefs/api/auth/jwks");

    // 3. POST /objects/stream-url accepts canonical expiresSeconds and legacy expiresInSeconds
    const streamCompatRes = await fetch(`${baseURL}/_planefs/api/v1/objects/stream-url`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ bucket: "acme-media", key: "private/payroll.txt", expiresInSeconds: 1800 }),
    });
    expect(streamCompatRes.status).toBe(200);
    const streamCompat = (await streamCompatRes.json()) as { expiresSeconds: number; streamUrl: string };
    expect(streamCompat.expiresSeconds).toBe(1800);
    expect(streamCompat.streamUrl).toContain("/_planefs/stream/acme-media/private/payroll.txt");

    // 4. Seed a default storage pool & verify MCP planefs_list_telegram_pools returns effectiveChunkSizeBytes, transportMaxChunkBytes, transportKind
    await db.insert(sqliteSchema.storagePools).values({
      id: "pool_mcp_parity",
      name: "Primary Pool",
      scope: "system",
      organizationId: null,
      transportMode: "memory",
      chunkSizeBytes: 0,
      createdAt: Date.now(),
    });
    const poolsBefore = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_list_telegram_pools",
      arguments: {},
    });
    expect(poolsBefore.body.result.isError).toBe(false);
    const pool = poolsBefore.body.result.structuredContent.pools[0];
    expect(pool).toBeDefined();
    expect(typeof pool.effectiveChunkSizeBytes).toBe("number");
    expect(typeof pool.transportMaxChunkBytes).toBe("number");
    expect(pool.transportKind).toBe("memory");

    // Non-admin CANNOT invoke planefs_manage_telegram_pool(update_pool)
    const deniedUpdate = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_manage_telegram_pool",
      arguments: { action: "update_pool", poolId: pool.id, chunkSizeBytes: 8 * 1024 * 1024 },
    });
    expect(deniedUpdate.body.error.code).toBe(-32003);

    // Instance Admin CAN update pool name & chunkSizeBytes via MCP
    const updatedPool = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_manage_telegram_pool",
      arguments: { action: "update_pool", poolId: pool.id, name: "MCP Tuned Pool", chunkSizeBytes: 8 * 1024 * 1024 },
    });
    expect(updatedPool.body.result.isError).toBe(false);
    expect(updatedPool.body.result.structuredContent.ok).toBe(true);
    expect(updatedPool.body.result.structuredContent.name).toBe("MCP Tuned Pool");
    expect(updatedPool.body.result.structuredContent.chunkSizeBytes).toBe(8 * 1024 * 1024);
    expect(updatedPool.body.result.structuredContent.effectiveChunkSizeBytes).toBe(64 * 1024);

    // 5. MCP add_bot strips accidental leading 'bot' prefix, logout_cloud hits api.telegram.org/logOut,
    //    and planefs_manage_processor_nodes supports local-bot-api + CF Access secrets + probing
    const origFetch = globalThis.fetch;
    const externalCalls: string[] = [];
    let addedBotId = "";
    let addedNodeId = "";
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith(baseURL)) {
        return origFetch(input, init);
      }
      externalCalls.push(`${(init?.method ?? "GET").toUpperCase()} ${url}`);
      if (url === "https://api.telegram.org/bot5551234:MCP_TEST_SECRET_TOKEN/logOut") {
        return new Response(JSON.stringify({ ok: true, result: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.startsWith("https://local-bot-api.example.com/")) {
        return new Response(JSON.stringify({ ok: false, error_code: 404, description: "Not Found" }), {
          status: 404,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    try {
      const addBot = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_manage_telegram_pool",
        arguments: {
          action: "add_bot",
          poolId: pool.id,
          token: "bot5551234:MCP_TEST_SECRET_TOKEN",
          label: "MCP Prefix Bot",
        },
      });
      expect(addBot.body.result.isError).toBe(false);
      addedBotId = addBot.body.result.structuredContent.id;
      expect(addedBotId.startsWith("bot_")).toBe(true);

      // Verify stored tokenHint had leading "bot" stripped!
      const poolsWithBot = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_list_telegram_pools",
        arguments: {},
      });
      const storedBot = poolsWithBot.body.result.structuredContent.pools[0].bots.find((b: any) => b.id === addedBotId);
      expect(storedBot.tokenHint.startsWith("555123")).toBe(true);

      // Run logout_cloud via MCP
      const logoutRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_manage_telegram_pool",
        arguments: { action: "logout_cloud", botIds: [addedBotId] },
      });
      expect(logoutRes.body.result.isError).toBe(false);
      expect(logoutRes.body.result.structuredContent.ok).toBe(true);
      expect(logoutRes.body.result.structuredContent.migratedCount).toBe(1);
      expect(externalCalls).toContain("POST https://api.telegram.org/bot5551234:MCP_TEST_SECRET_TOKEN/logOut");

      // Add & probe local-bot-api node with CF Access secrets via MCP
      const addNode = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_manage_processor_nodes",
        arguments: {
          action: "add",
          name: "MCP Local Bot API",
          kind: "local-bot-api",
          baseUrl: "https://local-bot-api.example.com",
          maxChunkBytes: 64 * 1024 * 1024,
          cfAccessClientId: "cf-id-123",
          cfAccessClientSecret: "cf-secret-super-sensitive",
        },
      });
      expect(addNode.body.result.isError).toBe(false);
      addedNodeId = addNode.body.result.structuredContent.id;

      const listNodes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_manage_processor_nodes",
        arguments: { action: "list" },
      });
      const listedNode = listNodes.body.result.structuredContent.nodes.find((n: any) => n.id === addedNodeId);
      expect(listedNode.kind).toBe("local-bot-api");
      expect(listedNode.maxChunkBytes).toBe(64 * 1024 * 1024);
      expect(listedNode.hasCfAccessAuth).toBe(true);
      expect(JSON.stringify(listedNode)).not.toContain("cf-secret-super-sensitive");

      const probeNode = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_manage_processor_nodes",
        arguments: { action: "probe", nodeId: addedNodeId },
      });
      expect(probeNode.body.result.isError).toBe(false);
      expect(probeNode.body.result.structuredContent.ok).toBe(true);
      expect(probeNode.body.result.structuredContent.version).toBe("telegram-bot-api-local");

      // 6. MCP rotate_kek rotates users, orgs, telegram bots, s3 keys, processor CF Access creds, & gateway creds cleanly
      const rotateRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_run_maintenance",
        arguments: { action: "rotate_kek" },
      });
      expect(rotateRes.body.result.isError).toBe(false);
      expect(rotateRes.body.result.structuredContent.ok).toBe(true);
      expect(rotateRes.body.result.structuredContent.rotated).toBeGreaterThanOrEqual(8);

      // Re-run probe & logout_cloud after KEK rotation to prove rotated bot & processor secrets decrypt cleanly!
      const probeAfterRotate = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
        name: "planefs_manage_processor_nodes",
        arguments: { action: "probe", nodeId: addedNodeId },
      });
      expect(probeAfterRotate.body.result.structuredContent.ok).toBe(true);
    } finally {
      globalThis.fetch = origFetch;
      if (addedNodeId) {
        await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
          name: "planefs_manage_processor_nodes",
          arguments: { action: "delete", nodeId: addedNodeId },
        });
      }
      if (addedBotId) {
        await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
          name: "planefs_manage_telegram_pool",
          arguments: { action: "delete_bot", botId: addedBotId },
        });
      }
    }
  });

  it("enforces instantaneous live role demotion, instant ban revocation on MCP tokens, and verifies the ML-DSA-65 signed audit chain", async () => {
    // 1. Demote Alice from Workspace A `admin` -> `readonly`!
    const membersRes = await fetch(`${baseURL}/_planefs/api/v1/workspaces/${orgAId}/members`, {
      headers: { cookie: adminCookie },
    });
    const membersData = (await membersRes.json()) as { members: Array<{ id: string; userId: string }> };
    const aliceMember = membersData.members.find((m) => m.userId === aliceId)!;

    const demoteRes = await fetch(`${baseURL}/_planefs/api/v1/workspaces/${orgAId}/members/${aliceMember.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ role: "readonly" }),
    });
    expect(demoteRes.status).toBe(200);

    // Alice's ALREADY-ISSUED workspace_admin MCP token IMMEDIATELY loses bucket/member write rights!
    const aliceAfterDemote = await mcpRpc(baseURL, wsAdminAMcpToken, "tools/call", {
      name: "planefs_create_bucket",
      arguments: { name: "acme-unauthorized" },
    });
    expect(aliceAfterDemote.body.error.code).toBe(-32003);

    // 2. Ban Bob via Instance Admin MCP `planefs_manage_user` -> Bob's existing MCP token is IMMEDIATELY invalidated (401)!
    const banRes = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_manage_user",
      arguments: { action: "ban", userId: bobId, reason: "Compromised agent key" },
    });
    expect(banRes.body.result.structuredContent.banned).toBe(true);

    const bobAfterBan = await mcpRpc(baseURL, bobUploaderMcpToken, "tools/call", {
      name: "planefs_whoami",
      arguments: {},
    });
    expect(bobAfterBan.status).toBe(401);

    // 3. Verify the entire ML-DSA-65 post-quantum signed audit chain is 100% intact!
    const verifyAudit = await mcpRpc(baseURL, instanceAdminMcpToken, "tools/call", {
      name: "planefs_run_maintenance",
      arguments: { action: "verify_audit_chain" },
    });
    expect(verifyAudit.body.result.structuredContent.ok).toBe(true);
    expect(verifyAudit.body.result.structuredContent.brokenLinks).toBe(0);
    expect(verifyAudit.body.result.structuredContent.invalidSignatures).toBe(0);
    expect(verifyAudit.body.result.structuredContent.signedEntries).toBeGreaterThan(5);
    expect(carolId).toBeTruthy();
  });

  it("provisions instance_admin API gateway tokens with rate limiting disabled so FUSE/SMB bursts never hit 429 or 401", async () => {
    const gwRes = await fetch(`${baseURL}/_planefs/api/v1/tokens`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({
        name: "Fullstack Gateway Daemon Token",
        kind: "api",
        tier: "instance_admin",
      }),
    });
    expect(gwRes.status).toBe(201);
    const gwBody = (await gwRes.json()) as { token: { id: string }; secret: string };
    expect(gwBody.secret.startsWith("pfs_mgmt_")).toBe(true);

    // Verify SQLite apikey row has rate_limit_enabled = 0 for instance_admin API tokens,
    // while standard MCP tokens still carry the raised 6000/60s ceiling.
    const gwRow = sqlite
      .query("SELECT rate_limit_enabled, rate_limit_max FROM apikey WHERE id = ?")
      .get(gwBody.token.id) as { rate_limit_enabled: number; rate_limit_max: number | null };
    expect(gwRow.rate_limit_enabled).toBe(0);

    const mcpRow = sqlite
      .query("SELECT rate_limit_enabled, rate_limit_max FROM apikey WHERE prefix = 'pfs_mcp_' LIMIT 1")
      .get() as { rate_limit_enabled: number; rate_limit_max: number | null };
    expect(mcpRow.rate_limit_enabled).toBe(1);
    expect(mcpRow.rate_limit_max).toBe(6000);

    // Fire 260 consecutive requests (well past the old 240/60s cap) — every single one must return 200 OK!
    for (let i = 0; i < 260; i++) {
      const r = await fetch(`${baseURL}/_planefs/api/v1/whoami`, {
        headers: { authorization: `Bearer ${gwBody.secret}` },
      });
      expect(r.status).toBe(200);
    }
  });
});
