// Bucket CORS end to end: Management API (console) + S3 Put/Get/DeleteBucketCors + browser preflight / response headers
import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { GetBucketCorsCommand, PutBucketCorsCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import {
  applySqliteSchemaSync,
  createPlanefsApp,
  createS3AccessKeyRecord,
  deriveSigV4SigningKey,
  hmacSha256Hex,
  MemoryTelegramTransport,
  sha256Hex,
  sqliteSchema,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const AUTH_SECRET = "bucket-cors-console-test-better-auth-secret-32-chars-min";
const BUCKET = "ente-photos";

describe("Bucket CORS rules via the console API and the S3 gateway", () => {
  let sqlite: Database;
  let server: ReturnType<typeof Bun.serve>;
  let baseURL = "";
  let cookie = "";
  let s3: S3Client;
  let s3AccessKey = "";
  let s3SecretKey = "";

  const mgmt = (path: string, init?: RequestInit) =>
    fetch(`${baseURL}/_planefs/api/v1${path}`, {
      ...init,
      headers: { "content-type": "application/json", cookie, ...(init?.headers ?? {}) },
    });

  const preflight = (key: string, origin: string, method: string, headers?: string) =>
    fetch(`${baseURL}/${BUCKET}/${key}`, {
      method: "OPTIONS",
      headers: {
        origin,
        "access-control-request-method": method,
        ...(headers ? { "access-control-request-headers": headers } : {}),
      },
    });

  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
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
    }).app;

    const signup = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      // Unique client IP so Better Auth's sign-up rate limit (shared across suites in one run) doesn't trip.
      headers: { "content-type": "application/json", "x-forwarded-for": "10.240.7.1" },
      body: JSON.stringify({ name: "CORS Admin", email: "cors@planefs.dev", password: "CorsPassword2026!" }),
    });
    expect(signup.status).toBe(200);
    cookie = (signup.headers.get("set-cookie") ?? "").split(";")[0]!;

    const created = await mgmt("/buckets", { method: "POST", body: JSON.stringify({ name: BUCKET }) });
    expect(created.status).toBe(201);

    const [u] = await db.select().from(sqliteSchema.user).where(eq(sqliteSchema.user.email, "cors@planefs.dev"));
    const key = await createS3AccessKeyRecord({
      db,
      masterEncryptionKey: MASTER_KEY,
      userId: u!.id,
      ownerType: "user",
      label: "CORS test key",
      scopes: [{ bucket: "*", prefix: "*", actions: ["read", "write", "delete", "list", "admin"] }],
    });
    s3AccessKey = key.accessKeyId;
    s3SecretKey = key.secretAccessKey;
    s3 = new S3Client({
      region: "us-east-1",
      endpoint: baseURL,
      forcePathStyle: true,
      credentials: { accessKeyId: key.accessKeyId, secretAccessKey: key.secretAccessKey },
    });
  });

  afterAll(() => {
    server?.stop();
    sqlite?.close();
  });

  it("starts with no rules and rejects invalid rules with a field path", async () => {
    const empty = await mgmt(`/buckets/${BUCKET}/cors`);
    expect(empty.status).toBe(200);
    expect(await empty.json()).toEqual({ bucket: BUCKET, configured: false, rules: [] });

    for (const [rules, msg] of [
      [[{ AllowedOrigins: ["https://*.com"], AllowedMethods: ["GET"] }], "too broad"],
      [[{ AllowedOrigins: ["https://photos.example.com/"], AllowedMethods: ["GET"] }], "trailing"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: ["PATCH"] }], "PATCH"],
      [[], "at least one rule"],
    ] as const) {
      const res = await mgmt(`/buckets/${BUCKET}/cors`, { method: "PUT", body: JSON.stringify({ CORSRules: rules }) });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toContain(msg);
    }

    const patch = await mgmt(`/buckets/${BUCKET}`, { method: "PATCH", body: JSON.stringify({ corsJson: "[{\"AllowedOrigins\":[\"null\"],\"AllowedMethods\":[\"GET\"]}]" }) });
    expect(patch.status).toBe(400);
  });

  it("saves normalized rules from the console and serves them over S3 GetBucketCors", async () => {
    const res = await mgmt(`/buckets/${BUCKET}/cors`, {
      method: "PUT",
      body: JSON.stringify({
        CORSRules: [
          {
            ID: "ente-web",
            AllowedOrigins: ["https://Photos.Example.com", "https://*.example.org"],
            AllowedMethods: ["get", "HEAD", "PUT", "POST"],
            AllowedHeaders: ["*"],
            ExposeHeaders: ["ETag"],
            MaxAgeSeconds: 3000,
          },
          { AllowedOrigins: ["*"], AllowedMethods: ["GET"] },
        ],
      }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { configured: boolean; rules: Array<Record<string, unknown>> };
    expect(body.configured).toBe(true);
    expect(body.rules[0]!.AllowedOrigins).toEqual(["https://photos.example.com", "https://*.example.org"]);
    expect(body.rules[0]!.AllowedMethods).toEqual(["GET", "HEAD", "PUT", "POST"]);

    const listed = (await (await mgmt("/buckets")).json()) as { buckets: Array<{ name: string; corsJson?: string | null }> };
    expect(listed.buckets.find((b) => b.name === BUCKET)?.corsJson).toBeTruthy();

    const viaS3 = await s3.send(new GetBucketCorsCommand({ Bucket: BUCKET }));
    expect(viaS3.CORSRules?.[0]?.ID).toBe("ente-web");
    expect(viaS3.CORSRules?.[0]?.AllowedOrigins).toEqual(["https://photos.example.com", "https://*.example.org"]);
    expect(viaS3.CORSRules?.[0]?.MaxAgeSeconds).toBe(3000);
  });

  it("answers browser preflights only for allowed origins, methods and headers", async () => {
    const ok = await preflight("photo.jpg", "https://photos.example.com", "PUT", "content-type, authorization, x-amz-date");
    expect(ok.status).toBe(204);
    expect(ok.headers.get("access-control-allow-origin")).toBe("https://photos.example.com");
    expect(ok.headers.get("access-control-allow-methods")).toBe("GET, HEAD, PUT, POST");
    expect(ok.headers.get("access-control-allow-headers")).toBe("content-type, authorization, x-amz-date");
    expect(ok.headers.get("access-control-max-age")).toBe("3000");
    expect(ok.headers.get("vary")).toContain("Origin");

    const sub = await preflight("photo.jpg", "https://a.b.example.org", "POST");
    expect(sub.status).toBe(204);
    expect(sub.headers.get("access-control-allow-origin")).toBe("https://a.b.example.org");

    // The "*" rule only allows GET
    const anyGet = await preflight("photo.jpg", "https://random.test", "GET");
    expect(anyGet.status).toBe(204);
    expect(anyGet.headers.get("access-control-allow-origin")).toBe("*");

    for (const [origin, method] of [
      ["https://random.test", "PUT"],
      ["https://example.org", "PUT"],
      ["https://evilexample.org", "PUT"],
      ["https://photos.example.com.evil.test", "PUT"],
      ["https://photos.example.com", "DELETE"],
    ] as const) {
      const denied = await preflight("photo.jpg", origin, method);
      expect(denied.status).toBe(403);
      expect(denied.headers.get("access-control-allow-origin")).toBeNull();
      expect(denied.headers.get("vary")).toContain("Origin");
      expect(denied.headers.get("vary")).toContain("Access-Control-Request-Method");
    }
  });

  it("adds Access-Control-Allow-Origin to the real upload response (presigned PUT)", async () => {
    const url = await getSignedUrl(s3, new PutObjectCommand({ Bucket: BUCKET, Key: "upload.bin" }), { expiresIn: 300 });
    const put = await fetch(url, { method: "PUT", headers: { origin: "https://photos.example.com" }, body: "hello" });
    expect(put.status).toBe(200);
    expect(put.headers.get("access-control-allow-origin")).toBe("https://photos.example.com");
    expect(put.headers.get("access-control-expose-headers")).toContain("ETag");

    const other = await getSignedUrl(s3, new PutObjectCommand({ Bucket: BUCKET, Key: "upload2.bin" }), { expiresIn: 300 });
    const blocked = await fetch(other, { method: "PUT", headers: { origin: "https://random.test" }, body: "hello" });
    expect(blocked.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("validates S3 PutBucketCors with the same rules", async () => {
    let failed: unknown = null;
    try {
      await s3.send(
        new PutBucketCorsCommand({
          Bucket: BUCKET,
          CORSConfiguration: { CORSRules: [{ AllowedOrigins: ["https://*example.com"], AllowedMethods: ["GET"] }] },
        }),
      );
    } catch (err) {
      failed = err;
    }
    expect((failed as { $metadata?: { httpStatusCode?: number } })?.$metadata?.httpStatusCode).toBe(400);

    // Previous rules are untouched
    const still = (await (await mgmt(`/buckets/${BUCKET}/cors`)).json()) as { rules: unknown[] };
    expect(still.rules).toHaveLength(2);

    // Malformed / XXE XML returns 400 MalformedXML instead of 500 InternalError
    const signedPutCors = async (rawXml: string) => {
      const targetUrl = new URL(`${baseURL}/${BUCKET}?cors`);
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, "0");
      const dateStamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}`;
      const amzDate = `${dateStamp}T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}Z`;
      const payloadHash = await sha256Hex(new TextEncoder().encode(rawXml));
      const scope = `${dateStamp}/us-east-1/s3/aws4_request`;
      const canonicalHeaders = `host:${targetUrl.host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
      const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
      const canonicalReq = `PUT\n/${BUCKET}\ncors=\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
      const sts = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${await sha256Hex(canonicalReq)}`;
      const signingKey = await deriveSigV4SigningKey(s3SecretKey, dateStamp, "us-east-1", "s3");
      const signature = await hmacSha256Hex(signingKey, sts);
      return fetch(targetUrl.toString(), {
        method: "PUT",
        headers: {
          "content-type": "application/xml",
          "x-amz-content-sha256": payloadHash,
          "x-amz-date": amzDate,
          authorization: `AWS4-HMAC-SHA256 Credential=${s3AccessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
        },
        body: rawXml,
      });
    };

    const xxeRes = await signedPutCors(
      `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><CORSConfiguration/>`,
    );
    expect(xxeRes.status).toBe(400);
    expect(await xxeRes.text()).toContain("<Code>MalformedXML</Code>");

    // Missing <CORSConfiguration> root also returns 400 MalformedXML
    const badRootRes = await signedPutCors(`<?xml version="1.0"?><WrongRoot/>`);
    expect(badRootRes.status).toBe(400);
    expect(await badRootRes.text()).toContain("<Code>MalformedXML</Code>");
  });

  it("removes rules from the console and treats empty legacy [] consistently as unconfigured", async () => {
    const del = await mgmt(`/buckets/${BUCKET}/cors`, { method: "DELETE" });
    expect(del.status).toBe(200);
    expect(((await del.json()) as { configured: boolean }).configured).toBe(false);
    const after = (await (await mgmt(`/buckets/${BUCKET}/cors`)).json()) as { configured: boolean; rules: unknown[] };
    expect(after).toEqual({ bucket: BUCKET, configured: false, rules: [] });

    // Legacy empty "[]" row behaves identically to unconfigured (permissive fallback with Vary: Origin)
    sqlite.query("UPDATE buckets SET cors_json = '[]' WHERE name = ?").run(BUCKET);
    const fallbackPreflight = await preflight("photo.jpg", "https://any.example.test", "PUT", "content-type");
    expect(fallbackPreflight.status).toBe(204);
    expect(fallbackPreflight.headers.get("access-control-allow-origin")).toBe("https://any.example.test");
    expect(fallbackPreflight.headers.get("vary")).toContain("Origin");
    sqlite.query("UPDATE buckets SET cors_json = NULL WHERE name = ?").run(BUCKET);
  });

  it("validates corsJson in MCP planefs_update_bucket for both JSON string and object payloads", async () => {
    const tokenRes = await mgmt("/tokens", {
      method: "POST",
      body: JSON.stringify({ name: "CORS MCP", kind: "mcp", tier: "instance_admin" }),
    });
    expect(tokenRes.status).toBe(201);
    const mcpToken = ((await tokenRes.json()) as { secret: string }).secret;

    const callMcp = (corsJson: unknown) =>
      fetch(`${baseURL}/_planefs/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${mcpToken}`,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "planefs_update_bucket", arguments: { bucket: BUCKET, corsJson } },
        }),
      });

    // Rejects invalid wildcard via MCP
    const bad = await callMcp(JSON.stringify([{ AllowedOrigins: ["https://*.com"], AllowedMethods: ["GET"] }]));
    const badJson = (await bad.json()) as { result?: { isError?: boolean }; error?: { message?: string } };
    expect(badJson.error || badJson.result?.isError).toBeTruthy();

    // Accepts structured object/array as well as JSON string
    const okObj = await callMcp([{ AllowedOrigins: ["https://Photos.Example.com"], AllowedMethods: ["get"] }]);
    expect(okObj.status).toBe(200);
    const okObjJson = (await okObj.json()) as { result?: { isError?: boolean } };
    expect(okObjJson.result?.isError).toBeFalsy();

    const stored = (await (await mgmt(`/buckets/${BUCKET}/cors`)).json()) as {
      configured: boolean;
      rules: Array<{ AllowedOrigins: string[]; AllowedMethods: string[] }>;
    };
    expect(stored.configured).toBe(true);
    expect(stored.rules[0]!.AllowedOrigins).toEqual(["https://photos.example.com"]);
    expect(stored.rules[0]!.AllowedMethods).toEqual(["GET"]);

    // Clears via null
    const cleared = await callMcp(null);
    expect(cleared.status).toBe(200);
    expect(((await (await mgmt(`/buckets/${BUCKET}/cors`)).json()) as { configured: boolean }).configured).toBe(false);
  });
});
