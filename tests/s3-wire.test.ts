import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CopyObjectCommand,
  CreateBucketCommand,
  CreateMultipartUploadCommand,
  DeleteBucketCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetBucketCorsCommand,
  GetBucketLocationCommand,
  GetBucketPolicyCommand,
  GetBucketTaggingCommand,
  GetBucketVersioningCommand,
  GetObjectCommand,
  GetObjectTaggingCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  ListBucketsCommand,
  ListMultipartUploadsCommand,
  ListObjectsCommand,
  ListObjectsV2Command,
  ListObjectVersionsCommand,
  ListPartsCommand,
  PutBucketCorsCommand,
  PutBucketPolicyCommand,
  PutBucketTaggingCommand,
  PutBucketVersioningCommand,
  PutObjectCommand,
  PutObjectTaggingCommand,
  S3Client,
  UploadPartCommand,
  UploadPartCopyCommand,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import {
  applySqliteSchemaSync,
  createS3AccessKeyRecord,
  createS3Handler,
  createPlanefsApp,
  decodeAwsChunkedPayload,
  hmacSha256Hex,
  md5Hex,
  MemoryTelegramTransport,
  randomBytes,
  sha256Hex,
  sqliteSchema,
  deriveSigV4SigningKey,
  EMPTY_SHA256_HEX,
} from "@planefs/core";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const AUTH_SECRET = "s3-conformance-test-better-auth-secret-32-chars";

let server: ReturnType<typeof Bun.serve>;
let endpoint: string;
let s3: S3Client;
let transport: MemoryTelegramTransport;
let accessKeyId: string;
let secretAccessKey: string;
let sqlite: Database;
let engineRef: ReturnType<typeof createPlanefsApp>["engine"];

describe("Full S3 Protocol Compatibility Suite (@aws-sdk/client-s3 v3 2025/2026 + Wire Contracts)", () => {
  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    const db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    // Small 64 KiB max chunk size in test to exercise real multi-chunk Telegram slicing!
    transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });

    let baseUrlHolder = "http://127.0.0.1:0";
    const { app, engine } = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL: "http://127.0.0.1:9199",
      authSecret: AUTH_SECRET,
      masterEncryptionKey: MASTER_KEY,
      s3Region: "us-east-1",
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
    engineRef = engine;

    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (req) => app.fetch(req),
    });
    baseUrlHolder = `http://127.0.0.1:${server.port}`;
    endpoint = baseUrlHolder;

    // Bootstrap admin user via Better Auth
    const signup = await fetch(`${endpoint}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "S3 Tester", email: "s3@planefs.dev", password: "TestPassword123!" }),
    });
    expect(signup.status).toBe(200);
    const [u] = await db.select().from(sqliteSchema.user).where(eq(sqliteSchema.user.email, "s3@planefs.dev"));
    const keyRec = await createS3AccessKeyRecord({
      db,
      masterEncryptionKey: MASTER_KEY,
      userId: u!.id,
      ownerType: "user",
      label: "SDK Test Key",
      scopes: [{ bucket: "*", prefix: "*", actions: ["read", "write", "delete", "list", "admin"] }],
    });
    accessKeyId = keyRec.accessKeyId;
    secretAccessKey = keyRec.secretAccessKey;

    // Use modern AWS SDK v3 with default requestChecksumCalculation (WHEN_SUPPORTED -> CRC32!)
    s3 = new S3Client({
      region: "us-east-1",
      endpoint,
      forcePathStyle: true,
      credentials: { accessKeyId, secretAccessKey },
    });
  });

  afterAll(() => {
    server?.stop();
    sqlite?.close();
  });

  it("handles Bucket lifecycle, HeadBucket region header, Location, CORS, Tagging, and Bucket Policy", async () => {
    await s3.send(new CreateBucketCommand({ Bucket: "alpha-bucket" }));
    const listRes = await s3.send(new ListBucketsCommand({}));
    expect(listRes.Buckets?.map((b) => b.Name)).toContain("alpha-bucket");

    const headRes = await s3.send(new HeadBucketCommand({ Bucket: "alpha-bucket" }));
    expect(headRes.$metadata.httpStatusCode).toBe(200);

    const locRes = await s3.send(new GetBucketLocationCommand({ Bucket: "alpha-bucket" }));
    expect(locRes.$metadata.httpStatusCode).toBe(200);

    await s3.send(
      new PutBucketCorsCommand({
        Bucket: "alpha-bucket",
        CORSConfiguration: {
          CORSRules: [{ AllowedOrigins: ["https://app.example.com"], AllowedMethods: ["GET", "PUT"], AllowedHeaders: ["*"] }],
        },
      }),
    );
    const corsRes = await s3.send(new GetBucketCorsCommand({ Bucket: "alpha-bucket" }));
    expect(corsRes.CORSRules?.[0]?.AllowedOrigins).toContain("https://app.example.com");

    await s3.send(
      new PutBucketTaggingCommand({
        Bucket: "alpha-bucket",
        Tagging: { TagSet: [{ Key: "env", Value: "prod" }] },
      }),
    );
    const tagRes = await s3.send(new GetBucketTaggingCommand({ Bucket: "alpha-bucket" }));
    expect(tagRes.TagSet?.[0]).toEqual({ Key: "env", Value: "prod" });
  });

  it("stores small objects inline and multi-chunk objects encrypted in Telegram with exact Range, Conditional, Metadata, and Tag support", async () => {
    // 1. Small inline object (< 16 KiB) -> 0 Telegram uploads!
    const uploadsBeforeInline = transport.uploadCount;
    const smallBody = new TextEncoder().encode("hello planefs inline!");
    const putSmall = await s3.send(
      new PutObjectCommand({
        Bucket: "alpha-bucket",
        Key: "docs/hello.txt",
        Body: smallBody,
        ContentType: "text/plain",
        Metadata: { author: "encore", project: "planefs" },
        Tagging: "tier=hot&team=core",
      }),
    );
    expect(transport.uploadCount).toBe(uploadsBeforeInline);
    expect(putSmall.ETag).toBe(`"${await md5Hex(smallBody)}"`);

    // 2. Large object (150 KiB > 64 KiB test chunk size) -> splits into 3 encrypted Telegram chunks!
    const largeBody = randomBytes(150 * 1024);
    const uploadsBeforeLarge = transport.uploadCount;
    const putLarge = await s3.send(
      new PutObjectCommand({
        Bucket: "alpha-bucket",
        Key: "media/video.bin",
        Body: largeBody,
        ContentType: "application/octet-stream",
        ChecksumAlgorithm: "CRC32",
      }),
    );
    expect(transport.uploadCount - uploadsBeforeLarge).toBe(3);
    expect(putLarge.ETag).toBe(`"${await md5Hex(largeBody)}"`);

    // 3. Full GET + ChecksumMode ENABLED
    const getLarge = await s3.send(
      new GetObjectCommand({ Bucket: "alpha-bucket", Key: "media/video.bin", ChecksumMode: "ENABLED" }),
    );
    const downloaded = await getLarge.Body!.transformToByteArray();
    expect(downloaded).toEqual(largeBody);
    expect(getLarge.ChecksumCRC32).toBeTruthy();

    // 4. Cross-chunk HTTP Range request (bytes=50000-130000 spans chunks 0, 1, 2!)
    const rangeGet = await s3.send(
      new GetObjectCommand({ Bucket: "alpha-bucket", Key: "media/video.bin", Range: "bytes=50000-130000" }),
    );
    const rangeBytes = await rangeGet.Body!.transformToByteArray();
    expect(rangeBytes).toEqual(largeBody.subarray(50000, 130001));
    expect(rangeGet.ContentRange).toBe(`bytes 50000-130000/${largeBody.length}`);

    // 5. HeadObject metadata & 404 empty body check
    const head = await s3.send(new HeadObjectCommand({ Bucket: "alpha-bucket", Key: "docs/hello.txt" }));
    expect(head.Metadata?.author).toBe("encore");
    const rawHead404 = await fetch(`${endpoint}/alpha-bucket/does-not-exist`, { method: "HEAD" });
    expect(await rawHead404.text()).toBe("");

    // 6. Object Tagging GET/PUT
    const objTags = await s3.send(new GetObjectTaggingCommand({ Bucket: "alpha-bucket", Key: "docs/hello.txt" }));
    expect(objTags.TagSet?.length).toBe(2);
    await s3.send(
      new PutObjectTaggingCommand({
        Bucket: "alpha-bucket",
        Key: "docs/hello.txt",
        Tagging: { TagSet: [{ Key: "updated", Value: "yes" }] },
      }),
    );

    // 7. Conditional Writes (If-None-Match: * MUST fail 412 when key exists!)
    await expect(
      s3.send(
        new PutObjectCommand({
          Bucket: "alpha-bucket",
          Key: "docs/hello.txt",
          Body: new TextEncoder().encode("overwrite"),
          IfNoneMatch: "*",
        }),
      ),
    ).rejects.toThrow();

    // 8. Conditional Read (If-None-Match matching ETag -> 304 Not Modified)
    const raw304 = await fetch(
      await getSignedUrl(s3, new GetObjectCommand({ Bucket: "alpha-bucket", Key: "docs/hello.txt" }), { expiresIn: 60 }),
      { headers: { "if-none-match": putSmall.ETag! } },
    );
    expect(raw304.status).toBe(304);
  });

  it("performs O(1) ZERO-COPY CopyObject & CompleteMultipartUpload + UploadPartCopy without re-uploading to Telegram", async () => {
    // 1. Zero-copy CopyObject of the 150 KiB multi-chunk object!
    const uploadsBeforeCopy = transport.uploadCount;
    const copyRes = await s3.send(
      new CopyObjectCommand({
        Bucket: "alpha-bucket",
        Key: "media/video-copy.bin",
        CopySource: "alpha-bucket/media/video.bin",
      }),
    );
    expect(copyRes.CopyObjectResult?.ETag).toBeTruthy();
    expect(transport.uploadCount).toBe(uploadsBeforeCopy); // STRICTLY ZERO TELEGRAM UPLOADS!

    const orig = await (await s3.send(new GetObjectCommand({ Bucket: "alpha-bucket", Key: "media/video.bin" }))).Body!.transformToByteArray();
    const copied = await (await s3.send(new GetObjectCommand({ Bucket: "alpha-bucket", Key: "media/video-copy.bin" }))).Body!.transformToByteArray();
    expect(copied).toEqual(orig);

    // 2. Full Multipart Upload (5 MiB part 1 + 100 KiB part 2 -> tests 5 MiB S3 rule + zero-copy Complete!)
    const part1 = randomBytes(5 * 1024 * 1024);
    const part2 = randomBytes(100 * 1024);
    const init = await s3.send(
      new CreateMultipartUploadCommand({ Bucket: "alpha-bucket", Key: "big/archive.tar", ContentType: "application/x-tar" }),
    );
    expect(init.UploadId).toBeTruthy();

    const listMp = await s3.send(new ListMultipartUploadsCommand({ Bucket: "alpha-bucket" }));
    expect(listMp.Uploads?.some((u) => u.UploadId === init.UploadId)).toBe(true);

    const up1 = await s3.send(
      new UploadPartCommand({ Bucket: "alpha-bucket", Key: "big/archive.tar", UploadId: init.UploadId!, PartNumber: 1, Body: part1 }),
    );
    const up2 = await s3.send(
      new UploadPartCommand({ Bucket: "alpha-bucket", Key: "big/archive.tar", UploadId: init.UploadId!, PartNumber: 2, Body: part2 }),
    );

    const listedParts = await s3.send(
      new ListPartsCommand({ Bucket: "alpha-bucket", Key: "big/archive.tar", UploadId: init.UploadId! }),
    );
    expect(listedParts.Parts?.length).toBe(2);

    const uploadsBeforeComplete = transport.uploadCount;
    const comp = await s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: "alpha-bucket",
        Key: "big/archive.tar",
        UploadId: init.UploadId!,
        MultipartUpload: {
          Parts: [
            { PartNumber: 1, ETag: up1.ETag },
            { PartNumber: 2, ETag: up2.ETag },
          ],
        },
      }),
    );
    // ZERO Telegram re-uploads during CompleteMultipartUpload!
    expect(transport.uploadCount).toBe(uploadsBeforeComplete);
    expect(comp.ETag?.endsWith('-2"')).toBe(true);

    // Verify reassembled tail range crosses part 1 -> part 2 boundary seamlessly!
    const tailRange = await s3.send(
      new GetObjectCommand({
        Bucket: "alpha-bucket",
        Key: "big/archive.tar",
        Range: `bytes=${part1.length - 1024}-${part1.length + 1023}`,
      }),
    );
    const tailBytes = await tailRange.Body!.transformToByteArray();
    const expectedTail = new Uint8Array(2048);
    expectedTail.set(part1.subarray(part1.length - 1024), 0);
    expectedTail.set(part2.subarray(0, 1024), 1024);
    expect(tailBytes).toEqual(expectedTail);

    // 3. UploadPartCopy (with byte range) + AbortMultipartUpload
    const init2 = await s3.send(new CreateMultipartUploadCommand({ Bucket: "alpha-bucket", Key: "big/aborted.bin" }));
    const upCopy = await s3.send(
      new UploadPartCopyCommand({
        Bucket: "alpha-bucket",
        Key: "big/aborted.bin",
        UploadId: init2.UploadId!,
        PartNumber: 1,
        CopySource: "alpha-bucket/media/video.bin",
        CopySourceRange: "bytes=100-50099",
      }),
    );
    expect(upCopy.CopyPartResult?.ETag).toBeTruthy();
    await s3.send(new AbortMultipartUploadCommand({ Bucket: "alpha-bucket", Key: "big/aborted.bin", UploadId: init2.UploadId! }));
  });

  it("supports ListObjectsV2, ListObjects v1, Versioning, Presigned URLs, Bucket Policies, and Batch DeleteObjects (2025 CRC32)", async () => {
    const v2 = await s3.send(new ListObjectsV2Command({ Bucket: "alpha-bucket", Delimiter: "/" }));
    expect(v2.CommonPrefixes?.map((c) => c.Prefix)).toEqual(["big/", "docs/", "media/"]);

    const v1 = await s3.send(new ListObjectsCommand({ Bucket: "alpha-bucket", Prefix: "docs/" }));
    expect(v1.Contents?.some((o) => o.Key === "docs/hello.txt")).toBe(true);

    // Presigned PUT & GET
    const putUrl = await getSignedUrl(
      s3,
      new PutObjectCommand({ Bucket: "alpha-bucket", Key: "public/note.txt", ContentType: "text/plain" }),
      { expiresIn: 300 },
    );
    const putResp = await fetch(putUrl, { method: "PUT", body: "presigned-ok" });
    expect(putResp.status).toBe(200);

    // Bucket Policy allowing anonymous GET on public/*
    await s3.send(
      new PutBucketPolicyCommand({
        Bucket: "alpha-bucket",
        Policy: JSON.stringify({
          Version: "2012-10-17",
          Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::alpha-bucket/public/*" }],
        }),
      }),
    );
    const policyRes = await s3.send(new GetBucketPolicyCommand({ Bucket: "alpha-bucket" }));
    expect(policyRes.Policy).toContain("public/*");

    const anonGet = await fetch(`${endpoint}/alpha-bucket/public/note.txt`);
    expect(anonGet.status).toBe(200);
    expect(await anonGet.text()).toBe("presigned-ok");

    // Versioning + DeleteMarkers
    await s3.send(new PutBucketVersioningCommand({ Bucket: "alpha-bucket", VersioningConfiguration: { Status: "Enabled" } }));
    const verStatus = await s3.send(new GetBucketVersioningCommand({ Bucket: "alpha-bucket" }));
    expect(verStatus.Status).toBe("Enabled");
    await s3.send(new PutObjectCommand({ Bucket: "alpha-bucket", Key: "ver/file.txt", Body: new TextEncoder().encode("v1") }));
    await s3.send(new PutObjectCommand({ Bucket: "alpha-bucket", Key: "ver/file.txt", Body: new TextEncoder().encode("v2") }));
    await s3.send(new DeleteObjectCommand({ Bucket: "alpha-bucket", Key: "ver/file.txt" }));
    const versions = await s3.send(new ListObjectVersionsCommand({ Bucket: "alpha-bucket", Prefix: "ver/" }));
    expect(versions.Versions?.length).toBe(2);
    expect(versions.DeleteMarkers?.length).toBe(1);

    // Batch DeleteObjects (uses AWS SDK v3 2025+ default CRC32 without Content-MD5!)
    const delBatch = await s3.send(
      new DeleteObjectsCommand({
        Bucket: "alpha-bucket",
        Delete: { Objects: [{ Key: "docs/hello.txt" }, { Key: "media/video-copy.bin" }] },
      }),
    );
    expect(delBatch.Deleted?.length).toBe(2);
  });

  it("decodes and cryptographically verifies STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER wire framing", async () => {
    const signingKey = await deriveSigV4SigningKey("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20261228", "us-east-1", "s3");
    const amzDate = "20261228T100000Z";
    const scope = "20261228/us-east-1/s3/aws4_request";
    const seedSig = "0".repeat(64);
    const payload = new TextEncoder().encode("hello streaming trailer world!");

    const chunk1Sig = await hmacSha256Hex(
      signingKey,
      `AWS4-HMAC-SHA256-PAYLOAD\n${amzDate}\n${scope}\n${seedSig}\n${EMPTY_SHA256_HEX}\n${await sha256Hex(payload)}`,
    );
    const chunk0Sig = await hmacSha256Hex(
      signingKey,
      `AWS4-HMAC-SHA256-PAYLOAD\n${amzDate}\n${scope}\n${chunk1Sig}\n${EMPTY_SHA256_HEX}\n${EMPTY_SHA256_HEX}`,
    );
    const trailerLine = "x-amz-checksum-crc32:AAAAAA==\n";
    const trailerSig = await hmacSha256Hex(
      signingKey,
      `AWS4-HMAC-SHA256-TRAILER\n${amzDate}\n${scope}\n${chunk0Sig}\n${await sha256Hex(trailerLine)}`,
    );

    const wireStr = `${payload.length.toString(16)};chunk-signature=${chunk1Sig}\r\nhello streaming trailer world!\r\n0;chunk-signature=${chunk0Sig}\r\nx-amz-checksum-crc32:AAAAAA==\r\nx-amz-trailer-signature:${trailerSig}\r\n\r\n`;
    const decoded = await decodeAwsChunkedPayload(new TextEncoder().encode(wireStr), {
      mode: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
      amzDate,
      credentialScope: scope,
      seedSignature: seedSig,
      signingKey,
    });
    expect(new TextDecoder().decode(decoded.body)).toBe("hello streaming trailer world!");
    expect(decoded.trailers["x-amz-checksum-crc32"]).toBe("AAAAAA==");

    // Tampered trailer signature MUST fail!
    const badWire = wireStr.replace(trailerSig, "f".repeat(64));
    await expect(
      decodeAwsChunkedPayload(new TextEncoder().encode(badWire), {
        mode: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
        amzDate,
        credentialScope: scope,
        seedSignature: seedSig,
        signingKey,
      }),
    ).rejects.toThrow();
  });

  it("shards large multi-chunk objects with D1-safe batching and streams full, ranged, and partNumber downloads accurately", async () => {
    // 64 KiB per chunk (transport.maxChunkBytes in test suite) -> 8 MiB creates 128 distinct Telegram chunks
    // (128 * 10 = 1,280 SQL bind vars -> exercises 16 D1-safe batched inserts of 8 rows!)
    const chunkSize = transport.maxChunkBytes;
    const totalSize = 8 * 1024 * 1024;
    const expectedChunks = Math.ceil(totalSize / chunkSize);
    const bigPayload = new Uint8Array(totalSize);
    for (let i = 0; i < totalSize; i++) bigPayload[i] = (i * 31 + (i >> 8)) & 0xff;
    const expectedSha = await sha256Hex(bigPayload);

    const beforeUploads = transport.uploadCount;
    await s3.send(
      new PutObjectCommand({
        Bucket: "alpha-bucket",
        Key: "sharded/128-chunks.bin",
        Body: bigPayload,
      }),
    );
    expect(transport.uploadCount - beforeUploads).toBe(expectedChunks);

    // 1. Streaming full GET reassembles all 128 chunks bit-for-bit
    const fullRes = await s3.send(new GetObjectCommand({ Bucket: "alpha-bucket", Key: "sharded/128-chunks.bin" }));
    const fullBytes = await fullRes.Body!.transformToByteArray();
    expect(fullBytes.length).toBe(totalSize);
    expect(await sha256Hex(fullBytes)).toBe(expectedSha);

    // 2. Arbitrary Range spanning exactly 4 chunks (chunks 10..13) without touching the other 124 chunks!
    const rangeStart = 10 * chunkSize + 777;
    const rangeEnd = 13 * chunkSize + 1234;
    const beforeDownloads = transport.downloadCount;
    const rangeRes = await s3.send(
      new GetObjectCommand({
        Bucket: "alpha-bucket",
        Key: "sharded/128-chunks.bin",
        Range: `bytes=${rangeStart}-${rangeEnd}`,
      }),
    );
    const rangeBytes = await rangeRes.Body!.transformToByteArray();
    expect(rangeBytes).toEqual(bigPayload.subarray(rangeStart, rangeEnd + 1));
    // Only 4 overlapping chunks touched out of 128!
    expect(transport.downloadCount - beforeDownloads).toBe(4);

    // 3. Part-number read on multipart object (big/archive.tar has 2 parts)
    const part2Res = await s3.send(
      new GetObjectCommand({
        Bucket: "alpha-bucket",
        Key: "big/archive.tar",
        PartNumber: 2,
      }),
    );
    const part2Bytes = await part2Res.Body!.transformToByteArray();
    expect(part2Bytes.length).toBe(100 * 1024);
  });

  it("supports all media formats, video/audio seeking, HEAD partNumber, 416 Content-Range, 304/CORS/CORP, and SigV4 Presigned POST natively in S3", async () => {
    await s3.send(new CreateBucketCommand({ Bucket: "media-s3" }));

    // 1. Upload diverse media (image, video, audio, HLS, PDF, 3D model, font, subtitle, RAW) without explicit Content-Type
    const pngBytes = Uint8Array.from([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 31, 21,
      196, 137, 0, 0, 0, 10, 73, 68, 65, 84, 120, 156, 99, 0, 1, 0, 0, 5, 0, 1, 13, 10, 45, 180, 0, 0, 0, 0, 73, 69,
      78, 68, 174, 66, 96, 130,
    ]);
    const mediaSamples: Array<{ key: string; expectedMime: string; bytes: Uint8Array }> = [
      { key: "photos/hero.png", expectedMime: "image/png", bytes: pngBytes },
      { key: "photos/hdr.avif", expectedMime: "image/avif", bytes: randomBytes(2048) },
      { key: "photos/vector.svg", expectedMime: "image/svg+xml", bytes: new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"/>') },
      { key: "photos/iphone.heic", expectedMime: "image/heic", bytes: randomBytes(1024) },
      { key: "photos/camera.dng", expectedMime: "image/x-adobe-dng", bytes: randomBytes(1024) },
      { key: "audio/track.flac", expectedMime: "audio/flac", bytes: randomBytes(80 * 1024) },
      { key: "hls/master.m3u8", expectedMime: "application/vnd.apple.mpegurl", bytes: new TextEncoder().encode("#EXTM3U\nseg.m4s\n") },
      { key: "docs/guide.pdf", expectedMime: "application/pdf", bytes: new TextEncoder().encode("%PDF-1.7\n%%EOF\n") },
      { key: "models/scene.glb", expectedMime: "model/gltf-binary", bytes: new TextEncoder().encode("glTF-BIN") },
      { key: "fonts/sans.woff2", expectedMime: "font/woff2", bytes: randomBytes(512) },
      { key: "subs/en.vtt", expectedMime: "text/vtt; charset=utf-8", bytes: new TextEncoder().encode("WEBVTT\n\n") },
    ];

    for (const item of mediaSamples) {
      await s3.send(new PutObjectCommand({ Bucket: "media-s3", Key: item.key, Body: item.bytes }));
      const head = await s3.send(new HeadObjectCommand({ Bucket: "media-s3", Key: item.key }));
      expect(head.ContentType).toBe(item.expectedMime);
      expect(head.AcceptRanges).toBe("bytes");
    }

    // 2. Multi-chunk 4K-style video via S3 Multipart Upload + HEAD ?partNumber=2 + Timestamp Seeking + If-Range + 416 Content-Range
    const vidPart1 = randomBytes(5 * 1024 * 1024);
    const vidPart2 = randomBytes(256 * 1024);
    const mpInit = await s3.send(new CreateMultipartUploadCommand({ Bucket: "media-s3", Key: "movies/film.mp4" }));
    const mp1 = await s3.send(
      new UploadPartCommand({ Bucket: "media-s3", Key: "movies/film.mp4", UploadId: mpInit.UploadId!, PartNumber: 1, Body: vidPart1 }),
    );
    const mp2 = await s3.send(
      new UploadPartCommand({ Bucket: "media-s3", Key: "movies/film.mp4", UploadId: mpInit.UploadId!, PartNumber: 2, Body: vidPart2 }),
    );
    await s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: "media-s3",
        Key: "movies/film.mp4",
        UploadId: mpInit.UploadId!,
        MultipartUpload: { Parts: [{ PartNumber: 1, ETag: mp1.ETag }, { PartNumber: 2, ETag: mp2.ETag }] },
      }),
    );

    const headVid = await s3.send(new HeadObjectCommand({ Bucket: "media-s3", Key: "movies/film.mp4" }));
    expect(headVid.ContentType).toBe("video/mp4");
    expect(headVid.PartsCount).toBe(2);

    // HEAD ?partNumber=2 MUST return 206 Partial Content with exact part length & Content-Range!
    const headPart2Url = await getSignedUrl(
      s3,
      new HeadObjectCommand({ Bucket: "media-s3", Key: "movies/film.mp4", PartNumber: 2 }),
      { expiresIn: 120 },
    );
    const headPart2Res = await fetch(headPart2Url, { method: "HEAD" });
    expect(headPart2Res.status).toBe(206);
    expect(headPart2Res.headers.get("content-length")).toBe(String(vidPart2.length));
    expect(headPart2Res.headers.get("content-range")).toBe(
      `bytes ${vidPart1.length}-${vidPart1.length + vidPart2.length - 1}/${vidPart1.length + vidPart2.length}`,
    );

    // Presigned S3 GET URL: suffix moov seek, mid-file If-Range seek, stale If-Range fallback, 416 Content-Range, & CORS/CORP/CSP!
    const vidUrl = await getSignedUrl(
      s3,
      new GetObjectCommand({
        Bucket: "media-s3",
        Key: "movies/film.mp4",
        ResponseContentDisposition: 'inline; filename="film.mp4"',
        ResponseCacheControl: "private, max-age=3600",
      }),
      { expiresIn: 300 },
    );
    const totalVidLen = vidPart1.length + vidPart2.length;

    // MP4 moov tail seek via S3 Presigned URL touches ONLY 1 chunk!
    const dlBefore = transport.downloadCount;
    const moovRes = await fetch(vidUrl, {
      headers: { Range: "bytes=-32768", Origin: "https://player.example.com" },
    });
    expect(moovRes.status).toBe(206);
    expect(moovRes.headers.get("content-type")).toBe("video/mp4");
    expect(moovRes.headers.get("content-disposition")).toContain("inline");
    expect(moovRes.headers.get("access-control-allow-origin")).toBe("*");
    expect(moovRes.headers.get("access-control-expose-headers")).toContain("Content-Range");
    expect(moovRes.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
    expect(moovRes.headers.get("content-security-policy")).toContain("font-src 'self' data:");
    expect(new Uint8Array(await moovRes.arrayBuffer())).toEqual(vidPart2.subarray(vidPart2.length - 32768));
    expect(transport.downloadCount - dlBefore).toBe(1);

    // Matching If-Range seek -> 206
    const seekRes = await fetch(vidUrl, {
      headers: { Range: "bytes=100000-165535", "If-Range": headVid.ETag! },
    });
    expect(seekRes.status).toBe(206);
    expect(new Uint8Array(await seekRes.arrayBuffer())).toEqual(vidPart1.subarray(100000, 165536));

    // Stale If-Range -> falls back to full 200 OK (entire 5.25 MiB movie!)
    const staleIfRange = await fetch(vidUrl, {
      headers: { Range: "bytes=0-100", "If-Range": '"wrong-etag"' },
    });
    expect(staleIfRange.status).toBe(200);
    expect(staleIfRange.headers.get("content-range")).toBeNull();
    const staleBody = new Uint8Array(await staleIfRange.arrayBuffer());
    expect(staleBody.length).toBe(totalVidLen);
    expect(staleBody.subarray(0, 64)).toEqual(vidPart1.subarray(0, 64));
    expect(staleBody.subarray(totalVidLen - 64)).toEqual(vidPart2.subarray(vidPart2.length - 64));

    // Out-of-bounds Range -> 416 InvalidRange WITH RFC 9110 Content-Range: bytes */<total> header!
    const oobRes = await fetch(vidUrl, { headers: { Range: "bytes=999999999-" } });
    expect(oobRes.status).toBe(416);
    expect(oobRes.headers.get("content-range")).toBe(`bytes */${totalVidLen}`);

    // 304 Not Modified on Presigned Image GET preserves CORS headers!
    const imgUrl = await getSignedUrl(s3, new GetObjectCommand({ Bucket: "media-s3", Key: "photos/hero.png" }), { expiresIn: 120 });
    const imgFirst = await fetch(imgUrl, { headers: { Origin: "https://gallery.example.com" } });
    expect(imgFirst.status).toBe(200);
    expect(imgFirst.headers.get("content-type")).toBe("image/png");
    expect(imgFirst.headers.get("access-control-allow-origin")).toBe("*");
    const img304 = await fetch(imgUrl, {
      headers: { "If-None-Match": imgFirst.headers.get("etag")!, Origin: "https://gallery.example.com" },
    });
    expect(img304.status).toBe(304);
    expect(img304.headers.get("access-control-allow-origin")).toBe("*");

    // 3. Browser Direct Upload via S3 SigV4 Presigned POST (POST /{bucket} multipart/form-data)!
    const dateStamp = "20261228";
    const amzDate = `${dateStamp}T120000Z`;
    const credential = `${accessKeyId}/${dateStamp}/us-east-1/s3/aws4_request`;
    const policyJson = JSON.stringify({
      expiration: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      conditions: [
        { bucket: "media-s3" },
        ["starts-with", "$key", "uploads/"],
        ["content-length-range", 1, 1024 * 1024],
        { "x-amz-algorithm": "AWS4-HMAC-SHA256" },
        { "x-amz-credential": credential },
        { "x-amz-date": amzDate },
      ],
    });
    const policyB64 = Buffer.from(policyJson, "utf8").toString("base64");
    const signingKey = await deriveSigV4SigningKey(secretAccessKey, dateStamp, "us-east-1", "s3");
    const postSig = await hmacSha256Hex(signingKey, policyB64);

    const form = new FormData();
    form.set("key", "uploads/${filename}");
    form.set("policy", policyB64);
    form.set("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
    form.set("X-Amz-Credential", credential);
    form.set("X-Amz-Date", amzDate);
    form.set("X-Amz-Signature", postSig);
    form.set("success_action_status", "201");
    form.set("x-amz-meta-source", "browser-post");
    form.set("file", new File([pngBytes], "avatar.png", { type: "application/octet-stream" }));

    const postRes = await fetch(`${endpoint}/media-s3`, { method: "POST", body: form });
    expect(postRes.status).toBe(201);
    const postXml = await postRes.text();
    expect(postXml).toContain("<Key>uploads/avatar.png</Key>");

    const uploadedAvatar = await s3.send(new GetObjectCommand({ Bucket: "media-s3", Key: "uploads/avatar.png" }));
    expect(uploadedAvatar.ContentType).toBe("image/png");
    expect(uploadedAvatar.Metadata?.source).toBe("browser-post");
    expect(await uploadedAvatar.Body!.transformToByteArray()).toEqual(pngBytes);

    // Tampered Presigned POST signature MUST be rejected with 403!
    const badForm = new FormData();
    badForm.set("key", "uploads/evil.png");
    badForm.set("policy", policyB64);
    badForm.set("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
    badForm.set("X-Amz-Credential", credential);
    badForm.set("X-Amz-Date", amzDate);
    badForm.set("X-Amz-Signature", "0".repeat(64));
    badForm.set("file", new File([pngBytes], "evil.png"));
    const badPostRes = await fetch(`${endpoint}/media-s3`, { method: "POST", body: badForm });
    expect(badPostRes.status).toBe(403);

    // 4. Cloudflare Free S3 Presigned GET open-ended `Range: bytes=0-` adaptive sliding 206 window!
    const cfFreeS3Handler = createS3Handler({
      engine: engineRef,
      masterEncryptionKey: MASTER_KEY,
      region: "us-east-1",
      deploymentProfile: "cloudflare-free",
      openRangeWindowBytes: 1024 * 1024, // 1 MiB window test on 5.25 MiB video
    });
    const cfFreeServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (req) => cfFreeS3Handler({ req: { raw: req } } as any),
    });
    try {
      const cfFreeS3 = new S3Client({
        region: "us-east-1",
        endpoint: `http://127.0.0.1:${cfFreeServer.port}`,
        forcePathStyle: true,
        credentials: { accessKeyId, secretAccessKey },
      });
      const cfVidUrl = await getSignedUrl(
        cfFreeS3,
        new GetObjectCommand({ Bucket: "media-s3", Key: "movies/film.mp4" }),
        { expiresIn: 120 },
      );
      const win1 = await fetch(cfVidUrl, { headers: { Range: "bytes=0-" } });
      expect(win1.status).toBe(206);
      expect(win1.headers.get("content-range")).toBe(`bytes 0-${1024 * 1024 - 1}/${totalVidLen}`);
      expect(new Uint8Array(await win1.arrayBuffer())).toEqual(vidPart1.subarray(0, 1024 * 1024));
    } finally {
      cfFreeServer.stop(true);
    }
  });

  it("maps Telegram FloodWait cleanly to S3 503 SlowDown + Retry-After header", async () => {
    await s3.send(new CreateBucketCommand({ Bucket: "flood-bucket" }));
    transport.injectedFloodWaitSeconds = 7;
    const putUrl = await getSignedUrl(
      s3,
      new PutObjectCommand({ Bucket: "flood-bucket", Key: "big-trigger.bin" }),
      { expiresIn: 60 },
    );
    const resp = await fetch(putUrl, { method: "PUT", body: randomBytes(32 * 1024) });
    expect(resp.status).toBe(503);
    expect(resp.headers.get("retry-after")).toBe("7");
    expect(await resp.text()).toContain("<Code>SlowDown</Code>");

    // Follow-up request while all bots are cooling down MUST ALSO return 503 SlowDown (never 500)!
    const resp2 = await fetch(putUrl, { method: "PUT", body: randomBytes(32 * 1024) });
    expect(resp2.status).toBe(503);
    expect(Number(resp2.headers.get("retry-after") || "0")).toBeGreaterThanOrEqual(1);

    // Clean up empty bucket deletion
    await s3.send(new DeleteBucketCommand({ Bucket: "flood-bucket" }));
  });
});
