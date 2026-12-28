// End-to-End Video & Audio Streaming, Seeking, HLS Rewriting, Partial-Frame PFENC1, & Token Scope Test Suite
import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  applySqliteSchemaSync,
  createPlanefsApp,
  decryptPfenc1PartialFrames,
  detectMediaKind,
  encryptChunkPfenc1,
  generateRandomKeyBytes,
  MemoryTelegramTransport,
  planPfenc1CipherRange,
  resolveStreamingContentType,
  rewriteHlsPlaylistWithToken,
  sha256Hex,
  sqliteSchema,
  PFENC1_FRAME_SIZE,
  PFENC1_HEADER_SIZE,
} from "@planefs/core";
import { drizzle } from "drizzle-orm/bun-sqlite";

const MASTER_KEY = "b7a1f3c5d9e2041688aa55cc33ee117799bb44dd22ff006688aa55cc33ee1177";
const AUTH_SECRET = "stream-test-better-auth-secret-32-chars-minimum-0123456789abcdef";

describe("Media Streaming, Timestamp Seeking, HLS Rewriting, & Partial PFENC1 Frame Decryption", () => {
  let sqlite: Database;
  let db: any;
  let transport: MemoryTelegramTransport;
  let server: ReturnType<typeof Bun.serve>;
  let cfFreeServer: ReturnType<typeof Bun.serve>;
  let baseURL: string;
  let cfFreeBaseURL: string;
  let adminCookie = "";
  let movieBytes: Uint8Array;
  let flacBytes: Uint8Array;

  beforeAll(async () => {
    sqlite = new Database(":memory:");
    applySqliteSchemaSync((stmt) => sqlite.exec(stmt));
    db = drizzle(sqlite, { schema: sqliteSchema.fullSchemaSqlite });
    transport = new MemoryTelegramTransport({ maxChunkBytes: 64 * 1024 });

    let dockerApp: ReturnType<typeof createPlanefsApp>["app"];
    let cfFreeApp: ReturnType<typeof createPlanefsApp>["app"];

    server = Bun.serve({ port: 0, fetch: (req) => dockerApp.fetch(req) });
    cfFreeServer = Bun.serve({ port: 0, fetch: (req) => cfFreeApp.fetch(req) });
    baseURL = `http://127.0.0.1:${server.port}`;
    cfFreeBaseURL = `http://127.0.0.1:${cfFreeServer.port}`;

    const dockerCreated = createPlanefsApp({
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
        maxSingleRequestBytes: 5 * 1024 * 1024 * 1024,
        recommendedPartSizeBytes: 16 * 1024 * 1024,
        databaseDialect: "sqlite",
        transportMode: "memory",
      },
      transport,
    });
    dockerApp = dockerCreated.app;

    // Second app sharing same DB/transport simulating Cloudflare Free ONLY (triggers adaptive 206 windowing!)
    const cfFreeCreated = createPlanefsApp({
      db,
      dialect: "sqlite",
      authSchema: sqliteSchema.authSchemaSqlite,
      baseURL: cfFreeBaseURL,
      authSecret: AUTH_SECRET,
      masterEncryptionKey: MASTER_KEY,
      deploymentProfile: "cloudflare-free",
      capabilities: {
        hasD1: true,
        hasDurableObjects: true,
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
    cfFreeApp = cfFreeCreated.app;

    // Bootstrap Super Admin & create media bucket
    const signup = await fetch(`${baseURL}/_planefs/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Stream Admin",
        email: "stream@planefs.dev",
        password: "StreamPassword2026!",
      }),
    });
    expect(signup.status).toBe(200);
    adminCookie = (signup.headers.get("set-cookie") ?? "").split(";")[0]!;

    const bktRes = await fetch(`${baseURL}/_planefs/api/v1/buckets`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "cinema-vault" }),
    });
    expect(bktRes.status).toBe(201);

    // Put a 1.25 MiB synthetic movie (20 encrypted 64 KiB Telegram chunks) directly via engine
    const [bucketRow] = await db.select().from(sqliteSchema.buckets);
    movieBytes = new Uint8Array(1_310_720);
    for (let i = 0; i < movieBytes.length; i++) movieBytes[i] = (i * 19 + (i >> 7)) & 0xff;
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "movies/feature-film.mp4",
      body: movieBytes,
      contentType: "application/octet-stream", // intentionally generic to test auto video/mp4 inference!
    });

    // Put a lossless audio track uploaded with generic octet-stream
    flacBytes = new Uint8Array(262_144);
    for (let i = 0; i < flacBytes.length; i++) flacBytes[i] = (i * 7 + 42) & 0xff;
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "music/symphony-lossless.flac",
      body: flacBytes,
      contentType: "application/octet-stream",
    });

    // Put a private multi-file HLS folder + an unrelated secret folder to verify strict prefix token scoping!
    const masterM3u8 = [
      "#EXTM3U",
      "#EXT-X-VERSION:6",
      '#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="English",URI="en.vtt"',
      '#EXT-X-STREAM-INF:BANDWIDTH=4500000,RESOLUTION=1920x1080,SUBTITLES="subs"',
      "1080p.m3u8",
    ].join("\n");
    const variantM3u8 = [
      "#EXTM3U",
      "#EXT-X-TARGETDURATION:6",
      '#EXT-X-MAP:URI="init.mp4"',
      "#EXTINF:6.0,",
      "seg_0001.m4s",
      "#EXT-X-ENDLIST",
    ].join("\n");

    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "hls/ep01/master.m3u8",
      body: new TextEncoder().encode(masterM3u8),
      contentType: "application/octet-stream",
    });
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "hls/ep01/1080p.m3u8",
      body: new TextEncoder().encode(variantM3u8),
      contentType: "application/vnd.apple.mpegurl",
    });
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "hls/ep01/init.mp4",
      body: new TextEncoder().encode("MP4-INIT-SEGMENT-BYTES"),
      contentType: "video/mp4",
    });
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "hls/ep01/seg_0001.m4s",
      body: new TextEncoder().encode("FMP4-VIDEO-SEGMENT-0001"),
      contentType: "application/octet-stream",
    });
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "hls/ep01/en.vtt",
      body: new TextEncoder().encode("WEBVTT\n\n00:00:01.000 --> 00:00:04.000\nHello from PlaneFS!\n"),
      contentType: "application/octet-stream",
    });
    await dockerCreated.engine.putObject({
      bucket: bucketRow,
      key: "hls/ep02/private-other.mp4",
      body: new TextEncoder().encode("TOP-SECRET-OTHER-EPISODE"),
      contentType: "video/mp4",
    });
  });

  afterAll(() => {
    server.stop(true);
    cfFreeServer.stop(true);
    sqlite.close();
  });

  it("infers accurate RFC streaming MIME types for video, audio, HLS/DASH, and subtitle formats", () => {
    expect(resolveStreamingContentType("movies/test.mp4", "application/octet-stream")).toBe("video/mp4");
    expect(resolveStreamingContentType("movies/test.mkv", "application/octet-stream")).toBe("video/x-matroska");
    expect(resolveStreamingContentType("movies/test.webm", "")).toBe("video/webm");
    expect(resolveStreamingContentType("live/master.m3u8", "application/octet-stream")).toBe("application/vnd.apple.mpegurl");
    expect(resolveStreamingContentType("live/seg.m4s", "application/octet-stream")).toBe("video/iso.segment");
    expect(resolveStreamingContentType("live/manifest.mpd", "application/octet-stream")).toBe("application/dash+xml");
    expect(resolveStreamingContentType("music/song.flac", "application/octet-stream")).toBe("audio/flac");
    expect(resolveStreamingContentType("music/song.opus", "application/octet-stream")).toBe("audio/opus");
    expect(resolveStreamingContentType("music/song.mp3", "application/octet-stream")).toBe("audio/mpeg");
    expect(resolveStreamingContentType("subs/en.vtt", "application/octet-stream")).toBe("text/vtt; charset=utf-8");
    // Images, PDFs, 3D models, & Web fonts
    expect(resolveStreamingContentType("photos/hero.webp", "application/octet-stream")).toBe("image/webp");
    expect(resolveStreamingContentType("photos/hdr.avif", "application/octet-stream")).toBe("image/avif");
    expect(resolveStreamingContentType("photos/logo.svg", "application/octet-stream")).toBe("image/svg+xml");
    expect(resolveStreamingContentType("photos/iphone.heic", "application/octet-stream")).toBe("image/heic");
    expect(resolveStreamingContentType("photos/raw.dng", "application/octet-stream")).toBe("image/x-adobe-dng");
    expect(resolveStreamingContentType("docs/manual.pdf", "application/octet-stream")).toBe("application/pdf");
    expect(resolveStreamingContentType("assets/avatar.glb", "application/octet-stream")).toBe("model/gltf-binary");
    expect(resolveStreamingContentType("fonts/geist.woff2", "application/octet-stream")).toBe("font/woff2");
    expect(detectMediaKind("photos/hero.webp")).toBe("image");
    expect(detectMediaKind("docs/manual.pdf")).toBe("pdf");
    expect(detectMediaKind("assets/avatar.glb")).toBe("model");
  });

  it("decrypts arbitrary partial PFENC1 frames using ONLY 32B header + target ciphertext frames", async () => {
    const dek = generateRandomKeyBytes();
    const ctx = { tenantId: "u1", bucketId: "b1", objectId: "v1", chunkIndex: 2 };
    const plain = new Uint8Array(300_000);
    for (let i = 0; i < plain.length; i++) plain[i] = (i * 29 + 7) & 0xff;
    const enc = await encryptChunkPfenc1(dek, plain, ctx, PFENC1_FRAME_SIZE);

    const start = 131_000; // crosses 64 KiB frame boundary
    const end = 210_500;
    const plan = planPfenc1CipherRange(start, end, plain.length, PFENC1_FRAME_SIZE);
    const header32 = enc.ciphertext.subarray(0, PFENC1_HEADER_SIZE);
    const partialFrames = enc.ciphertext.subarray(plan.cipherStart, plan.cipherEnd + 1);

    const decrypted = await decryptPfenc1PartialFrames({
      dekBytes: dek,
      header32,
      partialCipherFrames: partialFrames,
      plaintextTotalSize: plain.length,
      ctx,
      rangeStart: start,
      rangeEndInclusive: end,
    });
    expect(decrypted).toEqual(plain.subarray(start, end + 1));

    // Tampered partial frame MUST fail AES-256-GCM authentication!
    const badFrames = partialFrames.slice();
    badFrames[50] ^= 0xff;
    await expect(
      decryptPfenc1PartialFrames({
        dekBytes: dek,
        header32,
        partialCipherFrames: badFrames,
        plaintextTotalSize: plain.length,
        ctx,
        rangeStart: start,
        rangeEndInclusive: end,
      }),
    ).rejects.toThrow();
  });

  it("streams multi-chunk video & lossless audio with exact timestamp seeking, moov suffix Range, If-Range, and prefetch", async () => {
    // 1. Unauthenticated stream request MUST be rejected
    const unauth = await fetch(`${baseURL}/_planefs/stream/cinema-vault/movies/feature-film.mp4`);
    expect(unauth.status).toBe(401);

    // 2. Mint signed streaming URL for movie (works in VLC/MPV/Browser without cookies!)
    const mintRes = await fetch(`${baseURL}/_planefs/api/v1/objects/stream-url`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ bucket: "cinema-vault", key: "movies/feature-film.mp4", expiresSeconds: 3600 }),
    });
    expect(mintRes.status).toBe(200);
    const mint = (await mintRes.json()) as {
      streamUrl: string;
      contentType: string;
      vlcCommand: string;
      mpvCommand: string;
    };
    expect(mint.contentType).toBe("video/mp4");
    expect(mint.vlcCommand).toContain("vlc ");
    expect(mint.mpvCommand).toContain("mpv ");

    // 3. HEAD probe (Safari / VLC / Chrome initial probe)
    const head = await fetch(mint.streamUrl, { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(head.headers.get("accept-ranges")).toBe("bytes");
    expect(head.headers.get("content-type")).toBe("video/mp4");
    expect(head.headers.get("content-length")).toBe(String(movieBytes.length));
    expect(head.headers.get("access-control-expose-headers")).toContain("Content-Range");
    const etag = head.headers.get("etag")!;
    expect(etag).toBeTruthy();

    // 4. Suffix Range (`bytes=-65536` — MP4 moov atom at end of file!) touches ONLY the final chunk!
    const dlBeforeMoov = transport.downloadCount;
    const moov = await fetch(mint.streamUrl, { headers: { Range: "bytes=-65536" } });
    expect(moov.status).toBe(206);
    expect(moov.headers.get("content-range")).toBe(
      `bytes ${movieBytes.length - 65536}-${movieBytes.length - 1}/${movieBytes.length}`,
    );
    const moovBuf = new Uint8Array(await moov.arrayBuffer());
    expect(moovBuf).toEqual(movieBytes.subarray(movieBytes.length - 65536));
    expect(transport.downloadCount - dlBeforeMoov).toBe(1);

    // 5. Jump to middle timestamp (`Range: bytes=600000-750000` + matching `If-Range: <etag>`)
    const seek = await fetch(mint.streamUrl, {
      headers: { Range: "bytes=600000-750000", "If-Range": etag },
    });
    expect(seek.status).toBe(206);
    expect(seek.headers.get("content-range")).toBe(`bytes 600000-750000/${movieBytes.length}`);
    expect(new Uint8Array(await seek.arrayBuffer())).toEqual(movieBytes.subarray(600000, 750001));

    // 6. Stale `If-Range` MUST fall back to full 200 OK per RFC 9110!
    const staleSeek = await fetch(mint.streamUrl, {
      headers: { Range: "bytes=600000-750000", "If-Range": '"stale-etag-mismatch"' },
    });
    expect(staleSeek.status).toBe(200);
    const fullStale = new Uint8Array(await staleSeek.arrayBuffer());
    expect(await sha256Hex(fullStale)).toBe(await sha256Hex(movieBytes));

    // 7. Adaptive open-ended Range window (`?window=1048576` simulates Cloudflare Free sliding 206 window!)
    const openWindow = await fetch(`${mint.streamUrl}&window=1048576`, {
      headers: { Range: "bytes=0-" },
    });
    expect(openWindow.status).toBe(206);
    expect(openWindow.headers.get("content-range")).toBe(`bytes 0-1048575/${movieBytes.length}`);
    expect(new Uint8Array(await openWindow.arrayBuffer())).toEqual(movieBytes.subarray(0, 1048576));

    // 8. Out-of-bounds Range -> 416 Range Not Satisfiable
    const oob = await fetch(mint.streamUrl, { headers: { Range: "bytes=99999999-" } });
    expect(oob.status).toBe(416);

    // 9. Lossless FLAC music streaming via authenticated session cookie with auto audio/flac MIME!
    const flacRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/music/symphony-lossless.flac`, {
      headers: { cookie: adminCookie, Range: "bytes=10000-29999" },
    });
    expect(flacRes.status).toBe(206);
    expect(flacRes.headers.get("content-type")).toBe("audio/flac");
    expect(new Uint8Array(await flacRes.arrayBuffer())).toEqual(flacBytes.subarray(10000, 30000));
  });

  it("rewrites private HLS (.m3u8) playlists with prefix-scoped stream tokens and blocks sibling folder escape", async () => {
    // Unit verify HLS tag & segment rewriting preserves external URLs
    const sample = '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\nseg1.ts\nhttps://cdn.example.com/ext.ts';
    const rw = rewriteHlsPlaylistWithToken(sample, "tok123");
    expect(rw).toContain('#EXT-X-MAP:URI="init.mp4?token=tok123"');
    expect(rw).toContain("seg1.ts?token=tok123");
    expect(rw).toContain("https://cdn.example.com/ext.ts");

    // Mint ONE single stream URL for private HLS master playlist
    const mintRes = await fetch(`${baseURL}/_planefs/api/v1/objects/stream-url`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ bucket: "cinema-vault", key: "hls/ep01/master.m3u8" }),
    });
    expect(mintRes.status).toBe(200);
    const mint = (await mintRes.json()) as { streamUrl: string; isHls: boolean; folderScoped: boolean };
    expect(mint.isHls).toBe(true);
    expect(mint.folderScoped).toBe(true);

    // Fetch master.m3u8 -> verify relative variant playlist + subtitle URIs are auto-tokenized!
    const masterRes = await fetch(mint.streamUrl);
    expect(masterRes.status).toBe(200);
    expect(masterRes.headers.get("content-type")).toBe("application/vnd.apple.mpegurl");
    const masterText = await masterRes.text();
    const token = new URL(mint.streamUrl).searchParams.get("token")!;
    expect(masterText).toContain(`URI="en.vtt?token=${encodeURIComponent(token)}"`);
    expect(masterText).toContain(`1080p.m3u8?token=${encodeURIComponent(token)}`);

    // Follow rewritten variant playlist -> verify #EXT-X-MAP + seg_0001.m4s work without cookies!
    const variantRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/hls/ep01/1080p.m3u8?token=${encodeURIComponent(token)}`);
    expect(variantRes.status).toBe(200);
    const variantText = await variantRes.text();
    expect(variantText).toContain(`URI="init.mp4?token=${encodeURIComponent(token)}"`);
    expect(variantText).toContain(`seg_0001.m4s?token=${encodeURIComponent(token)}`);

    // Fetch segment & subtitle using that same prefix-scoped token!
    const segRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/hls/ep01/seg_0001.m4s?token=${encodeURIComponent(token)}`);
    expect(segRes.status).toBe(200);
    expect(segRes.headers.get("content-type")).toBe("video/iso.segment");
    expect(await segRes.text()).toBe("FMP4-VIDEO-SEGMENT-0001");

    const subRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/hls/ep01/en.vtt?token=${encodeURIComponent(token)}`);
    expect(subRes.status).toBe(200);
    expect(subRes.headers.get("content-type")).toBe("text/vtt; charset=utf-8");
    expect(await subRes.text()).toContain("Hello from PlaneFS!");

    // SECURITY CHECK: Attempting to use ep01's token to read ep02 MUST fail with 403!
    const escapeRes = await fetch(
      `${baseURL}/_planefs/stream/cinema-vault/hls/ep02/private-other.mp4?token=${encodeURIComponent(token)}`,
    );
    expect(escapeRes.status).toBe(403);
  });

  it("supports direct programmatic API streaming via Better Auth x-api-key header on both minting and stream endpoints", async () => {
    // Create a Better Auth REST API Key (`pfs_mgmt_...`)
    const keyRes = await fetch(`${baseURL}/_planefs/api/auth/api-key/create`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ name: "Backend Media App" }),
    });
    expect(keyRes.status).toBe(200);
    const keyJson = (await keyRes.json()) as { key: string };
    expect(keyJson.key.startsWith("pfs_mgmt_")).toBe(true);

    // 1. Mint a streaming URL programmatically using ONLY `x-api-key` (no cookies!)
    const mintRes = await fetch(`${baseURL}/_planefs/api/v1/objects/stream-url`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": keyJson.key },
      body: JSON.stringify({ bucket: "cinema-vault", key: "music/symphony-lossless.flac", expiresSeconds: 3600 }),
    });
    expect(mintRes.status).toBe(200);
    const mint = (await mintRes.json()) as { streamUrl: string; contentType: string };
    expect(mint.contentType).toBe("audio/flac");

    // 2. Stream directly using ONLY `x-api-key` + HTTP Range (no extra mint step needed!)
    const directRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/music/symphony-lossless.flac`, {
      headers: { "x-api-key": keyJson.key, Range: "bytes=0-4095" },
    });
    expect(directRes.status).toBe(206);
    expect(directRes.headers.get("content-type")).toBe("audio/flac");
    expect(directRes.headers.get("content-range")).toBe(`bytes 0-4095/${flacBytes.length}`);
    expect(new Uint8Array(await directRes.arrayBuffer())).toEqual(flacBytes.subarray(0, 4096));
  });

  it("serves images, thumbnails (?thumb=1), PDFs, 3D models, 304 ETag caching, and ?download=1 attachments across any media", async () => {
    const [bucketRow] = await db.select().from(sqliteSchema.buckets);
    // Minimal valid 1x1 PNG bytes uploaded intentionally as generic octet-stream!
    const pngBytes = Uint8Array.from([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 31, 21,
      196, 137, 0, 0, 0, 10, 73, 68, 65, 84, 120, 156, 99, 0, 1, 0, 0, 5, 0, 1, 13, 10, 45, 180, 0, 0, 0, 0, 73, 69,
      78, 68, 174, 66, 96, 130,
    ]);
    const pdfBytes = new TextEncoder().encode("%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n");
    const glbBytes = new TextEncoder().encode("glTF-BINARY-3D-ASSET");

    const uploadViaApi = async (key: string, data: Uint8Array) => {
      const presignRes = await fetch(`${baseURL}/_planefs/api/v1/objects/presign`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie: adminCookie },
        body: JSON.stringify({ bucket: bucketRow.name, key, method: "PUT" }),
      });
      const { url } = (await presignRes.json()) as { url: string };
      const put = await fetch(url, { method: "PUT", headers: { "content-type": "application/octet-stream" }, body: data });
      expect(put.status).toBe(200);
    };

    await uploadViaApi("gallery/cover.png", pngBytes);
    await uploadViaApi("docs/handbook.pdf", pdfBytes);
    await uploadViaApi("models/spaceship.glb", glbBytes);

    // 1. Mint image stream URL -> returns mediaKind, thumbnailUrl, downloadUrl, contentType=image/png!
    const mintImg = await fetch(`${baseURL}/_planefs/api/v1/objects/stream-url`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: adminCookie },
      body: JSON.stringify({ bucket: "cinema-vault", key: "gallery/cover.png" }),
    });
    expect(mintImg.status).toBe(200);
    const imgMeta = (await mintImg.json()) as {
      streamUrl: string;
      thumbnailUrl: string;
      downloadUrl: string;
      mediaKind: string;
      contentType: string;
    };
    expect(imgMeta.mediaKind).toBe("image");
    expect(imgMeta.contentType).toBe("image/png");
    expect(imgMeta.thumbnailUrl).toContain("thumb=1");
    expect(imgMeta.downloadUrl).toContain("download=1");

    // 2. Fetch image + verify 24h Cache-Control, X-Planefs-Media-Kind, ETag, and 304 Not Modified!
    const imgRes = await fetch(imgMeta.streamUrl);
    expect(imgRes.status).toBe(200);
    expect(imgRes.headers.get("content-type")).toBe("image/png");
    expect(imgRes.headers.get("x-planefs-media-kind")).toBe("image");
    expect(imgRes.headers.get("cache-control")).toContain("max-age=86400");
    expect(new Uint8Array(await imgRes.arrayBuffer())).toEqual(pngBytes);

    const img304 = await fetch(imgMeta.streamUrl, {
      headers: { "If-None-Match": imgRes.headers.get("etag")! },
    });
    expect(img304.status).toBe(304);

    // 3. Thumbnail URL returns exact renderable PNG for web images, and SVG placeholder for non-image media
    const thumbPng = await fetch(imgMeta.thumbnailUrl);
    expect(thumbPng.status).toBe(200);
    expect(thumbPng.headers.get("content-type")).toBe("image/png");
    expect(new Uint8Array(await thumbPng.arrayBuffer())).toEqual(pngBytes);

    const thumbPdf = await fetch(`${baseURL}/_planefs/stream/cinema-vault/docs/handbook.pdf?thumb=1`, {
      headers: { cookie: adminCookie },
    });
    expect(thumbPdf.status).toBe(200);
    expect(thumbPdf.headers.get("content-type")).toContain("image/svg+xml");
    expect(await thumbPdf.text()).toContain("PDF");

    // 4. ?download=1 forces Content-Disposition: attachment
    const dlRes = await fetch(imgMeta.downloadUrl);
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers.get("content-disposition")).toContain('attachment; filename="cover.png"');

    // 5. PDF & 3D GLB model stream with exact inferred MIME types and PDF-compatible CSP
    const pdfRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/docs/handbook.pdf`, {
      headers: { cookie: adminCookie },
    });
    expect(pdfRes.status).toBe(200);
    expect(pdfRes.headers.get("content-type")).toBe("application/pdf");
    expect(pdfRes.headers.get("content-security-policy")).toContain("object-src 'self'");
    expect(new Uint8Array(await pdfRes.arrayBuffer())).toEqual(pdfBytes);

    const glbRes = await fetch(`${baseURL}/_planefs/stream/cinema-vault/models/spaceship.glb`, {
      headers: { cookie: adminCookie },
    });
    expect(glbRes.status).toBe(200);
    expect(glbRes.headers.get("content-type")).toBe("model/gltf-binary");
    expect(glbRes.headers.get("x-planefs-media-kind")).toBe("model");
    expect(new Uint8Array(await glbRes.arrayBuffer())).toEqual(glbBytes);
  });
});
