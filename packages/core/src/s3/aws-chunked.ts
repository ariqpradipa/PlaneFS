// Decoder & Signature Verifier for AWS S3 `aws-chunked` streaming uploads:
// Supports ALL 3 streaming payload modes:
//   - STREAMING-AWS4-HMAC-SHA256-PAYLOAD
//   - STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER   (2025+ AWS SDK v3 / boto3 / aws-cli default!)
//   - STREAMING-UNSIGNED-PAYLOAD-TRAILER           (2025+ HTTPS unsigned chunked trailers!)

import { hmacSha256Hex, sha256Hex, timingSafeEqualString } from "../crypto/hash.js";
import { EMPTY_SHA256_HEX, type PayloadMode } from "./sigv4.js";

export interface DecodedAwsChunkedResult {
  body: Uint8Array;
  trailers: Record<string, string>;
}

export interface AwsChunkedVerifyContext {
  mode: PayloadMode;
  amzDate: string;
  credentialScope: string;
  seedSignature: string;
  signingKey: Uint8Array;
}

function findCrLf(buf: Uint8Array, start: number): number {
  for (let i = start; i < buf.length - 1; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a) return i;
  }
  return -1;
}

export function stripAwsChunkedEncoding(contentEncoding: string | null): string | null {
  if (!contentEncoding) return null;
  const parts = contentEncoding
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s.toLowerCase() !== "aws-chunked");
  return parts.length > 0 ? parts.join(", ") : null;
}

export async function decodeAwsChunkedPayload(
  raw: Uint8Array,
  verifyCtx?: AwsChunkedVerifyContext,
): Promise<DecodedAwsChunkedResult> {
  const isSigned =
    verifyCtx &&
    (verifyCtx.mode === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" ||
      verifyCtx.mode === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER");

  const chunks: Uint8Array[] = [];
  let totalDecoded = 0;
  let pos = 0;
  let prevSig = verifyCtx?.seedSignature ?? "";
  const dec = new TextDecoder();

  while (pos < raw.length) {
    const lineEnd = findCrLf(raw, pos);
    if (lineEnd < 0) {
      throw new Error("Malformed aws-chunked framing: missing CRLF after chunk header");
    }
    const headerLine = dec.decode(raw.subarray(pos, lineEnd)).trim();
    pos = lineEnd + 2;

    const semiIdx = headerLine.indexOf(";");
    const sizeHex = (semiIdx >= 0 ? headerLine.slice(0, semiIdx) : headerLine).trim();
    const chunkSize = parseInt(sizeHex, 16);
    if (!Number.isFinite(chunkSize) || chunkSize < 0) {
      throw new Error(`Malformed aws-chunked size: ${sizeHex}`);
    }

    let chunkSig: string | null = null;
    if (semiIdx >= 0) {
      const ext = headerLine.slice(semiIdx + 1).trim();
      const sigMatch = /chunk-signature=([0-9a-fA-F]{64})/.exec(ext);
      if (sigMatch) chunkSig = sigMatch[1]!.toLowerCase();
    }

    if (chunkSize === 0) {
      if (isSigned && verifyCtx) {
        if (!chunkSig) throw new Error("Missing final chunk-signature");
        const sts = [
          "AWS4-HMAC-SHA256-PAYLOAD",
          verifyCtx.amzDate,
          verifyCtx.credentialScope,
          prevSig,
          EMPTY_SHA256_HEX,
          EMPTY_SHA256_HEX,
        ].join("\n");
        const expected = await hmacSha256Hex(verifyCtx.signingKey, sts);
        if (!timingSafeEqualString(expected, chunkSig)) {
          throw new Error("Invalid final chunk signature");
        }
        prevSig = chunkSig;
      }
      break;
    }

    if (pos + chunkSize + 2 > raw.length) {
      throw new Error("Malformed aws-chunked framing: truncated chunk payload");
    }
    const dataSlice = raw.subarray(pos, pos + chunkSize);
    pos += chunkSize;
    if (raw[pos] !== 0x0d || raw[pos + 1] !== 0x0a) {
      throw new Error("Malformed aws-chunked framing: missing trailing CRLF after chunk payload");
    }
    pos += 2;

    if (isSigned && verifyCtx) {
      if (!chunkSig) throw new Error("Missing chunk-signature");
      const chunkHash = await sha256Hex(dataSlice);
      const sts = [
        "AWS4-HMAC-SHA256-PAYLOAD",
        verifyCtx.amzDate,
        verifyCtx.credentialScope,
        prevSig,
        EMPTY_SHA256_HEX,
        chunkHash,
      ].join("\n");
      const expected = await hmacSha256Hex(verifyCtx.signingKey, sts);
      if (!timingSafeEqualString(expected, chunkSig)) {
        throw new Error("Invalid chunk signature");
      }
      prevSig = chunkSig;
    }

    chunks.push(dataSlice);
    totalDecoded += chunkSize;
  }

  // Parse optional trailing headers immediately following the `0[;chunk-signature=...]\r\n` line
  const trailers: Record<string, string> = {};
  let trailerSig: string | null = null;

  while (pos < raw.length) {
    const lineEnd = findCrLf(raw, pos);
    if (lineEnd < 0) {
      const rem = dec.decode(raw.subarray(pos)).trim();
      if (rem) {
        const colon = rem.indexOf(":");
        if (colon > 0) {
          const k = rem.slice(0, colon).trim().toLowerCase();
          const v = rem.slice(colon + 1).trim();
          if (k === "x-amz-trailer-signature") trailerSig = v.toLowerCase();
          else trailers[k] = v;
        }
      }
      break;
    }
    const line = dec.decode(raw.subarray(pos, lineEnd));
    pos = lineEnd + 2;
    if (line === "") break; // terminal CRLF
    const colon = line.indexOf(":");
    if (colon > 0) {
      const k = line.slice(0, colon).trim().toLowerCase();
      const v = line.slice(colon + 1).trim();
      if (k === "x-amz-trailer-signature") trailerSig = v.toLowerCase();
      else trailers[k] = v;
    }
  }

  // Verify AWS4-HMAC-SHA256-TRAILER if signed trailer mode is active
  if (verifyCtx && verifyCtx.mode === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" && Object.keys(trailers).length > 0) {
    if (!trailerSig) {
      throw new Error("Missing x-amz-trailer-signature");
    }
    const canonicalTrailers = Object.keys(trailers)
      .sort()
      .map((k) => `${k}:${trailers[k]}\n`)
      .join("");
    const sts = [
      "AWS4-HMAC-SHA256-TRAILER",
      verifyCtx.amzDate,
      verifyCtx.credentialScope,
      prevSig,
      await sha256Hex(canonicalTrailers),
    ].join("\n");
    const expectedTrailerSig = await hmacSha256Hex(verifyCtx.signingKey, sts);
    if (!timingSafeEqualString(expectedTrailerSig, trailerSig)) {
      throw new Error("Invalid x-amz-trailer-signature");
    }
  }

  const out = new Uint8Array(totalDecoded);
  let writeOff = 0;
  for (const c of chunks) {
    out.set(c, writeOff);
    writeOff += c.length;
  }

  return { body: out, trailers };
}
