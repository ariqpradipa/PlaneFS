// Pure-TypeScript RFC 1320 MD4 & Windows NTLM NT-Hash Utility
// Zero native or Node.js dependencies — runs identically on Cloudflare Workers (workerd), Bun, and Node.
// Used exclusively to derive SMB3 NTLMv2 NT hashes (`MD4(UTF-16LE(password))`) at credential creation
// so plaintext passwords are NEVER stored in the PlaneFS database (only pfk2-wrapped NT hashes).

import { bytesToHex } from "./hash.js";

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

/**
 * Pure RFC 1320 MD4 digest (16-byte raw output).
 */
export function md4Bytes(data: Uint8Array): Uint8Array {
  const len = data.length;
  const padLen = ((56 - ((len + 1) % 64)) + 64) % 64;
  const padded = new Uint8Array(len + 1 + padLen + 8);
  padded.set(data, 0);
  padded[len] = 0x80;

  // 64-bit little-endian message length in bits
  const bitLenLow = (len << 3) >>> 0;
  const bitLenHigh = Math.floor(len / 0x20000000) >>> 0;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, bitLenLow, true);
  view.setUint32(padded.length - 4, bitLenHigh, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const X = new Uint32Array(16);

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) {
      X[i] = view.getUint32(offset + i * 4, true);
    }

    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;

    // Round 1: F(x, y, z) = (x & y) | (~x & z)
    a = rotl32((a + ((b & c) | (~b & d)) + X[0]!) >>> 0, 3);
    d = rotl32((d + ((a & b) | (~a & c)) + X[1]!) >>> 0, 7);
    c = rotl32((c + ((d & a) | (~d & b)) + X[2]!) >>> 0, 11);
    b = rotl32((b + ((c & d) | (~c & a)) + X[3]!) >>> 0, 19);

    a = rotl32((a + ((b & c) | (~b & d)) + X[4]!) >>> 0, 3);
    d = rotl32((d + ((a & b) | (~a & c)) + X[5]!) >>> 0, 7);
    c = rotl32((c + ((d & a) | (~d & b)) + X[6]!) >>> 0, 11);
    b = rotl32((b + ((c & d) | (~c & a)) + X[7]!) >>> 0, 19);

    a = rotl32((a + ((b & c) | (~b & d)) + X[8]!) >>> 0, 3);
    d = rotl32((d + ((a & b) | (~a & c)) + X[9]!) >>> 0, 7);
    c = rotl32((c + ((d & a) | (~d & b)) + X[10]!) >>> 0, 11);
    b = rotl32((b + ((c & d) | (~c & a)) + X[11]!) >>> 0, 19);

    a = rotl32((a + ((b & c) | (~b & d)) + X[12]!) >>> 0, 3);
    d = rotl32((d + ((a & b) | (~a & c)) + X[13]!) >>> 0, 7);
    c = rotl32((c + ((d & a) | (~d & b)) + X[14]!) >>> 0, 11);
    b = rotl32((b + ((c & d) | (~c & a)) + X[15]!) >>> 0, 19);

    // Round 2: G(x, y, z) = (x & y) | (x & z) | (y & z), constant 0x5a827999
    a = rotl32((a + ((b & c) | (b & d) | (c & d)) + X[0]! + 0x5a827999) >>> 0, 3);
    d = rotl32((d + ((a & b) | (a & c) | (b & c)) + X[4]! + 0x5a827999) >>> 0, 5);
    c = rotl32((c + ((d & a) | (d & b) | (a & b)) + X[8]! + 0x5a827999) >>> 0, 9);
    b = rotl32((b + ((c & d) | (c & a) | (d & a)) + X[12]! + 0x5a827999) >>> 0, 13);

    a = rotl32((a + ((b & c) | (b & d) | (c & d)) + X[1]! + 0x5a827999) >>> 0, 3);
    d = rotl32((d + ((a & b) | (a & c) | (b & c)) + X[5]! + 0x5a827999) >>> 0, 5);
    c = rotl32((c + ((d & a) | (d & b) | (a & b)) + X[9]! + 0x5a827999) >>> 0, 9);
    b = rotl32((b + ((c & d) | (c & a) | (d & a)) + X[13]! + 0x5a827999) >>> 0, 13);

    a = rotl32((a + ((b & c) | (b & d) | (c & d)) + X[2]! + 0x5a827999) >>> 0, 3);
    d = rotl32((d + ((a & b) | (a & c) | (b & c)) + X[6]! + 0x5a827999) >>> 0, 5);
    c = rotl32((c + ((d & a) | (d & b) | (a & b)) + X[10]! + 0x5a827999) >>> 0, 9);
    b = rotl32((b + ((c & d) | (c & a) | (d & a)) + X[14]! + 0x5a827999) >>> 0, 13);

    a = rotl32((a + ((b & c) | (b & d) | (c & d)) + X[3]! + 0x5a827999) >>> 0, 3);
    d = rotl32((d + ((a & b) | (a & c) | (b & c)) + X[7]! + 0x5a827999) >>> 0, 5);
    c = rotl32((c + ((d & a) | (d & b) | (a & b)) + X[11]! + 0x5a827999) >>> 0, 9);
    b = rotl32((b + ((c & d) | (c & a) | (d & a)) + X[15]! + 0x5a827999) >>> 0, 13);

    // Round 3: H(x, y, z) = x ^ y ^ z, constant 0x6ed9eba1
    a = rotl32((a + (b ^ c ^ d) + X[0]! + 0x6ed9eba1) >>> 0, 3);
    d = rotl32((d + (a ^ b ^ c) + X[8]! + 0x6ed9eba1) >>> 0, 9);
    c = rotl32((c + (d ^ a ^ b) + X[4]! + 0x6ed9eba1) >>> 0, 11);
    b = rotl32((b + (c ^ d ^ a) + X[12]! + 0x6ed9eba1) >>> 0, 15);

    a = rotl32((a + (b ^ c ^ d) + X[2]! + 0x6ed9eba1) >>> 0, 3);
    d = rotl32((d + (a ^ b ^ c) + X[10]! + 0x6ed9eba1) >>> 0, 9);
    c = rotl32((c + (d ^ a ^ b) + X[6]! + 0x6ed9eba1) >>> 0, 11);
    b = rotl32((b + (c ^ d ^ a) + X[14]! + 0x6ed9eba1) >>> 0, 15);

    a = rotl32((a + (b ^ c ^ d) + X[1]! + 0x6ed9eba1) >>> 0, 3);
    d = rotl32((d + (a ^ b ^ c) + X[9]! + 0x6ed9eba1) >>> 0, 9);
    c = rotl32((c + (d ^ a ^ b) + X[5]! + 0x6ed9eba1) >>> 0, 11);
    b = rotl32((b + (c ^ d ^ a) + X[13]! + 0x6ed9eba1) >>> 0, 15);

    a = rotl32((a + (b ^ c ^ d) + X[3]! + 0x6ed9eba1) >>> 0, 3);
    d = rotl32((d + (a ^ b ^ c) + X[11]! + 0x6ed9eba1) >>> 0, 9);
    c = rotl32((c + (d ^ a ^ b) + X[7]! + 0x6ed9eba1) >>> 0, 11);
    b = rotl32((b + (c ^ d ^ a) + X[15]! + 0x6ed9eba1) >>> 0, 15);

    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return out;
}

/**
 * Pure RFC 1320 MD4 lowercase 32-char hex digest.
 */
export function md4Hex(data: Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return bytesToHex(md4Bytes(bytes));
}

/**
 * Encodes a JS UTF-16 string into little-endian UTF-16LE bytes (as specified by MS-NLMP).
 */
export function utf16leBytes(input: string): Uint8Array {
  const out = new Uint8Array(input.length * 2);
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    out[i * 2] = code & 0xff;
    out[i * 2 + 1] = (code >>> 8) & 0xff;
  }
  return out;
}

/**
 * Computes the Windows NTLM NT-Hash (`MD4(UTF-16LE(secret))`) as a 32-character uppercase hex string.
 * Example: `computeNtHashHex("Password") === "A4F49C406510BDCAB6824EE7C30FD852"`.
 */
export function computeNtHashHex(secret: string): string {
  return bytesToHex(md4Bytes(utf16leBytes(secret))).toUpperCase();
}
