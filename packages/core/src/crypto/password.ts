// Cloudflare Free-safe (<= 100,000 PBKDF2 iterations in workerd C++) + 100% CF<->Docker DB portable password hasher
import { base64ToBytes, bytesToBase64, randomBytes, timingSafeEqualBytes } from "./hash.js";

export const WORKERD_MAX_PBKDF2_ITERATIONS = 100_000;

export interface PasswordHasherOptions {
  /** "pbkdf2" (default, 100% portable CF Workers Free/Paid <-> Bun Docker) or "argon2id" (Bun-only Docker) */
  algorithm?: "pbkdf2" | "argon2id";
  iterations?: number;
}

export function createPlanefsPasswordHasher(options: PasswordHasherOptions = {}) {
  const algo = options.algorithm ?? "pbkdf2";
  const iterations = Math.min(options.iterations ?? WORKERD_MAX_PBKDF2_ITERATIONS, WORKERD_MAX_PBKDF2_ITERATIONS);

  return {
    async hash(password: string): Promise<string> {
      const normalized = password.normalize("NFKC");
      if (algo === "argon2id" && typeof (globalThis as any).Bun !== "undefined") {
        return await (globalThis as any).Bun.password.hash(normalized, { algorithm: "argon2id" });
      }
      const salt = randomBytes(16);
      const keyMaterial = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(normalized),
        "PBKDF2",
        false,
        ["deriveBits"],
      );
      const bits = await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt: salt.buffer as ArrayBuffer, iterations },
        keyMaterial,
        256,
      );
      return `pbkdf2-sha256$${iterations}$${bytesToBase64(salt)}$${bytesToBase64(new Uint8Array(bits))}`;
    },

    async verify({ hash, password }: { hash: string; password: string }): Promise<boolean> {
      const normalized = password.normalize("NFKC");

      if (hash.startsWith("$argon2")) {
        if (typeof (globalThis as any).Bun !== "undefined") {
          return await (globalThis as any).Bun.password.verify(normalized, hash);
        }
        throw new Error(
          "Argon2id hashes cannot be verified on Cloudflare Workers Free; use portable PBKDF2 mode or reset password.",
        );
      }

      const parts = hash.split("$");
      if (parts.length !== 4 || parts[0] !== "pbkdf2-sha256") {
        return false;
      }
      const iterCount = Number(parts[1]);
      if (!Number.isInteger(iterCount) || iterCount < 1000 || iterCount > WORKERD_MAX_PBKDF2_ITERATIONS) {
        return false;
      }
      const salt = base64ToBytes(parts[2]!);
      const expected = base64ToBytes(parts[3]!);
      const keyMaterial = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(normalized),
        "PBKDF2",
        false,
        ["deriveBits"],
      );
      const actual = new Uint8Array(
        await crypto.subtle.deriveBits(
          { name: "PBKDF2", hash: "SHA-256", salt: salt.slice().buffer as ArrayBuffer, iterations: iterCount },
          keyMaterial,
          expected.byteLength * 8,
        ),
      );
      return timingSafeEqualBytes(actual, expected);
    },
  };
}
