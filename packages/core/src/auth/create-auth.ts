// Official Better Auth (v1.7.x minimal) dual-target factory for Cloudflare Workers (D1 / Free & Paid) + Bun Docker (SQLite / PG)
import { betterAuth } from "better-auth/minimal";
import { drizzleAdapter } from "@better-auth/drizzle-adapter";
import { APIError } from "better-auth/api";
import {
  admin,
  bearer,
  captcha,
  deviceAuthorization,
  genericOAuth,
  jwt,
  multiSession,
  organization,
  twoFactor,
} from "better-auth/plugins";
import { apiKey } from "@better-auth/api-key";
import { passkey } from "@better-auth/passkey";
import { sso } from "@better-auth/sso";
import { ac, planefsRoles } from "@planefs/contracts/permissions";
import { createPlanefsPasswordHasher } from "../crypto/password.js";
import { generateRandomKeyBytes, normalizeMasterKey, wrapKeyBytes } from "../crypto/pfenc.js";
import { and, count, eq, gt, isNull } from "drizzle-orm";
import * as sqliteSchema from "../db/schema.sqlite.js";

export interface BetterAuthSecondaryStorage {
  get: (key: string) => Promise<string | null> | string | null;
  set: (key: string, value: string, ttl?: number) => Promise<void> | void;
  delete: (key: string) => Promise<void> | void;
  getAndDelete?: (key: string) => Promise<string | null> | string | null;
  increment?: (key: string, ttl?: number) => Promise<number> | number;
}

export interface PlanefsAuthDeps {
  db: any;
  dialect: "sqlite" | "pg";
  authSchema: Record<string, any>;
  baseURL: string;
  authSecret: string;
  masterEncryptionKey: string;
  passwordAlgorithm?: "pbkdf2" | "argon2id";
  secondaryStorage?: BetterAuthSecondaryStorage;
  waitUntil?: (promise: Promise<unknown>) => void;
  turnstileSecretKey?: string;
  telegramOidc?: { clientId: string; clientSecret: string };
  githubOAuth?: { clientId: string; clientSecret: string };
  googleOAuth?: { clientId: string; clientSecret: string };
  cfAccessOidc?: { teamDomain: string; clientId: string; clientSecret: string };
  onUserBanned?: (userId: string) => Promise<void>;
  onAuditEvent?: (event: {
    actorUserId?: string;
    actorEmail?: string;
    action: string;
    target: string;
    status?: "ok" | "warn" | "error";
    details?: Record<string, unknown>;
  }) => Promise<void>;
}

export function createPlanefsAuth(deps: PlanefsAuthDeps) {
  const passwordHasher = createPlanefsPasswordHasher({
    algorithm: deps.passwordAlgorithm ?? "pbkdf2",
  });

  const genericProviders: Array<{
    providerId: string;
    discoveryUrl?: string;
    clientId: string;
    clientSecret: string;
    scopes?: string[];
    pkce?: boolean;
  }> = [];

  if (deps.telegramOidc?.clientId && deps.telegramOidc?.clientSecret) {
    genericProviders.push({
      providerId: "telegram",
      discoveryUrl: "https://oauth.telegram.org/.well-known/openid-configuration",
      clientId: deps.telegramOidc.clientId,
      clientSecret: deps.telegramOidc.clientSecret,
      scopes: ["openid", "profile"],
      pkce: true,
    });
  }

  if (deps.cfAccessOidc?.teamDomain && deps.cfAccessOidc.clientId && deps.cfAccessOidc.clientSecret) {
    genericProviders.push({
      providerId: "cloudflare-access",
      discoveryUrl: `https://${deps.cfAccessOidc.teamDomain}/.well-known/openid-configuration`,
      clientId: deps.cfAccessOidc.clientId,
      clientSecret: deps.cfAccessOidc.clientSecret,
      scopes: ["openid", "email", "profile"],
      pkce: true,
    });
  }

  const socialProviders: Record<string, { clientId: string; clientSecret: string }> = {};
  if (deps.githubOAuth?.clientId && deps.githubOAuth?.clientSecret) {
    socialProviders.github = deps.githubOAuth;
  }
  if (deps.googleOAuth?.clientId && deps.googleOAuth?.clientSecret) {
    socialProviders.google = deps.googleOAuth;
  }

  const plugins: any[] = [
    admin({
      defaultRole: "user",
      adminRoles: ["admin"],
    }),
    organization({
      ac,
      roles: planefsRoles,
      teams: { enabled: true },
      dynamicAccessControl: { enabled: true },
      schema: {
        organization: {
          additionalFields: {
            wrappedTkek: {
              type: "string",
              required: false,
              input: false,
            },
            defaultStoragePoolId: {
              type: "string",
              required: false,
              input: false,
            },
          },
        },
      },
      organizationHooks: {
        beforeCreateOrganization: async ({ organization: org }) => {
          const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
          const tkek = generateRandomKeyBytes();
          const wrappedTkek = await wrapKeyBytes(masterKey, tkek, 1);
          return {
            data: {
              ...org,
              wrappedTkek,
            },
          };
        },
      },
    }),
    twoFactor({
      issuer: "PlaneFS",
    }),
    passkey({
      rpID: (() => {
        try {
          return new URL(deps.baseURL).hostname;
        } catch {
          return "localhost";
        }
      })(),
      rpName: "PlaneFS",
      origin: deps.baseURL,
    }),
    apiKey({
      defaultPrefix: "pfs_mgmt_",
      enableSessionForAPIKeys: false,
      enableMetadata: true,
      rateLimit: {
        enabled: true,
        timeWindow: 60_000,
        maxRequests: 6000,
      },
    }),
    deviceAuthorization({
      verificationUri: "/_planefs/device",
      expiresIn: "15m",
      interval: "5s",
    }),
    jwt({
      jwks: {
        keyPairConfig: { alg: "EdDSA", crv: "Ed25519" },
      },
      jwt: {
        expirationTime: "5m",
      },
    }),
    bearer(),
    multiSession(),
    sso(),
  ];

  if (genericProviders.length > 0) {
    plugins.push(genericOAuth({ config: genericProviders }));
  }

  if (deps.turnstileSecretKey) {
    plugins.push(
      captcha({
        provider: "cloudflare-turnstile",
        secretKey: deps.turnstileSecretKey,
      }),
    );
  }

  const parsedOrigin = (() => {
    try {
      return new URL(deps.baseURL).origin;
    } catch {
      return deps.baseURL;
    }
  })();

  return betterAuth({
    appName: "PlaneFS",
    baseURL: deps.baseURL,
    basePath: "/_planefs/api/auth",
    secret: deps.authSecret,
    trustedOrigins: (request) => {
      const origins = new Set<string>([
        parsedOrigin,
        "http://localhost:5173",
        "http://localhost:9000",
        "http://localhost:8787",
      ]);
      // Pair localhost <-> 127.0.0.1 for local & Docker self-hosted parity
      if (parsedOrigin.includes("127.0.0.1")) origins.add(parsedOrigin.replace("127.0.0.1", "localhost"));
      if (parsedOrigin.includes("localhost")) origins.add(parsedOrigin.replace("localhost", "127.0.0.1"));
      // Trust exact same-origin host header (covers custom domains, *.workers.dev previews, and arbitrary Docker ports)
      if (request) {
        try {
          const reqUrl = new URL(request.url);
          origins.add(reqUrl.origin);
          const host = request.headers.get("host");
          if (host) {
            const proto = request.headers.get("x-forwarded-proto") || reqUrl.protocol.replace(":", "");
            origins.add(`${proto}://${host}`);
          }
        } catch {
          // ignore malformed URL
        }
      }
      return Array.from(origins);
    },
    database: drizzleAdapter(deps.db, {
      provider: deps.dialect,
      schema: deps.authSchema,
    }),
    ...(deps.secondaryStorage ? { secondaryStorage: deps.secondaryStorage as any } : {}),
    emailAndPassword: {
      enabled: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      password: passwordHasher,
    },
    ...(Object.keys(socialProviders).length > 0 ? { socialProviders } : {}),
    user: {
      additionalFields: {
        wrappedTkek: {
          type: "string",
          required: false,
          input: false,
        },
      },
    },
    session: {
      expiresIn: 60 * 60 * 24 * 7, // 7 days
      updateAge: 60 * 60 * 24, // 1 day
      cookieCache: {
        enabled: true,
        maxAge: 120, // 2 min short cache saves D1 reads on CF Free while keeping revocation tight
        strategy: "compact",
      },
    },
    rateLimit: {
      enabled: true,
      window: 60,
      max: 60,
      // Better Auth secondary-storage rate limiting strictly requires `secondaryStorage.increment`;
      // fall back cleanly to in-memory rate limiting if an adapter omits `.increment()`.
      storage:
        deps.secondaryStorage && typeof deps.secondaryStorage.increment === "function"
          ? "secondary-storage"
          : "memory",
      customRules: {
        "/get-session": false,
        "/sign-in/email": { window: 60, max: 15 },
        "/sign-up/email": { window: 60, max: 10 },
        "/two-factor/*": { window: 60, max: 10 },
      },
    },
    advanced: {
      ipAddress: {
        ipAddressHeaders: ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"],
      },
      useSecureCookies: parsedOrigin.startsWith("https://"),
      ...(deps.waitUntil
        ? {
            backgroundTasks: {
              handler: (promise: Promise<unknown>) => deps.waitUntil!(promise),
            },
          }
        : {}),
    },
    databaseHooks: {
      user: {
        create: {
          before: async (incomingUser, ctx) => {
            const db = deps.db;
            const now = Date.now();
            const masterKey = await normalizeMasterKey(deps.masterEncryptionKey);
            const tkek = generateRandomKeyBytes();
            const wrappedTkek = await wrapKeyBytes(masterKey, tkek, 1);

            // Ensure singleton system_settings exists
            let settingsRows = await db
              .select()
              .from(sqliteSchema.systemSettings)
              .where(eq(sqliteSchema.systemSettings.id, 1))
              .limit(1);

            if (settingsRows.length === 0) {
              await db
                .insert(sqliteSchema.systemSettings)
                .values({
                  id: 1,
                  setupCompleted: false,
                  bootstrapClaimed: false,
                  registrationMode: "invite_only",
                  updatedAt: now,
                })
                .onConflictDoNothing();
              settingsRows = await db
                .select()
                .from(sqliteSchema.systemSettings)
                .where(eq(sqliteSchema.systemSettings.id, 1))
                .limit(1);
            }
            const settings = settingsRows[0]!;

            const userCountRes = await db.select({ total: count() }).from(sqliteSchema.user);
            const existingUsers = Number(userCountRes[0]?.total ?? 0);

            // Atomic first-user Super Admin bootstrap
            if (existingUsers === 0 && !settings.bootstrapClaimed) {
              const updated = await db
                .update(sqliteSchema.systemSettings)
                .set({ bootstrapClaimed: true, updatedAt: now })
                .where(and(eq(sqliteSchema.systemSettings.id, 1), eq(sqliteSchema.systemSettings.bootstrapClaimed, false)))
                .returning({ id: sqliteSchema.systemSettings.id });

              if (updated.length > 0) {
                return {
                  data: {
                    ...incomingUser,
                    role: "admin",
                    wrappedTkek,
                  },
                };
              }
            }

            // Allow admin-driven user creation (from /admin/create-user)
            const path = ctx?.path ?? "";
            if (path.includes("/admin/create-user")) {
              return {
                data: {
                  ...incomingUser,
                  wrappedTkek,
                },
              };
            }

            const mode = settings.registrationMode;
            const emailLower = incomingUser.email.toLowerCase();

            if (mode === "closed") {
              throw new APIError("FORBIDDEN", {
                message: "Registration is closed. Contact an administrator.",
              });
            }

            if (mode === "sso_only") {
              const isSsoCallback = path.includes("/callback/") || path.includes("/sso/");
              if (!isSsoCallback) {
                throw new APIError("FORBIDDEN", {
                  message: "Direct sign-up is disabled. Please sign in with SSO.",
                });
              }
              return { data: { ...incomingUser, wrappedTkek } };
            }

            if (mode === "invite_only") {
              // Check pending system invitation OR Better Auth organization invitation
              const [sysInv] = await db
                .select()
                .from(sqliteSchema.systemInvitations)
                .where(
                  and(
                    eq(sqliteSchema.systemInvitations.email, emailLower),
                    isNull(sqliteSchema.systemInvitations.usedAt),
                    gt(sqliteSchema.systemInvitations.expiresAt, now),
                  ),
                )
                .limit(1);

              const [orgInv] = await db
                .select()
                .from(sqliteSchema.invitation)
                .where(
                  and(
                    eq(sqliteSchema.invitation.email, emailLower),
                    eq(sqliteSchema.invitation.status, "pending"),
                  ),
                )
                .limit(1);

              if (!sysInv && !orgInv) {
                throw new APIError("FORBIDDEN", {
                  message: "Registration is invite-only. Ask an administrator for an invitation.",
                });
              }

              if (sysInv) {
                await db
                  .update(sqliteSchema.systemInvitations)
                  .set({ usedAt: now })
                  .where(eq(sqliteSchema.systemInvitations.id, sysInv.id));
                return {
                  data: {
                    ...incomingUser,
                    role: sysInv.role || "user",
                    wrappedTkek,
                  },
                };
              }
            }

            return {
              data: {
                ...incomingUser,
                wrappedTkek,
              },
            };
          },
          after: async (createdUser) => {
            const db = deps.db;
            const now = Date.now();
            // Provision default tenant quota for every new user
            await db
              .insert(sqliteSchema.tenantQuotas)
              .values({
                id: `quota_u_${createdUser.id}`,
                ownerType: "user",
                ownerId: createdUser.id,
                updatedAt: now,
              })
              .onConflictDoNothing();

            await deps.onAuditEvent?.({
              actorUserId: createdUser.id,
              actorEmail: createdUser.email,
              action: "auth:user_registered",
              target: createdUser.email,
              status: "ok",
              details: { role: (createdUser as any).role ?? "user" },
            });
          },
        },
        update: {
          after: async (updatedUser) => {
            const banned = Boolean((updatedUser as any).banned);
            const db = deps.db;
            // Instant ban propagation to personal S3 keys, protocol gateway credentials & REST Management API keys!
            if (banned) {
              await db
                .update(sqliteSchema.s3AccessKeys)
                .set({ suspendedByBan: true })
                .where(
                  and(
                    eq(sqliteSchema.s3AccessKeys.ownerType, "user"),
                    eq(sqliteSchema.s3AccessKeys.userId, updatedUser.id),
                  ),
                );
              await db
                .update(sqliteSchema.gatewayCredentials)
                .set({ suspendedByBan: true })
                .where(eq(sqliteSchema.gatewayCredentials.userId, updatedUser.id));
              await db
                .update(sqliteSchema.apikey)
                .set({ enabled: false })
                .where(eq(sqliteSchema.apikey.referenceId, updatedUser.id));
              await deps.onUserBanned?.(updatedUser.id);
              await deps.onAuditEvent?.({
                actorUserId: updatedUser.id,
                actorEmail: updatedUser.email,
                action: "auth:user_banned_keys_suspended",
                target: updatedUser.email,
                status: "warn",
              });
            } else {
              // Restore ban-suspended personal S3 keys & gateway credentials when unbanned
              await db
                .update(sqliteSchema.s3AccessKeys)
                .set({ suspendedByBan: false })
                .where(
                  and(
                    eq(sqliteSchema.s3AccessKeys.ownerType, "user"),
                    eq(sqliteSchema.s3AccessKeys.userId, updatedUser.id),
                    eq(sqliteSchema.s3AccessKeys.suspendedByBan, true),
                  ),
                );
              await db
                .update(sqliteSchema.gatewayCredentials)
                .set({ suspendedByBan: false })
                .where(
                  and(
                    eq(sqliteSchema.gatewayCredentials.userId, updatedUser.id),
                    eq(sqliteSchema.gatewayCredentials.suspendedByBan, true),
                  ),
                );
            }
          },
        },
      },
    },
    plugins,
  });
}

export type PlanefsAuth = ReturnType<typeof createPlanefsAuth>;
