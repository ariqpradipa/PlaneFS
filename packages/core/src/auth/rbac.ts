// Zero-Trust Three-Tier RBAC & Scoped Token Engine
// Shared across BOTH PlaneFS Management REST API (/_planefs/api/v1/*) AND Streamable HTTP MCP Server (/_planefs/mcp).
// Security invariant:
//   EffectivePermissions = LiveUserAndOrgRolePermissions ∩ ScopedTokenPolicy ∩ ReadOnlyKillSwitch
// Never trusts cached cookies on mutations; re-validates live DB user ban state, instance role, and org membership
// on every request so demotions, workspace removals, or bans take effect instantaneously.

import {
  type AccessTier,
  INSTANCE_ADMIN_MAX_PERMISSIONS,
  MEMBER_MAX_PERMISSIONS,
  READ_ONLY_PERMISSIONS,
  type ScopedTokenPolicy,
  scopedTokenPolicySchema,
  type PlanefsScopePermission,
  TIER_MAX_PERMISSIONS,
  WORKSPACE_ADMIN_MAX_PERMISSIONS,
} from "@planefs/contracts";
import { and, eq } from "drizzle-orm";
import * as schema from "../db/schema.sqlite.js";
import type { PlanefsAuth } from "./create-auth.js";

const READ_ONLY_SET = new Set<PlanefsScopePermission>(READ_ONLY_PERMISSIONS);

const ORG_ROLE_PERMISSIONS: Record<string, readonly PlanefsScopePermission[]> = {
  owner: WORKSPACE_ADMIN_MAX_PERMISSIONS,
  admin: WORKSPACE_ADMIN_MAX_PERMISSIONS,
  uploader: [
    "workspaces:read",
    "buckets:read",
    "objects:read",
    "objects:write",
    "objects:presign",
    "objects:stream",
    "s3keys:read",
    "gateway:read",
  ],
  member: [
    "workspaces:read",
    "buckets:read",
    "objects:read",
    "objects:write",
    "objects:delete",
    "objects:presign",
    "objects:stream",
    "s3keys:read",
    "s3keys:manage",
    "gateway:read",
  ],
  readonly: [
    "workspaces:read",
    "buckets:read",
    "objects:read",
    "objects:presign",
    "objects:stream",
    "gateway:read",
  ],
};

// Personal (non-workspace) account owners can manage their own personal buckets, objects, gateways, and S3/MCP tokens
const PERSONAL_USER_PERMISSIONS: readonly PlanefsScopePermission[] = [
  "workspaces:read",
  "workspaces:manage",
  "buckets:read",
  "buckets:write",
  "buckets:delete",
  "buckets:policy",
  "objects:read",
  "objects:write",
  "objects:delete",
  "objects:presign",
  "objects:stream",
  "s3keys:read",
  "s3keys:manage",
  "mcp:manage",
  "gateway:read",
  "gateway:manage",
];

export interface WorkspaceMembershipInfo {
  organizationId: string;
  organizationName: string;
  organizationSlug: string;
  role: string;
}

export interface ResolvedPrincipal {
  userId: string;
  email: string;
  name: string;
  instanceRole: "admin" | "user";
  /** Effective highest tier taking live role + token ceiling into account */
  effectiveTier: AccessTier;
  activeOrganizationId: string | null;
  activeOrganizationRole: string | null;
  activeTeamId: string | null;
  impersonatedBy: string | null;
  authMethod: "session" | "api_key" | "mcp_token";
  tokenId: string | null;
  tokenPolicy: ScopedTokenPolicy | null;
  readOnly: boolean;
  allowedBuckets: string[] | null;
  allowedPrefixes: string[] | null;
  permissions: Set<PlanefsScopePermission>;
  memberships: WorkspaceMembershipInfo[];
}

export function extractScopedApiKeyFromRequest(req: Request): string | null {
  const headerKey = req.headers.get("x-api-key")?.trim();
  if (headerKey) return headerKey;
  const authHeader = req.headers.get("authorization")?.trim();
  if (authHeader && /^Bearer\s+/i.test(authHeader)) {
    const token = authHeader.replace(/^Bearer\s+/i, "").trim();
    if (token.startsWith("pfs_mcp_") || token.startsWith("pfs_mgmt_")) {
      return token;
    }
  }
  return null;
}

export function parseStoredTokenPolicy(rawMetadata: unknown, prefix?: string | null): ScopedTokenPolicy | null {
  if (!rawMetadata) return null;
  let obj: unknown = rawMetadata;
  if (typeof rawMetadata === "string") {
    try {
      obj = JSON.parse(rawMetadata);
    } catch {
      return null;
    }
  }
  if (!obj || typeof obj !== "object") return null;
  const candidate = "planefsScope" in (obj as Record<string, unknown>) ? (obj as Record<string, unknown>).planefsScope : obj;
  const parsed = scopedTokenPolicySchema.safeParse(candidate);
  if (!parsed.success) return null;
  return {
    ...parsed.data,
    kind: prefix === "pfs_mcp_" ? "mcp" : parsed.data.kind,
  };
}

function intersectPermissions(
  liveRolePerms: Iterable<PlanefsScopePermission>,
  tokenPolicy: ScopedTokenPolicy | null,
): Set<PlanefsScopePermission> {
  const result = new Set<PlanefsScopePermission>(liveRolePerms);
  if (tokenPolicy) {
    const tierCap = new Set<PlanefsScopePermission>(TIER_MAX_PERMISSIONS[tokenPolicy.tier]);
    const tokenGranted = new Set<PlanefsScopePermission>(tokenPolicy.permissions);
    for (const p of Array.from(result)) {
      if (!tierCap.has(p) || !tokenGranted.has(p)) {
        result.delete(p);
      }
    }
    if (tokenPolicy.readOnly) {
      for (const p of Array.from(result)) {
        if (!READ_ONLY_SET.has(p)) result.delete(p);
      }
    }
  }
  return result;
}

function computeLivePermissionsForContext(params: {
  instanceRole: "admin" | "user";
  activeOrganizationId: string | null;
  activeOrganizationRole: string | null;
  tokenTier?: AccessTier | null;
}): { effectiveTier: AccessTier; livePerms: readonly PlanefsScopePermission[] } {
  const { instanceRole, activeOrganizationId, activeOrganizationRole, tokenTier } = params;

  // Token explicitly capped to member or workspace_admin MUST NOT elevate to instance_admin!
  if (instanceRole === "admin" && (!tokenTier || tokenTier === "instance_admin") && !activeOrganizationId) {
    return { effectiveTier: "instance_admin", livePerms: INSTANCE_ADMIN_MAX_PERMISSIONS };
  }

  // Instance admin acting inside a selected workspace:
  if (instanceRole === "admin" && activeOrganizationId) {
    if (tokenTier === "member") {
      return { effectiveTier: "member", livePerms: MEMBER_MAX_PERMISSIONS };
    }
    if (tokenTier === "workspace_admin") {
      return { effectiveTier: "workspace_admin", livePerms: WORKSPACE_ADMIN_MAX_PERMISSIONS };
    }
    // Interactive session of super admin with active org still has super admin powers
    return { effectiveTier: "instance_admin", livePerms: INSTANCE_ADMIN_MAX_PERMISSIONS };
  }

  // Regular user acting inside an organization workspace:
  if (activeOrganizationId) {
    if (!activeOrganizationRole) {
      return { effectiveTier: "member", livePerms: [] };
    }
    const roleLower = activeOrganizationRole.toLowerCase();
    const isWsAdmin = roleLower === "owner" || roleLower === "admin";
    const orgPerms = ORG_ROLE_PERMISSIONS[roleLower] ?? ORG_ROLE_PERMISSIONS.readonly!;
    if (isWsAdmin && (!tokenTier || tokenTier === "workspace_admin" || tokenTier === "instance_admin")) {
      return { effectiveTier: "workspace_admin", livePerms: orgPerms };
    }
    // If token was capped to `member`, clamp workspace admin down to member ceiling
    if (isWsAdmin && tokenTier === "member") {
      return { effectiveTier: "member", livePerms: MEMBER_MAX_PERMISSIONS };
    }
    return { effectiveTier: "member", livePerms: orgPerms };
  }

  // Personal (non-workspace) account user
  if (tokenTier === "member") {
    return { effectiveTier: "member", livePerms: MEMBER_MAX_PERMISSIONS };
  }
  return { effectiveTier: "member", livePerms: PERSONAL_USER_PERMISSIONS };
}

/**
 * Authenticates a request via Scoped MCP/API Token (`Authorization: Bearer pfs_mcp_...` / `x-api-key`)
 * OR Better Auth session (cookie / CLI Bearer), re-hydrating LIVE DB user + org membership roles.
 */
export async function resolveRequestPrincipal(params: {
  req: Request;
  db: any;
  auth: PlanefsAuth;
  disableCookieCache?: boolean;
}): Promise<ResolvedPrincipal | null> {
  const { req, db, auth, disableCookieCache = false } = params;

  let userId: string | null = null;
  let activeTeamId: string | null = null;
  let impersonatedBy: string | null = null;
  let sessionActiveOrgId: string | null = null;
  let authMethod: "session" | "api_key" | "mcp_token" = "session";
  let tokenId: string | null = null;
  let tokenPolicy: ScopedTokenPolicy | null = null;

  const rawApiKey = extractScopedApiKeyFromRequest(req);
  if (rawApiKey) {
    try {
      const verified = await (auth.api as any).verifyApiKey({ body: { key: rawApiKey } });
      if (!verified?.valid || !verified?.key?.referenceId) {
        return null;
      }
      const keyRec = verified.key as {
        id?: string;
        referenceId: string;
        prefix?: string | null;
        metadata?: unknown;
        enabled?: boolean;
      };
      if (keyRec.enabled === false) return null;
      userId = keyRec.referenceId;
      tokenId = keyRec.id ?? null;
      tokenPolicy = parseStoredTokenPolicy(keyRec.metadata, keyRec.prefix);
      authMethod =
        rawApiKey.startsWith("pfs_mcp_") || keyRec.prefix === "pfs_mcp_" || tokenPolicy?.kind === "mcp"
          ? "mcp_token"
          : "api_key";

      // Fail-closed: `pfs_mcp_` tokens MUST carry a valid parsed scope policy!
      if (authMethod === "mcp_token" && !tokenPolicy) {
        return null;
      }
    } catch {
      return null;
    }
  } else {
    try {
      const result = await auth.api.getSession({
        headers: req.headers,
        ...(disableCookieCache ? { query: { disableCookieCache: true } } : {}),
      });
      if (!result?.user || !result?.session) return null;
      userId = result.user.id;
      sessionActiveOrgId = (result.session as any).activeOrganizationId ?? null;
      activeTeamId = (result.session as any).activeTeamId ?? null;
      impersonatedBy = (result.session as any).impersonatedBy ?? null;
      authMethod = "session";
    } catch {
      return null;
    }
  }

  if (!userId) return null;

  // ALWAYS read live user record (instant ban & role demotion enforcement!)
  const [liveUser] = await db.select().from(schema.user).where(eq(schema.user.id, userId)).limit(1);
  if (!liveUser || liveUser.banned) return null;

  const instanceRole: "admin" | "user" = liveUser.role === "admin" ? "admin" : "user";

  // Load live workspace memberships
  const memberRows = await db
    .select({
      organizationId: schema.member.organizationId,
      role: schema.member.role,
      organizationName: schema.organization.name,
      organizationSlug: schema.organization.slug,
    })
    .from(schema.member)
    .innerJoin(schema.organization, eq(schema.member.organizationId, schema.organization.id))
    .where(eq(schema.member.userId, liveUser.id));

  const memberships: WorkspaceMembershipInfo[] = memberRows.map((m: any) => ({
    organizationId: m.organizationId,
    organizationName: m.organizationName,
    organizationSlug: m.organizationSlug,
    role: m.role,
  }));

  // Determine effective active workspace:
  // 1. If token policy locks an organizationId, caller is STRICTLY pinned to that workspace (cannot override via header!)
  // 2. Otherwise check explicit `x-planefs-workspace` header (only if caller is member or instance admin)
  // 3. Otherwise fall back to session activeOrganizationId
  const headerWorkspace = req.headers.get("x-planefs-workspace")?.trim() || null;
  let activeOrganizationId: string | null = null;
  if (tokenPolicy?.organizationId) {
    activeOrganizationId = tokenPolicy.organizationId;
  } else if (tokenPolicy?.tier === "workspace_admin") {
    // Workspace admin token MUST be pinned to a workspace; fail closed if missing!
    return null;
  } else if (headerWorkspace) {
    const isMember = memberships.some((m) => m.organizationId === headerWorkspace);
    if (isMember || (instanceRole === "admin" && (!tokenPolicy || tokenPolicy.tier === "instance_admin"))) {
      activeOrganizationId = headerWorkspace;
    } else {
      // Explicitly requested a workspace the caller has no access to -> reject!
      return null;
    }
  } else {
    activeOrganizationId = sessionActiveOrgId;
  }

  const activeMembership = activeOrganizationId
    ? memberships.find((m) => m.organizationId === activeOrganizationId) ?? null
    : null;

  // Fail-closed: if token is pinned to an organization and the user is NOT an active member (and not instance admin), deny!
  if (tokenPolicy?.organizationId && !activeMembership && instanceRole !== "admin") {
    return null;
  }

  const { effectiveTier, livePerms } = computeLivePermissionsForContext({
    instanceRole,
    activeOrganizationId,
    activeOrganizationRole: activeMembership?.role ?? null,
    tokenTier: tokenPolicy?.tier ?? null,
  });

  // If token demanded `workspace_admin` but user was demoted to `uploader`/`readonly` in that org, downgrade live!
  const permissions = intersectPermissions(livePerms, tokenPolicy);

  return {
    userId: liveUser.id,
    email: liveUser.email,
    name: liveUser.name,
    instanceRole,
    effectiveTier,
    activeOrganizationId,
    activeOrganizationRole: activeMembership?.role ?? null,
    activeTeamId,
    impersonatedBy,
    authMethod,
    tokenId,
    tokenPolicy,
    readOnly: Boolean(tokenPolicy?.readOnly),
    allowedBuckets: tokenPolicy?.allowedBuckets?.length ? tokenPolicy.allowedBuckets : null,
    allowedPrefixes: tokenPolicy?.allowedPrefixes?.length ? tokenPolicy.allowedPrefixes : null,
    permissions,
    memberships,
  };
}

export function hasPermission(principal: ResolvedPrincipal, perm: PlanefsScopePermission): boolean {
  return principal.permissions.has(perm);
}

export function isInstanceAdmin(principal: ResolvedPrincipal): boolean {
  return principal.effectiveTier === "instance_admin" && principal.instanceRole === "admin";
}

export function getOrgRoleForPrincipal(principal: ResolvedPrincipal, organizationId: string): string | null {
  return principal.memberships.find((m) => m.organizationId === organizationId)?.role ?? null;
}

export function canManageWorkspace(principal: ResolvedPrincipal, organizationId: string): boolean {
  // Token locked to a DIFFERENT workspace can NEVER escape into another workspace!
  if (principal.tokenPolicy?.organizationId && principal.tokenPolicy.organizationId !== organizationId) {
    return false;
  }
  if (isInstanceAdmin(principal)) return true;
  const role = getOrgRoleForPrincipal(principal, organizationId);
  if (role !== "owner" && role !== "admin") return false;
  return principal.permissions.has("workspaces:members") || principal.permissions.has("buckets:policy");
}

export function canReadWorkspace(principal: ResolvedPrincipal, organizationId: string): boolean {
  if (principal.tokenPolicy?.organizationId && principal.tokenPolicy.organizationId !== organizationId) {
    return false;
  }
  if (isInstanceAdmin(principal)) return true;
  return Boolean(getOrgRoleForPrincipal(principal, organizationId)) && principal.permissions.has("workspaces:read");
}

function matchesGlobOrExact(pattern: string, value: string): boolean {
  if (pattern === "*") return true;
  if (pattern.endsWith("*")) {
    return value.startsWith(pattern.slice(0, -1));
  }
  return pattern === value;
}

export function isBucketAllowedByToken(principal: ResolvedPrincipal, bucketName: string): boolean {
  if (!principal.allowedBuckets || principal.allowedBuckets.length === 0) return true;
  return principal.allowedBuckets.some((pat) => matchesGlobOrExact(pat, bucketName));
}

export function isKeyPrefixAllowedByToken(principal: ResolvedPrincipal, key: string): boolean {
  if (!principal.allowedPrefixes || principal.allowedPrefixes.length === 0) return true;
  const cleanKey = key.replace(/^\/+/, "");
  return principal.allowedPrefixes.some((pref) => {
    const cleanPref = pref.replace(/^\/+/, "");
    if (cleanPref === "*" || cleanPref === "") return true;
    if (cleanPref.endsWith("*")) return cleanKey.startsWith(cleanPref.slice(0, -1));
    return cleanKey === cleanPref || cleanKey.startsWith(cleanPref);
  });
}

export type BucketOperationPermission =
  | "buckets:read"
  | "buckets:write"
  | "buckets:delete"
  | "buckets:policy"
  | "objects:read"
  | "objects:write"
  | "objects:delete"
  | "objects:presign"
  | "objects:stream";

/**
 * Authorizes access to a specific bucket (and optional object key) against:
 * 1. Token `readOnly`, `allowedBuckets`, `allowedPrefixes`, and `organizationId` lock
 * 2. Live ownership (personal vs organization membership role: owner/admin/uploader/member/readonly)
 * 3. Required granular permission
 */
export async function resolveAuthorizedBucket(params: {
  db: any;
  principal: ResolvedPrincipal;
  bucketName: string;
  requiredPermission: BucketOperationPermission;
  objectKey?: string;
}): Promise<
  | { ok: true; bucket: typeof schema.buckets.$inferSelect }
  | { ok: false; status: 403 | 404; reason: string }
> {
  const { db, principal, bucketName, requiredPermission, objectKey } = params;

  if (principal.readOnly && !READ_ONLY_SET.has(requiredPermission)) {
    return { ok: false, status: 403, reason: "Token is strictly read-only" };
  }
  if (!isBucketAllowedByToken(principal, bucketName)) {
    return { ok: false, status: 403, reason: `Token scope does not authorize bucket '${bucketName}'` };
  }
  if (objectKey !== undefined && !isKeyPrefixAllowedByToken(principal, objectKey)) {
    return { ok: false, status: 403, reason: `Token scope does not authorize key prefix '${objectKey}'` };
  }

  const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
  if (!bucket) return { ok: false, status: 404, reason: "Bucket not found" };

  // Token pinned to an organization can ONLY access buckets owned by THAT organization!
  if (principal.tokenPolicy?.organizationId) {
    if (bucket.ownerType !== "organization" || bucket.ownerOrgId !== principal.tokenPolicy.organizationId) {
      return { ok: false, status: 403, reason: "Token is locked to a different workspace" };
    }
  }

  // Instance Admin (unconstrained by narrower token tier) has full access to all buckets
  if (isInstanceAdmin(principal)) {
    if (!principal.permissions.has(requiredPermission)) {
      return { ok: false, status: 403, reason: `Missing required permission '${requiredPermission}'` };
    }
    return { ok: true, bucket };
  }

  // Organization-owned bucket: verify LIVE membership role in that org!
  if (bucket.ownerType === "organization" && bucket.ownerOrgId) {
    const orgRole = getOrgRoleForPrincipal(principal, bucket.ownerOrgId);
    if (!orgRole) return { ok: false, status: 404, reason: "Bucket not found" };
    const roleAllowed = ORG_ROLE_PERMISSIONS[orgRole.toLowerCase()] ?? ORG_ROLE_PERMISSIONS.readonly!;
    if (!roleAllowed.includes(requiredPermission)) {
      return {
        ok: false,
        status: 403,
        reason: `Workspace role '${orgRole}' does not permit '${requiredPermission}'`,
      };
    }
    if (!principal.permissions.has(requiredPermission)) {
      return { ok: false, status: 403, reason: `Token scope does not permit '${requiredPermission}'` };
    }
    return { ok: true, bucket };
  }

  // Personal bucket: only owner may access (and token must grant requiredPermission)
  if (bucket.ownerUserId !== principal.userId) {
    return { ok: false, status: 404, reason: "Bucket not found" };
  }
  if (!principal.permissions.has(requiredPermission)) {
    return { ok: false, status: 403, reason: `Token scope does not permit '${requiredPermission}'` };
  }
  return { ok: true, bucket };
}

/**
 * Validates and clamps a newly requested Scoped API / MCP Token policy against the issuing caller's LIVE rights.
 * Guarantees zero privilege escalation:
 * - Only live `instance_admin` can mint `instance_admin` tokens.
 * - `workspace_admin` tokens require an explicit `organizationId` where caller is `owner`/`admin` (or `instance_admin`).
 * - A token-authenticated caller cannot mint a child token with wider tier, different workspace, or extra permissions!
 */
export function validateAndClampTokenPolicy(params: {
  caller: ResolvedPrincipal;
  kind: "mcp" | "api";
  tier: AccessTier;
  organizationId?: string | null;
  allowedBuckets?: string[];
  allowedPrefixes?: string[];
  permissions?: PlanefsScopePermission[];
  readOnly?: boolean;
}): { ok: true; policy: ScopedTokenPolicy } | { ok: false; error: string } {
  const { caller, kind, tier, allowedBuckets, allowedPrefixes, readOnly = false } = params;
  let targetOrgId = params.organizationId ?? null;

  // Prevent read-only tokens from minting new tokens at all
  if (caller.readOnly) {
    return { ok: false, error: "Read-only tokens cannot mint new tokens" };
  }

  // If caller itself is workspace-pinned, child token MUST remain pinned to that same workspace
  if (caller.tokenPolicy?.organizationId) {
    if (targetOrgId && targetOrgId !== caller.tokenPolicy.organizationId) {
      return { ok: false, error: "Cannot mint a token for a different workspace than your active token scope" };
    }
    targetOrgId = caller.tokenPolicy.organizationId;
  }

  // Tier eligibility check
  if (tier === "instance_admin") {
    if (!isInstanceAdmin(caller)) {
      return { ok: false, error: "Only an Instance Super Admin can mint an instance_admin token" };
    }
    targetOrgId = null;
  } else if (tier === "workspace_admin") {
    if (!targetOrgId) {
      targetOrgId = caller.activeOrganizationId;
    }
    if (!targetOrgId) {
      return { ok: false, error: "workspace_admin tokens must specify a target organizationId (workspace)" };
    }
    if (!canManageWorkspace(caller, targetOrgId)) {
      return { ok: false, error: "You must be an owner or admin of the target workspace to mint a workspace_admin token" };
    }
  } else {
    // tier === "member"
    if (targetOrgId && !isInstanceAdmin(caller) && !getOrgRoleForPrincipal(caller, targetOrgId)) {
      return { ok: false, error: "You are not a member of the specified workspace" };
    }
  }

  // Determine maximum permissions allowed for this requested tier + caller's live role in that target context
  const tierMax = new Set<PlanefsScopePermission>(TIER_MAX_PERMISSIONS[tier]);
  let contextMax: Set<PlanefsScopePermission>;
  if (tier === "instance_admin") {
    contextMax = new Set<PlanefsScopePermission>(INSTANCE_ADMIN_MAX_PERMISSIONS);
  } else if (tier === "workspace_admin") {
    contextMax = new Set<PlanefsScopePermission>(WORKSPACE_ADMIN_MAX_PERMISSIONS);
  } else if (targetOrgId && !isInstanceAdmin(caller)) {
    const role = getOrgRoleForPrincipal(caller, targetOrgId) ?? "readonly";
    const orgAllowed = ORG_ROLE_PERMISSIONS[role.toLowerCase()] ?? ORG_ROLE_PERMISSIONS.readonly!;
    contextMax = new Set<PlanefsScopePermission>(orgAllowed.filter((p) => tierMax.has(p)));
  } else {
    contextMax = new Set<PlanefsScopePermission>(MEMBER_MAX_PERMISSIONS);
  }

  // If caller is authenticated via a scoped token, intersect with caller's own permissions too
  if (caller.tokenPolicy) {
    for (const p of Array.from(contextMax)) {
      if (!caller.permissions.has(p)) contextMax.delete(p);
    }
  }

  const requested = params.permissions && params.permissions.length > 0 ? params.permissions : Array.from(contextMax);
  const effective: PlanefsScopePermission[] = [];
  for (const p of requested) {
    if (!tierMax.has(p) || !contextMax.has(p)) {
      return {
        ok: false,
        error: `Permission '${p}' exceeds the maximum allowed ceiling for tier '${tier}' and your current role`,
      };
    }
    if (readOnly && !READ_ONLY_SET.has(p)) continue;
    if (!effective.includes(p)) effective.push(p);
  }

  if (effective.length === 0) {
    return { ok: false, error: "Token must retain at least one permitted scope" };
  }

  // Intersect bucket/prefix sandboxes if caller is already sandboxed
  const finalBuckets =
    caller.allowedBuckets && caller.allowedBuckets.length > 0
      ? allowedBuckets && allowedBuckets.length > 0
        ? allowedBuckets.filter((b) => isBucketAllowedByToken(caller, b))
        : caller.allowedBuckets
      : allowedBuckets?.length
        ? allowedBuckets
        : undefined;

  if (caller.allowedBuckets && caller.allowedBuckets.length > 0 && (!finalBuckets || finalBuckets.length === 0)) {
    return { ok: false, error: "Requested allowedBuckets exceed your active token bucket restrictions" };
  }

  const finalPrefixes =
    caller.allowedPrefixes && caller.allowedPrefixes.length > 0
      ? allowedPrefixes && allowedPrefixes.length > 0
        ? allowedPrefixes.filter((p) => isKeyPrefixAllowedByToken(caller, p))
        : caller.allowedPrefixes
      : allowedPrefixes?.length
        ? allowedPrefixes
        : undefined;

  return {
    ok: true,
    policy: {
      kind,
      tier,
      organizationId: targetOrgId,
      ...(finalBuckets ? { allowedBuckets: finalBuckets } : {}),
      ...(finalPrefixes ? { allowedPrefixes: finalPrefixes } : {}),
      permissions: effective,
      readOnly,
    },
  };
}

/**
 * Helper to fetch buckets visible to a principal (strictly filtered by org lock, role, and token bucket allowlist).
 */
export async function listAuthorizedBuckets(db: any, principal: ResolvedPrincipal) {
  let rows: Array<typeof schema.buckets.$inferSelect>;
  if (principal.tokenPolicy?.organizationId) {
    rows = await db
      .select()
      .from(schema.buckets)
      .where(and(eq(schema.buckets.ownerType, "organization"), eq(schema.buckets.ownerOrgId, principal.tokenPolicy.organizationId)));
  } else if (principal.activeOrganizationId) {
    rows = await db
      .select()
      .from(schema.buckets)
      .where(and(eq(schema.buckets.ownerType, "organization"), eq(schema.buckets.ownerOrgId, principal.activeOrganizationId)));
  } else if (isInstanceAdmin(principal)) {
    rows = await db.select().from(schema.buckets);
  } else {
    // Personal buckets + buckets of organizations the user belongs to
    const personal = await db
      .select()
      .from(schema.buckets)
      .where(and(eq(schema.buckets.ownerType, "user"), eq(schema.buckets.ownerUserId, principal.userId)));
    const orgIds = principal.memberships.map((m) => m.organizationId);
    const orgBuckets: Array<typeof schema.buckets.$inferSelect> = [];
    for (const orgId of orgIds) {
      const b = await db
        .select()
        .from(schema.buckets)
        .where(and(eq(schema.buckets.ownerType, "organization"), eq(schema.buckets.ownerOrgId, orgId)));
      orgBuckets.push(...b);
    }
    rows = [...personal, ...orgBuckets];
  }

  return rows
    .filter((b) => isBucketAllowedByToken(principal, b.name))
    .sort((a, b) => a.name.localeCompare(b.name));
}
