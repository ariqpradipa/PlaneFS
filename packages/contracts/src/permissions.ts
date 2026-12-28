import { createAccessControl } from "better-auth/plugins/access";
import { adminAc, defaultStatements, ownerAc } from "better-auth/plugins/organization/access";

export const planefsStatement = {
  ...defaultStatements,
  bucket: ["create", "read", "delete", "policy"],
  object: ["read", "write", "delete", "presign"],
  s3Key: ["create", "list", "revoke"],
  telegramPool: ["read", "manage"],
  quota: ["read", "manage"],
  processorNode: ["read", "manage"],
  gateway: ["read", "manage"],
} as const;

export const ac = createAccessControl(planefsStatement);

export const owner = ac.newRole({
  ...ownerAc.statements,
  bucket: ["create", "read", "delete", "policy"],
  object: ["read", "write", "delete", "presign"],
  s3Key: ["create", "list", "revoke"],
  telegramPool: ["read", "manage"],
  quota: ["read", "manage"],
  processorNode: ["read", "manage"],
  gateway: ["read", "manage"],
});

export const admin = ac.newRole({
  ...adminAc.statements,
  bucket: ["create", "read", "delete", "policy"],
  object: ["read", "write", "delete", "presign"],
  s3Key: ["create", "list", "revoke"],
  telegramPool: ["read"],
  quota: ["read"],
  processorNode: ["read"],
  gateway: ["read", "manage"],
});

export const uploader = ac.newRole({
  bucket: ["read"],
  object: ["read", "write", "presign"],
  s3Key: ["list"],
  gateway: ["read"],
});

export const readonly = ac.newRole({
  bucket: ["read"],
  object: ["read", "presign"],
  gateway: ["read"],
});

export const planefsRoles = {
  owner,
  admin,
  uploader,
  readonly,
} as const;

export type PlanefsOrgRole = keyof typeof planefsRoles;
