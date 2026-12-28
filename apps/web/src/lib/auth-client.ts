import { apiKeyClient } from "@better-auth/api-key/client";
import { passkeyClient } from "@better-auth/passkey/client";
import { ssoClient } from "@better-auth/sso/client";
import { ac, telefsRoles } from "@telefs/contracts/permissions";
import {
  adminClient,
  deviceAuthorizationClient,
  multiSessionClient,
  organizationClient,
  twoFactorClient,
} from "better-auth/client/plugins";
import { createAuthClient } from "better-auth/react";
import { navigate } from "./router";

export const authClient = createAuthClient({
  baseURL: typeof window !== "undefined" ? window.location.origin : "http://localhost:9000",
  basePath: "/_telefs/api/auth",
  plugins: [
    adminClient(),
    organizationClient({
      ac,
      roles: telefsRoles,
      teams: { enabled: true },
      dynamicAccessControl: { enabled: true },
    }),
    twoFactorClient({
      onTwoFactorRedirect() {
        navigate("/login?twoFactor=1");
      },
    }),
    passkeyClient(),
    apiKeyClient(),
    deviceAuthorizationClient(),
    multiSessionClient(),
    ssoClient(),
  ],
});

export type TelefsSessionData = typeof authClient.$Infer.Session;
