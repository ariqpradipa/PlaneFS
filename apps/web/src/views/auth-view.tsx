import * as React from "react";
import type { SystemStatusDTO } from "@telefs/contracts";
import {
  CheckCircle2Icon,
  FingerprintIcon,
  KeyRoundIcon,
  LockIcon,
  ShieldCheckIcon,
  SparklesIcon,
  TerminalIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";
import { TelefsLogo } from "@/components/brand/telefs-logo";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from "@/components/ui/input-otp";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { authClient } from "@/lib/auth-client";
import { deploymentProfileLabel } from "@/lib/format";
import { useRouter } from "@/lib/router";

interface AuthViewProps {
  mode: "login" | "register" | "device";
  status: SystemStatusDTO;
  isAuthenticated: boolean;
  userEmail?: string;
  onAuthSuccess: () => Promise<void>;
}

export function AuthView({ mode, status, isAuthenticated, userEmail, onAuthSuccess }: AuthViewProps) {
  const { navigate, searchParams } = useRouter();
  const [userTab, setUserTab] = React.useState<"login" | "register" | null>(null);
  const tab: "login" | "register" = userTab ?? (!status.initialized || mode === "register" ? "register" : "login");
  const [twoFactorStep, setTwoFactorStep] = React.useState(searchParams.get("twoFactor") === "1");
  const [useBackupCode, setUseBackupCode] = React.useState(false);

  // Sign-in / Sign-up fields
  const [name, setName] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [totpCode, setTotpCode] = React.useState("");
  const [backupCode, setBackupCode] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const [passkeyLoading, setPasskeyLoading] = React.useState(false);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  // Device authorization fields (RFC 8628)
  const rawQueryCode = (searchParams.get("user_code") || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase().slice(0, 8);
  const [deviceCode, setDeviceCode] = React.useState(rawQueryCode);
  const [deviceDecision, setDeviceDecision] = React.useState<"idle" | "approved" | "denied">("idle");
  const [deviceMeta, setDeviceMeta] = React.useState<{
    code: string;
    clientId?: string;
    scope?: string;
    status?: string;
  } | null>(null);
  const cleanDeviceCode = deviceCode.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  const activeDeviceMeta = deviceMeta?.code === cleanDeviceCode ? deviceMeta : null;

  React.useEffect(() => {
    if (mode !== "device" || !isAuthenticated || deviceDecision !== "idle" || cleanDeviceCode.length < 8) {
      return;
    }
    let cancelled = false;
    void authClient
      .device({ query: { user_code: cleanDeviceCode } })
      .then((res) => {
        if (cancelled) return;
        if (!res.error && res.data) {
          const d = res.data as { client_id?: string; scope?: string; status?: string };
          setDeviceMeta({ code: cleanDeviceCode, clientId: d.client_id, scope: d.scope, status: d.status });
          setErrorMsg(null);
        }
      })
      .catch(() => {
        // Defer explicit error surfacing to explicit submit action
      });
    return () => {
      cancelled = true;
    };
  }, [mode, isAuthenticated, cleanDeviceCode, deviceDecision]);

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await authClient.signIn.email({
        email: email.trim(),
        password,
      });
      if (res.error) {
        setErrorMsg(res.error.message || "Invalid email or password");
        return;
      }
      if ((res.data as { twoFactorRedirect?: boolean } | null)?.twoFactorRedirect) {
        setTwoFactorStep(true);
        return;
      }
      await onAuthSuccess();
      const next = searchParams.get("next");
      navigate(next || (!status.initialized ? "/setup" : "/"), { replace: true });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Sign in failed");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (password.length < 8) {
      setErrorMsg("Password must be at least 8 characters.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await authClient.signUp.email({
        name: name.trim() || email.split("@")[0] || "TeleFS User",
        email: email.trim(),
        password,
      });
      if (res.error) {
        setErrorMsg(res.error.message || "Registration failed");
        return;
      }
      await onAuthSuccess();
      toast.success(
        !status.initialized
          ? "Super Admin account created! Launching setup wizard..."
          : "Account created successfully"
      );
      navigate(!status.initialized ? "/setup" : "/", { replace: true });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setSubmitting(false);
    }
  };

  const handlePasskeySignIn = async () => {
    setErrorMsg(null);
    setPasskeyLoading(true);
    try {
      const res = await authClient.signIn.passkey();
      if (res?.error) {
        setErrorMsg(res.error.message || "Passkey authentication failed");
        return;
      }
      await onAuthSuccess();
      navigate(searchParams.get("next") || "/", { replace: true });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Passkey sign-in cancelled or unavailable");
    } finally {
      setPasskeyLoading(false);
    }
  };

  const handleVerify2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = useBackupCode
        ? await authClient.twoFactor.verifyBackupCode({ code: backupCode.trim() })
        : await authClient.twoFactor.verifyTotp({ code: totpCode.trim() });
      if (res.error) {
        setErrorMsg(res.error.message || "Invalid verification code");
        return;
      }
      await onAuthSuccess();
      navigate("/", { replace: true });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "2FA verification failed");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeviceAction = async (approve: boolean) => {
    const clean = deviceCode.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
    if (clean.length < 6) {
      setErrorMsg("Enter the full device code shown in your CLI terminal.");
      return;
    }
    setErrorMsg(null);
    setSubmitting(true);
    try {
      // Better Auth v1.7+ requires claiming the code via GET /device?user_code=... while signed in first
      const verifyRes = await authClient.device({ query: { user_code: clean } });
      if (verifyRes.error) {
        setErrorMsg(
          verifyRes.error.error_description || verifyRes.error.statusText || "Invalid or expired device code"
        );
        return;
      }
      const res = approve
        ? await authClient.device.approve({ userCode: clean })
        : await authClient.device.deny({ userCode: clean });
      if (res.error) {
        setErrorMsg(res.error.error_description || res.error.statusText || "Device verification failed");
        return;
      }
      setDeviceDecision(approve ? "approved" : "denied");
      toast.success(approve ? "CLI device authorized!" : "CLI device request denied.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Device authorization request failed");
    } finally {
      setSubmitting(false);
    }
  };

  // Dedicated RFC 8628 CLI Device Authorization Page (/device)
  if (mode === "device") {
    return (
      <div className="telefs-grid-bg flex min-h-svh flex-col items-center justify-center p-4">
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="space-y-3 text-center">
            <div className="mx-auto flex items-center gap-2">
              <TelefsLogo className="size-9" />
            </div>
            <div className="space-y-1">
              <CardTitle className="text-xl">Authorize TeleFS CLI Device</CardTitle>
              <CardDescription>
                RFC 8628 Device Flow · Enter the 8-character code shown in your terminal.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            {!isAuthenticated ? (
              <Alert>
                <LockIcon className="size-4" />
                <AlertTitle>Sign in required</AlertTitle>
                <AlertDescription>
                  Sign in to your TeleFS account first to approve or deny this CLI session.
                </AlertDescription>
              </Alert>
            ) : deviceDecision === "approved" ? (
              <div className="flex flex-col items-center gap-2 py-4 text-center">
                <CheckCircle2Icon className="size-10 text-emerald-500" />
                <div className="text-base font-medium">Device Authorized</div>
                <p className="text-xs text-muted-foreground">
                  Your terminal session has been issued a Bearer token for{" "}
                  <span className="font-medium text-foreground">{userEmail}</span>. You may close this tab.
                </p>
              </div>
            ) : deviceDecision === "denied" ? (
              <div className="flex flex-col items-center gap-2 py-4 text-center">
                <XCircleIcon className="size-10 text-destructive" />
                <div className="text-base font-medium">Request Denied</div>
                <p className="text-xs text-muted-foreground">
                  The device code was rejected and no credentials were granted.
                </p>
              </div>
            ) : (
              <>
                <div className="space-y-1 rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                  <div>
                    Authorizing as <span className="font-medium text-foreground">{userEmail}</span>
                  </div>
                  {activeDeviceMeta?.clientId && (
                    <div className="flex items-center justify-between text-[11px]">
                      <span>
                        Client: <span className="font-mono text-foreground">{activeDeviceMeta.clientId}</span>
                      </span>
                      {activeDeviceMeta.scope && (
                        <span className="font-mono text-muted-foreground">{activeDeviceMeta.scope}</span>
                      )}
                    </div>
                  )}
                </div>

                {errorMsg && (
                  <Alert variant="destructive">
                    <AlertTitle>Error</AlertTitle>
                    <AlertDescription>{errorMsg}</AlertDescription>
                  </Alert>
                )}

                <div className="flex flex-col items-center gap-3 py-2">
                  <InputOTP
                    maxLength={8}
                    value={deviceCode}
                    onChange={(v) => setDeviceCode(v.toUpperCase())}
                  >
                    <InputOTPGroup>
                      <InputOTPSlot index={0} className="size-10 font-mono text-base uppercase" />
                      <InputOTPSlot index={1} className="size-10 font-mono text-base uppercase" />
                      <InputOTPSlot index={2} className="size-10 font-mono text-base uppercase" />
                      <InputOTPSlot index={3} className="size-10 font-mono text-base uppercase" />
                    </InputOTPGroup>
                    <InputOTPSeparator />
                    <InputOTPGroup>
                      <InputOTPSlot index={4} className="size-10 font-mono text-base uppercase" />
                      <InputOTPSlot index={5} className="size-10 font-mono text-base uppercase" />
                      <InputOTPSlot index={6} className="size-10 font-mono text-base uppercase" />
                      <InputOTPSlot index={7} className="size-10 font-mono text-base uppercase" />
                    </InputOTPGroup>
                  </InputOTP>
                  <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                    <TerminalIcon className="size-3.5" />
                    <span>Verify the code matches your CLI prompt before approving.</span>
                  </div>
                </div>
              </>
            )}
          </CardContent>
          <CardFooter className="flex justify-between gap-2">
            {!isAuthenticated ? (
              <Button
                className="w-full"
                onClick={() =>
                  navigate(`/login?next=${encodeURIComponent(`/device${deviceCode ? `?user_code=${deviceCode}` : ""}`)}`)
                }
              >
                Sign In to Continue
              </Button>
            ) : deviceDecision !== "idle" ? (
              <Button className="w-full" variant="outline" onClick={() => navigate("/")}>
                Return to Console
              </Button>
            ) : (
              <>
                <Button
                  variant="outline"
                  className="flex-1"
                  disabled={submitting}
                  onClick={() => void handleDeviceAction(false)}
                >
                  Deny
                </Button>
                <Button
                  className="flex-1"
                  disabled={submitting || deviceCode.length < 6}
                  onClick={() => void handleDeviceAction(true)}
                >
                  {submitting ? <Spinner className="size-4" /> : <ShieldCheckIcon className="size-4" />}
                  Approve Device
                </Button>
              </>
            )}
          </CardFooter>
        </Card>
      </div>
    );
  }

  return (
    <div className="telefs-grid-bg flex min-h-svh flex-col items-center justify-center p-4">
      <div className="w-full max-w-md space-y-4">
        <div className="flex flex-col items-center gap-2 text-center">
          <div className="flex items-center gap-2.5">
            <TelefsLogo className="size-9" />
            <span className="text-2xl font-semibold tracking-tight">TeleFS</span>
          </div>
          <p className="text-sm text-muted-foreground">
            S3-Compatible Object Storage Powered by Telegram &amp; TFENC1
          </p>
          <div className="flex items-center gap-1.5">
            <Badge variant="outline" className="text-[11px]">
              {deploymentProfileLabel(status.deploymentProfile)}
            </Badge>
            <Badge variant="secondary" className="font-mono text-[11px]">
              v{status.version}
            </Badge>
          </div>
        </div>

        {!status.initialized && (
          <Alert className="border-sky-500/40 bg-sky-500/10">
            <SparklesIcon className="size-4 text-sky-500" />
            <AlertTitle>First-Run Bootstrap</AlertTitle>
            <AlertDescription>
              Create the first account below to claim <span className="font-medium text-foreground">Super Admin</span>{" "}
              and configure your Telegram storage pool.
            </AlertDescription>
          </Alert>
        )}

        <Card className="shadow-xl">
          {twoFactorStep ? (
            <form onSubmit={(e) => void handleVerify2FA(e)}>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <KeyRoundIcon className="size-4 text-sky-500" />
                  Two-Factor Verification
                </CardTitle>
                <CardDescription>
                  {useBackupCode
                    ? "Enter one of your single-use recovery backup codes."
                    : "Enter the 6-digit TOTP code from your authenticator app."}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {errorMsg && (
                  <Alert variant="destructive">
                    <AlertDescription>{errorMsg}</AlertDescription>
                  </Alert>
                )}
                {useBackupCode ? (
                  <Field>
                    <FieldLabel htmlFor="backup-code">Backup Recovery Code</FieldLabel>
                    <Input
                      id="backup-code"
                      className="font-mono"
                      placeholder="xxxx-xxxx"
                      value={backupCode}
                      onChange={(e) => setBackupCode(e.target.value)}
                      required
                    />
                  </Field>
                ) : (
                  <div className="flex justify-center py-2">
                    <InputOTP maxLength={6} value={totpCode} onChange={setTotpCode}>
                      <InputOTPGroup>
                        <InputOTPSlot index={0} className="size-10 font-mono text-base" />
                        <InputOTPSlot index={1} className="size-10 font-mono text-base" />
                        <InputOTPSlot index={2} className="size-10 font-mono text-base" />
                      </InputOTPGroup>
                      <InputOTPSeparator />
                      <InputOTPGroup>
                        <InputOTPSlot index={3} className="size-10 font-mono text-base" />
                        <InputOTPSlot index={4} className="size-10 font-mono text-base" />
                        <InputOTPSlot index={5} className="size-10 font-mono text-base" />
                      </InputOTPGroup>
                    </InputOTP>
                  </div>
                )}
              </CardContent>
              <CardFooter className="flex flex-col gap-2">
                <Button
                  type="submit"
                  className="w-full"
                  disabled={submitting || (!useBackupCode && totpCode.length < 6)}
                >
                  {submitting ? <Spinner className="size-4" /> : null}
                  Verify &amp; Continue
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="w-full text-xs"
                  onClick={() => {
                    setUseBackupCode((v) => !v);
                    setErrorMsg(null);
                  }}
                >
                  {useBackupCode ? "Use authenticator app code instead" : "Use a backup recovery code"}
                </Button>
              </CardFooter>
            </form>
          ) : (
            <Tabs
              value={tab}
              onValueChange={(v) => {
                setUserTab(v as "login" | "register");
                setErrorMsg(null);
              }}
            >
              <CardHeader className="pb-2">
                <TabsList className="grid w-full grid-cols-2">
                  <TabsTrigger value="login">Sign In</TabsTrigger>
                  <TabsTrigger value="register">
                    {!status.initialized ? "Create Super Admin" : "Create Account"}
                  </TabsTrigger>
                </TabsList>
              </CardHeader>

              <CardContent className="space-y-4 pt-2">
                {errorMsg && (
                  <Alert variant="destructive">
                    <AlertDescription>{errorMsg}</AlertDescription>
                  </Alert>
                )}

                <TabsContent value="login" className="mt-0 space-y-4">
                  <form onSubmit={(e) => void handleSignIn(e)} className="space-y-4">
                    <FieldGroup>
                      <Field>
                        <FieldLabel htmlFor="signin-email">Email</FieldLabel>
                        <Input
                          id="signin-email"
                          type="email"
                          autoComplete="email webauthn"
                          placeholder="admin@yourdomain.com"
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          required
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="signin-password">Password</FieldLabel>
                        <Input
                          id="signin-password"
                          type="password"
                          autoComplete="current-password"
                          placeholder="••••••••"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          required
                        />
                      </Field>
                    </FieldGroup>
                    <Button type="submit" className="w-full" disabled={submitting}>
                      {submitting && <Spinner className="size-4" />}
                      Sign In
                    </Button>
                  </form>

                  <div className="relative flex items-center py-1">
                    <Separator className="flex-1" />
                    <span className="px-2.5 text-[11px] uppercase tracking-wider text-muted-foreground">
                      or passwordless
                    </span>
                    <Separator className="flex-1" />
                  </div>

                  <Button
                    type="button"
                    variant="outline"
                    className="w-full"
                    disabled={passkeyLoading}
                    onClick={() => void handlePasskeySignIn()}
                  >
                    {passkeyLoading ? <Spinner className="size-4" /> : <FingerprintIcon className="size-4" />}
                    Sign in with Passkey
                  </Button>
                </TabsContent>

                <TabsContent value="register" className="mt-0 space-y-4">
                  {status.initialized && status.registrationMode !== "open" && (
                    <Alert>
                      <AlertTitle className="text-xs">
                        Registration mode: <span className="font-mono">{status.registrationMode}</span>
                      </AlertTitle>
                      <AlertDescription className="text-xs">
                        {status.registrationMode === "invite_only" &&
                          "Your email must have a pending system or organization invitation."}
                        {status.registrationMode === "closed" &&
                          "New sign-ups are currently closed by the administrator."}
                        {status.registrationMode === "sso_only" &&
                          "Direct email sign-up is disabled; please authenticate through SSO."}
                      </AlertDescription>
                    </Alert>
                  )}

                  <form onSubmit={(e) => void handleSignUp(e)} className="space-y-4">
                    <FieldGroup>
                      <Field>
                        <FieldLabel htmlFor="signup-name">Full Name</FieldLabel>
                        <Input
                          id="signup-name"
                          autoComplete="name"
                          placeholder="Ada Lovelace"
                          value={name}
                          onChange={(e) => setName(e.target.value)}
                          required
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="signup-email">Email</FieldLabel>
                        <Input
                          id="signup-email"
                          type="email"
                          autoComplete="email"
                          placeholder="admin@yourdomain.com"
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          required
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="signup-password">Password</FieldLabel>
                        <Input
                          id="signup-password"
                          type="password"
                          autoComplete="new-password"
                          placeholder="Minimum 8 characters"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          required
                        />
                        <FieldDescription>
                          Your personal TFENC1 encryption key (TKEK) is automatically wrapped on creation.
                        </FieldDescription>
                      </Field>
                    </FieldGroup>
                    <Button type="submit" className="w-full" disabled={submitting}>
                      {submitting && <Spinner className="size-4" />}
                      {!status.initialized ? "Create Super Admin & Continue" : "Create Account"}
                    </Button>
                  </form>
                </TabsContent>
              </CardContent>
            </Tabs>
          )}
        </Card>

        <div className="flex items-center justify-center gap-3 text-xs text-muted-foreground">
          <span>End-to-End AES-256-GCM (TFENC1)</span>
          <span>·</span>
          <span>S3 SigV4 Compatible</span>
        </div>
      </div>
    </div>
  );
}
