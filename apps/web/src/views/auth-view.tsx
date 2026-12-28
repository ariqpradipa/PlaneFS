import * as React from "react";
import type { SystemStatusDTO } from "@planefs/contracts";
import {
  CheckCircle2Icon,
  DatabaseIcon,
  EyeIcon,
  EyeOffIcon,
  FingerprintIcon,
  KeyRoundIcon,
  LockIcon,
  MoonIcon,
  ServerIcon,
  ShieldCheckIcon,
  SunIcon,
  TerminalIcon,
  XCircleIcon,
} from "lucide-react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import { PlanefsLogo } from "@/components/brand/planefs-logo";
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
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group";
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from "@/components/ui/input-otp";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { authClient } from "@/lib/auth-client";
import { cacheTierLabels, deploymentProfileLabel } from "@/lib/format";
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
  const { resolvedTheme, setTheme } = useTheme();
  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);
  const [userTab, setUserTab] = React.useState<"login" | "register" | null>(null);
  const tab: "login" | "register" = userTab ?? (!status.initialized || mode === "register" ? "register" : "login");
  const [twoFactorStep, setTwoFactorStep] = React.useState(searchParams.get("twoFactor") === "1");
  const [useBackupCode, setUseBackupCode] = React.useState(false);

  // Sign-in / Sign-up fields
  const [name, setName] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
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
        name: name.trim() || email.split("@")[0] || "PlaneFS User",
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
      <div className="planefs-grid-bg flex min-h-svh flex-col items-center justify-center p-6">
        <Card className="planefs-page-enter w-full max-w-md shadow-2xl">
          <CardHeader className="space-y-3 text-center">
            <div className="mx-auto flex items-center gap-2">
              <PlanefsLogo className="size-9" />
            </div>
            <div className="space-y-1">
              <CardTitle className="text-xl">Authorize PlaneFS CLI Device</CardTitle>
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
                  Sign in to your PlaneFS account first to approve or deny this CLI session.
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
    <div className="grid min-h-svh lg:grid-cols-2">
      {/* Left Architectural Brand & Security Panel (Desktop) */}
      <div className="planefs-grid-bg relative hidden flex-col justify-between border-r bg-muted/20 p-10 lg:flex xl:p-14">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <PlanefsLogo className="size-8" />
            <span className="text-lg font-semibold tracking-tight">PlaneFS</span>
            <Badge variant="outline" className="ml-1 font-mono text-[10px]">
              v{status.version}
            </Badge>
          </div>
          <Badge variant="secondary" className="font-mono text-[11px]">
            {deploymentProfileLabel(status.deploymentProfile)}
          </Badge>
        </div>

        <div className="my-auto max-w-md space-y-8 py-10">
          <div className="space-y-3">
            <h1 className="text-3xl font-semibold tracking-tight text-foreground">
              S3-compatible object storage for Telegram channels.
            </h1>
            <p className="text-sm leading-relaxed text-muted-foreground">
              Zero-trust multi-tenant object gateway with seekable AEAD chunk encryption, streaming media support,
              scoped MCP automation, and {cacheLabels.authBlurb}.
            </p>
          </div>

          <div className="grid gap-3.5">
            <div className="flex items-start gap-3 rounded-xl border bg-card/65 p-4 backdrop-blur-xs">
              <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border bg-background">
                <ShieldCheckIcon className="size-4 text-emerald-500" />
              </div>
              <div className="space-y-0.5">
                <div className="text-sm font-medium text-foreground">Post-Quantum &amp; PFENC1 Ready</div>
                <div className="text-xs leading-relaxed text-muted-foreground">
                  {status.securityPosture?.kemAlgorithm ?? "ML-KEM-768 (FIPS 203) + AES-256-GCM"} key wrapping with{" "}
                  {status.securityPosture?.signatureAlgorithm ?? "ML-DSA-65"} signed audit chains.
                </div>
              </div>
            </div>

            <div className="flex items-start gap-3 rounded-xl border bg-card/65 p-4 backdrop-blur-xs">
              <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border bg-background">
                <DatabaseIcon className="size-4 text-sky-500" />
              </div>
              <div className="space-y-0.5">
                <div className="text-sm font-medium text-foreground">Full S3 SigV4 &amp; Streaming Media</div>
                <div className="text-xs leading-relaxed text-muted-foreground">
                  Multipart multi-GB sharding, HTTP Range &amp; If-Range timestamp seeking, presigned URLs, and native
                  media streaming.
                </div>
              </div>
            </div>

            <div className="flex items-start gap-3 rounded-xl border bg-card/65 p-4 backdrop-blur-xs">
              <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border bg-background">
                <ServerIcon className="size-4 text-muted-foreground" />
              </div>
              <div className="space-y-0.5">
                <div className="text-sm font-medium text-foreground">Cloudflare Native &amp; Self-Hosted</div>
                <div className="text-xs leading-relaxed text-muted-foreground">
                  Runs identically on Cloudflare Workers Free/Paid, external Rust VPS processors, or standalone Docker.
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between border-t pt-5 text-xs text-muted-foreground">
          <span className="font-mono">Region: {status.region}</span>
          <span>GNU GPLv3 · Zero-Trust Control Plane</span>
        </div>
      </div>

      {/* Right Authentication Panel */}
      <div className="relative flex min-h-svh flex-col items-center justify-center bg-background p-6 md:p-10">
        <div className="absolute top-5 right-5">
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="Toggle color theme"
            onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}
          >
            {resolvedTheme === "dark" ? <SunIcon className="size-4" /> : <MoonIcon className="size-4" />}
          </Button>
        </div>

        <div className="planefs-page-enter w-full max-w-[420px] space-y-5">
          <div className="flex flex-col items-center gap-2 text-center lg:items-start lg:text-left">
            <div className="flex items-center gap-2.5 lg:hidden">
              <PlanefsLogo className="size-8" />
              <span className="text-xl font-semibold tracking-tight">PlaneFS</span>
              <Badge variant="outline" className="font-mono text-[10px]">
                v{status.version}
              </Badge>
            </div>
            <h2 className="text-xl font-semibold tracking-tight">
              {twoFactorStep
                ? "Verify your identity"
                : !status.initialized
                  ? "Initialize instance administrator"
                  : tab === "login"
                    ? "Sign in to PlaneFS"
                    : "Create your account"}
            </h2>
            <p className="text-sm text-muted-foreground">
              {twoFactorStep
                ? "Complete two-factor verification to continue to the console."
                : !status.initialized
                  ? "The first registered account claims Super Admin and launches the setup wizard."
                  : tab === "login"
                    ? "Authenticate with your operator credentials or hardware passkey."
                    : "Provision a personal encrypted workspace with automatic TKEK wrapping."}
            </p>
          </div>

          {!status.initialized && (
            <Alert className="border-sky-500/30 bg-sky-500/8">
              <ShieldCheckIcon className="size-4 text-sky-500" />
              <AlertTitle className="text-xs font-medium">First-Run Bootstrap Active</AlertTitle>
              <AlertDescription className="text-xs">
                Create the primary <span className="font-medium text-foreground">Super Admin</span> account below to
                configure your Telegram storage pool.
              </AlertDescription>
            </Alert>
          )}

          <Card className="shadow-lg">
            {twoFactorStep ? (
              <form onSubmit={(e) => void handleVerify2FA(e)}>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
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
                          <InputGroup>
                            <InputGroupInput
                              id="signin-password"
                              type={showPassword ? "text" : "password"}
                              autoComplete="current-password"
                              placeholder="Enter your password"
                              value={password}
                              onChange={(e) => setPassword(e.target.value)}
                              required
                            />
                            <InputGroupAddon align="inline-end">
                              <InputGroupButton
                                type="button"
                                size="icon-xs"
                                aria-label={showPassword ? "Hide password" : "Show password"}
                                onClick={() => setShowPassword((v) => !v)}
                              >
                                {showPassword ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                              </InputGroupButton>
                            </InputGroupAddon>
                          </InputGroup>
                        </Field>
                      </FieldGroup>
                      <Button type="submit" className="w-full" disabled={submitting}>
                        {submitting && <Spinner className="size-4" />}
                        Sign In
                      </Button>
                    </form>

                    <div className="relative flex items-center py-0.5">
                      <Separator className="flex-1" />
                      <span className="px-3 text-[11px] uppercase tracking-wider text-muted-foreground">
                        or passkey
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
                          <InputGroup>
                            <InputGroupInput
                              id="signup-password"
                              type={showPassword ? "text" : "password"}
                              autoComplete="new-password"
                              placeholder="Minimum 8 characters"
                              value={password}
                              onChange={(e) => setPassword(e.target.value)}
                              required
                            />
                            <InputGroupAddon align="inline-end">
                              <InputGroupButton
                                type="button"
                                size="icon-xs"
                                aria-label={showPassword ? "Hide password" : "Show password"}
                                onClick={() => setShowPassword((v) => !v)}
                              >
                                {showPassword ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                              </InputGroupButton>
                            </InputGroupAddon>
                          </InputGroup>
                          <FieldDescription>
                            A dedicated PFENC1 tenant encryption key (TKEK) is wrapped automatically.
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

          <div className="flex items-center justify-center gap-2.5 text-xs text-muted-foreground lg:hidden">
            <span>{deploymentProfileLabel(status.deploymentProfile)}</span>
            <span>·</span>
            <span>PFENC1 + ML-KEM-768</span>
          </div>
        </div>
      </div>
    </div>
  );
}
