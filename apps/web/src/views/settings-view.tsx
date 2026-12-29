import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  FingerprintIcon,
  KeyRoundIcon,
  LaptopIcon,
  LockIcon,
  MonitorIcon,
  MoonIcon,
  PlusIcon,
  RotateCwIcon,
  ShieldCheckIcon,
  SunIcon,
  Trash2Icon,
} from "lucide-react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { CodeBlock } from "@/components/ui/code-block";
import { DataPagination } from "@/components/ui/data-pagination";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from "@/components/ui/input-otp";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import { authClient } from "@/lib/auth-client";
import { formatDate } from "@/lib/format";

interface SettingsViewProps {
  user: {
    id: string;
    name: string;
    email: string;
    role?: string | null;
    twoFactorEnabled?: boolean | null;
  };
  currentSessionId: string;
  onSessionRefresh: () => Promise<void>;
}

export function SettingsView({ user, currentSessionId, onSessionRefresh }: SettingsViewProps) {
  const queryClient = useQueryClient();
  const { theme, setTheme } = useTheme();
  const isAdmin = user.role === "admin";

  // Profile & password
  const [displayName, setDisplayName] = React.useState(user.name || "");
  const [savingProfile, setSavingProfile] = React.useState(false);
  const [currentPassword, setCurrentPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [changingPw, setChangingPw] = React.useState(false);

  // Passkeys & Session Confirmations
  const [passkeyName, setPasskeyName] = React.useState("");
  const [addingPasskey, setAddingPasskey] = React.useState(false);
  const [deletePasskeyTarget, setDeletePasskeyTarget] = React.useState<{ id: string; name: string } | null>(null);
  const [revokeSessionTarget, setRevokeSessionTarget] = React.useState<{ token: string; label: string } | null>(null);
  const [revokeOthersOpen, setRevokeOthersOpen] = React.useState(false);
  const [sessionPage, setSessionPage] = React.useState(1);
  const [sessionPageSize, setSessionPageSize] = React.useState(10);

  // 2FA TOTP
  const [tfaPassword, setTfaPassword] = React.useState("");
  const [tfaSetup, setTfaSetup] = React.useState<{ totpURI: string; backupCodes: string[] } | null>(null);
  const [tfaVerifyCode, setTfaVerifyCode] = React.useState("");
  const [tfaLoading, setTfaLoading] = React.useState(false);

  // Master KEK Rotation & Audit Chain Verification
  const [rotateOpen, setRotateOpen] = React.useState(false);
  const [rotatingKek, setRotatingKek] = React.useState(false);
  const [verifyingChain, setVerifyingChain] = React.useState(false);
  const [chainResult, setChainResult] = React.useState<{
    ok: boolean;
    totalChecked: number;
    signedEntries: number;
    brokenLinks: number;
    invalidSignatures: number;
    signatureAlgorithm: string;
  } | null>(null);

  // UI Density
  const [density, setDensity] = React.useState<"comfortable" | "compact">(() => {
    try {
      return localStorage.getItem("planefs-density") === "compact" ? "compact" : "comfortable";
    } catch {
      return "comfortable";
    }
  });

  const passkeysQuery = useQuery({
    queryKey: ["user-passkeys"],
    queryFn: async () => {
      const res = await authClient.passkey.listUserPasskeys();
      if (res.error) throw new Error(res.error.message || "Failed to list passkeys");
      return (res.data ?? []) as Array<{ id: string; name?: string | null; deviceType?: string; createdAt?: string | Date }>;
    },
  });

  const sessionsQuery = useQuery({
    queryKey: ["user-sessions"],
    queryFn: async () => {
      const res = await authClient.listSessions();
      if (res.error) throw new Error(res.error.message || "Failed to list sessions");
      return (res.data ?? []) as Array<{
        id: string;
        token: string;
        ipAddress?: string | null;
        userAgent?: string | null;
        expiresAt?: string | Date;
        createdAt?: string | Date;
      }>;
    },
  });

  const adminSettingsQuery = useQuery({
    queryKey: ["admin-settings"],
    enabled: isAdmin,
    queryFn: () => api.getAdminSettings(),
  });

  const systemStatusQuery = useQuery({
    queryKey: ["system-status"],
    queryFn: () => api.getSystemStatus(),
  });

  const handleUpdateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!displayName.trim()) return;
    setSavingProfile(true);
    try {
      const res = await authClient.updateUser({ name: displayName.trim() });
      if (res.error) {
        toast.error(res.error.message || "Profile update failed");
        return;
      }
      await onSessionRefresh();
      toast.success("Profile updated");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Profile update failed");
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 8) {
      toast.error("New password must be at least 8 characters");
      return;
    }
    setChangingPw(true);
    try {
      const res = await authClient.changePassword({
        currentPassword,
        newPassword,
        revokeOtherSessions: false,
      });
      if (res.error) {
        toast.error(res.error.message || "Password change failed");
        return;
      }
      setCurrentPassword("");
      setNewPassword("");
      toast.success("Password updated");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Password change failed");
    } finally {
      setChangingPw(false);
    }
  };

  const handleAddPasskey = async () => {
    setAddingPasskey(true);
    try {
      const res = await authClient.passkey.addPasskey({
        name: passkeyName.trim() || "PlaneFS Device Passkey",
      });
      if (res?.error) {
        toast.error(res.error.message || "Passkey registration failed");
        return;
      }
      setPasskeyName("");
      await queryClient.invalidateQueries({ queryKey: ["user-passkeys"] });
      toast.success("Passkey registered");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Passkey registration cancelled");
    } finally {
      setAddingPasskey(false);
    }
  };

  const handleDeletePasskey = async (id: string) => {
    try {
      const res = await authClient.passkey.deletePasskey({ id });
      if (res.error) {
        toast.error(res.error.message || "Failed to delete passkey");
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["user-passkeys"] });
      toast.success("Passkey removed");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete passkey");
    }
  };

  const handleEnable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tfaPassword) return;
    setTfaLoading(true);
    try {
      const res = await authClient.twoFactor.enable({ password: tfaPassword });
      if (res.error) {
        toast.error(res.error.message || "Failed to initiate 2FA");
        return;
      }
      if (res.data && "totpURI" in res.data) {
        setTfaSetup({
          totpURI: res.data.totpURI,
          backupCodes: res.data.backupCodes ?? [],
        });
      }
      setTfaPassword("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "2FA setup failed");
    } finally {
      setTfaLoading(false);
    }
  };

  const handleVerifyEnable2FA = async () => {
    if (tfaVerifyCode.length < 6) return;
    setTfaLoading(true);
    try {
      const res = await authClient.twoFactor.verifyTotp({ code: tfaVerifyCode });
      if (res.error) {
        toast.error(res.error.message || "Invalid TOTP code");
        return;
      }
      setTfaVerifyCode("");
      await onSessionRefresh();
      toast.success("Two-factor authentication enabled!");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Verification failed");
    } finally {
      setTfaLoading(false);
    }
  };

  const handleDisable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tfaPassword) return;
    setTfaLoading(true);
    try {
      const res = await authClient.twoFactor.disable({ password: tfaPassword });
      if (res.error) {
        toast.error(res.error.message || "Failed to disable 2FA");
        return;
      }
      setTfaPassword("");
      setTfaSetup(null);
      await onSessionRefresh();
      toast.success("Two-factor authentication disabled");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to disable 2FA");
    } finally {
      setTfaLoading(false);
    }
  };

  const handleRevokeSession = async (token: string) => {
    try {
      const res = await authClient.revokeSession({ token });
      if (res.error) {
        toast.error(res.error.message || "Failed to revoke session");
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["user-sessions"] });
      toast.success("Session revoked");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Revoke failed");
    }
  };

  const handleRevokeOtherSessions = async () => {
    try {
      const res = await authClient.revokeOtherSessions();
      if (res.error) {
        toast.error(res.error.message || "Failed to revoke sessions");
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["user-sessions"] });
      toast.success("All other sessions signed out");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke sessions");
    }
  };

  const handleRotateKek = async () => {
    setRotatingKek(true);
    try {
      const res = await api.rotateKek();
      toast.success(
        `Master KEK rotated to v${res.kekVersion} (${res.rotated} key(s) re-wrapped in PQC hybrid pfk2)`
      );
      setRotateOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["admin-settings"] });
      await queryClient.invalidateQueries({ queryKey: ["system-status"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "KEK rotation failed");
    } finally {
      setRotatingKek(false);
    }
  };

  const handleVerifyAuditChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await api.verifyAuditChain(200);
      setChainResult(res);
      if (res.ok) {
        toast.success(`Audit chain verified (${res.signedEntries} ML-DSA-65 signed entries intact)`);
      } else {
        toast.error(`Audit chain integrity violation detected (${res.brokenLinks} broken links, ${res.invalidSignatures} invalid signatures)`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Audit verification failed");
    } finally {
      setVerifyingChain(false);
    }
  };

  const handleDensityChange = (val: "comfortable" | "compact") => {
    setDensity(val);
    document.documentElement.dataset.density = val;
    try {
      localStorage.setItem("planefs-density", val);
    } catch {
      // ignore
    }
    toast.success(`UI density set to ${val}`);
  };

  const kekVersion = adminSettingsQuery.data?.settings?.kekVersion ?? 1;
  const posture = systemStatusQuery.data?.securityPosture;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Account &amp; Security Settings</h1>
        <p className="text-sm text-muted-foreground">
          Manage your credentials, WebAuthn passkeys, TOTP 2FA, active sessions, PFENC1 KEK, and appearance.
        </p>
      </div>

      <Tabs defaultValue="profile">
        <TabsList className="flex-wrap">
          <TabsTrigger value="profile">Profile &amp; Password</TabsTrigger>
          <TabsTrigger value="mfa">Passkeys &amp; 2FA</TabsTrigger>
          <TabsTrigger value="sessions">Active Sessions ({sessionsQuery.data?.length ?? 0})</TabsTrigger>
          <TabsTrigger value="preferences">Encryption &amp; Appearance</TabsTrigger>
        </TabsList>

        {/* PROFILE & PASSWORD */}
        <TabsContent value="profile" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Profile Details</CardTitle>
              <CardDescription>Your PlaneFS operator identity</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={(e) => void handleUpdateProfile(e)} className="space-y-4">
                <FieldGroup>
                  <Field>
                    <FieldLabel htmlFor="prof-name">Display Name</FieldLabel>
                    <Input
                      id="prof-name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="prof-email">Email</FieldLabel>
                    <Input id="prof-email" value={user.email} disabled />
                  </Field>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="text-muted-foreground">Role:</span>
                    <Badge variant="outline" className="capitalize">
                      {user.role || "user"}
                    </Badge>
                  </div>
                </FieldGroup>
                <Button type="submit" size="sm" disabled={savingProfile}>
                  {savingProfile && <Spinner className="size-3.5" />}
                  Update Profile
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Change Password</CardTitle>
              <CardDescription>Minimum 8 characters · hashed via PBKDF2 / Argon2id</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={(e) => void handleChangePassword(e)} className="space-y-4">
                <FieldGroup>
                  <Field>
                    <FieldLabel htmlFor="cur-pw">Current Password</FieldLabel>
                    <Input
                      id="cur-pw"
                      type="password"
                      autoComplete="current-password"
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="new-pw">New Password</FieldLabel>
                    <Input
                      id="new-pw"
                      type="password"
                      autoComplete="new-password"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      required
                    />
                  </Field>
                </FieldGroup>
                <Button type="submit" size="sm" disabled={changingPw}>
                  {changingPw && <Spinner className="size-3.5" />}
                  Update Password
                </Button>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        {/* PASSKEYS & 2FA */}
        <TabsContent value="mfa" className="mt-4 grid gap-4 lg:grid-cols-2">
          {/* Passkeys */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <FingerprintIcon className="size-4 text-sky-500" />
                WebAuthn Passkeys
              </CardTitle>
              <CardDescription>
                Use Touch ID, Face ID, Windows Hello, or hardware YubiKeys for phishing-resistant sign-in.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center gap-2">
                <Input
                  placeholder="MacBook Pro Touch ID"
                  value={passkeyName}
                  onChange={(e) => setPasskeyName(e.target.value)}
                />
                <Button size="sm" disabled={addingPasskey} onClick={() => void handleAddPasskey()}>
                  {addingPasskey ? <Spinner className="size-3.5" /> : <PlusIcon className="size-3.5" />}
                  Add Passkey
                </Button>
              </div>

              <div className="space-y-2">
                {passkeysQuery.isLoading ? (
                  Array.from({ length: 2 }).map((_, i) => (
                    <Skeleton key={i} className="h-14 w-full rounded-lg" />
                  ))
                ) : (passkeysQuery.data ?? []).length === 0 ? (
                  <div className="rounded-lg border border-dashed py-6 text-center text-xs text-muted-foreground">
                    No passkeys registered yet.
                  </div>
                ) : (
                  passkeysQuery.data!.map((pk) => (
                    <div
                      key={pk.id}
                      className="flex items-center justify-between rounded-lg border bg-muted/30 px-3.5 py-2.5 text-xs"
                    >
                      <div>
                        <div className="font-medium">{pk.name || "Passkey"}</div>
                        <div className="text-[11px] text-muted-foreground tabular-nums">
                          {pk.deviceType || "platform"} · added {formatDate(pk.createdAt)}
                        </div>
                      </div>
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setDeletePasskeyTarget({ id: pk.id, name: pk.name || "Passkey" })}
                        aria-label="Delete passkey"
                      >
                        <Trash2Icon className="size-3.5 text-destructive" />
                      </Button>
                    </div>
                  ))
                )}
              </div>
            </CardContent>
          </Card>

          {/* 2FA TOTP */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2 text-base">
                  <KeyRoundIcon className="size-4 text-emerald-500" />
                  Authenticator App (2FA TOTP)
                </CardTitle>
                <Badge variant={user.twoFactorEnabled ? "secondary" : "outline"}>
                  {user.twoFactorEnabled ? "Enabled" : "Disabled"}
                </Badge>
              </div>
              <CardDescription>
                Protect console sign-in with time-based one-time passwords and recovery codes.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {user.twoFactorEnabled ? (
                <form onSubmit={(e) => void handleDisable2FA(e)} className="space-y-3">
                  <Alert>
                    <CheckCircle2Icon className="size-4 text-emerald-500" />
                    <AlertTitle className="text-xs">Two-factor authentication is active</AlertTitle>
                    <AlertDescription className="text-xs">
                      Enter your password below only if you wish to disable 2FA on this account.
                    </AlertDescription>
                  </Alert>
                  <Field>
                    <FieldLabel htmlFor="disable-2fa-pw">Account Password</FieldLabel>
                    <Input
                      id="disable-2fa-pw"
                      type="password"
                      value={tfaPassword}
                      onChange={(e) => setTfaPassword(e.target.value)}
                      required
                    />
                  </Field>
                  <Button type="submit" variant="destructive" size="sm" disabled={tfaLoading}>
                    {tfaLoading && <Spinner className="size-3.5" />}
                    Disable 2FA
                  </Button>
                </form>
              ) : tfaSetup ? (
                <div className="space-y-4">
                  <CodeBlock title="TOTP Provisioning URI (Add to 1Password / Authy)" language="uri" code={tfaSetup.totpURI} wrap />
                  {tfaSetup.backupCodes.length > 0 && (
                    <CodeBlock
                      title="One-Time Recovery Backup Codes"
                      language="text"
                      code={tfaSetup.backupCodes.join("\n")}
                    />
                  )}
                  <div className="space-y-2">
                    <FieldLabel>Confirm 6-Digit Authenticator Code</FieldLabel>
                    <div className="flex flex-wrap items-center gap-3">
                      <InputOTP maxLength={6} value={tfaVerifyCode} onChange={setTfaVerifyCode}>
                        <InputOTPGroup>
                          <InputOTPSlot index={0} />
                          <InputOTPSlot index={1} />
                          <InputOTPSlot index={2} />
                        </InputOTPGroup>
                        <InputOTPSeparator />
                        <InputOTPGroup>
                          <InputOTPSlot index={3} />
                          <InputOTPSlot index={4} />
                          <InputOTPSlot index={5} />
                        </InputOTPGroup>
                      </InputOTP>
                      <Button
                        size="sm"
                        disabled={tfaLoading || tfaVerifyCode.length < 6}
                        onClick={() => void handleVerifyEnable2FA()}
                      >
                        {tfaLoading && <Spinner className="size-3.5" />}
                        Verify &amp; Activate
                      </Button>
                    </div>
                  </div>
                </div>
              ) : (
                <form onSubmit={(e) => void handleEnable2FA(e)} className="space-y-3">
                  <Field>
                    <FieldLabel htmlFor="enable-2fa-pw">Confirm Password to Enable 2FA</FieldLabel>
                    <Input
                      id="enable-2fa-pw"
                      type="password"
                      placeholder="Current password"
                      value={tfaPassword}
                      onChange={(e) => setTfaPassword(e.target.value)}
                      required
                    />
                  </Field>
                  <Button type="submit" size="sm" disabled={tfaLoading || !tfaPassword}>
                    {tfaLoading && <Spinner className="size-3.5" />}
                    Set Up Authenticator App
                  </Button>
                </form>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ACTIVE SESSIONS */}
        <TabsContent value="sessions" className="mt-4 space-y-4">
          <div className="flex items-center justify-between">
            <div className="text-xs text-muted-foreground">
              Manage browser sessions and authorized PlaneFS CLI device tokens.
            </div>
            <Button variant="outline" size="sm" onClick={() => setRevokeOthersOpen(true)}>
              Sign Out Other Devices
            </Button>
          </div>

          <Card className="overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Session / User Agent</TableHead>
                  <TableHead>IP Address</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sessionsQuery.isLoading ? (
                  Array.from({ length: 3 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell><Skeleton className="h-4 w-56" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-24" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-24" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-14 rounded-md" /></TableCell>
                    </TableRow>
                  ))
                ) : (
                  (sessionsQuery.data ?? [])
                    .slice((sessionPage - 1) * sessionPageSize, sessionPage * sessionPageSize)
                    .map((sess) => {
                    const isCurrent = sess.id === currentSessionId;
                    return (
                      <TableRow key={sess.id}>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <LaptopIcon className="size-4 shrink-0 text-muted-foreground" />
                            <div className="max-w-md truncate text-xs">
                              {sess.userAgent || "PlaneFS Client Session"}
                            </div>
                            {isCurrent && (
                              <Badge variant="secondary" className="text-[10px]">
                                Current
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {sess.ipAddress || "—"}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">
                          {formatDate(sess.expiresAt)}
                        </TableCell>
                        <TableCell className="text-right">
                          {!isCurrent && (
                            <Button
                              variant="ghost"
                              size="xs"
                              onClick={() =>
                                setRevokeSessionTarget({
                                  token: sess.token,
                                  label: sess.ipAddress || sess.userAgent || "this session",
                                })
                              }
                            >
                              Revoke
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
            {(sessionsQuery.data?.length ?? 0) > 0 && (
              <DataPagination
                page={sessionPage}
                pageSize={sessionPageSize}
                total={sessionsQuery.data?.length ?? 0}
                totalPages={Math.max(1, Math.ceil((sessionsQuery.data?.length ?? 0) / sessionPageSize))}
                pageSizeOptions={[10, 25, 50]}
                itemLabel="sessions"
                isFetching={sessionsQuery.isFetching}
                onPageChange={setSessionPage}
                onPageSizeChange={(sz) => {
                  setSessionPageSize(sz);
                  setSessionPage(1);
                }}
              />
            )}
          </Card>
        </TabsContent>

        {/* ENCRYPTION & APPEARANCE */}
        <TabsContent value="preferences" className="mt-4 grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="flex items-center gap-2 text-base">
                  <LockIcon className="size-4 text-emerald-500" />
                  Post-Quantum &amp; PFENC1 Security Posture
                </CardTitle>
                <Badge variant="default" className="bg-emerald-600 font-mono text-[10px] text-white">
                  PQC READY
                </Badge>
              </div>
              <CardDescription>
                Hybrid NIST FIPS 203 ML-KEM-768 + AES-256-GCM key wrapping and FIPS 204 ML-DSA-65 audit signatures.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-2.5 rounded-lg border bg-muted/30 p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5">
                  <span className="shrink-0 text-muted-foreground">Key Wrapping (HNDL-Safe)</span>
                  <span className="min-w-0 text-right font-mono font-medium break-words">
                    {posture?.kemAlgorithm ?? "ML-KEM-768 (FIPS 203) + AES-256-GCM"}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5">
                  <span className="shrink-0 text-muted-foreground">Audit &amp; DR Signatures</span>
                  <span className="min-w-0 text-right font-mono font-medium break-words">
                    {posture?.signatureAlgorithm ?? "ML-DSA-65 (NIST FIPS 204)"}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5">
                  <span className="shrink-0 text-muted-foreground">Bulk Chunk Cipher</span>
                  <span className="min-w-0 text-right font-mono font-medium break-words">
                    {posture?.bulkCipher ?? "PFENC1 AES-256-GCM (128-bit PQ)"}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5">
                  <span className="shrink-0 text-muted-foreground">Transport TLS</span>
                  <span className="min-w-0 text-right font-mono font-medium break-words">
                    {posture?.transportPqc ?? "TLS 1.3 (X25519MLKEM768)"}
                  </span>
                </div>
                {posture?.kemPublicKeyFingerprint && (
                  <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5 border-t pt-2 text-[11px]">
                    <span className="shrink-0 text-muted-foreground">ML-KEM-768 PK Fingerprint</span>
                    <span className="min-w-0 truncate font-mono text-muted-foreground">
                      {posture.kemPublicKeyFingerprint}…
                    </span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap gap-1.5">
                <Badge variant="outline" className="text-[10px]">E2E Encryption Default</Badge>
                <Badge variant="outline" className="text-[10px]">SHA-256 + ML-DSA-65 Audit Chain</Badge>
                <Badge variant="outline" className="text-[10px]">SSRF Guard</Badge>
                <Badge variant="outline" className="text-[10px]">CSRF Origin Guard</Badge>
                <Badge variant="outline" className="text-[10px]">HSTS + Strict CSP</Badge>
              </div>

              <div className="flex items-center justify-between rounded-lg border bg-muted/30 p-3 text-sm">
                <div>
                  <div className="font-medium">Active Master KEK Version</div>
                  <div className="text-xs text-muted-foreground">
                    Re-wraps every user/org TKEK, bot token, and S3 secret in fresh PQC <span className="font-mono">pfk2</span> envelopes.
                  </div>
                </div>
                <Badge variant="secondary" className="font-mono text-xs tabular-nums">
                  v{kekVersion}
                </Badge>
              </div>

              {chainResult && (
                <Alert variant={chainResult.ok ? "default" : "destructive"}>
                  <CheckCircle2Icon className="size-4 text-emerald-500" />
                  <AlertTitle className="text-xs">
                    {chainResult.ok ? "Audit Chain Cryptographically Verified" : "Audit Chain Integrity Failure"}
                  </AlertTitle>
                  <AlertDescription className="font-mono text-[11px]">
                    Checked {chainResult.totalChecked} entries · {chainResult.signedEntries} {chainResult.signatureAlgorithm} verified · Broken links: {chainResult.brokenLinks} · Invalid sigs: {chainResult.invalidSignatures}
                  </AlertDescription>
                </Alert>
              )}

              {isAdmin && (
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" size="sm" onClick={() => setRotateOpen(true)}>
                    <RotateCwIcon className="size-3.5" />
                    Rotate Master KEK (PQC pfk2)
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={verifyingChain}
                    onClick={() => void handleVerifyAuditChain()}
                  >
                    {verifyingChain ? <Spinner className="size-3.5" /> : <ShieldCheckIcon className="size-3.5" />}
                    Verify Audit Chain
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldCheckIcon className="size-4 text-sky-500" />
                Console Appearance &amp; Density
              </CardTitle>
              <CardDescription>Persisted locally in your browser</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <Field>
                <FieldLabel>Color Theme</FieldLabel>
                <ToggleGroup
                  variant="outline"
                  value={[theme || "dark"]}
                  onValueChange={(vals) => {
                    if (vals[0]) setTheme(vals[0]);
                  }}
                >
                  <ToggleGroupItem value="dark" className="gap-1.5">
                    <MoonIcon className="size-3.5" />
                    Dark
                  </ToggleGroupItem>
                  <ToggleGroupItem value="light" className="gap-1.5">
                    <SunIcon className="size-3.5" />
                    Light
                  </ToggleGroupItem>
                  <ToggleGroupItem value="system" className="gap-1.5">
                    <MonitorIcon className="size-3.5" />
                    System
                  </ToggleGroupItem>
                </ToggleGroup>
              </Field>

              <Separator />

              <Field>
                <FieldLabel>Table Row Density</FieldLabel>
                <ToggleGroup
                  variant="outline"
                  value={[density]}
                  onValueChange={(vals) => {
                    if (vals[0] === "comfortable" || vals[0] === "compact") {
                      handleDensityChange(vals[0]);
                    }
                  }}
                >
                  <ToggleGroupItem value="comfortable">Comfortable</ToggleGroupItem>
                  <ToggleGroupItem value="compact">Compact</ToggleGroupItem>
                </ToggleGroup>
                <FieldDescription>Applies to object explorer, chunk maps, and audit tables.</FieldDescription>
              </Field>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Master KEK Rotation AlertDialog */}
      <AlertDialog open={rotateOpen} onOpenChange={setRotateOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Rotate Master KEK to v{kekVersion + 1}?</AlertDialogTitle>
            <AlertDialogDescription>
              Increments the PFENC1 master KEK version and re-wraps tenant envelope keys with zero downtime and zero
              Telegram chunk re-uploads.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction disabled={rotatingKek} onClick={() => void handleRotateKek()}>
              {rotatingKek ? "Rotating..." : "Rotate KEK"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Passkey AlertDialog */}
      <AlertDialog open={Boolean(deletePasskeyTarget)} onOpenChange={(o) => !o && setDeletePasskeyTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove passkey &quot;{deletePasskeyTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              You will no longer be able to use this authenticator for passwordless sign-in.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (deletePasskeyTarget) {
                  void handleDeletePasskey(deletePasskeyTarget.id);
                  setDeletePasskeyTarget(null);
                }
              }}
            >
              Remove Passkey
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Revoke Single Session AlertDialog */}
      <AlertDialog open={Boolean(revokeSessionTarget)} onOpenChange={(o) => !o && setRevokeSessionTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke active session?</AlertDialogTitle>
            <AlertDialogDescription>
              Signs out the device associated with <span className="font-mono">{revokeSessionTarget?.label}</span>{" "}
              immediately.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (revokeSessionTarget) {
                  void handleRevokeSession(revokeSessionTarget.token);
                  setRevokeSessionTarget(null);
                }
              }}
            >
              Revoke Session
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Sign Out All Other Devices AlertDialog */}
      <AlertDialog open={revokeOthersOpen} onOpenChange={setRevokeOthersOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Sign out all other devices?</AlertDialogTitle>
            <AlertDialogDescription>
              Terminates every other browser and CLI device session while keeping your current session active.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                void handleRevokeOtherSessions();
                setRevokeOthersOpen(false);
              }}
            >
              Sign Out Others
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
