import * as React from "react";
import type { RegistrationMode, SystemStatusDTO } from "@planefs/contracts";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  BotIcon,
  CheckCircle2Icon,
  HardDriveIcon,
  KeyRoundIcon,
  PlusIcon,
  ServerIcon,
  ShieldCheckIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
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
import { CodeBlock } from "@/components/ui/code-block";
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { Slider } from "@/components/ui/slider";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api, type BotProbeResultDTO } from "@/lib/api";
import { cacheTierLabels, copyToClipboard, deploymentProfileLabel, validateBucketName } from "@/lib/format";
import { buildS3Snippets } from "@/lib/snippets";

interface SetupWizardViewProps {
  status: SystemStatusDTO;
  onCompleted: () => Promise<void>;
}

const REG_MODES: Array<{ value: RegistrationMode; title: string; desc: string; recommended?: boolean }> = [
  {
    value: "invite_only",
    title: "Invite Only",
    desc: "New users require an admin or organization invitation to register.",
    recommended: true,
  },
  {
    value: "closed",
    title: "Closed (Private)",
    desc: "Only accounts explicitly created by Super Admins can sign in.",
  },
  {
    value: "open",
    title: "Open Registration",
    desc: "Anyone can self-register and receive default tenant quotas.",
  },
  {
    value: "sso_only",
    title: "SSO Only",
    desc: "Direct password sign-up disabled; onboard exclusively via OIDC / CF Access.",
  },
];

export function SetupWizardView({ status, onCompleted }: SetupWizardViewProps) {
  const [step, setStep] = React.useState(1);
  const [registrationMode, setRegistrationMode] = React.useState<RegistrationMode>("invite_only");

  // Step 2: Telegram Engine
  const [useDemoMemoryPool, setUseDemoMemoryPool] = React.useState(status.capabilities.transportMode === "memory");
  const [botTokens, setBotTokens] = React.useState<string[]>([""]);
  const [botProbes, setBotProbes] = React.useState<Record<number, BotProbeResultDTO>>({});
  const [testingIndex, setTestingIndex] = React.useState<number | null>(null);
  const [primaryChatId, setPrimaryChatId] = React.useState("");
  const [primaryChannelTitle, setPrimaryChannelTitle] = React.useState("Primary Storage Channel");
  const [replicaChatId, setReplicaChatId] = React.useState("");
  const [manifestChatId, setManifestChatId] = React.useState("");

  // Step 3: Hot Cache Tier
  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);
  const [r2CacheEnabled, setR2CacheEnabled] = React.useState(status.capabilities.hasR2);
  const [r2CapGb, setR2CapGb] = React.useState(8.5);

  // Step 4: First Bucket & Completion
  const [firstBucketName, setFirstBucketName] = React.useState("default-storage");
  const [submitting, setSubmitting] = React.useState(false);
  const [result, setResult] = React.useState<{
    bucket: string | null;
    initialS3Key: { accessKeyId: string; secretAccessKey: string };
  } | null>(null);

  const bucketError = firstBucketName.trim() ? validateBucketName(firstBucketName.trim().toLowerCase()) : null;

  const handleTestBot = async (idx: number) => {
    const token = botTokens[idx]?.trim();
    if (!token) {
      toast.error("Enter a BotFather token first");
      return;
    }
    setTestingIndex(idx);
    try {
      const probe = await api.testTelegramBot(token);
      setBotProbes((prev) => ({ ...prev, [idx]: probe }));
      if (probe.ok) {
        toast.success(`Connected to @${probe.username} (${probe.latencyMs}ms)`);
      } else {
        toast.error(probe.error || "Bot token test failed");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to test bot token");
    } finally {
      setTestingIndex(null);
    }
  };

  const handleComplete = async () => {
    if (bucketError) {
      toast.error(bucketError);
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.completeSetup({
        registrationMode,
        useDemoMemoryPool,
        botTokens: useDemoMemoryPool ? [] : botTokens.map((t) => t.trim()).filter(Boolean),
        primaryChatId: useDemoMemoryPool ? undefined : primaryChatId.trim() || undefined,
        primaryChannelTitle: primaryChannelTitle.trim() || "Primary Storage Channel",
        replicaChatId: replicaChatId.trim() || undefined,
        manifestChatId: manifestChatId.trim() || undefined,
        r2CacheEnabled: status.capabilities.hasR2 && r2CacheEnabled,
        r2CacheCapBytes: Math.round(r2CapGb * 1024 * 1024 * 1024),
        firstBucketName: firstBucketName.trim().toLowerCase() || undefined,
      });
      setResult({ bucket: res.bucket, initialS3Key: res.initialS3Key });
      toast.success("PlaneFS initialized and ready!");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Setup failed");
    } finally {
      setSubmitting(false);
    }
  };

  const awsSnippet = result
    ? buildS3Snippets({
        endpoint: status.s3Endpoint || window.location.origin,
        region: status.region || "auto",
        accessKeyId: result.initialS3Key.accessKeyId,
        secretAccessKey: result.initialS3Key.secretAccessKey,
        bucket: result.bucket || "default-storage",
      }).awsCli.code
    : "";

  return (
    <div className="planefs-grid-bg flex min-h-svh flex-col items-center justify-center p-6 py-12">
      <div className="planefs-page-enter w-full max-w-2xl space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <PlanefsLogo className="size-9" />
            <div>
              <h1 className="text-lg font-semibold tracking-tight">PlaneFS Initial Configuration</h1>
              <p className="text-xs text-muted-foreground">{cacheLabels.wizardSubtitle}</p>
            </div>
          </div>
          <Badge variant="outline" className="font-mono text-xs">
            {deploymentProfileLabel(status.deploymentProfile)}
          </Badge>
        </div>

        {!result && (
          <div className="space-y-3">
            <div className="grid grid-cols-4 gap-2 text-xs">
              {[
                { n: 1, label: "Access Policy" },
                { n: 2, label: "Telegram Pool" },
                { n: 3, label: "Cache & Crypto" },
                { n: 4, label: "First Bucket" },
              ].map((s) => {
                const active = step === s.n;
                const done = step > s.n;
                return (
                  <div
                    key={s.n}
                    className={
                      active
                        ? "flex items-center gap-2 rounded-lg border border-primary/40 bg-card px-2.5 py-2 font-medium text-foreground shadow-xs"
                        : done
                          ? "flex items-center gap-2 rounded-lg border bg-muted/40 px-2.5 py-2 text-foreground"
                          : "flex items-center gap-2 rounded-lg border border-transparent bg-muted/20 px-2.5 py-2 text-muted-foreground"
                    }
                  >
                    <span
                      className={
                        done
                          ? "flex size-5 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 font-mono text-[11px] font-semibold text-emerald-500"
                          : active
                            ? "flex size-5 shrink-0 items-center justify-center rounded-full bg-primary font-mono text-[11px] font-semibold text-primary-foreground"
                            : "flex size-5 shrink-0 items-center justify-center rounded-full bg-muted font-mono text-[11px] text-muted-foreground"
                      }
                    >
                      {s.n}
                    </span>
                    <span className="hidden truncate sm:inline">{s.label}</span>
                  </div>
                );
              })}
            </div>
            <Progress value={step * 25} className="gap-0" />
          </div>
        )}

        <Card key={result ? "done" : `step-${step}`} className="planefs-page-enter shadow-2xl">
          {result ? (
            <>
              <CardHeader>
                <div className="flex items-center gap-2 text-emerald-500">
                  <CheckCircle2Icon className="size-5" />
                  <CardTitle>PlaneFS Instance Ready</CardTitle>
                </div>
                <CardDescription>
                  Save your one-time initial S3 credentials below. The secret key cannot be retrieved again.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Alert className="border-amber-500/40 bg-amber-500/10">
                  <KeyRoundIcon className="size-4 text-amber-500" />
                  <AlertTitle>Initial Admin S3 Credentials (One-Time Reveal)</AlertTitle>
                  <AlertDescription className="mt-2 space-y-2">
                    <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/80 px-2.5 py-1.5 font-mono text-xs">
                      <span className="min-w-0 truncate">
                        <span className="text-muted-foreground">Access Key: </span>
                        {result.initialS3Key.accessKeyId}
                      </span>
                      <Button
                        size="xs"
                        variant="ghost"
                        className="shrink-0"
                        onClick={() => {
                          void copyToClipboard(result.initialS3Key.accessKeyId);
                          toast.success("Copied Access Key ID");
                        }}
                      >
                        Copy
                      </Button>
                    </div>
                    <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/80 px-2.5 py-1.5 font-mono text-xs">
                      <span className="min-w-0 truncate">
                        <span className="text-muted-foreground">Secret Key: </span>
                        {result.initialS3Key.secretAccessKey}
                      </span>
                      <Button
                        size="xs"
                        variant="ghost"
                        className="shrink-0"
                        onClick={() => {
                          void copyToClipboard(result.initialS3Key.secretAccessKey);
                          toast.success("Copied Secret Access Key");
                        }}
                      >
                        Copy
                      </Button>
                    </div>
                  </AlertDescription>
                </Alert>

                <CodeBlock
                  title="Quickstart — AWS CLI v2"
                  language="bash"
                  code={awsSnippet}
                />
              </CardContent>
              <CardFooter className="justify-end">
                <Button onClick={() => void onCompleted()} className="gap-1.5">
                  Enter PlaneFS Console
                  <ArrowRightIcon className="size-4" />
                </Button>
              </CardFooter>
            </>
          ) : step === 1 ? (
            <>
              <CardHeader>
                <CardTitle>1. Access &amp; Registration Mode</CardTitle>
                <CardDescription>
                  Control how additional users can join this PlaneFS deployment. You can change this anytime in Super
                  Admin.
                </CardDescription>
              </CardHeader>
              <CardContent className="grid gap-3 sm:grid-cols-2">
                {REG_MODES.map((item) => {
                  const selected = registrationMode === item.value;
                  return (
                    <Card
                      key={item.value}
                      size="sm"
                      role="button"
                      tabIndex={0}
                      onClick={() => setRegistrationMode(item.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setRegistrationMode(item.value);
                        }
                      }}
                      className={
                        selected
                          ? "cursor-pointer ring-2 ring-primary transition-all"
                          : "cursor-pointer transition-all hover:bg-muted/40"
                      }
                    >
                      <CardHeader className="pb-1">
                        <div className="flex items-center justify-between gap-2">
                          <CardTitle className="text-sm">{item.title}</CardTitle>
                          {item.recommended && (
                            <Badge variant="secondary" className="text-[10px]">
                              Recommended
                            </Badge>
                          )}
                        </div>
                        <CardDescription className="text-xs">{item.desc}</CardDescription>
                      </CardHeader>
                    </Card>
                  );
                })}
              </CardContent>
              <CardFooter className="justify-end">
                <Button onClick={() => setStep(2)}>
                  Continue
                  <ArrowRightIcon className="size-4" />
                </Button>
              </CardFooter>
            </>
          ) : step === 2 ? (
            <>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BotIcon className="size-4 text-sky-500" />
                  2. Telegram Bot Pool &amp; Storage Channels
                </CardTitle>
                <CardDescription>
                  Connect one or more BotFather tokens and a private Telegram supergroup/channel, or enable Demo Memory
                  Mode for immediate testing.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between rounded-lg border bg-muted/40 p-3.5">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 text-sm font-medium">
                      <ServerIcon className="size-3.5 text-sky-500" />
                      Use In-Memory Evaluation Pool
                    </div>
                    <div className="text-xs text-muted-foreground">
                      Skip real Telegram Bot API credentials for local development and evaluation.
                    </div>
                  </div>
                  <Switch checked={useDemoMemoryPool} onCheckedChange={setUseDemoMemoryPool} />
                </div>

                {!useDemoMemoryPool && (
                  <FieldGroup>
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <FieldLabel>Telegram Bot Tokens</FieldLabel>
                        <Button
                          type="button"
                          variant="outline"
                          size="xs"
                          onClick={() => setBotTokens((prev) => [...prev, ""])}
                        >
                          <PlusIcon className="size-3" />
                          Add Bot
                        </Button>
                      </div>
                      {botTokens.map((tok, idx) => {
                        const probe = botProbes[idx];
                        return (
                          <div key={idx} className="space-y-1">
                            <div className="flex items-center gap-2">
                              <Input
                                type="password"
                                className="font-mono text-xs"
                                placeholder="123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxx"
                                value={tok}
                                onChange={(e) =>
                                  setBotTokens((prev) => prev.map((v, i) => (i === idx ? e.target.value : v)))
                                }
                              />
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                disabled={testingIndex === idx || !tok.trim()}
                                onClick={() => void handleTestBot(idx)}
                              >
                                {testingIndex === idx ? <Spinner className="size-3.5" /> : "Test"}
                              </Button>
                              {botTokens.length > 1 && (
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-sm"
                                  onClick={() =>
                                    setBotTokens((prev) => prev.filter((_, i) => i !== idx))
                                  }
                                >
                                  <Trash2Icon className="size-3.5" />
                                </Button>
                              )}
                            </div>
                            {probe && (
                              <div className="flex items-center gap-1.5 text-xs tabular-nums">
                                <Badge variant={probe.ok ? "secondary" : "destructive"} className="text-[11px]">
                                  {probe.ok
                                    ? `OK · @${probe.username} (${probe.latencyMs}ms)`
                                    : probe.error || "Failed"}
                                </Badge>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>

                    <Separator />

                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="primary-chat-id">Primary Storage Chat ID</FieldLabel>
                        <Input
                          id="primary-chat-id"
                          className="font-mono"
                          placeholder="-1001234567890"
                          value={primaryChatId}
                          onChange={(e) => setPrimaryChatId(e.target.value)}
                        />
                        <FieldDescription>Add all bots as channel admins first.</FieldDescription>
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="primary-chat-title">Primary Channel Label</FieldLabel>
                        <Input
                          id="primary-chat-title"
                          value={primaryChannelTitle}
                          onChange={(e) => setPrimaryChannelTitle(e.target.value)}
                        />
                      </Field>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="replica-chat-id">Replica Chat ID (Optional)</FieldLabel>
                        <Input
                          id="replica-chat-id"
                          className="font-mono"
                          placeholder="-1009876543210"
                          value={replicaChatId}
                          onChange={(e) => setReplicaChatId(e.target.value)}
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="manifest-chat-id">Manifest Backup Chat ID (Optional)</FieldLabel>
                        <Input
                          id="manifest-chat-id"
                          className="font-mono"
                          placeholder="-1005555555555"
                          value={manifestChatId}
                          onChange={(e) => setManifestChatId(e.target.value)}
                        />
                      </Field>
                    </div>
                  </FieldGroup>
                )}
              </CardContent>
              <CardFooter className="justify-between">
                <Button variant="outline" onClick={() => setStep(1)}>
                  <ArrowLeftIcon className="size-4" />
                  Back
                </Button>
                <Button onClick={() => setStep(3)}>
                  Continue
                  <ArrowRightIcon className="size-4" />
                </Button>
              </CardFooter>
            </>
          ) : step === 3 ? (
            <>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ZapIcon className="size-4 text-violet-500" />
                  {cacheLabels.wizardStepTitle}
                </CardTitle>
                <CardDescription>{cacheLabels.wizardStepDesc}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3 rounded-lg border p-4">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-sm font-medium">{cacheLabels.wizardToggleTitle}</div>
                      <div className="text-xs text-muted-foreground">
                        {status.capabilities.hasR2 ? cacheLabels.wizardDetectedDesc : cacheLabels.wizardDisabledDesc}
                      </div>
                    </div>
                    <Switch
                      disabled={!status.capabilities.hasR2}
                      checked={status.capabilities.hasR2 && r2CacheEnabled}
                      onCheckedChange={setR2CacheEnabled}
                    />
                  </div>
                  {status.capabilities.hasR2 && r2CacheEnabled && (
                    <div className="space-y-2 pt-2">
                      <div className="flex items-center justify-between text-xs tabular-nums">
                        <span className="text-muted-foreground">{cacheLabels.capHint}</span>
                        <Badge variant="secondary" className="font-mono">
                          {r2CapGb.toFixed(2)} GB
                        </Badge>
                      </div>
                      <Slider
                        min={0.5}
                        max={9.5}
                        step={0.25}
                        value={[r2CapGb]}
                        onValueChange={(v) => setR2CapGb(Array.isArray(v) ? (v[0] ?? 8.5) : v)}
                      />
                    </div>
                  )}
                </div>

                <Alert>
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  <AlertTitle>PFENC1 Envelope Encryption Enabled by Default</AlertTitle>
                  <AlertDescription className="text-xs">
                    Every chunk uploaded to Telegram is encrypted using AES-256-GCM with unique 96-bit nonces and
                    HKDF-derived per-chunk subkeys bound to Tenant, Bucket, Object, and Chunk index AAD. Telegram never
                    sees plaintext bytes or real filenames.
                  </AlertDescription>
                </Alert>
              </CardContent>
              <CardFooter className="justify-between">
                <Button variant="outline" onClick={() => setStep(2)}>
                  <ArrowLeftIcon className="size-4" />
                  Back
                </Button>
                <Button onClick={() => setStep(4)}>
                  Continue
                  <ArrowRightIcon className="size-4" />
                </Button>
              </CardFooter>
            </>
          ) : (
            <>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <HardDriveIcon className="size-4 text-sky-500" />
                  4. Create Initial Bucket &amp; Launch
                </CardTitle>
                <CardDescription>
                  Optionally provision your first S3 bucket and generate an initial Admin SigV4 access key.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Field>
                  <FieldLabel htmlFor="first-bucket">First S3 Bucket Name</FieldLabel>
                  <Input
                    id="first-bucket"
                    className="font-mono"
                    placeholder="default-storage"
                    value={firstBucketName}
                    onChange={(e) => setFirstBucketName(e.target.value.toLowerCase())}
                    aria-invalid={Boolean(bucketError)}
                  />
                  {bucketError ? (
                    <FieldError>{bucketError}</FieldError>
                  ) : (
                    <FieldDescription>
                      Leave blank to skip creating a bucket right now. Must be DNS-compliant lowercase.
                    </FieldDescription>
                  )}
                </Field>

                <div className="grid gap-2.5 rounded-lg border bg-muted/40 p-3.5 text-xs sm:grid-cols-2 [&>*]:min-w-0">
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="text-muted-foreground">Registration Policy</span>
                    <span className="truncate font-mono font-medium">{registrationMode}</span>
                  </div>
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="text-muted-foreground">Transport</span>
                    <span className="truncate font-mono font-medium">
                      {useDemoMemoryPool ? "Demo / Memory" : `${botTokens.filter((t) => t.trim()).length} Bot(s)`}
                    </span>
                  </div>
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="text-muted-foreground">{cacheLabels.wizardSummaryLabel}</span>
                    <span className="truncate font-mono font-medium">
                      {status.capabilities.hasR2 && r2CacheEnabled ? `${r2CapGb.toFixed(2)} GB Cap` : "Disabled"}
                    </span>
                  </div>
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="text-muted-foreground">S3 Endpoint</span>
                    <span className="truncate font-mono font-medium">{status.s3Endpoint}</span>
                  </div>
                </div>
              </CardContent>
              <CardFooter className="justify-between">
                <Button variant="outline" onClick={() => setStep(3)}>
                  <ArrowLeftIcon className="size-4" />
                  Back
                </Button>
                <Button disabled={submitting || Boolean(bucketError)} onClick={() => void handleComplete()}>
                  {submitting && <Spinner className="size-4" />}
                  Complete Setup &amp; Mint S3 Key
                </Button>
              </CardFooter>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
