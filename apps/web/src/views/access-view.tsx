import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { S3KeyScopeRule, SystemStatusDTO } from "@telefs/contracts";
import {
  AlertTriangleIcon,
  CopyIcon,
  KeyRoundIcon,
  PlusIcon,
  RefreshCwIcon,
  TerminalIcon,
  Trash2Icon,
} from "lucide-react";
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
import { Checkbox } from "@/components/ui/checkbox";
import { CodeBlock } from "@/components/ui/code-block";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type CreatedS3KeyDTO, type S3AccessKeyDTO } from "@/lib/api";
import { authClient } from "@/lib/auth-client";
import { copyToClipboard, formatDate, formatRelativeTime } from "@/lib/format";
import { buildS3Snippets } from "@/lib/snippets";

const ALL_ACTIONS: Array<S3KeyScopeRule["actions"][number]> = ["read", "write", "delete", "list", "admin"];

interface AccessViewProps {
  status: SystemStatusDTO;
  activeOrganizationId?: string | null;
}

export function AccessView({ status, activeOrganizationId }: AccessViewProps) {
  const queryClient = useQueryClient();

  const s3KeysQuery = useQuery({
    queryKey: ["s3-keys", activeOrganizationId ?? "personal"],
    queryFn: () => api.listS3Keys(),
  });

  const bucketsQuery = useQuery({
    queryKey: ["buckets"],
    queryFn: () => api.listBuckets(),
  });

  const mgmtKeysQuery = useQuery({
    queryKey: ["mgmt-api-keys"],
    queryFn: async () => {
      const res = await authClient.apiKey.list();
      if (res.error) throw new Error(res.error.message || "Failed to list API keys");
      const raw = res.data as unknown;
      if (Array.isArray(raw)) return raw;
      if (raw && typeof raw === "object" && "apiKeys" in raw && Array.isArray((raw as { apiKeys: unknown[] }).apiKeys)) {
        return (raw as { apiKeys: unknown[] }).apiKeys;
      }
      return [];
    },
  });

  // Create S3 Key state
  const [createS3Open, setCreateS3Open] = React.useState(false);
  const [s3Label, setS3Label] = React.useState("");
  const [s3OwnerType, setS3OwnerType] = React.useState<"user" | "organization">(
    activeOrganizationId ? "organization" : "user"
  );
  const [s3BucketScope, setS3BucketScope] = React.useState("*");
  const [s3PrefixScope, setS3PrefixScope] = React.useState("*");
  const [s3Actions, setS3Actions] = React.useState<S3KeyScopeRule["actions"]>(["read", "write", "delete", "list"]);
  const [creatingS3, setCreatingS3] = React.useState(false);
  const [revealedS3, setRevealedS3] = React.useState<CreatedS3KeyDTO | null>(null);
  const [revokeS3Target, setRevokeS3Target] = React.useState<S3AccessKeyDTO | null>(null);

  // Create Management API Key state
  const [createMgmtOpen, setCreateMgmtOpen] = React.useState(false);
  const [mgmtName, setMgmtName] = React.useState("");
  const [mgmtExpiryDays, setMgmtExpiryDays] = React.useState("90");
  const [creatingMgmt, setCreatingMgmt] = React.useState(false);
  const [revealedMgmtKey, setRevealedMgmtKey] = React.useState<string | null>(null);
  const [deleteMgmtId, setDeleteMgmtId] = React.useState<string | null>(null);

  // Snippet generator controls
  const [snippetBucket, setSnippetBucket] = React.useState("");
  const [snippetAccessKey, setSnippetAccessKey] = React.useState("");

  const s3Keys = React.useMemo(() => s3KeysQuery.data?.keys ?? [], [s3KeysQuery.data]);
  const buckets = React.useMemo(() => bucketsQuery.data?.buckets ?? [], [bucketsQuery.data]);
  const mgmtKeys = (mgmtKeysQuery.data ?? []) as Array<{
    id: string;
    name?: string | null;
    prefix?: string | null;
    start?: string | null;
    enabled?: boolean;
    expiresAt?: string | Date | null;
    createdAt?: string | Date | null;
  }>;

  const snippets = React.useMemo(
    () =>
      buildS3Snippets({
        endpoint: status.s3Endpoint || window.location.origin,
        region: status.region || "auto",
        bucket: snippetBucket || buckets[0]?.name || "my-bucket",
        accessKeyId: snippetAccessKey || s3Keys[0]?.accessKeyId || "TFS_YOUR_ACCESS_KEY_ID",
      }),
    [status.s3Endpoint, status.region, snippetBucket, buckets, snippetAccessKey, s3Keys]
  );

  const toggleAction = (action: S3KeyScopeRule["actions"][number], checked: boolean) => {
    setS3Actions((prev) => {
      if (checked) return prev.includes(action) ? prev : [...prev, action];
      const next = prev.filter((a) => a !== action);
      return next.length > 0 ? next : prev;
    });
  };

  const handleCreateS3Key = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!s3Label.trim()) return;
    setCreatingS3(true);
    try {
      const created = await api.createS3Key({
        label: s3Label.trim(),
        ownerType: activeOrganizationId ? s3OwnerType : "user",
        organizationId: s3OwnerType === "organization" ? activeOrganizationId : null,
        scopes: [
          {
            bucket: s3BucketScope.trim() || "*",
            prefix: s3PrefixScope.trim() || "*",
            actions: s3Actions,
          },
        ],
      });
      setRevealedS3(created);
      setS3Label("");
      await queryClient.invalidateQueries({ queryKey: ["s3-keys"] });
      toast.success("Scoped S3 access key minted");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create S3 key");
    } finally {
      setCreatingS3(false);
    }
  };

  const handleToggleS3Key = async (k: S3AccessKeyDTO, enabled: boolean) => {
    try {
      await api.updateS3Key(k.accessKeyId, enabled);
      await queryClient.invalidateQueries({ queryKey: ["s3-keys"] });
      toast.success(`Key ${enabled ? "enabled" : "disabled"}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update key");
    }
  };

  const handleRevokeS3Key = async () => {
    if (!revokeS3Target) return;
    try {
      await api.revokeS3Key(revokeS3Target.accessKeyId);
      setRevokeS3Target(null);
      await queryClient.invalidateQueries({ queryKey: ["s3-keys"] });
      toast.success("S3 access key revoked");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke key");
    }
  };

  const handleCreateMgmtKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mgmtName.trim()) return;
    setCreatingMgmt(true);
    try {
      const days = Number(mgmtExpiryDays);
      const res = await authClient.apiKey.create({
        name: mgmtName.trim(),
        expiresIn: Number.isFinite(days) && days > 0 ? days * 24 * 60 * 60 : undefined,
      });
      if (res.error) {
        toast.error(res.error.message || "Failed to create API key");
        return;
      }
      setRevealedMgmtKey(res.data?.key ?? null);
      setMgmtName("");
      await queryClient.invalidateQueries({ queryKey: ["mgmt-api-keys"] });
      toast.success("Management REST API key created");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create API key");
    } finally {
      setCreatingMgmt(false);
    }
  };

  const handleDeleteMgmtKey = async () => {
    if (!deleteMgmtId) return;
    try {
      const res = await authClient.apiKey.delete({ keyId: deleteMgmtId });
      if (res.error) {
        toast.error(res.error.message || "Failed to delete API key");
        return;
      }
      setDeleteMgmtId(null);
      await queryClient.invalidateQueries({ queryKey: ["mgmt-api-keys"] });
      toast.success("REST API key deleted");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Access Keys &amp; S3 Client Snippets</h1>
          <p className="text-sm text-muted-foreground">
            Mint scoped AWS SigV4 keys, Better Auth Management REST API keys, and copy-ready client configurations.
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void s3KeysQuery.refetch();
            void mgmtKeysQuery.refetch();
          }}
        >
          <RefreshCwIcon className="size-3.5" />
          Refresh
        </Button>
      </div>

      <Tabs defaultValue="s3">
        <TabsList>
          <TabsTrigger value="s3">S3 Access Keys ({s3Keys.length})</TabsTrigger>
          <TabsTrigger value="mgmt">Management API Keys ({mgmtKeys.length})</TabsTrigger>
          <TabsTrigger value="snippets">S3 Client Snippets (6)</TabsTrigger>
        </TabsList>

        {/* S3 ACCESS KEYS TAB */}
        <TabsContent value="s3" className="mt-4 space-y-4">
          <div className="flex items-center justify-between">
            <div className="text-xs text-muted-foreground">
              Secrets are envelope-encrypted under your Master KEK and auto-suspended if the owning user is banned.
            </div>
            <Button
              size="sm"
              onClick={() => {
                setRevealedS3(null);
                setCreateS3Open(true);
              }}
            >
              <PlusIcon className="size-4" />
              Create S3 Key
            </Button>
          </div>

          {s3KeysQuery.isLoading ? (
            <Skeleton className="h-48 w-full rounded-xl" />
          ) : s3Keys.length === 0 ? (
            <Card>
              <CardContent className="py-10">
                <Empty>
                  <EmptyMedia variant="icon">
                    <KeyRoundIcon />
                  </EmptyMedia>
                  <EmptyHeader>
                    <EmptyTitle>No S3 access keys yet</EmptyTitle>
                    <EmptyDescription>
                      Create a scoped SigV4 credential to connect aws-cli, rclone, restic, or boto3.
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              </CardContent>
            </Card>
          ) : (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Label &amp; Access Key ID</TableHead>
                    <TableHead>Scopes</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Last Used</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Revoke</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {s3Keys.map((k) => (
                    <TableRow key={k.accessKeyId}>
                      <TableCell>
                        <div className="font-medium">{k.label}</div>
                        <div className="flex items-center gap-1 font-mono text-xs text-muted-foreground">
                          <span>{k.accessKeyId}</span>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            onClick={() => {
                              void copyToClipboard(k.accessKeyId);
                              toast.success("Copied Access Key ID");
                            }}
                          >
                            <CopyIcon className="size-3" />
                          </Button>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {k.scopes.map((sc, idx) => (
                            <Badge key={idx} variant="outline" className="font-mono text-[10px]">
                              {sc.bucket}/{sc.prefix} [{sc.actions.join(",")}]
                            </Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell>
                        {k.suspendedByBan ? (
                          <Badge variant="destructive" className="text-[11px]">
                            Suspended (Ban)
                          </Badge>
                        ) : k.enabled ? (
                          <Badge variant="secondary" className="text-[11px] text-emerald-500">
                            Active
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="text-[11px]">
                            Disabled
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatRelativeTime(k.lastUsedAt)}
                      </TableCell>
                      <TableCell>
                        <Switch
                          disabled={k.suspendedByBan}
                          checked={k.enabled}
                          onCheckedChange={(v) => void handleToggleS3Key(k, v)}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => setRevokeS3Target(k)}
                          aria-label="Revoke S3 key"
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>
          )}
        </TabsContent>

        {/* MANAGEMENT REST API KEYS TAB */}
        <TabsContent value="mgmt" className="mt-4 space-y-4">
          <div className="flex items-center justify-between">
            <div className="text-xs text-muted-foreground">
              Authenticate automated scripts against <span className="font-mono">/_telefs/api/v1/*</span> via{" "}
              <span className="font-mono">x-api-key</span> header (powered by Better Auth).
            </div>
            <Button
              size="sm"
              onClick={() => {
                setRevealedMgmtKey(null);
                setCreateMgmtOpen(true);
              }}
            >
              <PlusIcon className="size-4" />
              Create REST API Key
            </Button>
          </div>

          <Card className="overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Prefix</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Delete</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {mgmtKeys.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-xs text-muted-foreground">
                      No Management REST API keys created yet.
                    </TableCell>
                  </TableRow>
                ) : (
                  mgmtKeys.map((mk) => (
                    <TableRow key={mk.id}>
                      <TableCell className="font-medium">{mk.name || "Untitled Key"}</TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {mk.start || mk.prefix || "tfs_mgmt_"}••••
                      </TableCell>
                      <TableCell>
                        <Badge variant={mk.enabled === false ? "destructive" : "secondary"} className="text-[11px]">
                          {mk.enabled === false ? "Disabled" : "Active"}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {mk.expiresAt ? formatDate(mk.expiresAt) : "Never"}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatDate(mk.createdAt)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => setDeleteMgmtId(mk.id)}
                          aria-label="Delete API key"
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </Card>

          <CodeBlock
            title="REST API Example (curl)"
            language="bash"
            code={`curl -s "${(status.s3Endpoint || window.location.origin).replace(/\/$/, "")}/_telefs/api/v1/overview" \\\n  -H "x-api-key: tfs_mgmt_YOUR_API_KEY" | jq .`}
          />
        </TabsContent>

        {/* 6-CLIENT S3 SNIPPETS TAB */}
        <TabsContent value="snippets" className="mt-4 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <TerminalIcon className="size-4 text-sky-500" />
                Copy-Ready S3 Client Configurations
              </CardTitle>
              <CardDescription>
                Pre-filled with your endpoint (<span className="font-mono">{status.s3Endpoint}</span>) and region (
                <span className="font-mono">{status.region}</span>).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Target Bucket</FieldLabel>
                  <Select
                    value={snippetBucket || buckets[0]?.name || "my-bucket"}
                    onValueChange={(v) => v && setSnippetBucket(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select bucket" />
                    </SelectTrigger>
                    <SelectContent>
                      {buckets.length === 0 ? (
                        <SelectItem value="my-bucket">my-bucket</SelectItem>
                      ) : (
                        buckets.map((b) => (
                          <SelectItem key={b.id} value={b.name}>
                            {b.name}
                          </SelectItem>
                        ))
                      )}
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel>Access Key ID</FieldLabel>
                  <Select
                    value={snippetAccessKey || s3Keys[0]?.accessKeyId || "TFS_YOUR_ACCESS_KEY_ID"}
                    onValueChange={(v) => v && setSnippetAccessKey(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select S3 key" />
                    </SelectTrigger>
                    <SelectContent>
                      {s3Keys.length === 0 ? (
                        <SelectItem value="TFS_YOUR_ACCESS_KEY_ID">TFS_YOUR_ACCESS_KEY_ID</SelectItem>
                      ) : (
                        s3Keys.map((k) => (
                          <SelectItem key={k.accessKeyId} value={k.accessKeyId}>
                            {k.label} ({k.accessKeyId})
                          </SelectItem>
                        ))
                      )}
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <Tabs defaultValue="awsCli">
                <TabsList className="flex-wrap">
                  <TabsTrigger value="awsCli">aws-cli</TabsTrigger>
                  <TabsTrigger value="rclone">rclone</TabsTrigger>
                  <TabsTrigger value="restic">restic</TabsTrigger>
                  <TabsTrigger value="boto3">boto3</TabsTrigger>
                  <TabsTrigger value="s3fs">s3fs</TabsTrigger>
                  <TabsTrigger value="cyberduck">Cyberduck</TabsTrigger>
                </TabsList>
                {(Object.entries(snippets) as Array<[string, { title: string; language: string; code: string }]>).map(
                  ([key, item]) => (
                    <TabsContent key={key} value={key} className="mt-3">
                      <CodeBlock title={item.title} language={item.language} code={item.code} />
                    </TabsContent>
                  )
                )}
              </Tabs>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Create Scoped S3 Key Dialog */}
      <Dialog open={createS3Open} onOpenChange={setCreateS3Open}>
        <DialogContent className="sm:max-w-lg">
          {revealedS3 ? (
            <>
              <DialogHeader>
                <DialogTitle>S3 Access Key Created</DialogTitle>
                <DialogDescription>
                  Store this Secret Access Key securely now. It will never be displayed again.
                </DialogDescription>
              </DialogHeader>
              <Alert className="border-amber-500/40 bg-amber-500/10">
                <AlertTriangleIcon className="size-4 text-amber-500" />
                <AlertTitle>One-Time Secret Reveal</AlertTitle>
                <AlertDescription className="mt-2 space-y-2">
                  <div className="flex items-center justify-between gap-2 rounded border bg-background/80 px-2.5 py-1.5 font-mono text-xs">
                    <span className="truncate">{revealedS3.accessKeyId}</span>
                    <Button
                      size="xs"
                      variant="ghost"
                      onClick={() => {
                        void copyToClipboard(revealedS3.accessKeyId);
                        toast.success("Copied Access Key ID");
                      }}
                    >
                      Copy ID
                    </Button>
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded border bg-background/80 px-2.5 py-1.5 font-mono text-xs">
                    <span className="truncate">{revealedS3.secretAccessKey}</span>
                    <Button
                      size="xs"
                      variant="ghost"
                      onClick={() => {
                        void copyToClipboard(revealedS3.secretAccessKey);
                        toast.success("Copied Secret Key");
                      }}
                    >
                      Copy Secret
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
              <DialogFooter>
                <Button onClick={() => setCreateS3Open(false)}>I Have Saved These Credentials</Button>
              </DialogFooter>
            </>
          ) : (
            <form onSubmit={(e) => void handleCreateS3Key(e)}>
              <DialogHeader>
                <DialogTitle>Create Scoped S3 Access Key</DialogTitle>
                <DialogDescription>
                  Restrict credentials to specific buckets, key prefixes, and S3 operations.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <Field>
                  <FieldLabel htmlFor="s3-key-label">Key Label</FieldLabel>
                  <Input
                    id="s3-key-label"
                    placeholder="Production Restic Backup"
                    value={s3Label}
                    onChange={(e) => setS3Label(e.target.value)}
                    required
                  />
                </Field>

                {activeOrganizationId && (
                  <Field>
                    <FieldLabel>Owner Scope</FieldLabel>
                    <Select
                      value={s3OwnerType}
                      onValueChange={(v) => v && setS3OwnerType(v as "user" | "organization")}
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="organization">Active Organization (Team-owned)</SelectItem>
                        <SelectItem value="user">Personal User Key</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="s3-bucket-scope">Bucket Pattern</FieldLabel>
                    <Input
                      id="s3-bucket-scope"
                      className="font-mono"
                      placeholder="* or backups-*"
                      value={s3BucketScope}
                      onChange={(e) => setS3BucketScope(e.target.value)}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="s3-prefix-scope">Key Prefix Pattern</FieldLabel>
                    <Input
                      id="s3-prefix-scope"
                      className="font-mono"
                      placeholder="* or daily/*"
                      value={s3PrefixScope}
                      onChange={(e) => setS3PrefixScope(e.target.value)}
                    />
                  </Field>
                </div>

                <Field>
                  <FieldLabel>Allowed Actions</FieldLabel>
                  <div className="flex flex-wrap gap-3 rounded-lg border p-3">
                    {ALL_ACTIONS.map((act) => (
                      <div key={act} className="flex items-center gap-1.5">
                        <Checkbox
                          id={`act-${act}`}
                          checked={s3Actions.includes(act)}
                          onCheckedChange={(v) => toggleAction(act, Boolean(v))}
                        />
                        <FieldLabel htmlFor={`act-${act}`} className="font-mono text-xs font-normal">
                          {act}
                        </FieldLabel>
                      </div>
                    ))}
                  </div>
                  <FieldDescription>At least one action must be selected.</FieldDescription>
                </Field>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateS3Open(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingS3 || !s3Label.trim()}>
                  {creatingS3 && <Spinner className="size-4" />}
                  Mint Access Key
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* Create Management REST API Key Dialog */}
      <Dialog open={createMgmtOpen} onOpenChange={setCreateMgmtOpen}>
        <DialogContent className="sm:max-w-md">
          {revealedMgmtKey ? (
            <>
              <DialogHeader>
                <DialogTitle>Management API Key Created</DialogTitle>
                <DialogDescription>Copy this token now; it is hashed server-side and shown only once.</DialogDescription>
              </DialogHeader>
              <CodeBlock title="x-api-key header token" language="text" code={revealedMgmtKey} wrap />
              <DialogFooter>
                <Button onClick={() => setCreateMgmtOpen(false)}>Done</Button>
              </DialogFooter>
            </>
          ) : (
            <form onSubmit={(e) => void handleCreateMgmtKey(e)}>
              <DialogHeader>
                <DialogTitle>Create Management REST API Key</DialogTitle>
                <DialogDescription>
                  Issue a rate-limited <span className="font-mono">tfs_mgmt_</span> token via Better Auth.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <Field>
                  <FieldLabel htmlFor="mgmt-name">Key Name</FieldLabel>
                  <Input
                    id="mgmt-name"
                    placeholder="CI/CD Automation"
                    value={mgmtName}
                    onChange={(e) => setMgmtName(e.target.value)}
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="mgmt-days">Expiration (Days)</FieldLabel>
                  <Input
                    id="mgmt-days"
                    type="number"
                    min={0}
                    max={3650}
                    value={mgmtExpiryDays}
                    onChange={(e) => setMgmtExpiryDays(e.target.value)}
                  />
                  <FieldDescription>Set to 0 for a non-expiring key.</FieldDescription>
                </Field>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateMgmtOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingMgmt || !mgmtName.trim()}>
                  {creatingMgmt && <Spinner className="size-4" />}
                  Create API Key
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* Revoke S3 Key AlertDialog */}
      <AlertDialog open={Boolean(revokeS3Target)} onOpenChange={(o) => !o && setRevokeS3Target(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke S3 Key &quot;{revokeS3Target?.label}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Any S3 clients using <span className="font-mono">{revokeS3Target?.accessKeyId}</span> will immediately
              receive AccessDenied errors.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void handleRevokeS3Key()}>
              Revoke Key
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Management Key AlertDialog */}
      <AlertDialog open={Boolean(deleteMgmtId)} onOpenChange={(o) => !o && setDeleteMgmtId(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete Management API Key?</AlertDialogTitle>
            <AlertDialogDescription>
              This permanently revokes the REST API key immediately.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void handleDeleteMgmtKey()}>
              Delete Key
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
