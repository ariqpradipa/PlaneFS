import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import type { AccessTier, S3KeyScopeRule, ScopedTokenDTO, SystemStatusDTO } from "@planefs/contracts";
import {
  AlertTriangleIcon,
  BotIcon,
  CopyIcon,
  KeyRoundIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldCheckIcon,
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
import { DataPagination } from "@/components/ui/data-pagination";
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
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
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
import { useDebouncedValue } from "@/hooks/use-debounced-value";
import { usePaginationState } from "@/hooks/use-pagination-state";
import { api, type CreatedS3KeyDTO, type S3AccessKeyDTO } from "@/lib/api";
import { copyToClipboard, formatDate, formatRelativeTime } from "@/lib/format";
import { buildS3Snippets } from "@/lib/snippets";

const ALL_ACTIONS: Array<S3KeyScopeRule["actions"][number]> = ["read", "write", "delete", "list", "admin"];

interface AccessViewProps {
  status: SystemStatusDTO;
  activeOrganizationId?: string | null;
}

export function AccessView({ status, activeOrganizationId }: AccessViewProps) {
  const queryClient = useQueryClient();

  const [s3Search, setS3Search] = React.useState("");
  const debouncedS3Search = useDebouncedValue(s3Search, 250);
  const {
    page: s3Page,
    pageSize: s3PageSize,
    setPage: setS3Page,
    setPageSize: setS3PageSize,
  } = usePaginationState(`${activeOrganizationId ?? "personal"}:${debouncedS3Search}`, 15);

  const [tokenSearch, setTokenSearch] = React.useState("");
  const debouncedTokenSearch = useDebouncedValue(tokenSearch, 250);
  const {
    page: tokenPage,
    pageSize: tokenPageSize,
    setPage: setTokenPage,
    setPageSize: setTokenPageSize,
  } = usePaginationState(`${activeOrganizationId ?? "personal"}:${debouncedTokenSearch}`, 15);

  const s3KeysQuery = useQuery({
    queryKey: ["s3-keys", activeOrganizationId ?? "personal", debouncedS3Search, s3Page, s3PageSize],
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listS3Keys({
        search: debouncedS3Search.trim() || undefined,
        page: s3Page,
        pageSize: s3PageSize,
      }),
  });

  const bucketsQuery = useQuery({
    queryKey: ["buckets", "selector"],
    queryFn: () => api.listBuckets({ page: 1, pageSize: 200 }),
  });

  const whoAmIQuery = useQuery({
    queryKey: ["whoami", activeOrganizationId ?? "personal"],
    queryFn: () => api.getWhoAmI(),
  });

  const scopedTokensQuery = useQuery({
    queryKey: ["scoped-tokens", activeOrganizationId ?? "personal", debouncedTokenSearch, tokenPage, tokenPageSize],
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listScopedTokens({
        search: debouncedTokenSearch.trim() || undefined,
        page: tokenPage,
        pageSize: tokenPageSize,
      }),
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

  // Create Scoped MCP / Management API Token state
  const [createTokenOpen, setCreateTokenOpen] = React.useState(false);
  const [tokenName, setTokenName] = React.useState("");
  const [tokenKind, setTokenKind] = React.useState<"mcp" | "api">("mcp");
  const [tokenTier, setTokenTier] = React.useState<AccessTier>("member");
  const [tokenOrgId, setTokenOrgId] = React.useState<string>(activeOrganizationId ?? "");
  const [tokenReadOnly, setTokenReadOnly] = React.useState(false);
  const [tokenBucketsInput, setTokenBucketsInput] = React.useState("");
  const [tokenPrefixesInput, setTokenPrefixesInput] = React.useState("");
  const [tokenExpiryDays, setTokenExpiryDays] = React.useState("90");
  const [creatingToken, setCreatingToken] = React.useState(false);
  const [revealedToken, setRevealedToken] = React.useState<{
    token: ScopedTokenDTO;
    secret: string;
    mcpConfig?: { mcpUrl: string; mcpServers: Record<string, unknown> };
  } | null>(null);
  const [revokeTokenTarget, setRevokeTokenTarget] = React.useState<ScopedTokenDTO | null>(null);

  // Snippet generator controls
  const [snippetBucket, setSnippetBucket] = React.useState("");
  const [snippetAccessKey, setSnippetAccessKey] = React.useState("");

  const s3Keys = React.useMemo(() => s3KeysQuery.data?.keys ?? [], [s3KeysQuery.data]);
  const s3Pagination = s3KeysQuery.data?.pagination;
  const buckets = React.useMemo(() => bucketsQuery.data?.buckets ?? [], [bucketsQuery.data]);
  const scopedTokens = React.useMemo(() => scopedTokensQuery.data?.tokens ?? [], [scopedTokensQuery.data]);
  const tokensPagination = scopedTokensQuery.data?.pagination;
  const whoAmI = whoAmIQuery.data;
  const adminWorkspaces = React.useMemo(
    () =>
      (whoAmI?.workspaces ?? []).filter(
        (w) => whoAmI?.instanceRole === "admin" || w.role === "owner" || w.role === "admin"
      ),
    [whoAmI]
  );

  const snippets = React.useMemo(
    () =>
      buildS3Snippets({
        endpoint: status.s3Endpoint || window.location.origin,
        region: status.region || "auto",
        bucket: snippetBucket || buckets[0]?.name || "my-bucket",
        accessKeyId: snippetAccessKey || s3Keys[0]?.accessKeyId || "PFS_YOUR_ACCESS_KEY_ID",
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

  const handleCreateScopedToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenName.trim()) return;
    setCreatingToken(true);
    try {
      const days = Number(tokenExpiryDays);
      const allowedBuckets = tokenBucketsInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedPrefixes = tokenPrefixesInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const resolvedOrg =
        tokenTier === "instance_admin"
          ? null
          : tokenOrgId.trim() || (tokenTier === "workspace_admin" ? (activeOrganizationId ?? adminWorkspaces[0]?.id ?? null) : null);

      const created = await api.createScopedToken({
        name: tokenName.trim(),
        kind: tokenKind,
        tier: tokenTier,
        organizationId: resolvedOrg,
        allowedBuckets: allowedBuckets.length > 0 ? allowedBuckets : undefined,
        allowedPrefixes: allowedPrefixes.length > 0 ? allowedPrefixes : undefined,
        readOnly: tokenReadOnly,
        expiresInSeconds: Number.isFinite(days) && days > 0 ? days * 24 * 60 * 60 : null,
      });
      setRevealedToken(created);
      setTokenName("");
      await queryClient.invalidateQueries({ queryKey: ["scoped-tokens"] });
      toast.success(tokenKind === "mcp" ? "Scoped MCP token created" : "Scoped Management API key created");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create token");
    } finally {
      setCreatingToken(false);
    }
  };

  const handleToggleScopedToken = async (tok: ScopedTokenDTO, enabled: boolean) => {
    try {
      await api.updateScopedToken(tok.id, enabled);
      await queryClient.invalidateQueries({ queryKey: ["scoped-tokens"] });
      toast.success(`Token ${enabled ? "enabled" : "disabled"}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update token");
    }
  };

  const handleRevokeScopedToken = async () => {
    if (!revokeTokenTarget) return;
    try {
      await api.revokeScopedToken(revokeTokenTarget.id);
      setRevokeTokenTarget(null);
      await queryClient.invalidateQueries({ queryKey: ["scoped-tokens"] });
      toast.success("Token revoked");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Revoke failed");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Access Keys, MCP &amp; API Tokens</h1>
          <p className="text-sm text-muted-foreground">
            Mint scoped AWS SigV4 keys, role-scoped Streamable HTTP MCP tokens, and Management REST API tokens.
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            void s3KeysQuery.refetch();
            void scopedTokensQuery.refetch();
          }}
        >
          <RefreshCwIcon className="size-3.5" />
          Refresh
        </Button>
      </div>

      <Tabs defaultValue="s3">
        <TabsList>
          <TabsTrigger value="s3">S3 Access Keys ({s3Pagination?.total ?? s3Keys.length})</TabsTrigger>
          <TabsTrigger value="mgmt">MCP &amp; Management API ({tokensPagination?.total ?? scopedTokens.length})</TabsTrigger>
          <TabsTrigger value="snippets">S3 Client Snippets (6)</TabsTrigger>
        </TabsList>

        {/* S3 ACCESS KEYS TAB */}
        <TabsContent value="s3" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <InputGroup className="max-w-xs">
              <InputGroupAddon>
                <SearchIcon className="size-3.5" />
              </InputGroupAddon>
              <InputGroupInput
                placeholder="Search key label or ID..."
                value={s3Search}
                onChange={(e) => setS3Search(e.target.value)}
              />
            </InputGroup>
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
                  {Array.from({ length: 3 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell>
                        <div className="space-y-1.5">
                          <Skeleton className="h-4 w-32" />
                          <Skeleton className="h-3 w-44" />
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-5 w-32 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-16" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-6 rounded-md" /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>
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
              {s3Pagination && (
                <DataPagination
                  page={s3Pagination.page}
                  pageSize={s3Pagination.pageSize}
                  total={s3Pagination.total}
                  totalPages={s3Pagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="S3 keys"
                  isFetching={s3KeysQuery.isFetching}
                  onPageChange={setS3Page}
                  onPageSizeChange={(sz) => {
                    setS3PageSize(sz);
                    setS3Page(1);
                  }}
                />
              )}
            </Card>
          )}
        </TabsContent>

        {/* SCOPED MCP & MANAGEMENT API TOKENS TAB */}
        <TabsContent value="mgmt" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <InputGroup className="max-w-xs">
              <InputGroupAddon>
                <SearchIcon className="size-3.5" />
              </InputGroupAddon>
              <InputGroupInput
                placeholder="Search token name or tier..."
                value={tokenSearch}
                onChange={(e) => setTokenSearch(e.target.value)}
              />
            </InputGroup>
            <Button
              size="sm"
              onClick={() => {
                setRevealedToken(null);
                setTokenOrgId(activeOrganizationId ?? adminWorkspaces[0]?.id ?? "");
                setCreateTokenOpen(true);
              }}
            >
              <PlusIcon className="size-4" />
              Create MCP / API Token
            </Button>
          </div>

          <Card className="overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Token &amp; Type</TableHead>
                  <TableHead>Tier &amp; Scope</TableHead>
                  <TableHead>Sandbox</TableHead>
                  <TableHead>Expires</TableHead>
                  <TableHead>Enabled</TableHead>
                  <TableHead className="text-right">Revoke</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scopedTokensQuery.isLoading ? (
                  Array.from({ length: 3 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell>
                        <div className="space-y-1.5">
                          <Skeleton className="h-4 w-36" />
                          <Skeleton className="h-3 w-28" />
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-5 w-28 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-24" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-16" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-6 rounded-md" /></TableCell>
                    </TableRow>
                  ))
                ) : scopedTokens.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-xs text-muted-foreground">
                      No scoped MCP or Management API tokens created yet.
                    </TableCell>
                  </TableRow>
                ) : (
                  scopedTokens.map((tok) => (
                    <TableRow key={tok.id}>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-medium">{tok.name}</span>
                          <Badge variant={tok.kind === "mcp" ? "default" : "secondary"} className="text-[10px]">
                            {tok.kind === "mcp" ? "MCP" : "API"}
                          </Badge>
                        </div>
                        <div className="font-mono text-xs text-muted-foreground">
                          {tok.start || tok.prefix}••••
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          <Badge
                            variant={tok.tier === "instance_admin" ? "destructive" : tok.tier === "workspace_admin" ? "secondary" : "outline"}
                            className="font-mono text-[10px]"
                          >
                            {tok.tier}
                          </Badge>
                          {tok.readOnly && (
                            <Badge variant="outline" className="text-[10px]">
                              read-only
                            </Badge>
                          )}
                          {tok.organizationId && (
                            <Badge variant="outline" className="font-mono text-[10px]">
                              ws:{tok.organizationId.slice(0, 10)}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-foreground">
                        {tok.allowedBuckets.length > 0 ? `buckets:${tok.allowedBuckets.join(",")}` : "all-in-scope"}
                        {tok.allowedPrefixes.length > 0 ? ` · prefix:${tok.allowedPrefixes.join(",")}` : ""}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {tok.expiresAt ? formatDate(tok.expiresAt) : "Never"}
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={tok.enabled}
                          onCheckedChange={(v) => void handleToggleScopedToken(tok, v)}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => setRevokeTokenTarget(tok)}
                          aria-label="Revoke token"
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            {tokensPagination && (
              <DataPagination
                page={tokensPagination.page}
                pageSize={tokensPagination.pageSize}
                total={tokensPagination.total}
                totalPages={tokensPagination.totalPages}
                pageSizeOptions={[10, 15, 25, 50]}
                itemLabel="tokens"
                isFetching={scopedTokensQuery.isFetching}
                onPageChange={setTokenPage}
                onPageSizeChange={(sz) => {
                  setTokenPageSize(sz);
                  setTokenPage(1);
                }}
              />
            )}
          </Card>

          <div className="grid gap-4 lg:grid-cols-2 [&>*]:min-w-0">
            <CodeBlock
              title="MCP Client Config (Claude / Cursor / VS Code / T3 Code)"
              language="json"
              code={JSON.stringify(
                {
                  mcpServers: {
                    planefs: {
                      url: `${(status.s3Endpoint || window.location.origin).replace(/\/$/, "")}/_planefs/mcp`,
                      headers: {
                        Authorization: "Bearer pfs_mcp_YOUR_SCOPED_TOKEN",
                      },
                    },
                  },
                },
                null,
                2
              )}
            />
            <CodeBlock
              title="Management REST API Example (curl)"
              language="bash"
              code={`curl -s "${(status.s3Endpoint || window.location.origin).replace(/\/$/, "")}/_planefs/api/v1/whoami" \\\n  -H "Authorization: Bearer pfs_mgmt_YOUR_SCOPED_TOKEN" | jq .\n\n# OpenAPI 3.1 discovery:\ncurl -s "${(status.s3Endpoint || window.location.origin).replace(/\/$/, "")}/_planefs/api/v1/openapi.json" | jq .`}
            />
          </div>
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
                    value={snippetAccessKey || s3Keys[0]?.accessKeyId || "PFS_YOUR_ACCESS_KEY_ID"}
                    onValueChange={(v) => v && setSnippetAccessKey(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select S3 key" />
                    </SelectTrigger>
                    <SelectContent>
                      {s3Keys.length === 0 ? (
                        <SelectItem value="PFS_YOUR_ACCESS_KEY_ID">PFS_YOUR_ACCESS_KEY_ID</SelectItem>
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
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded border bg-background/80 px-2.5 py-1.5 font-mono text-xs">
                    <span className="min-w-0 truncate">{revealedS3.accessKeyId}</span>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedS3.accessKeyId);
                        toast.success("Copied Access Key ID");
                      }}
                    >
                      Copy ID
                    </Button>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded border bg-background/80 px-2.5 py-1.5 font-mono text-xs">
                    <span className="min-w-0 truncate">{revealedS3.secretAccessKey}</span>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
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

      {/* Create Scoped MCP / Management API Token Dialog */}
      <Dialog open={createTokenOpen} onOpenChange={setCreateTokenOpen}>
        <DialogContent className="sm:max-w-lg">
          {revealedToken ? (
            <>
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  Scoped {revealedToken.token.kind === "mcp" ? "MCP" : "Management API"} Token Created
                </DialogTitle>
                <DialogDescription>
                  Copy this secret now — it is SHA-256 hashed server-side and shown only once.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3">
                <CodeBlock title="Secret Bearer Token" language="text" code={revealedToken.secret} wrap />
                {revealedToken.mcpConfig && (
                  <CodeBlock
                    title="Ready-to-Paste MCP Client Config"
                    language="json"
                    code={JSON.stringify({ mcpServers: revealedToken.mcpConfig.mcpServers }, null, 2)}
                  />
                )}
              </div>
              <DialogFooter>
                <Button onClick={() => setCreateTokenOpen(false)}>I Have Saved This Token</Button>
              </DialogFooter>
            </>
          ) : (
            <form onSubmit={(e) => void handleCreateScopedToken(e)}>
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <BotIcon className="size-4 text-sky-500" />
                  Create Scoped MCP or Management API Token
                </DialogTitle>
                <DialogDescription>
                  Tokens are strictly clamped to your live role and re-validated on every request.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <Field>
                  <FieldLabel htmlFor="tok-name">Token Name</FieldLabel>
                  <Input
                    id="tok-name"
                    placeholder="Claude Code Workspace Agent"
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    required
                  />
                </Field>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel>Token Type</FieldLabel>
                    <Select value={tokenKind} onValueChange={(v) => v && setTokenKind(v as "mcp" | "api")}>
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="mcp">MCP Server Token (pfs_mcp_)</SelectItem>
                        <SelectItem value="api">Management REST API (pfs_mgmt_)</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>

                  <Field>
                    <FieldLabel>Access Tier</FieldLabel>
                    <Select value={tokenTier} onValueChange={(v) => v && setTokenTier(v as AccessTier)}>
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="member">Member (Files, Presign, Stream)</SelectItem>
                        {(whoAmI?.instanceRole === "admin" || adminWorkspaces.length > 0) && (
                          <SelectItem value="workspace_admin">Workspace Admin (Pinned Org)</SelectItem>
                        )}
                        {whoAmI?.instanceRole === "admin" && (
                          <SelectItem value="instance_admin">Instance Admin (Full Control)</SelectItem>
                        )}
                      </SelectContent>
                    </Select>
                  </Field>
                </div>

                {tokenTier !== "instance_admin" && (whoAmI?.workspaces?.length ?? 0) > 0 && (
                  <Field>
                    <FieldLabel>Target Workspace Scope</FieldLabel>
                    <Select value={tokenOrgId || "__personal__"} onValueChange={(v) => setTokenOrgId(v === "__personal__" ? "" : (v ?? ""))}>
                      <SelectTrigger className="w-full">
                        <SelectValue placeholder="Select workspace" />
                      </SelectTrigger>
                      <SelectContent>
                        {tokenTier === "member" && <SelectItem value="__personal__">Personal Account / All Member Workspaces</SelectItem>}
                        {(tokenTier === "workspace_admin" ? adminWorkspaces : (whoAmI?.workspaces ?? [])).map((ws) => (
                          <SelectItem key={ws.id} value={ws.id}>
                            {ws.name} ({ws.role})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <FieldDescription>
                      Workspace-pinned tokens can never access other workspaces or global admin endpoints.
                    </FieldDescription>
                  </Field>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="tok-buckets">Allowed Buckets (optional)</FieldLabel>
                    <Input
                      id="tok-buckets"
                      className="font-mono text-xs"
                      placeholder="media, uploads-*"
                      value={tokenBucketsInput}
                      onChange={(e) => setTokenBucketsInput(e.target.value)}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="tok-prefixes">Allowed Prefixes (optional)</FieldLabel>
                    <Input
                      id="tok-prefixes"
                      className="font-mono text-xs"
                      placeholder="public/, uploads/"
                      value={tokenPrefixesInput}
                      onChange={(e) => setTokenPrefixesInput(e.target.value)}
                    />
                  </Field>
                </div>

                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div>
                    <div className="text-sm font-medium">Strict Read-Only Mode</div>
                    <div className="text-xs text-muted-foreground">
                      Hides and blocks all write, upload, delete, and admin mutation tools.
                    </div>
                  </div>
                  <Switch checked={tokenReadOnly} onCheckedChange={setTokenReadOnly} />
                </div>

                <Field>
                  <FieldLabel htmlFor="tok-days">Expiration (Days)</FieldLabel>
                  <Input
                    id="tok-days"
                    type="number"
                    min={0}
                    max={365}
                    value={tokenExpiryDays}
                    onChange={(e) => setTokenExpiryDays(e.target.value)}
                  />
                  <FieldDescription>Set to 0 for a non-expiring token (maximum 365 days if expiring).</FieldDescription>
                </Field>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateTokenOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingToken || !tokenName.trim()}>
                  {creatingToken && <Spinner className="size-4" />}
                  Mint Scoped Token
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

      {/* Revoke Scoped MCP / API Token AlertDialog */}
      <AlertDialog open={Boolean(revokeTokenTarget)} onOpenChange={(o) => !o && setRevokeTokenTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke Token &quot;{revokeTokenTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              This permanently revokes the {revokeTokenTarget?.kind === "mcp" ? "MCP" : "REST API"} token immediately.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void handleRevokeScopedToken()}>
              Revoke Token
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
