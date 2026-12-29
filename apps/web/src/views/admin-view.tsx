import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import type { RegistrationMode, SystemStatusDTO } from "@planefs/contracts";
import {
  ActivityIcon,
  BanIcon,
  CheckCircle2Icon,
  CpuIcon,
  EyeIcon,
  FlameIcon,
  MailPlusIcon,
  MoreHorizontalIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ServerIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UserCheckIcon,
  UserCogIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";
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
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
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
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Slider } from "@/components/ui/slider";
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
import { api, type AuditLogRowDTO, type ProcessorNodeDTO, type TenantQuotaDTO } from "@/lib/api";
import { authClient } from "@/lib/auth-client";
import { cacheTierLabels, deploymentProfileLabel, formatBytes, formatDate, formatRelativeTime } from "@/lib/format";
import { buildVpsProcessorCompose } from "@/lib/snippets";

interface AdminUserRow {
  id: string;
  name: string;
  email: string;
  role?: string | null;
  banned?: boolean | null;
  banReason?: string | null;
  createdAt?: string | Date;
}

interface AdminViewProps {
  isAdmin: boolean;
  currentUserId: string;
  status: SystemStatusDTO;
}

export function AdminView({ isAdmin, currentUserId, status }: AdminViewProps) {
  const queryClient = useQueryClient();

  // Pagination & server-side search state for every admin list
  const [userSearch, setUserSearch] = React.useState("");
  const debouncedUserSearch = useDebouncedValue(userSearch, 250);
  const {
    page: usersPage,
    pageSize: usersPageSize,
    setPage: setUsersPage,
    setPageSize: setUsersPageSize,
  } = usePaginationState(debouncedUserSearch, 15);

  const [invPage, setInvPage] = React.useState(1);
  const [invPageSize, setInvPageSize] = React.useState(10);

  const [quotaPage, setQuotaPage] = React.useState(1);
  const [quotaPageSize, setQuotaPageSize] = React.useState(10);

  const [nodesPage, setNodesPage] = React.useState(1);
  const [nodesPageSize, setNodesPageSize] = React.useState(15);

  // Audit log filters, pagination & detail
  const [auditSearch, setAuditSearch] = React.useState("");
  const debouncedAuditSearch = useDebouncedValue(auditSearch, 250);
  const [auditStatusFilter, setAuditStatusFilter] = React.useState("all");
  const {
    page: auditPage,
    pageSize: auditPageSize,
    setPage: setAuditPage,
    setPageSize: setAuditPageSize,
  } = usePaginationState(`${auditStatusFilter}:${debouncedAuditSearch}`, 25);
  const [inspectLog, setInspectLog] = React.useState<AuditLogRowDTO | null>(null);
  const [verifyingChain, setVerifyingChain] = React.useState(false);

  const usersQuery = useQuery({
    queryKey: ["admin-users", debouncedUserSearch, usersPage, usersPageSize],
    enabled: isAdmin,
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listAdminUsers({
        search: debouncedUserSearch.trim() || undefined,
        page: usersPage,
        pageSize: usersPageSize,
      }),
  });

  const invitationsQuery = useQuery({
    queryKey: ["admin-invitations", invPage, invPageSize],
    enabled: isAdmin,
    placeholderData: keepPreviousData,
    queryFn: () => api.listInvitations({ page: invPage, pageSize: invPageSize }),
  });

  const settingsQuery = useQuery({
    queryKey: ["admin-settings"],
    enabled: isAdmin,
    queryFn: () => api.getAdminSettings(),
  });

  const quotasQuery = useQuery({
    queryKey: ["admin-quotas", quotaPage, quotaPageSize],
    enabled: isAdmin,
    placeholderData: keepPreviousData,
    queryFn: () => api.listQuotas({ page: quotaPage, pageSize: quotaPageSize }),
  });

  const nodesQuery = useQuery({
    queryKey: ["admin-processor-nodes", nodesPage, nodesPageSize],
    enabled: isAdmin,
    placeholderData: keepPreviousData,
    queryFn: () => api.listProcessorNodes({ page: nodesPage, pageSize: nodesPageSize }),
  });

  const auditQuery = useQuery({
    queryKey: ["admin-audit-logs", debouncedAuditSearch, auditStatusFilter, auditPage, auditPageSize],
    enabled: isAdmin,
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listAuditLogs({
        page: auditPage,
        pageSize: auditPageSize,
        status: auditStatusFilter,
        search: debouncedAuditSearch.trim() || undefined,
      }),
  });

  // Ban / Unban & Destructive Confirmations state
  const [banTarget, setBanTarget] = React.useState<AdminUserRow | null>(null);
  const [banReason, setBanReason] = React.useState("");
  const [banning, setBanning] = React.useState(false);
  const [impersonateTarget, setImpersonateTarget] = React.useState<AdminUserRow | null>(null);
  const [deleteInvTarget, setDeleteInvTarget] = React.useState<{ id: string; email: string } | null>(null);
  const [deleteNodeTarget, setDeleteNodeTarget] = React.useState<ProcessorNodeDTO | null>(null);

  // Invitation dialog
  const [invOpen, setInvOpen] = React.useState(false);
  const [invEmail, setInvEmail] = React.useState("");
  const [invRole, setInvRole] = React.useState<"user" | "admin">("user");
  const [invDays, setInvDays] = React.useState("7");
  const [creatingInv, setCreatingInv] = React.useState(false);

  // Quota edit dialog
  const [quotaTarget, setQuotaTarget] = React.useState<TenantQuotaDTO | null>(null);
  const [quotaTgGb, setQuotaTgGb] = React.useState("500");
  const [quotaR2Gb, setQuotaR2Gb] = React.useState("2");
  const [quotaBuckets, setQuotaBuckets] = React.useState("20");
  const [savingQuota, setSavingQuota] = React.useState(false);

  // Deployment / R2 settings overrides (derived from server settings until edited)
  const [settingsDraft, setSettingsDraft] = React.useState<{
    registrationMode?: RegistrationMode;
    r2CacheEnabled?: boolean;
    r2CapGb?: number;
    r2EvictionPolicy?: "lru" | "lfu" | "ttl";
    defaultEncryptionEnabled?: boolean;
    allowByoOrgPools?: boolean;
    s3PublicEndpoint?: string;
  }>({});
  const [savingSettings, setSavingSettings] = React.useState(false);
  const [purgeOpen, setPurgeOpen] = React.useState(false);
  const [purging, setPurging] = React.useState(false);
  const [runningGc, setRunningGc] = React.useState(false);
  const [nowTs, setNowTs] = React.useState(() => Date.now());

  React.useEffect(() => {
    const id = window.setInterval(() => setNowTs(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, []);

  const serverSettings = settingsQuery.data?.settings;
  const regMode: RegistrationMode =
    settingsDraft.registrationMode ?? serverSettings?.registrationMode ?? status.registrationMode;
  const r2Enabled = settingsDraft.r2CacheEnabled ?? Boolean(serverSettings?.r2CacheEnabled);
  const r2CapGb =
    settingsDraft.r2CapGb ??
    Number((((serverSettings?.r2CacheCapBytes ?? 0) / (1024 * 1024 * 1024)) || 8.5).toFixed(2));
  const r2Policy = settingsDraft.r2EvictionPolicy ?? serverSettings?.r2EvictionPolicy ?? "lru";
  const defaultEnc = settingsDraft.defaultEncryptionEnabled ?? Boolean(serverSettings?.defaultEncryptionEnabled ?? true);
  const allowByoOrg = settingsDraft.allowByoOrgPools ?? Boolean(serverSettings?.allowByoOrgPools);
  const publicEndpoint = settingsDraft.s3PublicEndpoint ?? (serverSettings?.s3PublicEndpoint || "");

  // Processor nodes state
  const [addNodeOpen, setAddNodeOpen] = React.useState(false);
  const [nodeName, setNodeName] = React.useState("");
  const [nodeKind, setNodeKind] = React.useState<ProcessorNodeDTO["kind"]>("vps");
  const [nodeUrl, setNodeUrl] = React.useState("");
  const [nodeCfId, setNodeCfId] = React.useState("");
  const [nodeCfSecret, setNodeCfSecret] = React.useState("");
  const [nodeMtproto, setNodeMtproto] = React.useState(true);
  const [nodeThumbs, setNodeThumbs] = React.useState(true);
  const [nodeMaxChunkMb, setNodeMaxChunkMb] = React.useState("64");
  const [nodePriority, setNodePriority] = React.useState("10");
  const [addingNode, setAddingNode] = React.useState(false);
  const [probingNodeId, setProbingNodeId] = React.useState<string | null>(null);

  const handleVerifyAuditChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await api.verifyAuditChain(250);
      if (res.ok) {
        toast.success(
          `Audit chain intact (${res.signedEntries} ${res.signatureAlgorithm} signed · ${res.totalChecked} checked)`,
        );
      } else {
        toast.error(
          `Audit chain violation: ${res.brokenLinks} broken link(s), ${res.invalidSignatures} invalid signature(s)`,
        );
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to verify audit chain");
    } finally {
      setVerifyingChain(false);
    }
  };

  if (!isAdmin) {
    return (
      <Card>
        <CardContent className="py-12">
          <Empty>
            <EmptyMedia variant="icon">
              <ShieldAlertIcon />
            </EmptyMedia>
            <EmptyHeader>
              <EmptyTitle>Super Admin Access Required</EmptyTitle>
              <EmptyDescription>
                Only instance administrators can view infrastructure settings, manage users, or inspect global audit
                logs.
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        </CardContent>
      </Card>
    );
  }

  const handleBanToggle = async () => {
    if (!banTarget) return;
    setBanning(true);
    try {
      if (banTarget.banned) {
        const res = await authClient.admin.unbanUser({ userId: banTarget.id });
        if (res.error) throw new Error(res.error.message || "Unban failed");
        toast.success(`Unbanned ${banTarget.email} and restored ban-suspended S3 keys`);
      } else {
        const res = await authClient.admin.banUser({
          userId: banTarget.id,
          banReason: banReason.trim() || "Suspended by administrator",
        });
        if (res.error) throw new Error(res.error.message || "Ban failed");
        toast.success(`Banned ${banTarget.email} and suspended personal S3 & REST keys`);
      }
      setBanTarget(null);
      setBanReason("");
      await queryClient.invalidateQueries({ queryKey: ["admin-users"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action failed");
    } finally {
      setBanning(false);
    }
  };

  const handleImpersonate = async (u: AdminUserRow) => {
    try {
      const res = await authClient.admin.impersonateUser({ userId: u.id });
      if (res.error) {
        toast.error(res.error.message || "Impersonation failed");
        return;
      }
      setImpersonateTarget(null);
      toast.success(`Impersonating ${u.email}...`);
      window.location.reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Impersonation failed");
    }
  };

  const handleSetUserRole = async (u: AdminUserRow, nextRole: "admin" | "user") => {
    try {
      await api.setAdminUserRole(u.id, nextRole);
      await queryClient.invalidateQueries({ queryKey: ["admin-users"] });
      toast.success(`Updated ${u.email} role to ${nextRole}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update user role");
    }
  };

  const handleCreateInvitation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!invEmail.trim()) return;
    setCreatingInv(true);
    try {
      await api.createInvitation({
        email: invEmail.trim(),
        role: invRole,
        expiresDays: Number(invDays) || 7,
      });
      toast.success(`System invitation created for ${invEmail.trim()}`);
      setInvOpen(false);
      setInvEmail("");
      await queryClient.invalidateQueries({ queryKey: ["admin-invitations"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create invitation");
    } finally {
      setCreatingInv(false);
    }
  };

  const handleDeleteInvitation = async (id: string) => {
    try {
      await api.deleteInvitation(id);
      await queryClient.invalidateQueries({ queryKey: ["admin-invitations"] });
      toast.success("Invitation deleted");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const openEditQuota = (q: TenantQuotaDTO) => {
    setQuotaTarget(q);
    setQuotaTgGb(String(Math.round((q.maxTelegramBytes || 0) / (1024 * 1024 * 1024))));
    setQuotaR2Gb(String(Number(((q.maxR2CacheBytes || 0) / (1024 * 1024 * 1024)).toFixed(1))));
    setQuotaBuckets(String(q.maxBuckets || 20));
  };

  const handleSaveQuota = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quotaTarget) return;
    setSavingQuota(true);
    try {
      await api.updateQuota({
        ownerType: quotaTarget.ownerType,
        ownerId: quotaTarget.ownerId,
        maxTelegramBytes: Math.max(0, Math.round(Number(quotaTgGb || "0") * 1024 * 1024 * 1024)),
        maxR2CacheBytes: Math.max(0, Math.round(Number(quotaR2Gb || "0") * 1024 * 1024 * 1024)),
        maxBuckets: Math.max(0, Number(quotaBuckets || "0")),
        maxDailyEgressBytes: quotaTarget.maxDailyEgressBytes || 100 * 1024 * 1024 * 1024,
      });
      toast.success("Tenant quota updated");
      setQuotaTarget(null);
      await queryClient.invalidateQueries({ queryKey: ["admin-quotas"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Quota update failed");
    } finally {
      setSavingQuota(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      await api.updateAdminSettings({
        registrationMode: regMode,
        r2CacheEnabled: r2Enabled,
        r2CacheCapBytes: Math.round(r2CapGb * 1024 * 1024 * 1024),
        r2EvictionPolicy: r2Policy,
        defaultEncryptionEnabled: defaultEnc,
        allowByoOrgPools: allowByoOrg,
        s3PublicEndpoint: publicEndpoint.trim() || null,
      });
      toast.success("System settings saved");
      setSettingsDraft({});
      await queryClient.invalidateQueries({ queryKey: ["admin-settings"] });
      await queryClient.invalidateQueries({ queryKey: ["system-status"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to save settings");
    } finally {
      setSavingSettings(false);
    }
  };

  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);

  const handlePurgeR2 = async () => {
    setPurging(true);
    try {
      const res = await api.purgeR2Cache();
      toast.success(`Purged ${res.purgedCount} ${cacheLabels.short} entries (${formatBytes(res.freedBytes)} freed)`);
      setPurgeOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Purge failed");
    } finally {
      setPurging(false);
    }
  };

  const handleGcSweep = async (forceImmediate: boolean) => {
    setRunningGc(true);
    try {
      const res = await api.runGcSweep(forceImmediate);
      toast.success(
        `GC sweep complete: ${res.scanned} scanned, ${res.deletedChunks} chunks & ${res.deletedMessages} Telegram msgs deleted`
      );
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "GC sweep failed");
    } finally {
      setRunningGc(false);
    }
  };

  const handleAddNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nodeName.trim() || !nodeUrl.trim()) return;
    setAddingNode(true);
    try {
      await api.addProcessorNode({
        name: nodeName.trim(),
        kind: nodeKind,
        baseUrl: nodeUrl.trim(),
        cfAccessClientId: nodeCfId.trim() || null,
        cfAccessClientSecret: nodeCfSecret.trim() || null,
        supportsMtproto: nodeMtproto,
        supportsThumbnails: nodeThumbs,
        maxChunkBytes: Math.max(16, Number(nodeMaxChunkMb) || 64) * 1024 * 1024,
        priority: Number(nodePriority) || 10,
      });
      toast.success(`Processor node "${nodeName.trim()}" registered`);
      setAddNodeOpen(false);
      setNodeName("");
      setNodeUrl("");
      setNodeCfId("");
      setNodeCfSecret("");
      await queryClient.invalidateQueries({ queryKey: ["admin-processor-nodes"] });
      await queryClient.invalidateQueries({ queryKey: ["system-status"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to register node");
    } finally {
      setAddingNode(false);
    }
  };

  const handleProbeNode = async (node: ProcessorNodeDTO) => {
    setProbingNodeId(node.id);
    try {
      const res = await api.probeProcessorNode(node.id);
      if (res.ok) {
        toast.success(`${node.name} healthy (${res.latencyMs}ms${res.version ? ` · v${res.version}` : ""})`);
      } else {
        toast.error(`${node.name} probe failed: ${res.error || "unreachable"}`);
      }
      await queryClient.invalidateQueries({ queryKey: ["admin-processor-nodes"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Probe failed");
    } finally {
      setProbingNodeId(null);
    }
  };

  const handleDeleteNode = async (id: string) => {
    try {
      await api.deleteProcessorNode(id);
      await queryClient.invalidateQueries({ queryKey: ["admin-processor-nodes"] });
      toast.success("Processor node deleted");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const users = usersQuery.data?.users ?? [];
  const usersPagination = usersQuery.data?.pagination;
  const invitations = invitationsQuery.data?.invitations ?? [];
  const invitationsPagination = invitationsQuery.data?.pagination;
  const quotas = quotasQuery.data?.quotas ?? [];
  const quotasPagination = quotasQuery.data?.pagination;
  const nodes = nodesQuery.data?.nodes ?? [];
  const nodesPagination = nodesQuery.data?.pagination;
  const auditLogs = auditQuery.data?.logs ?? [];
  const auditPagination = auditQuery.data?.pagination;
  const jwksUrl = nodesQuery.data?.jwksUrl || `${window.location.origin}/_planefs/api/auth/jwks`;

  const capabilitiesList = cacheLabels.isSelfHosted
    ? [
        { label: status.capabilities.databaseDialect === "pg" ? "PostgreSQL" : "SQLite WAL", active: true },
        { label: "Local Disk Cache", active: status.capabilities.hasR2 },
        { label: "Background GC", active: status.capabilities.hasQueues },
        { label: "Rust Engine", active: status.capabilities.hasExternalProcessor || status.capabilities.hasContainers },
        { label: "Turnstile", active: status.capabilities.hasTurnstile },
        { label: "CF Access", active: status.capabilities.hasCfAccess },
      ]
    : [
        { label: "D1 / SQLite", active: status.capabilities.hasD1 || status.capabilities.databaseDialect === "sqlite" },
        { label: "Durable Objects", active: status.capabilities.hasDurableObjects },
        { label: "KV Store", active: status.capabilities.hasKv },
        { label: "Micro-R2", active: status.capabilities.hasR2 },
        { label: "CF Queues", active: status.capabilities.hasQueues },
        { label: "Workflows", active: status.capabilities.hasWorkflows },
        { label: "Containers", active: status.capabilities.hasContainers },
        { label: "Ext Processor", active: status.capabilities.hasExternalProcessor },
        { label: "Turnstile", active: status.capabilities.hasTurnstile },
        { label: "CF Access", active: status.capabilities.hasCfAccess },
      ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Super Admin &amp; Infrastructure</h1>
          <p className="text-sm text-muted-foreground">{cacheLabels.adminSubtitle}</p>
        </div>
        <Badge variant="outline" className="font-mono text-xs">
          {deploymentProfileLabel(status.deploymentProfile)}
        </Badge>
      </div>

      <Tabs defaultValue="users">
        <TabsList className="flex-wrap">
          <TabsTrigger value="users">
            Users &amp; Invitations ({usersPagination?.total ?? users.length})
          </TabsTrigger>
          <TabsTrigger value="deployment">{cacheLabels.tabLabel}</TabsTrigger>
          <TabsTrigger value="nodes">
            Processor Nodes ({nodesPagination?.total ?? nodes.length})
          </TabsTrigger>
          <TabsTrigger value="audit">
            Audit Logs{auditPagination ? ` (${auditPagination.total.toLocaleString()})` : ""}
          </TabsTrigger>
        </TabsList>

        {/* USERS & INVITATIONS TAB */}
        <TabsContent value="users" className="mt-4 space-y-5">
          <Card className="overflow-hidden py-0">
            <CardHeader className="border-b py-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-base">Registered Users</CardTitle>
                  <CardDescription>
                    Banning a user immediately suspends their personal S3 access keys and Management REST tokens.
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <InputGroup className="w-56">
                    <InputGroupAddon>
                      <SearchIcon className="size-3.5" />
                    </InputGroupAddon>
                    <InputGroupInput
                      placeholder="Search name or email..."
                      value={userSearch}
                      onChange={(e) => setUserSearch(e.target.value)}
                    />
                  </InputGroup>
                  <Button variant="outline" size="sm" onClick={() => void usersQuery.refetch()}>
                    <RefreshCwIcon className={usersQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
                    Refresh
                  </Button>
                </div>
              </div>
            </CardHeader>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>User</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Joined</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {usersQuery.isLoading ? (
                  Array.from({ length: 4 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell>
                        <div className="flex items-center gap-2.5">
                          <Skeleton className="size-7 rounded-full" />
                          <div className="space-y-1.5">
                            <Skeleton className="h-3.5 w-28" />
                            <Skeleton className="h-3 w-40" />
                          </div>
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-7 w-24 rounded-md" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-20" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-7 w-8 rounded-md" /></TableCell>
                    </TableRow>
                  ))
                ) : (
                  users.map((u) => {
                    const isSelf = u.id === currentUserId;
                    return (
                      <TableRow key={u.id}>
                        <TableCell>
                          <div className="flex items-center gap-2.5">
                            <Avatar size="sm">
                              <AvatarFallback className="text-[11px]">
                                {(u.name || u.email).slice(0, 2).toUpperCase()}
                              </AvatarFallback>
                            </Avatar>
                            <div>
                              <div className="text-sm font-medium">
                                {u.name} {isSelf && <Badge variant="secondary" className="ml-1 text-[10px]">You</Badge>}
                              </div>
                              <div className="text-xs text-muted-foreground">{u.email}</div>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell>
                          {isSelf ? (
                            <Badge variant={u.role === "admin" ? "default" : "outline"} className="capitalize">
                              {u.role || "user"}
                            </Badge>
                          ) : (
                            <Select
                              value={u.role === "admin" ? "admin" : "user"}
                              onValueChange={(v) => {
                                if (v === "admin" || v === "user") void handleSetUserRole(u, v);
                              }}
                            >
                              <SelectTrigger size="sm" className="w-28 capitalize">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="user">User</SelectItem>
                                <SelectItem value="admin">Admin</SelectItem>
                              </SelectContent>
                            </Select>
                          )}
                        </TableCell>
                        <TableCell>
                          {u.banned ? (
                            <Badge variant="destructive">Banned</Badge>
                          ) : (
                            <Badge variant="secondary" className="text-emerald-500">
                              Active
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">
                          {formatDate(u.createdAt)}
                        </TableCell>
                        <TableCell className="text-right">
                          {!isSelf && (
                            <DropdownMenu>
                              <DropdownMenuTrigger
                                render={
                                  <Button variant="ghost" size="icon-xs" aria-label={`Manage ${u.email}`} />
                                }
                              >
                                <MoreHorizontalIcon className="size-4" />
                              </DropdownMenuTrigger>
                              <DropdownMenuContent align="end" className="w-44">
                                <DropdownMenuItem
                                  disabled={Boolean(u.banned)}
                                  onClick={() => setImpersonateTarget(u)}
                                >
                                  <UserCogIcon className="size-4" />
                                  <span>Impersonate User</span>
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem
                                  variant={u.banned ? "default" : "destructive"}
                                  onClick={() => {
                                    setBanTarget(u);
                                    setBanReason("");
                                  }}
                                >
                                  {u.banned ? (
                                    <>
                                      <UserCheckIcon className="size-4" />
                                      <span>Unban User</span>
                                    </>
                                  ) : (
                                    <>
                                      <BanIcon className="size-4" />
                                      <span>Ban User</span>
                                    </>
                                  )}
                                </DropdownMenuItem>
                              </DropdownMenuContent>
                            </DropdownMenu>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
            {usersPagination && (
              <DataPagination
                page={usersPagination.page}
                pageSize={usersPagination.pageSize}
                total={usersPagination.total}
                totalPages={usersPagination.totalPages}
                pageSizeOptions={[10, 15, 25, 50]}
                itemLabel="users"
                isFetching={usersQuery.isFetching}
                onPageChange={setUsersPage}
                onPageSizeChange={(sz) => {
                  setUsersPageSize(sz);
                  setUsersPage(1);
                }}
              />
            )}
          </Card>

          <div className="grid gap-4 lg:grid-cols-2">
            {/* System Invitations */}
            <Card className="overflow-hidden py-0">
              <CardHeader className="border-b py-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle className="text-base">System Invitations</CardTitle>
                    <CardDescription>Allow specific emails to register in invite_only mode</CardDescription>
                  </div>
                  <Button size="xs" onClick={() => setInvOpen(true)}>
                    <MailPlusIcon className="size-3.5" />
                    Invite
                  </Button>
                </div>
              </CardHeader>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Email</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead className="text-right">Revoke</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {invitations.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="py-6 text-center text-xs text-muted-foreground">
                        No pending invitations.
                      </TableCell>
                    </TableRow>
                  ) : (
                    invitations.map((inv) => (
                      <TableRow key={inv.id}>
                        <TableCell className="font-mono text-xs">{inv.email}</TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-[10px] capitalize">
                            {inv.role}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          {inv.usedAt ? (
                            <Badge variant="secondary">Used</Badge>
                          ) : inv.expiresAt < nowTs ? (
                            <Badge variant="destructive">Expired</Badge>
                          ) : (
                            <Badge variant="outline">Pending</Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`Revoke invitation for ${inv.email}`}
                            onClick={() => setDeleteInvTarget({ id: inv.id, email: inv.email })}
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
              {invitationsPagination && (
                <DataPagination
                  compact
                  page={invitationsPagination.page}
                  pageSize={invitationsPagination.pageSize}
                  total={invitationsPagination.total}
                  totalPages={invitationsPagination.totalPages}
                  itemLabel="invitations"
                  isFetching={invitationsQuery.isFetching}
                  onPageChange={setInvPage}
                  onPageSizeChange={(sz) => {
                    setInvPageSize(sz);
                    setInvPage(1);
                  }}
                />
              )}
            </Card>

            {/* Tenant Quotas */}
            <Card className="overflow-hidden py-0">
              <CardHeader className="border-b py-4">
                <CardTitle className="text-base">Tenant Quotas</CardTitle>
                <CardDescription>Storage caps enforced across users and organizations</CardDescription>
              </CardHeader>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Tenant</TableHead>
                    <TableHead className="text-right">TG Limit</TableHead>
                    <TableHead className="text-right">Buckets</TableHead>
                    <TableHead className="text-right">Edit</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {quotas.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="py-6 text-center text-xs text-muted-foreground">
                        No tenant quota rows found.
                      </TableCell>
                    </TableRow>
                  ) : (
                    quotas.map((q) => (
                      <TableRow key={q.id}>
                        <TableCell>
                          <Badge variant="outline" className="mr-1.5 text-[10px]">
                            {q.ownerType}
                          </Badge>
                          <span className="font-mono text-xs">{q.ownerId.slice(0, 12)}</span>
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {formatBytes(q.maxTelegramBytes, 0)}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {q.maxBuckets}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button variant="ghost" size="xs" onClick={() => openEditQuota(q)}>
                            Edit
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
              {quotasPagination && (
                <DataPagination
                  compact
                  page={quotasPagination.page}
                  pageSize={quotasPagination.pageSize}
                  total={quotasPagination.total}
                  totalPages={quotasPagination.totalPages}
                  itemLabel="quotas"
                  isFetching={quotasQuery.isFetching}
                  onPageChange={setQuotaPage}
                  onPageSizeChange={(sz) => {
                    setQuotaPageSize(sz);
                    setQuotaPage(1);
                  }}
                />
              )}
            </Card>
          </div>
        </TabsContent>

        {/* DEPLOYMENT & R2 CACHE TAB */}
        <TabsContent value="deployment" className="mt-4 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <CpuIcon className="size-4 text-sky-500" />
                Active Runtime Profile &amp; Capabilities
              </CardTitle>
              <CardDescription>{cacheLabels.runtimeDesc}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge className="font-mono">{deploymentProfileLabel(status.deploymentProfile)}</Badge>
                <Badge variant="outline" className="font-mono">
                  DB: {status.capabilities.databaseDialect}
                </Badge>
                <Badge variant="outline" className="font-mono">
                  Transport: {status.capabilities.transportMode}
                </Badge>
                <Badge variant="outline" className="font-mono tabular-nums">
                  Max Single PUT: {formatBytes(status.capabilities.maxSingleRequestBytes, 0)}
                </Badge>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {capabilitiesList.map((cap) => (
                  <Badge
                    key={cap.label}
                    variant={cap.active ? "secondary" : "outline"}
                    className={cap.active ? "gap-1 text-emerald-500" : "opacity-50"}
                  >
                    {cap.active && <CheckCircle2Icon className="size-3" />}
                    {cap.label}
                  </Badge>
                ))}
              </div>
            </CardContent>
          </Card>

          <form onSubmit={(e) => void handleSaveSettings(e)} className="grid gap-4 lg:grid-cols-2">
            {/* Cache Tier Controls */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ZapIcon className="size-4 text-violet-500" />
                  {cacheLabels.controlsTitle}
                </CardTitle>
                <CardDescription>{cacheLabels.controlsDesc}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div>
                    <div className="text-sm font-medium">{cacheLabels.enableLabel}</div>
                    <div className="text-xs text-muted-foreground">
                      {status.capabilities.hasR2 ? cacheLabels.readyLabel : cacheLabels.unavailableLabel}
                    </div>
                  </div>
                  <Switch
                    disabled={!status.capabilities.hasR2}
                    checked={r2Enabled}
                    onCheckedChange={(v) => setSettingsDraft((d) => ({ ...d, r2CacheEnabled: v }))}
                  />
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs tabular-nums">
                    <span className="text-muted-foreground">Hard Cap (0 – 9.5 GB)</span>
                    <Badge variant="secondary" className="font-mono">
                      {r2CapGb.toFixed(2)} GB
                    </Badge>
                  </div>
                  <Slider
                    min={0}
                    max={9.5}
                    step={0.25}
                    value={[r2CapGb]}
                    onValueChange={(v) =>
                      setSettingsDraft((d) => ({ ...d, r2CapGb: Array.isArray(v) ? (v[0] ?? 0) : v }))
                    }
                  />
                </div>

                <Field>
                  <FieldLabel>Eviction Policy</FieldLabel>
                  <Select
                    value={r2Policy}
                    onValueChange={(v) =>
                      v && setSettingsDraft((d) => ({ ...d, r2EvictionPolicy: v as "lru" | "lfu" | "ttl" }))
                    }
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="lru">LRU (Least Recently Used)</SelectItem>
                      <SelectItem value="lfu">LFU (Least Frequently Used)</SelectItem>
                      <SelectItem value="ttl">TTL (Time-Based Expiry)</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>

                <Separator />

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Button type="button" variant="destructive" size="sm" onClick={() => setPurgeOpen(true)}>
                    <FlameIcon className="size-3.5" />
                    {cacheLabels.purgeButton}
                  </Button>
                  <Button type="submit" size="sm" disabled={savingSettings}>
                    {savingSettings && <Spinner className="size-3.5" />}
                    Save Settings
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* System Policy & Maintenance */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Instance Policy &amp; Maintenance</CardTitle>
                <CardDescription>Registration mode, encryption defaults, and orphan chunk GC</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <FieldGroup>
                  <Field>
                    <FieldLabel>Registration Mode</FieldLabel>
                    <Select
                      value={regMode}
                      onValueChange={(v) =>
                        v && setSettingsDraft((d) => ({ ...d, registrationMode: v as RegistrationMode }))
                      }
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="invite_only">Invite Only</SelectItem>
                        <SelectItem value="closed">Closed</SelectItem>
                        <SelectItem value="open">Open Registration</SelectItem>
                        <SelectItem value="sso_only">SSO Only</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="s3-pub-ep">Public S3 Endpoint Override</FieldLabel>
                    <Input
                      id="s3-pub-ep"
                      className="font-mono text-xs"
                      placeholder={window.location.origin}
                      value={publicEndpoint}
                      onChange={(e) => setSettingsDraft((d) => ({ ...d, s3PublicEndpoint: e.target.value }))}
                    />
                  </Field>

                  <div className="flex items-center justify-between rounded-lg border p-3">
                    <span className="text-sm font-medium">Default PFENC1 Encryption on New Buckets</span>
                    <Switch
                      checked={defaultEnc}
                      onCheckedChange={(v) => setSettingsDraft((d) => ({ ...d, defaultEncryptionEnabled: v }))}
                    />
                  </div>

                  <div className="flex items-center justify-between rounded-lg border p-3">
                    <span className="text-sm font-medium">Allow Organization BYO Telegram Pools</span>
                    <Switch
                      checked={allowByoOrg}
                      onCheckedChange={(v) => setSettingsDraft((d) => ({ ...d, allowByoOrgPools: v }))}
                    />
                  </div>
                </FieldGroup>

                <Separator />

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={runningGc}
                      onClick={() => void handleGcSweep(false)}
                    >
                      {runningGc && <Spinner className="size-3.5" />}
                      Run Orphan GC Sweep
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      disabled={runningGc}
                      onClick={() => void handleGcSweep(true)}
                    >
                      Force Immediate
                    </Button>
                  </div>
                  <Button type="submit" size="sm" disabled={savingSettings}>
                    Save Policy
                  </Button>
                </div>
              </CardContent>
            </Card>
          </form>
        </TabsContent>

        {/* PROCESSOR NODES TAB */}
        <TabsContent value="nodes" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-muted-foreground">
              Attach external Rust MTProto / Local Bot API VPS nodes to unlock 2 GiB chunks and 1 KiB exact Range
              seeking behind Cloudflare Free!
            </div>
            <Button size="sm" onClick={() => setAddNodeOpen(true)}>
              <PlusIcon className="size-4" />
              Add Processor Node
            </Button>
          </div>

          <Card className="overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Node</TableHead>
                  <TableHead>Kind</TableHead>
                  <TableHead>Capabilities</TableHead>
                  <TableHead>Health &amp; Latency</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {nodesQuery.isLoading ? (
                  Array.from({ length: 3 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell><Skeleton className="h-4 w-36" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-28 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-20 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-7 w-20 rounded-md" /></TableCell>
                    </TableRow>
                  ))
                ) : nodes.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-8 text-center text-xs text-muted-foreground">
                      No external processor nodes registered. Deploy one using the docker-compose snippet below.
                    </TableCell>
                  </TableRow>
                ) : (
                  nodes.map((node) => (
                    <TableRow key={node.id}>
                      <TableCell>
                        <div className="flex items-center gap-2 font-medium">
                          <ServerIcon className="size-4 shrink-0 text-sky-500" />
                          <span className="truncate">{node.name}</span>
                        </div>
                        <div className="max-w-xs truncate font-mono text-[11px] text-muted-foreground">
                          {node.baseUrl}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {node.kind}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {node.supportsMtproto && (
                            <Badge variant="secondary" className="text-[10px]">
                              MTProto
                            </Badge>
                          )}
                          {node.supportsThumbnails && (
                            <Badge variant="secondary" className="text-[10px]">
                              Thumbs
                            </Badge>
                          )}
                          {node.hasCfAccessAuth && (
                            <Badge variant="outline" className="text-[10px]">
                              CF Access
                            </Badge>
                          )}
                          <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
                            max {formatBytes(node.maxChunkBytes, 0)}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5 tabular-nums">
                          <Badge
                            variant={
                              node.lastStatus === "healthy"
                                ? "secondary"
                                : node.lastStatus === "error"
                                  ? "destructive"
                                  : "outline"
                            }
                            className="text-[10px]"
                          >
                            {node.lastStatus}
                            {node.lastLatencyMs !== null ? ` · ${node.lastLatencyMs}ms` : ""}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={probingNodeId === node.id}
                            onClick={() => void handleProbeNode(node)}
                          >
                            {probingNodeId === node.id ? (
                              <Spinner className="size-3" />
                            ) : (
                              <ActivityIcon className="size-3" />
                            )}
                            Probe
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`Delete processor node ${node.name}`}
                            onClick={() => setDeleteNodeTarget(node)}
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            {nodesPagination && (
              <DataPagination
                page={nodesPagination.page}
                pageSize={nodesPagination.pageSize}
                total={nodesPagination.total}
                totalPages={nodesPagination.totalPages}
                pageSizeOptions={[10, 15, 25, 50]}
                itemLabel="nodes"
                isFetching={nodesQuery.isFetching}
                onPageChange={setNodesPage}
                onPageSizeChange={(sz) => {
                  setNodesPageSize(sz);
                  setNodesPage(1);
                }}
              />
            )}
          </Card>

          <CodeBlock
            title="docker-compose.yml — External VPS Processor Node + cloudflared"
            language="yaml"
            code={buildVpsProcessorCompose(jwksUrl)}
          />
        </TabsContent>

        {/* AUDIT LOGS TAB */}
        <TabsContent value="audit" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-1 flex-wrap items-center gap-2">
              <InputGroup className="max-w-sm">
                <InputGroupAddon>
                  <SearchIcon className="size-4" />
                </InputGroupAddon>
                <InputGroupInput
                  placeholder="Filter by action, actor, or target..."
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                />
              </InputGroup>
              <Select value={auditStatusFilter} onValueChange={(v) => v && setAuditStatusFilter(v)}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Status</SelectItem>
                  <SelectItem value="ok">OK</SelectItem>
                  <SelectItem value="warn">Warn</SelectItem>
                  <SelectItem value="error">Error</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={verifyingChain}
                onClick={() => void handleVerifyAuditChain()}
              >
                {verifyingChain ? <Spinner className="size-3.5" /> : <ShieldCheckIcon className="size-3.5 text-emerald-500" />}
                Verify Chain
              </Button>
              <Button variant="outline" size="sm" onClick={() => void auditQuery.refetch()}>
                <RefreshCwIcon className={auditQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
                Refresh
              </Button>
            </div>
          </div>

          <Card className="overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Actor</TableHead>
                  <TableHead>Target</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {auditQuery.isLoading ? (
                  Array.from({ length: 6 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell><Skeleton className="h-3.5 w-16" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-28 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-32" /></TableCell>
                      <TableCell><Skeleton className="h-3.5 w-36" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-12 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-6 rounded-md" /></TableCell>
                    </TableRow>
                  ))
                ) : auditLogs.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-8 text-center text-xs text-muted-foreground">
                      No audit logs match the current filter.
                    </TableCell>
                  </TableRow>
                ) : (
                  auditLogs.map((log) => (
                    <TableRow key={log.id}>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatRelativeTime(log.createdAt)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {log.action}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs">{log.actorEmail || "system"}</TableCell>
                      <TableCell className="max-w-52 truncate font-mono text-xs">{log.target}</TableCell>
                      <TableCell>
                        <Badge
                          variant={
                            log.status === "error"
                              ? "destructive"
                              : log.status === "warn"
                                ? "outline"
                                : "secondary"
                          }
                          className="text-[10px] uppercase"
                        >
                          {log.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        {log.detailsJson && (
                          <Button variant="ghost" size="icon-xs" onClick={() => setInspectLog(log)}>
                            <EyeIcon className="size-3.5" />
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
            {auditPagination && (
              <DataPagination
                page={auditPagination.page}
                pageSize={auditPagination.pageSize}
                total={auditPagination.total}
                totalPages={auditPagination.totalPages}
                pageSizeOptions={[15, 25, 50, 100]}
                itemLabel="audit logs"
                isFetching={auditQuery.isFetching}
                onPageChange={setAuditPage}
                onPageSizeChange={(sz) => {
                  setAuditPageSize(sz);
                  setAuditPage(1);
                }}
              />
            )}
          </Card>
        </TabsContent>
      </Tabs>

      {/* Ban / Unban AlertDialog */}
      <AlertDialog open={Boolean(banTarget)} onOpenChange={(o) => !o && setBanTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {banTarget?.banned ? `Unban ${banTarget.email}?` : `Ban ${banTarget?.email}?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {banTarget?.banned
                ? "Restores sign-in access and reactivates previously ban-suspended personal S3 keys."
                : "Immediately revokes active sessions and automatically suspends all personal S3 access keys and Management REST API keys."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {!banTarget?.banned && (
            <Field>
              <FieldLabel htmlFor="ban-reason">Ban Reason (Optional)</FieldLabel>
              <Input
                id="ban-reason"
                placeholder="Abuse or policy violation"
                value={banReason}
                onChange={(e) => setBanReason(e.target.value)}
              />
            </Field>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant={banTarget?.banned ? "default" : "destructive"}
              disabled={banning}
              onClick={() => void handleBanToggle()}
            >
              {banning ? "Working..." : banTarget?.banned ? "Unban User" : "Ban User"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Create System Invitation Dialog */}
      <Dialog open={invOpen} onOpenChange={setInvOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleCreateInvitation(e)}>
            <DialogHeader>
              <DialogTitle>Create System Invitation</DialogTitle>
              <DialogDescription>Allow an email address to sign up while in invite_only mode.</DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="sys-inv-email">Email</FieldLabel>
                <Input
                  id="sys-inv-email"
                  type="email"
                  placeholder="engineer@company.com"
                  value={invEmail}
                  onChange={(e) => setInvEmail(e.target.value)}
                  required
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel>Assigned Role</FieldLabel>
                  <Select value={invRole} onValueChange={(v) => v && setInvRole(v as "user" | "admin")}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="user">User</SelectItem>
                      <SelectItem value="admin">Super Admin</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor="sys-inv-days">Valid (Days)</FieldLabel>
                  <Input
                    id="sys-inv-days"
                    type="number"
                    min={1}
                    max={90}
                    value={invDays}
                    onChange={(e) => setInvDays(e.target.value)}
                  />
                </Field>
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setInvOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingInv || !invEmail.trim()}>
                {creatingInv && <Spinner className="size-4" />}
                Create Invitation
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Edit Quota Dialog */}
      <Dialog open={Boolean(quotaTarget)} onOpenChange={(o) => !o && setQuotaTarget(null)}>
        <DialogContent className="sm:max-w-sm">
          <form onSubmit={(e) => void handleSaveQuota(e)}>
            <DialogHeader>
              <DialogTitle>Edit Tenant Quota</DialogTitle>
              <DialogDescription className="font-mono text-xs">
                {quotaTarget?.ownerType}:{quotaTarget?.ownerId}
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="q-tg">Max Telegram Storage (GiB)</FieldLabel>
                <Input
                  id="q-tg"
                  type="number"
                  min={0}
                  value={quotaTgGb}
                  onChange={(e) => setQuotaTgGb(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="q-r2">{cacheLabels.maxShareLabel}</FieldLabel>
                <Input
                  id="q-r2"
                  type="number"
                  min={0}
                  step="0.5"
                  value={quotaR2Gb}
                  onChange={(e) => setQuotaR2Gb(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="q-bkt">Max Buckets</FieldLabel>
                <Input
                  id="q-bkt"
                  type="number"
                  min={1}
                  value={quotaBuckets}
                  onChange={(e) => setQuotaBuckets(e.target.value)}
                />
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setQuotaTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={savingQuota}>
                Save Quota
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Add Processor Node Dialog */}
      <Dialog open={addNodeOpen} onOpenChange={setAddNodeOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleAddNode(e)}>
            <DialogHeader>
              <DialogTitle>Register External Processor Node</DialogTitle>
              <DialogDescription>
                Connect a Rust engine-rs VPS, Cloudflare Container, or Local Bot API server.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="node-name">Node Name</FieldLabel>
                  <Input
                    id="node-name"
                    placeholder="eu-hetzner-01"
                    value={nodeName}
                    onChange={(e) => setNodeName(e.target.value)}
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel>Node Kind</FieldLabel>
                  <Select
                    value={nodeKind}
                    onValueChange={(v) => v && setNodeKind(v as ProcessorNodeDTO["kind"])}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="vps">External VPS (MTProto / Rust)</SelectItem>
                      <SelectItem value="cloudflare-container">Cloudflare Container</SelectItem>
                      <SelectItem value="local-bot-api">Telegram Local Bot API</SelectItem>
                      <SelectItem value="docker-sidecar">Docker Sidecar</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <Field>
                <FieldLabel htmlFor="node-url">Base URL</FieldLabel>
                <Input
                  id="node-url"
                  type="url"
                  className="font-mono text-xs"
                  placeholder="https://engine-eu.yourdomain.com"
                  value={nodeUrl}
                  onChange={(e) => setNodeUrl(e.target.value)}
                  required
                />
              </Field>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="cf-id">CF Access Client ID (Optional)</FieldLabel>
                  <Input
                    id="cf-id"
                    className="font-mono text-xs"
                    value={nodeCfId}
                    onChange={(e) => setNodeCfId(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="cf-sec">CF Access Client Secret</FieldLabel>
                  <Input
                    id="cf-sec"
                    type="password"
                    className="font-mono text-xs"
                    value={nodeCfSecret}
                    onChange={(e) => setNodeCfSecret(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="node-chunk">Max Chunk Size (MiB)</FieldLabel>
                  <Input
                    id="node-chunk"
                    type="number"
                    min={16}
                    max={2048}
                    value={nodeMaxChunkMb}
                    onChange={(e) => setNodeMaxChunkMb(e.target.value)}
                  />
                  <FieldDescription>
                    16 MiB on public api.telegram.org; 64 MiB recommended (up to 512–2000 MiB) with Local Bot API Server.
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="node-prio">Priority (1 = highest)</FieldLabel>
                  <Input
                    id="node-prio"
                    type="number"
                    min={1}
                    max={100}
                    value={nodePriority}
                    onChange={(e) => setNodePriority(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid gap-2 sm:grid-cols-2">
                <div className="flex items-center justify-between rounded-lg border p-2.5">
                  <span className="text-xs font-medium">Supports MTProto</span>
                  <Switch checked={nodeMtproto} onCheckedChange={setNodeMtproto} />
                </div>
                <div className="flex items-center justify-between rounded-lg border p-2.5">
                  <span className="text-xs font-medium">Supports Thumbnails</span>
                  <Switch checked={nodeThumbs} onCheckedChange={setNodeThumbs} />
                </div>
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAddNodeOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={addingNode || !nodeName.trim() || !nodeUrl.trim()}>
                {addingNode && <Spinner className="size-4" />}
                Register Node
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Purge Cache AlertDialog */}
      <AlertDialog open={purgeOpen} onOpenChange={setPurgeOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{cacheLabels.purgeTitle}</AlertDialogTitle>
            <AlertDialogDescription>{cacheLabels.purgeDesc}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={purging} onClick={() => void handlePurgeR2()}>
              {purging ? "Purging..." : cacheLabels.purgeButton}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Audit Log JSON Detail Dialog */}
      <Dialog open={Boolean(inspectLog)} onOpenChange={(o) => !o && setInspectLog(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="font-mono text-sm">{inspectLog?.action}</DialogTitle>
            <DialogDescription className="text-xs">
              {inspectLog?.actorEmail || "system"} · {formatDate(inspectLog?.createdAt)}
            </DialogDescription>
          </DialogHeader>
          {inspectLog?.detailsJson && (
            <CodeBlock
              title="Audit Payload"
              language="json"
              code={(() => {
                try {
                  return JSON.stringify(JSON.parse(inspectLog.detailsJson), null, 2);
                } catch {
                  return inspectLog.detailsJson;
                }
              })()}
            />
          )}
          <DialogFooter showCloseButton />
        </DialogContent>
      </Dialog>

      {/* Impersonate User Confirmation AlertDialog */}
      <AlertDialog open={Boolean(impersonateTarget)} onOpenChange={(o) => !o && setImpersonateTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Impersonate {impersonateTarget?.email}?</AlertDialogTitle>
            <AlertDialogDescription>
              Switches your browser session to act as <span className="font-medium text-foreground">{impersonateTarget?.name}</span>.
              An amber banner remains pinned at the top so you can exit impersonation at any time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => impersonateTarget && void handleImpersonate(impersonateTarget)}>
              Start Impersonation
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Revoke Invitation Confirmation AlertDialog */}
      <AlertDialog open={Boolean(deleteInvTarget)} onOpenChange={(o) => !o && setDeleteInvTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke invitation for {deleteInvTarget?.email}?</AlertDialogTitle>
            <AlertDialogDescription>
              This email will no longer be able to register while registration is set to invite-only.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (deleteInvTarget) {
                  void handleDeleteInvitation(deleteInvTarget.id);
                  setDeleteInvTarget(null);
                }
              }}
            >
              Revoke Invitation
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Processor Node Confirmation AlertDialog */}
      <AlertDialog open={Boolean(deleteNodeTarget)} onOpenChange={(o) => !o && setDeleteNodeTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove processor node &quot;{deleteNodeTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              PlaneFS will stop routing MTProto chunk streaming and thumbnail generation to{" "}
              <span className="font-mono">{deleteNodeTarget?.baseUrl}</span>. Existing Telegram chunks remain intact.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (deleteNodeTarget) {
                  void handleDeleteNode(deleteNodeTarget.id);
                  setDeleteNodeTarget(null);
                }
              }}
            >
              Remove Node
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
