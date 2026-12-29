import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ActivityIcon,
  ArrowRightLeftIcon,
  BotIcon,
  CheckCircle2Icon,
  DownloadIcon,
  HashIcon,
  LogOutIcon,
  PinIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  ShieldCheckIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";
import { StorageMigrationsPanel } from "@/components/storage-migrations-panel";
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
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import {
  api,
  type BotProbeResultDTO,
  type ChannelProbeResultDTO,
  type StoragePoolDTO,
  type TelegramBotDTO,
  type TelegramChannelDTO,
} from "@/lib/api";
import { formatBytes, formatDate, formatRelativeTime } from "@/lib/format";

interface TelegramViewProps {
  isAdmin: boolean;
}

export function TelegramView({ isAdmin }: TelegramViewProps) {
  const queryClient = useQueryClient();
  const [snapPage, setSnapPage] = React.useState(1);
  const [snapPageSize, setSnapPageSize] = React.useState(15);

  const poolsQuery = useQuery({
    queryKey: ["telegram-pools"],
    queryFn: () => api.getTelegramPools(),
  });

  const nodesQuery = useQuery({
    queryKey: ["processor-nodes-for-pools"],
    queryFn: () => api.listProcessorNodes({ page: 1, pageSize: 100 }),
    enabled: isAdmin,
  });

  const activeMigrationsQuery = useQuery({
    queryKey: ["storage-migrations-active-summary"],
    queryFn: async () => {
      const [running, queued] = await Promise.all([
        api.listStorageMigrations({ page: 1, pageSize: 20, status: "running" }),
        api.listStorageMigrations({ page: 1, pageSize: 20, status: "queued" }),
      ]);
      const byId = new Map<string, (typeof running.jobs)[number]>();
      for (const j of [...running.jobs, ...queued.jobs]) byId.set(j.id, j);
      return Array.from(byId.values());
    },
    enabled: isAdmin,
    refetchInterval: (q) => ((q.state.data?.length ?? 0) > 0 ? 2500 : 15000),
  });
  const activeMigrationList = React.useMemo(
    () => activeMigrationsQuery.data ?? [],
    [activeMigrationsQuery.data],
  );
  const activeMigrationPct = React.useMemo(() => {
    if (activeMigrationList.length === 0) return null;
    const totB = activeMigrationList.reduce((s, j) => s + j.totalBytes, 0);
    const procB = activeMigrationList.reduce((s, j) => s + j.processedBytes, 0);
    if (totB > 0) return Math.min(99.9, (procB / totB) * 100);
    return activeMigrationList.reduce((s, j) => s + j.progressPct, 0) / activeMigrationList.length;
  }, [activeMigrationList]);

  const processorNodes = React.useMemo(() => nodesQuery.data?.nodes ?? [], [nodesQuery.data]);
  const transportRouteItems = React.useMemo(
    () => [
      { value: "auto", label: "Auto (Active Node / Default)" },
      { value: "direct", label: "Direct Public Bot API (16 MiB · CF Direct)" },
      ...processorNodes.map((n) => ({
        value: n.id,
        label: `${n.name} (${n.kind} · ${formatBytes(n.maxChunkBytes, 0)})`,
      })),
    ],
    [processorNodes],
  );

  // Create Storage Pool Dialog
  const [createPoolOpen, setCreatePoolOpen] = React.useState(false);
  const [newPoolName, setNewPoolName] = React.useState("");
  const [newPoolRoute, setNewPoolRoute] = React.useState("direct");
  const [newPoolChunkSize, setNewPoolChunkSize] = React.useState(String(16 * 1024 * 1024));
  const [newPoolDefault, setNewPoolDefault] = React.useState(false);
  const [creatingPool, setCreatingPool] = React.useState(false);

  const snapshotsQuery = useQuery({
    queryKey: ["telegram-snapshots", snapPage, snapPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listTelegramSnapshots({ page: snapPage, pageSize: snapPageSize }),
  });

  const pools = React.useMemo(() => poolsQuery.data?.pools ?? [], [poolsQuery.data]);
  const snapshots = snapshotsQuery.data?.snapshots ?? poolsQuery.data?.snapshots ?? [];
  const snapshotsPagination = snapshotsQuery.data?.pagination;
  const defaultPoolId = pools[0]?.id ?? "";
  const [nowTs, setNowTs] = React.useState(() => Date.now());

  React.useEffect(() => {
    const id = window.setInterval(() => setNowTs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Add Bot Dialog
  const [addBotOpen, setAddBotOpen] = React.useState(false);
  const [botPoolId, setBotPoolId] = React.useState("");
  const [botToken, setBotToken] = React.useState("");
  const [botLabel, setBotLabel] = React.useState("");
  const [botConcurrency, setBotConcurrency] = React.useState("4");
  const [botWeight, setBotWeight] = React.useState("10");
  const [botProbe, setBotProbe] = React.useState<BotProbeResultDTO | null>(null);
  const [testingBot, setTestingBot] = React.useState(false);
  const [addingBot, setAddingBot] = React.useState(false);

  // Add Channel Dialog
  const [addChannelOpen, setAddChannelOpen] = React.useState(false);
  const [chPoolId, setChPoolId] = React.useState("");
  const [chChatId, setChChatId] = React.useState("");
  const [chTitle, setChTitle] = React.useState("");
  const [chRole, setChRole] = React.useState<"primary" | "replica" | "manifest">("primary");
  const [addingChannel, setAddingChannel] = React.useState(false);

  // Delete confirmations
  const [deletePool, setDeletePool] = React.useState<StoragePoolDTO | null>(null);
  const [deletingPool, setDeletingPool] = React.useState(false);
  const [deleteBot, setDeleteBot] = React.useState<TelegramBotDTO | null>(null);
  const [deleteChannel, setDeleteChannel] = React.useState<TelegramChannelDTO | null>(null);

  // Channel 4-stage probe dialog
  const [probeChannelTarget, setProbeChannelTarget] = React.useState<TelegramChannelDTO | null>(null);
  const [probeResult, setProbeResult] = React.useState<ChannelProbeResultDTO | null>(null);
  const [probing, setProbing] = React.useState(false);

  // Snapshots & Export
  const [creatingSnapshot, setCreatingSnapshot] = React.useState(false);
  const [exportingMeta, setExportingMeta] = React.useState(false);

  const allBots = React.useMemo(() => pools.flatMap((p) => p.bots), [pools]);
  const allChannels = React.useMemo(() => pools.flatMap((p) => p.channels), [pools]);

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["telegram-pools"] });
    void queryClient.invalidateQueries({ queryKey: ["telegram-snapshots"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const handleTestBot = async () => {
    if (!botToken.trim()) return;
    setTestingBot(true);
    setBotProbe(null);
    try {
      const res = await api.testTelegramBot(botToken.trim(), botPoolId || defaultPoolId || undefined);
      setBotProbe(res);
      if (res.ok) {
        toast.success(`Verified @${res.username} (${res.latencyMs}ms)`);
        if (!botLabel && res.firstName) setBotLabel(res.firstName);
      } else {
        toast.error(res.error || "Bot test failed");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Test failed");
    } finally {
      setTestingBot(false);
    }
  };

  const handleAddBot = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetPool = botPoolId || defaultPoolId;
    if (!targetPool) {
      toast.error("No storage pool available");
      return;
    }
    setAddingBot(true);
    try {
      await api.addTelegramBot({
        poolId: targetPool,
        token: botToken.trim(),
        label: botLabel.trim() || undefined,
        maxConcurrency: Number(botConcurrency) || 4,
        weight: Number(botWeight) || 10,
      });
      toast.success("Telegram bot added to pool");
      setAddBotOpen(false);
      setBotToken("");
      setBotLabel("");
      setBotProbe(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to add bot");
    } finally {
      setAddingBot(false);
    }
  };

  const handleToggleBot = async (bot: TelegramBotDTO, enabled: boolean) => {
    try {
      await api.updateTelegramBot(bot.id, { enabled });
      toast.success(`@${bot.username} ${enabled ? "enabled" : "disabled"}`);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Update failed");
    }
  };

  const handleDeleteBot = async () => {
    if (!deleteBot) return;
    try {
      await api.deleteTelegramBot(deleteBot.id);
      toast.success(`Removed @${deleteBot.username}`);
      setDeleteBot(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to remove bot");
    }
  };

  const handleAddChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetPool = chPoolId || defaultPoolId;
    if (!targetPool) {
      toast.error("No storage pool available");
      return;
    }
    setAddingChannel(true);
    try {
      await api.addTelegramChannel({
        poolId: targetPool,
        chatId: chChatId.trim(),
        title: chTitle.trim(),
        role: chRole,
      });
      toast.success(`Channel "${chTitle.trim()}" added`);
      setAddChannelOpen(false);
      setChChatId("");
      setChTitle("");
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to add channel");
    } finally {
      setAddingChannel(false);
    }
  };

  const handleRunChannelProbe = async (ch: TelegramChannelDTO) => {
    setProbeChannelTarget(ch);
    setProbeResult(null);
    setProbing(true);
    try {
      const res = await api.probeTelegramChannel(ch.id);
      setProbeResult(res);
      if (res.ok) {
        toast.success(`4-stage probe passed for "${ch.title}"`);
        invalidate();
      } else {
        toast.error(`Channel probe failed for "${ch.title}"`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Probe request failed");
    } finally {
      setProbing(false);
    }
  };

  const handleDeleteChannel = async () => {
    if (!deleteChannel) return;
    try {
      await api.deleteTelegramChannel(deleteChannel.id);
      toast.success(`Channel "${deleteChannel.title}" removed`);
      setDeleteChannel(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to remove channel");
    }
  };

  const handleCreateSnapshot = async () => {
    setCreatingSnapshot(true);
    try {
      const res = await api.createManifestSnapshot();
      toast.success(`Encrypted manifest pinned to Telegram Msg #${res.messageId}`);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create snapshot");
    } finally {
      setCreatingSnapshot(false);
    }
  };

  const [updatingPoolId, setUpdatingPoolId] = React.useState<string | null>(null);
  const [logoutCloudOpen, setLogoutCloudOpen] = React.useState(false);
  const [loggingOutCloud, setLoggingOutCloud] = React.useState(false);
  const [logoutCloudResults, setLogoutCloudResults] = React.useState<
    Array<{ botId: string; username: string; ok: boolean; detail: string }> | null
  >(null);

  const handleLogOutBotsFromCloud = async () => {
    setLoggingOutCloud(true);
    try {
      const res = await api.logOutBotsFromCloud();
      setLogoutCloudResults(res.results);
      if (res.ok) {
        toast.success(`Logged out ${res.migratedCount} bot(s) from Telegram Cloud — ready for Local Bot API Server!`);
      } else {
        toast.warning(`Logged out ${res.migratedCount}/${res.results.length} bot(s); check details below.`);
      }
      setLogoutCloudOpen(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Cloud logOut failed");
    } finally {
      setLoggingOutCloud(false);
    }
  };

  const handleUpdatePoolChunkSize = async (poolId: string, rawVal: string) => {
    const chunkSizeBytes = Number(rawVal);
    if (!Number.isFinite(chunkSizeBytes) || chunkSizeBytes < 0) return;
    setUpdatingPoolId(poolId);
    try {
      const res = await api.updateTelegramPool(poolId, { chunkSizeBytes });
      const effectiveLabel = formatBytes(res.effectiveChunkSizeBytes, 0);
      const capLabel = formatBytes(res.transportMaxChunkBytes, 0);
      if (chunkSizeBytes > res.transportMaxChunkBytes) {
        toast.info(`Pool saved (${formatBytes(chunkSizeBytes, 0)}), currently clamped to ${effectiveLabel} by active transport (${capLabel} limit).`);
      } else {
        toast.success(`Pool chunk size updated — effective ${effectiveLabel} per Telegram chunk`);
      }
      await queryClient.invalidateQueries({ queryKey: ["telegram-pools"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update chunk size");
    } finally {
      setUpdatingPoolId(null);
    }
  };

  const handleUpdatePoolTransportRoute = async (poolId: string, routeVal: string) => {
    setUpdatingPoolId(poolId);
    try {
      const processorNodeId = routeVal === "auto" ? null : routeVal;
      const res = await api.updateTelegramPool(poolId, { processorNodeId });
      toast.success(
        `Pool transport updated (${res.transportKind} · effective ${formatBytes(res.effectiveChunkSizeBytes, 0)} chunks)`,
      );
      await queryClient.invalidateQueries({ queryKey: ["telegram-pools"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update pool transport binding");
    } finally {
      setUpdatingPoolId(null);
    }
  };

  const handleCreatePool = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPoolName.trim()) return;
    setCreatingPool(true);
    try {
      await api.createTelegramPool({
        name: newPoolName.trim(),
        processorNodeId: newPoolRoute === "auto" ? null : newPoolRoute,
        transportMode: newPoolRoute === "direct" ? "public_bot_api" : "bot_api",
        chunkSizeBytes: Number(newPoolChunkSize) || 0,
        isDefault: newPoolDefault,
      });
      toast.success(`Storage pool "${newPoolName.trim()}" created`);
      setCreatePoolOpen(false);
      setNewPoolName("");
      setNewPoolDefault(false);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create storage pool");
    } finally {
      setCreatingPool(false);
    }
  };

  const handleDeletePool = async () => {
    if (!deletePool) return;
    setDeletingPool(true);
    try {
      await api.deleteTelegramPool(deletePool.id);
      toast.success(`Storage pool "${deletePool.name}" deleted`);
      setDeletePool(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete storage pool");
    } finally {
      setDeletingPool(false);
    }
  };

  const handleExportMetadata = async () => {
    setExportingMeta(true);
    try {
      const data = await api.exportMetadata();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `planefs-metadata-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast.success("Portable metadata snapshot exported");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Export failed");
    } finally {
      setExportingMeta(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Telegram Storage Engine</h1>
          <p className="text-sm text-muted-foreground">
            Manage load-balanced Bot API fleets, private storage channels, round-trip probes, and disaster recovery
            manifests.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {isAdmin && (
            <Button size="sm" onClick={() => setCreatePoolOpen(true)}>
              <PlusIcon className="size-4" />
              New Storage Pool
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            onClick={() => void poolsQuery.refetch()}
            disabled={poolsQuery.isFetching}
          >
            <RefreshCwIcon className={poolsQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
            Refresh
          </Button>
        </div>
      </div>

      {/* Pool summary strip */}
      {poolsQuery.isLoading ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Array.from({ length: 2 }).map((_, i) => (
            <Card key={i} size="sm">
              <CardHeader className="space-y-2 pb-1">
                <Skeleton className="h-4 w-40" />
                <Skeleton className="h-3 w-48" />
              </CardHeader>
            </Card>
          ))}
        </div>
      ) : pools.length > 0 ? (
        <div className="planefs-stagger grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {pools.map((p) => {
            const effectiveBytes = p.effectiveChunkSizeBytes ?? p.chunkSizeBytes;
            const transportCap = p.transportMaxChunkBytes ?? effectiveBytes;
            const isClamped = p.chunkSizeBytes > 0 && p.chunkSizeBytes > transportCap;
            const chunkOptions = [
              { value: "0", label: `Auto (${formatBytes(transportCap, 0)})` },
              { value: String(16 * 1024 * 1024), label: "16 MiB (Public Bot API safe)" },
              { value: String(32 * 1024 * 1024), label: "32 MiB (Local Bot API)" },
              { value: String(64 * 1024 * 1024), label: "64 MiB (Local Bot API rec.)" },
              { value: String(128 * 1024 * 1024), label: "128 MiB (Bulk archives)" },
              { value: String(256 * 1024 * 1024), label: "256 MiB (Cold archives)" },
              { value: String(512 * 1024 * 1024), label: "512 MiB (Max)" },
            ];
            const currentSelectVal = chunkOptions.some((o) => Number(o.value) === p.chunkSizeBytes)
              ? String(p.chunkSizeBytes)
              : "0";
            return (
              <Card key={p.id} size="sm" className="hover:ring-foreground/20">
                <CardHeader className="pb-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <CardTitle className="truncate text-sm">{p.name}</CardTitle>
                      {p.isDefault && (
                        <Badge variant="secondary" className="shrink-0 text-[10px]">
                          Default
                        </Badge>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {p.transportKind ?? p.transportMode}
                      </Badge>
                      {isAdmin && pools.length > 1 && (
                        <Tooltip>
                          <TooltipTrigger
                            render={
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`Delete pool ${p.name}`}
                                onClick={() => setDeletePool(p)}
                              >
                                <Trash2Icon className="size-3.5 text-destructive" />
                              </Button>
                            }
                          />
                          <TooltipContent>Delete storage pool</TooltipContent>
                        </Tooltip>
                      )}
                    </div>
                  </div>
                  <CardDescription className="text-xs tabular-nums">
                    {p.bots.length} bot(s) · {p.channels.length} channel(s) · Effective{" "}
                    <span className="font-medium text-foreground">{formatBytes(effectiveBytes, 0)}</span> chunks
                  </CardDescription>
                </CardHeader>
                {isAdmin && (
                  <CardContent className="space-y-2 pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="shrink-0 text-[11px] text-muted-foreground">Transport</span>
                      <Select
                        items={transportRouteItems}
                        value={p.processorNodeId ?? "auto"}
                        onValueChange={(val) => {
                          if (val !== null) void handleUpdatePoolTransportRoute(p.id, val);
                        }}
                        disabled={updatingPoolId === p.id}
                      >
                        <SelectTrigger size="sm" className="h-7 w-full max-w-[205px] min-w-0 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {transportRouteItems.map((opt) => (
                            <SelectItem key={opt.value} value={opt.value}>
                              {opt.label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="shrink-0 text-[11px] text-muted-foreground">Chunk size</span>
                      <Select
                        items={chunkOptions}
                        value={currentSelectVal}
                        onValueChange={(val) => {
                          if (val !== null) void handleUpdatePoolChunkSize(p.id, val);
                        }}
                        disabled={updatingPoolId === p.id}
                      >
                        <SelectTrigger size="sm" className="h-7 w-full max-w-[205px] min-w-0 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {chunkOptions.map((opt) => (
                            <SelectItem key={opt.value} value={opt.value}>
                              {opt.label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    {p.transportError && (
                      <p className="text-[11px] text-destructive">{p.transportError}</p>
                    )}
                    {isClamped && (
                      <p className="text-[11px] text-amber-600 dark:text-amber-400">
                        Configured {formatBytes(p.chunkSizeBytes, 0)} is clamped to {formatBytes(transportCap, 0)} on public Bot API (20 MiB download cap).
                      </p>
                    )}
                  </CardContent>
                )}
              </Card>
            );
          })}
        </div>
      ) : null}

      {poolsQuery.isLoading ? (
        <Card className="overflow-hidden py-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Bot</TableHead>
                <TableHead>Token Hint</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Concurrency / Weight</TableHead>
                <TableHead className="text-right">Transferred</TableHead>
                <TableHead>Enabled</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {Array.from({ length: 3 }).map((_, i) => (
                <TableRow key={i}>
                  <TableCell><Skeleton className="h-4 w-32" /></TableCell>
                  <TableCell><Skeleton className="h-3.5 w-24" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                  <TableCell className="text-right"><Skeleton className="ml-auto h-3.5 w-16" /></TableCell>
                  <TableCell className="text-right"><Skeleton className="ml-auto h-3.5 w-16" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      ) : (
        <Tabs defaultValue="bots">
          <TabsList>
            <TabsTrigger value="bots">Bot Pool ({allBots.length})</TabsTrigger>
            <TabsTrigger value="channels">Storage Channels ({allChannels.length})</TabsTrigger>
            <TabsTrigger value="migrations">
              {activeMigrationList.length > 0 ? (
                <Spinner className="mr-1 size-3.5" />
              ) : (
                <ArrowRightLeftIcon className="mr-1 size-3.5" />
              )}
              Migrations &amp; Re-Chunk
              {activeMigrationList.length > 0 && activeMigrationPct !== null && (
                <Badge variant="secondary" className="ml-1.5 h-4 px-1.5 font-mono text-[10px] tabular-nums">
                  {activeMigrationPct.toFixed(0)}%
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="snapshots">Snapshots &amp; DR ({snapshots.length})</TabsTrigger>
          </TabsList>

          {/* BOT POOL TAB */}
          <TabsContent value="bots" className="mt-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs text-muted-foreground">
                Bot tokens are envelope-encrypted at rest with your Master KEK.
              </div>
              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2">
                  {allBots.length > 0 && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setLogoutCloudOpen(true)}
                    >
                      <LogOutIcon className="size-3.5" />
                      Migrate to Local Bot API (Cloud logOut)
                    </Button>
                  )}
                  <Button
                    size="sm"
                    onClick={() => {
                      setBotPoolId(defaultPoolId);
                      setBotProbe(null);
                      setAddBotOpen(true);
                    }}
                  >
                    <PlusIcon className="size-4" />
                    Add Telegram Bot
                  </Button>
                </div>
              )}
            </div>

            {logoutCloudResults && logoutCloudResults.length > 0 && (
              <Alert>
                <CheckCircle2Icon className="size-4" />
                <AlertTitle className="text-xs font-medium">Telegram Cloud logOut Summary</AlertTitle>
                <AlertDescription className="mt-1 space-y-1 text-xs">
                  {logoutCloudResults.map((r) => (
                    <div key={r.botId} className="flex items-center justify-between gap-2">
                      <span className="font-mono">@{r.username}</span>
                      <span className={r.ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}>
                        {r.detail}
                      </span>
                    </div>
                  ))}
                </AlertDescription>
              </Alert>
            )}

            {allBots.length === 0 ? (
              <Card>
                <CardContent className="py-10">
                  <Empty>
                    <EmptyMedia variant="icon">
                      <BotIcon />
                    </EmptyMedia>
                    <EmptyHeader>
                      <EmptyTitle>No Telegram bots registered</EmptyTitle>
                      <EmptyDescription>
                        Add one or more BotFather tokens to parallelize chunk uploads and avoid FloodWait limits.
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
                      <TableHead>Bot</TableHead>
                      <TableHead>Token Hint</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="text-right">Concurrency / Weight</TableHead>
                      <TableHead className="text-right">Transferred</TableHead>
                      <TableHead>Enabled</TableHead>
                      {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {allBots.map((bot) => {
                      const inFw = bot.floodWaitUntil > nowTs;
                      return (
                        <TableRow key={bot.id}>
                          <TableCell>
                            <div className="font-mono text-xs font-medium">@{bot.username}</div>
                            <div className="text-[11px] text-muted-foreground">{bot.label}</div>
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {bot.tokenHint}
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                !bot.enabled
                                  ? "secondary"
                                  : inFw
                                    ? "outline"
                                    : bot.lastHealthStatus === "error"
                                      ? "destructive"
                                      : "secondary"
                              }
                              className="text-[11px]"
                            >
                              {!bot.enabled
                                ? "Disabled"
                                : inFw
                                  ? `FloodWait (${Math.ceil((bot.floodWaitUntil - nowTs) / 1000)}s)`
                                  : bot.lastHealthStatus || "healthy"}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {bot.maxConcurrency}x · w{bot.weight}
                          </TableCell>
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {formatBytes(bot.totalBytesTransferred)}
                          </TableCell>
                          <TableCell>
                            <Switch
                              disabled={!isAdmin}
                              checked={Boolean(bot.enabled)}
                              onCheckedChange={(v) => void handleToggleBot(bot, v)}
                            />
                          </TableCell>
                          {isAdmin && (
                            <TableCell className="text-right">
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                onClick={() => setDeleteBot(bot)}
                                aria-label="Remove bot"
                              >
                                <Trash2Icon className="size-3.5 text-destructive" />
                              </Button>
                            </TableCell>
                          )}
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>
            )}
          </TabsContent>

          {/* STORAGE CHANNELS TAB */}
          <TabsContent value="channels" className="mt-4 space-y-4">
            <div className="flex items-center justify-between">
              <div className="text-xs text-muted-foreground">
                Add private channels as primary, replica (multi-channel durability), or manifest backup targets.
              </div>
              {isAdmin && (
                <Button
                  size="sm"
                  onClick={() => {
                    setChPoolId(defaultPoolId);
                    setAddChannelOpen(true);
                  }}
                >
                  <PlusIcon className="size-4" />
                  Add Storage Channel
                </Button>
              )}
            </div>

            {allChannels.length === 0 ? (
              <Card>
                <CardContent className="py-10">
                  <Empty>
                    <EmptyMedia variant="icon">
                      <HashIcon />
                    </EmptyMedia>
                    <EmptyHeader>
                      <EmptyTitle>No storage channels configured</EmptyTitle>
                      <EmptyDescription>
                        Register a private Telegram channel Chat ID (e.g. -100...) where your bots are admins.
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
                      <TableHead>Channel Title</TableHead>
                      <TableHead>Chat ID</TableHead>
                      <TableHead>Role</TableHead>
                      <TableHead>Last Verified</TableHead>
                      {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {allChannels.map((ch) => (
                      <TableRow key={ch.id}>
                        <TableCell className="font-medium">{ch.title}</TableCell>
                        <TableCell className="font-mono text-xs tabular-nums">{ch.chatId}</TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              ch.role === "primary"
                                ? "default"
                                : ch.role === "replica"
                                  ? "secondary"
                                  : "outline"
                            }
                            className="text-[11px] capitalize"
                          >
                            {ch.role}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">
                          {formatRelativeTime(ch.lastVerifiedAt)}
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => void handleRunChannelProbe(ch)}
                              >
                                <ActivityIcon className="size-3" />
                                4-Stage Probe
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                onClick={() => setDeleteChannel(ch)}
                                aria-label="Remove channel"
                              >
                                <Trash2Icon className="size-3.5 text-destructive" />
                              </Button>
                            </div>
                          </TableCell>
                        )}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Card>
            )}
          </TabsContent>

          {/* MIGRATIONS & RE-CHUNKING TAB */}
          <TabsContent value="migrations" className="mt-4">
            <StorageMigrationsPanel isAdmin={isAdmin} pools={pools} />
          </TabsContent>

          {/* SNAPSHOTS & DISASTER RECOVERY TAB */}
          <TabsContent value="snapshots" className="mt-4 space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  Zero-Lock-In Disaster Recovery
                </CardTitle>
                <CardDescription>
                  Pin a PFENC1-encrypted portable snapshot of your entire D1/SQLite/PostgreSQL metadata index directly
                  into your Telegram Manifest channel, or download an offline portable JSON archive.
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap items-center gap-2">
                {isAdmin && (
                  <>
                    <Button size="sm" disabled={creatingSnapshot} onClick={() => void handleCreateSnapshot()}>
                      {creatingSnapshot ? <Spinner className="size-3.5" /> : <PinIcon className="size-3.5" />}
                      Create &amp; Pin Encrypted Snapshot
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={exportingMeta}
                      onClick={() => void handleExportMetadata()}
                    >
                      {exportingMeta ? <Spinner className="size-3.5" /> : <DownloadIcon className="size-3.5" />}
                      Export Portable Metadata JSON
                    </Button>
                  </>
                )}
              </CardContent>
            </Card>

            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Telegram Message</TableHead>
                    <TableHead className="text-right">Objects / Chunks</TableHead>
                    <TableHead className="text-right">Encrypted Size</TableHead>
                    <TableHead>SHA-256 Digest</TableHead>
                    <TableHead>Created</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {snapshots.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-xs text-muted-foreground">
                        No encrypted manifest snapshots pinned yet.
                      </TableCell>
                    </TableRow>
                  ) : (
                    snapshots.map((snap) => (
                      <TableRow key={snap.id}>
                        <TableCell className="font-mono text-xs font-medium tabular-nums">
                          Msg #{snap.messageId}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {snap.objectCount} objs · {snap.chunkCount} chunks
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {formatBytes(snap.sizeBytes)}
                        </TableCell>
                        <TableCell className="max-w-44 truncate font-mono text-[11px] text-muted-foreground">
                          {snap.checksumSha256}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">
                          {formatDate(snap.createdAt)}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
              {snapshotsPagination && (
                <DataPagination
                  page={snapshotsPagination.page}
                  pageSize={snapshotsPagination.pageSize}
                  total={snapshotsPagination.total}
                  totalPages={snapshotsPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="snapshots"
                  isFetching={snapshotsQuery.isFetching}
                  onPageChange={setSnapPage}
                  onPageSizeChange={(sz) => {
                    setSnapPageSize(sz);
                    setSnapPage(1);
                  }}
                />
              )}
            </Card>
          </TabsContent>
        </Tabs>
      )}

      {/* Add Bot Dialog */}
      <Dialog open={addBotOpen} onOpenChange={setAddBotOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleAddBot(e)}>
            <DialogHeader>
              <DialogTitle>Add Telegram Bot</DialogTitle>
              <DialogDescription>
                Verify the BotFather token live before encrypting and enrolling it in your storage pool.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              {pools.length > 1 && (
                <Field>
                  <FieldLabel>Storage Pool</FieldLabel>
                  <Select value={botPoolId || defaultPoolId} onValueChange={(v) => v && setBotPoolId(v)}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {pools.map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {p.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor="new-bot-token">BotFather Token</FieldLabel>
                <div className="flex items-center gap-2">
                  <Input
                    id="new-bot-token"
                    type="password"
                    className="font-mono text-xs"
                    placeholder="123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxx"
                    value={botToken}
                    onChange={(e) => setBotToken(e.target.value)}
                    required
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={testingBot || !botToken.trim()}
                    onClick={() => void handleTestBot()}
                  >
                    {testingBot ? <Spinner className="size-3.5" /> : "Live Test"}
                  </Button>
                </div>
                {botProbe && (
                  <Alert variant={botProbe.ok ? "default" : "destructive"} className="mt-2">
                    <AlertTitle className="text-xs">
                      {botProbe.ok
                        ? `Connected: @${botProbe.username} (${botProbe.latencyMs}ms)`
                        : "Bot verification failed"}
                    </AlertTitle>
                    {botProbe.error && <AlertDescription className="text-xs">{botProbe.error}</AlertDescription>}
                  </Alert>
                )}
              </Field>
              <Field>
                <FieldLabel htmlFor="new-bot-label">Display Label</FieldLabel>
                <Input
                  id="new-bot-label"
                  placeholder="EU Worker Bot #2"
                  value={botLabel}
                  onChange={(e) => setBotLabel(e.target.value)}
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="new-bot-conc">Max Concurrency</FieldLabel>
                  <Input
                    id="new-bot-conc"
                    type="number"
                    min={1}
                    max={16}
                    value={botConcurrency}
                    onChange={(e) => setBotConcurrency(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="new-bot-weight">Round-Robin Weight</FieldLabel>
                  <Input
                    id="new-bot-weight"
                    type="number"
                    min={1}
                    max={100}
                    value={botWeight}
                    onChange={(e) => setBotWeight(e.target.value)}
                  />
                </Field>
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAddBotOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={addingBot || !botToken.trim()}>
                {addingBot && <Spinner className="size-4" />}
                Add Bot
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Add Channel Dialog */}
      <Dialog open={addChannelOpen} onOpenChange={setAddChannelOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleAddChannel(e)}>
            <DialogHeader>
              <DialogTitle>Add Storage Channel</DialogTitle>
              <DialogDescription>
                Ensure every bot in this pool is an administrator with post/delete permissions in the channel.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              {pools.length > 1 && (
                <Field>
                  <FieldLabel>Storage Pool</FieldLabel>
                  <Select
                    items={pools.map((p) => ({ value: p.id, label: p.name }))}
                    value={chPoolId || defaultPoolId}
                    onValueChange={(v) => v && setChPoolId(v)}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {pools.map((p) => (
                        <SelectItem key={p.id} value={p.id}>
                          {p.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor="ch-title">Channel Title</FieldLabel>
                <Input
                  id="ch-title"
                  placeholder="PlaneFS Primary Vault"
                  value={chTitle}
                  onChange={(e) => setChTitle(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="ch-chat-id">Telegram Chat ID</FieldLabel>
                <Input
                  id="ch-chat-id"
                  className="font-mono"
                  placeholder="-1001234567890"
                  value={chChatId}
                  onChange={(e) => setChChatId(e.target.value)}
                  required
                />
                <FieldDescription>Private channel IDs start with -100.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel>Channel Role</FieldLabel>
                <Select
                  value={chRole}
                  onValueChange={(v) => v && setChRole(v as "primary" | "replica" | "manifest")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="primary">Primary Storage</SelectItem>
                    <SelectItem value="replica">Replica (Multi-Channel Redundancy)</SelectItem>
                    <SelectItem value="manifest">Manifest (Encrypted DR Snapshots)</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAddChannelOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={addingChannel || !chChatId.trim() || !chTitle.trim()}>
                {addingChannel && <Spinner className="size-4" />}
                Save Channel
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* 4-Stage Channel Round-Trip Probe Dialog */}
      <Dialog
        open={Boolean(probeChannelTarget)}
        onOpenChange={(o) => !o && setProbeChannelTarget(null)}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>4-Stage Round-Trip Channel Probe</DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {probeChannelTarget?.title} ({probeChannelTarget?.chatId})
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2.5 py-2">
            {probing ? (
              <div className="flex flex-col items-center justify-center gap-2 py-8 text-xs text-muted-foreground">
                <Spinner className="size-6" />
                <span>Executing upload → download → verify → cleanup round-trip...</span>
              </div>
            ) : probeResult ? (
              <>
                <Alert variant={probeResult.ok ? "default" : "destructive"}>
                  <AlertTitle>
                    {probeResult.ok ? "All Probe Stages Passed" : "One or More Stages Failed"}
                  </AlertTitle>
                </Alert>
                <div className="space-y-2">
                  {probeResult.steps.map((st, idx) => (
                    <div
                      key={idx}
                      className="flex items-start justify-between gap-2 rounded-lg border bg-muted/30 p-2.5 text-xs"
                    >
                      <div className="flex min-w-0 items-start gap-2">
                        {st.ok ? (
                          <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-emerald-500" />
                        ) : (
                          <XCircleIcon className="mt-0.5 size-4 shrink-0 text-destructive" />
                        )}
                        <div className="min-w-0">
                          <div className="font-medium break-words">{st.name}</div>
                          <div className="text-[11px] text-muted-foreground break-words">{st.detail}</div>
                        </div>
                      </div>
                      <Badge variant="outline" className="shrink-0 font-mono text-[10px] tabular-nums">
                        {st.latencyMs}ms
                      </Badge>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="py-6 text-center text-xs text-muted-foreground">No probe results.</div>
            )}
          </div>
          <DialogFooter showCloseButton>
            {probeChannelTarget && (
              <Button
                variant="outline"
                size="sm"
                disabled={probing}
                onClick={() => void handleRunChannelProbe(probeChannelTarget)}
              >
                Re-run Probe
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Cloud logOut Migration AlertDialog */}
      <AlertDialog open={logoutCloudOpen} onOpenChange={setLogoutCloudOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Migrate bots to Local Telegram Bot API Server?</AlertDialogTitle>
            <AlertDialogDescription>
              Calls Telegram&apos;s official <span className="font-mono text-foreground">logOut</span> on{" "}
              <span className="font-mono text-foreground">api.telegram.org</span> for all enabled bots and clears stale
              cached <span className="font-mono text-foreground">file_path</span> pointers. Existing 16 MiB chunks
              remain readable with zero data migration — Telegram enforces a 10-minute cooldown before logging these
              tokens back into the public cloud API.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={loggingOutCloud}>Cancel</AlertDialogCancel>
            <AlertDialogAction disabled={loggingOutCloud} onClick={() => void handleLogOutBotsFromCloud()}>
              {loggingOutCloud && <Spinner className="size-3.5" />}
              Run Cloud logOut
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Create Storage Pool Dialog */}
      <Dialog open={createPoolOpen} onOpenChange={setCreatePoolOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleCreatePool(e)}>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <ServerIcon className="size-4" />
                Create Storage Pool
              </DialogTitle>
              <DialogDescription>
                Create an additional Telegram pool for Dual-Pool Hybrid setups (e.g. a 16 MiB Direct Public Bot API
                pool for zero-VPS Cloudflare downloads alongside a 64 MiB Local Bot API pool).
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="new-pool-name">Pool Name</FieldLabel>
                <Input
                  id="new-pool-name"
                  placeholder="Cloudflare Direct (16 MiB)"
                  value={newPoolName}
                  onChange={(e) => setNewPoolName(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel>Transport Routing</FieldLabel>
                <Select
                  items={transportRouteItems}
                  value={newPoolRoute}
                  onValueChange={(v) => v && setNewPoolRoute(v)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {transportRouteItems.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FieldDescription>
                  Choose &quot;Direct Public Bot API&quot; for 16 MiB chunks readable straight from Cloudflare Workers
                  with zero VPS egress.
                </FieldDescription>
              </Field>
              <Field>
                <FieldLabel>Target Chunk Size</FieldLabel>
                <Select
                  items={[
                    { value: "0", label: "Auto (Follows transport ceiling)" },
                    { value: String(16 * 1024 * 1024), label: "16 MiB (Public Bot API / Cloudflare Direct)" },
                    { value: String(32 * 1024 * 1024), label: "32 MiB (Local Bot API)" },
                    { value: String(64 * 1024 * 1024), label: "64 MiB (Local Bot API Recommended)" },
                    { value: String(128 * 1024 * 1024), label: "128 MiB (Bulk Archives)" },
                  ]}
                  value={newPoolChunkSize}
                  onValueChange={(v) => v && setNewPoolChunkSize(v)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="0">Auto (Follows transport ceiling)</SelectItem>
                    <SelectItem value={String(16 * 1024 * 1024)}>16 MiB (Public Bot API / Cloudflare Direct)</SelectItem>
                    <SelectItem value={String(32 * 1024 * 1024)}>32 MiB (Local Bot API)</SelectItem>
                    <SelectItem value={String(64 * 1024 * 1024)}>64 MiB (Local Bot API Recommended)</SelectItem>
                    <SelectItem value={String(128 * 1024 * 1024)}>128 MiB (Bulk Archives)</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 p-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium">Set as default storage pool</div>
                  <div className="text-[11px] text-muted-foreground">
                    New buckets without an explicit pool will route here
                  </div>
                </div>
                <Switch checked={newPoolDefault} onCheckedChange={setNewPoolDefault} />
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreatePoolOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingPool || !newPoolName.trim()}>
                {creatingPool && <Spinner className="size-4" />}
                Create Pool
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Storage Pool AlertDialog */}
      <AlertDialog open={Boolean(deletePool)} onOpenChange={(o) => !o && !deletingPool && setDeletePool(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete storage pool &quot;{deletePool?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              This removes the pool along with its {deletePool?.bots.length ?? 0} bot registration(s) and{" "}
              {deletePool?.channels.length ?? 0} channel link(s) from PlaneFS (messages inside Telegram are not
              deleted). Deletion is blocked automatically if any live chunk replicas or active migration jobs still
              reference this pool.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deletingPool}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deletingPool}
              onClick={() => void handleDeletePool()}
            >
              {deletingPool && <Spinner className="size-3.5" />}
              Delete Pool
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Bot AlertDialog */}
      <AlertDialog open={Boolean(deleteBot)} onOpenChange={(o) => !o && setDeleteBot(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove @{deleteBot?.username}?</AlertDialogTitle>
            <AlertDialogDescription>
              This deletes the encrypted bot token from the pool. Ensure at least one other bot with channel access
              remains if existing chunks need reading.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void handleDeleteBot()}>
              Remove Bot
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete Channel AlertDialog */}
      <AlertDialog open={Boolean(deleteChannel)} onOpenChange={(o) => !o && setDeleteChannel(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove channel &quot;{deleteChannel?.title}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Removing a channel stops PlaneFS from routing new chunks to it. Messages inside Telegram are not deleted.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => void handleDeleteChannel()}>
              Remove Channel
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
