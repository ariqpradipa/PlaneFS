import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowRightLeftIcon,
  BotIcon,
  CheckCircle2Icon,
  CopyIcon,
  DatabaseIcon,
  DownloadIcon,
  FilterIcon,
  HashIcon,
  LogOutIcon,
  PencilIcon,
  PinIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ServerIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UploadIcon,
  XCircleIcon,
  XIcon,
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
import { FileDropzone } from "@/components/ui/file-dropzone";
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
import { Textarea } from "@/components/ui/textarea";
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

const CHANNEL_ROLE_ITEMS = [
  { value: "primary", label: "Primary Storage" },
  { value: "replica", label: "Replica (Multi-Channel Redundancy)" },
  { value: "manifest", label: "Manifest (Encrypted DR Snapshots)" },
];

const POOL_CHUNK_PRESETS = [
  { value: "0", label: "Auto (Follows transport ceiling)" },
  { value: String(16 * 1024 * 1024), label: "16 MiB (Public Bot API / CF Direct)" },
  { value: String(32 * 1024 * 1024), label: "32 MiB (Local Bot API)" },
  { value: String(64 * 1024 * 1024), label: "64 MiB (Local Bot API rec.)" },
  { value: String(128 * 1024 * 1024), label: "128 MiB (Bulk archives)" },
  { value: String(256 * 1024 * 1024), label: "256 MiB (Cold archives)" },
  { value: String(512 * 1024 * 1024), label: "512 MiB (Max)" },
];

function transportBadgeLabel(pool: StoragePoolDTO): string {
  if (pool.processorNodeId === "direct" || pool.transportMode === "public_bot_api") {
    return "Public Bot API";
  }
  const kind = pool.transportKind ?? pool.transportMode;
  if (kind === "local_bot_api") return "Local Bot API";
  if (kind === "mtproto_engine") return "Rust Engine";
  if (kind === "memory") return "Memory Demo";
  return kind;
}

export function TelegramView({ isAdmin }: TelegramViewProps) {
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState("bots");
  const [selectedPoolFilter, setSelectedPoolFilter] = React.useState<string>("all");
  const [botSearch, setBotSearch] = React.useState("");
  const [channelSearch, setChannelSearch] = React.useState("");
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

  const snapshotsQuery = useQuery({
    queryKey: ["telegram-snapshots", snapPage, snapPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listTelegramSnapshots({ page: snapPage, pageSize: snapPageSize }),
  });

  const pools = React.useMemo(() => poolsQuery.data?.pools ?? [], [poolsQuery.data]);
  const processorNodes = React.useMemo(() => nodesQuery.data?.nodes ?? [], [nodesQuery.data]);
  const activeMigrationList = React.useMemo(
    () => activeMigrationsQuery.data ?? [],
    [activeMigrationsQuery.data],
  );
  const snapshots = snapshotsQuery.data?.snapshots ?? poolsQuery.data?.snapshots ?? [];
  const snapshotsPagination = snapshotsQuery.data?.pagination;
  const defaultPool = React.useMemo(() => pools.find((p) => p.isDefault) ?? pools[0] ?? null, [pools]);
  const defaultPoolId = defaultPool?.id ?? "";
  const poolNameById = React.useMemo(
    () => new Map(pools.map((p) => [p.id, p.name])),
    [pools],
  );

  // If the selected pool filter was deleted, fall back cleanly to "all"
  const effectivePoolFilter =
    selectedPoolFilter !== "all" && pools.some((p) => p.id === selectedPoolFilter)
      ? selectedPoolFilter
      : "all";

  const activeMigrationPct = React.useMemo(() => {
    if (activeMigrationList.length === 0) return null;
    const totB = activeMigrationList.reduce((s, j) => s + j.totalBytes, 0);
    const procB = activeMigrationList.reduce((s, j) => s + j.processedBytes, 0);
    if (totB > 0) return Math.min(99.9, (procB / totB) * 100);
    return activeMigrationList.reduce((s, j) => s + j.progressPct, 0) / activeMigrationList.length;
  }, [activeMigrationList]);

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

  const poolFilterItems = React.useMemo(
    () => [
      { value: "all", label: `All Storage Pools (${pools.length})` },
      ...pools.map((p) => ({ value: p.id, label: p.name })),
    ],
    [pools],
  );

  const poolSelectItems = React.useMemo(
    () => pools.map((p) => ({ value: p.id, label: p.name })),
    [pools],
  );

  const [nowTs, setNowTs] = React.useState(() => Date.now());
  React.useEffect(() => {
    const id = window.setInterval(() => setNowTs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const allBots = React.useMemo(() => pools.flatMap((p) => p.bots), [pools]);
  const allChannels = React.useMemo(() => pools.flatMap((p) => p.channels), [pools]);
  const channelTitleById = React.useMemo(
    () => new Map(allChannels.map((c) => [c.id, c.title])),
    [allChannels],
  );

  // Filtered rows for Bot Pool & Storage Channels tabs
  const filteredBots = React.useMemo(() => {
    const q = botSearch.trim().toLowerCase();
    return allBots.filter((b) => {
      if (effectivePoolFilter !== "all" && b.poolId !== effectivePoolFilter) return false;
      if (!q) return true;
      return (
        b.username.toLowerCase().includes(q) ||
        b.label.toLowerCase().includes(q) ||
        b.tokenHint.toLowerCase().includes(q) ||
        (poolNameById.get(b.poolId) ?? "").toLowerCase().includes(q)
      );
    });
  }, [allBots, effectivePoolFilter, botSearch, poolNameById]);

  const filteredChannels = React.useMemo(() => {
    const q = channelSearch.trim().toLowerCase();
    return allChannels.filter((ch) => {
      if (effectivePoolFilter !== "all" && ch.poolId !== effectivePoolFilter) return false;
      if (!q) return true;
      return (
        ch.title.toLowerCase().includes(q) ||
        ch.chatId.toLowerCase().includes(q) ||
        ch.role.toLowerCase().includes(q) ||
        (poolNameById.get(ch.poolId) ?? "").toLowerCase().includes(q)
      );
    });
  }, [allChannels, effectivePoolFilter, channelSearch, poolNameById]);

  // Fleet-wide KPI metrics
  const fleetMetrics = React.useMemo(() => {
    const enabledBots = allBots.filter((b) => b.enabled).length;
    const floodWaitBots = allBots.filter((b) => b.enabled && b.floodWaitUntil > nowTs).length;
    const totalTransferred = allBots.reduce((s, b) => s + Number(b.totalBytesTransferred || 0), 0);
    const primaryCh = allChannels.filter((c) => c.role === "primary").length;
    const replicaCh = allChannels.filter((c) => c.role === "replica").length;
    const manifestCh = allChannels.filter((c) => c.role === "manifest").length;
    const totalChunks = allChannels.reduce((s, c) => s + Number(c.chunkCount || 0), 0);
    const totalStored = allChannels.reduce((s, c) => s + Number(c.storedBytes || 0), 0);
    return {
      enabledBots,
      floodWaitBots,
      totalTransferred,
      primaryCh,
      replicaCh,
      manifestCh,
      totalChunks,
      totalStored,
    };
  }, [allBots, allChannels, nowTs]);

  // Pool Create / Edit / Delete state
  const [createPoolOpen, setCreatePoolOpen] = React.useState(false);
  const [newPoolName, setNewPoolName] = React.useState("");
  const [newPoolRoute, setNewPoolRoute] = React.useState("direct");
  const [newPoolChunkSize, setNewPoolChunkSize] = React.useState(String(16 * 1024 * 1024));
  const [newPoolDefault, setNewPoolDefault] = React.useState(false);
  const [creatingPool, setCreatingPool] = React.useState(false);

  const [editPoolTarget, setEditPoolTarget] = React.useState<StoragePoolDTO | null>(null);
  const [editPoolName, setEditPoolName] = React.useState("");
  const [editPoolRoute, setEditPoolRoute] = React.useState("auto");
  const [editPoolChunkSize, setEditPoolChunkSize] = React.useState("0");
  const [editPoolDefault, setEditPoolDefault] = React.useState(false);
  const [savingPool, setSavingPool] = React.useState(false);

  const [updatingPoolId, setUpdatingPoolId] = React.useState<string | null>(null);
  const [deletePool, setDeletePool] = React.useState<StoragePoolDTO | null>(null);
  const [deletingPool, setDeletingPool] = React.useState(false);

  // Bot Add / Edit / Probe / Cloud logOut / Delete state
  const [addBotOpen, setAddBotOpen] = React.useState(false);
  const [botPoolId, setBotPoolId] = React.useState("");
  const [botToken, setBotToken] = React.useState("");
  const [botLabel, setBotLabel] = React.useState("");
  const [botConcurrency, setBotConcurrency] = React.useState("4");
  const [botWeight, setBotWeight] = React.useState("10");
  const [botProbe, setBotProbe] = React.useState<BotProbeResultDTO | null>(null);
  const [testingBot, setTestingBot] = React.useState(false);
  const [addingBot, setAddingBot] = React.useState(false);

  const [editBotTarget, setEditBotTarget] = React.useState<TelegramBotDTO | null>(null);
  const [editBotLabel, setEditBotLabel] = React.useState("");
  const [editBotConcurrency, setEditBotConcurrency] = React.useState("4");
  const [editBotWeight, setEditBotWeight] = React.useState("10");
  const [savingBot, setSavingBot] = React.useState(false);
  const [probingBotId, setProbingBotId] = React.useState<string | null>(null);
  const [deleteBot, setDeleteBot] = React.useState<TelegramBotDTO | null>(null);

  const [logoutCloudOpen, setLogoutCloudOpen] = React.useState(false);
  const [logoutCloudScope, setLogoutCloudScope] = React.useState<string>("all");
  const [loggingOutCloud, setLoggingOutCloud] = React.useState(false);
  const [logoutCloudResults, setLogoutCloudResults] = React.useState<
    Array<{ botId: string; username: string; ok: boolean; detail: string }> | null
  >(null);

  // Channel Add / Edit / Probe / Delete state
  const [addChannelOpen, setAddChannelOpen] = React.useState(false);
  const [chPoolId, setChPoolId] = React.useState("");
  const [chChatId, setChChatId] = React.useState("");
  const [chTitle, setChTitle] = React.useState("");
  const [chRole, setChRole] = React.useState<"primary" | "replica" | "manifest">("primary");
  const [addingChannel, setAddingChannel] = React.useState(false);

  const [editChannelTarget, setEditChannelTarget] = React.useState<TelegramChannelDTO | null>(null);
  const [editChTitle, setEditChTitle] = React.useState("");
  const [editChRole, setEditChRole] = React.useState<"primary" | "replica" | "manifest">("primary");
  const [savingChannel, setSavingChannel] = React.useState(false);
  const [deleteChannel, setDeleteChannel] = React.useState<TelegramChannelDTO | null>(null);

  const [probeChannelTarget, setProbeChannelTarget] = React.useState<TelegramChannelDTO | null>(null);
  const [probeResult, setProbeResult] = React.useState<ChannelProbeResultDTO | null>(null);
  const [probing, setProbing] = React.useState(false);

  // DR Snapshots & Export / Import state
  const [creatingSnapshot, setCreatingSnapshot] = React.useState(false);
  const [exportingMeta, setExportingMeta] = React.useState(false);
  const [importMetaOpen, setImportMetaOpen] = React.useState(false);
  const [importMetaJson, setImportMetaJson] = React.useState("");
  const [importFileName, setImportFileName] = React.useState<string | null>(null);
  const [importingMeta, setImportingMeta] = React.useState(false);

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["telegram-pools"] });
    void queryClient.invalidateQueries({ queryKey: ["telegram-snapshots"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const copyText = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      toast.success(`${label} copied`);
    } catch {
      toast.error("Clipboard copy unavailable");
    }
  };

  // --- Pool handlers ---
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

  const openEditPool = (p: StoragePoolDTO) => {
    setEditPoolTarget(p);
    setEditPoolName(p.name);
    setEditPoolRoute(p.processorNodeId ?? "auto");
    setEditPoolChunkSize(
      POOL_CHUNK_PRESETS.some((o) => Number(o.value) === p.chunkSizeBytes) ? String(p.chunkSizeBytes) : "0",
    );
    setEditPoolDefault(Boolean(p.isDefault));
  };

  const handleSaveEditPool = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editPoolTarget || !editPoolName.trim()) return;
    setSavingPool(true);
    try {
      const processorNodeId = editPoolRoute === "auto" ? null : editPoolRoute;
      await api.updateTelegramPool(editPoolTarget.id, {
        name: editPoolName.trim(),
        processorNodeId,
        transportMode: editPoolRoute === "direct" ? "public_bot_api" : "bot_api",
        chunkSizeBytes: Number(editPoolChunkSize) || 0,
        ...(editPoolDefault && !editPoolTarget.isDefault ? { isDefault: true } : {}),
      });
      toast.success(`Updated storage pool "${editPoolName.trim()}"`);
      setEditPoolTarget(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update storage pool");
    } finally {
      setSavingPool(false);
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
        toast.info(
          `Saved ${formatBytes(chunkSizeBytes, 0)} — currently clamped to ${effectiveLabel} by transport (${capLabel} limit).`,
        );
      } else {
        toast.success(`Chunk size updated — effective ${effectiveLabel}`);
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
      const res = await api.updateTelegramPool(poolId, {
        processorNodeId,
        transportMode: routeVal === "direct" ? "public_bot_api" : "bot_api",
      });
      toast.success(
        `Transport updated (${res.transportKind} · effective ${formatBytes(res.effectiveChunkSizeBytes, 0)})`,
      );
      await queryClient.invalidateQueries({ queryKey: ["telegram-pools"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update pool transport binding");
    } finally {
      setUpdatingPoolId(null);
    }
  };

  const handleDeletePool = async () => {
    if (!deletePool) return;
    setDeletingPool(true);
    try {
      await api.deleteTelegramPool(deletePool.id);
      toast.success(`Storage pool "${deletePool.name}" deleted`);
      if (selectedPoolFilter === deletePool.id) setSelectedPoolFilter("all");
      setDeletePool(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete storage pool");
    } finally {
      setDeletingPool(false);
    }
  };

  // --- Bot handlers ---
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

  const openEditBot = (bot: TelegramBotDTO) => {
    setEditBotTarget(bot);
    setEditBotLabel(bot.label);
    setEditBotConcurrency(String(bot.maxConcurrency));
    setEditBotWeight(String(bot.weight));
  };

  const handleSaveEditBot = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editBotTarget) return;
    setSavingBot(true);
    try {
      await api.updateTelegramBot(editBotTarget.id, {
        label: editBotLabel.trim() || editBotTarget.label,
        maxConcurrency: Number(editBotConcurrency) || editBotTarget.maxConcurrency,
        weight: Number(editBotWeight) || editBotTarget.weight,
      });
      toast.success(`Updated @${editBotTarget.username}`);
      setEditBotTarget(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update bot");
    } finally {
      setSavingBot(false);
    }
  };

  const handleProbeEnrolledBot = async (bot: TelegramBotDTO) => {
    setProbingBotId(bot.id);
    try {
      const res = await api.probeTelegramBot(bot.id);
      if (res.ok) {
        toast.success(`@${res.username ?? bot.username} healthy (${res.latencyMs}ms)`);
      } else {
        toast.error(`@${bot.username} probe failed: ${res.error ?? "unhealthy"}`);
      }
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Bot probe failed");
    } finally {
      setProbingBotId(null);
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

  const handleLogOutBotsFromCloud = async () => {
    setLoggingOutCloud(true);
    try {
      const res = await api.logOutBotsFromCloud(
        logoutCloudScope === "all" ? undefined : { poolId: logoutCloudScope },
      );
      setLogoutCloudResults(res.results);
      if (res.ok) {
        toast.success(`Logged out ${res.migratedCount} bot(s) from Telegram Cloud — ready for Local Bot API Server!`);
      } else {
        toast.warning(`Logged out ${res.migratedCount}/${res.results.length} bot(s); review details below.`);
      }
      setLogoutCloudOpen(false);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Cloud logOut failed");
    } finally {
      setLoggingOutCloud(false);
    }
  };

  // --- Channel handlers ---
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

  const openEditChannel = (ch: TelegramChannelDTO) => {
    setEditChannelTarget(ch);
    setEditChTitle(ch.title);
    setEditChRole(ch.role);
  };

  const handleSaveEditChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editChannelTarget || !editChTitle.trim()) return;
    setSavingChannel(true);
    try {
      await api.updateTelegramChannel(editChannelTarget.id, {
        title: editChTitle.trim(),
        role: editChRole,
      });
      toast.success(`Updated channel "${editChTitle.trim()}"`);
      setEditChannelTarget(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update channel");
    } finally {
      setSavingChannel(false);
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
        toast.success(`5-stage probe passed for "${ch.title}"`);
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

  // --- DR Snapshot / Metadata handlers ---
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

  const handleImportMetadataFile = async (files: File[]) => {
    const file = files[0];
    if (!file) return;
    try {
      const text = await file.text();
      setImportMetaJson(text);
      setImportFileName(file.name);
      toast.success(`Loaded ${file.name} (${formatBytes(file.size)})`);
    } catch {
      toast.error("Failed to read file");
    }
  };

  const handleImportMetadataSubmit = async () => {
    if (!importMetaJson.trim()) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(importMetaJson) as Record<string, unknown>;
    } catch {
      toast.error("Invalid JSON syntax — check your metadata snapshot file");
      return;
    }
    setImportingMeta(true);
    try {
      const res = await api.importMetadata(parsed);
      toast.success(
        `Imported ${res.importedBuckets} bucket(s), ${res.importedObjects} object(s), ${res.importedChunks} chunk(s)${res.pqcVerified ? " (ML-DSA-65 verified)" : ""}`,
      );
      setImportMetaOpen(false);
      setImportMetaJson("");
      setImportFileName(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Metadata import failed");
    } finally {
      setImportingMeta(false);
    }
  };

  const defaultPoolForModal = effectivePoolFilter !== "all" ? effectivePoolFilter : defaultPoolId;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">Telegram Storage Engine</h1>
          <p className="text-sm text-muted-foreground">
            Manage multi-pool transport routing, load-balanced bot fleets, private storage channels, background
            re-chunking, and disaster recovery manifests.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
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

      {/* Fleet KPI Summary Strip */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Card size="sm">
          <CardHeader className="pb-1">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>Storage Pools</span>
              <ServerIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="text-lg font-semibold tabular-nums">{pools.length}</CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-[11px] text-muted-foreground">
            <span className="block truncate" title={defaultPool?.name ?? "None"}>
              Default: <span className="font-medium text-foreground">{defaultPool?.name ?? "None"}</span>
            </span>
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader className="pb-1">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>Bot Fleet</span>
              <BotIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="text-lg font-semibold tabular-nums">
              {fleetMetrics.enabledBots} / {allBots.length}
              <span className="ml-1.5 text-xs font-normal text-muted-foreground">active</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-2 pt-0 text-[11px] text-muted-foreground tabular-nums">
            <span>{formatBytes(fleetMetrics.totalTransferred)} moved</span>
            {fleetMetrics.floodWaitBots > 0 ? (
              <Badge variant="outline" className="text-[10px] text-amber-600 dark:text-amber-400">
                {fleetMetrics.floodWaitBots} FloodWait
              </Badge>
            ) : (
              <span className="text-emerald-600 dark:text-emerald-400">No FloodWait</span>
            )}
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader className="pb-1">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>Storage Channels</span>
              <DatabaseIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="text-lg font-semibold tabular-nums">
              {allChannels.length}
              <span className="ml-1.5 text-xs font-normal text-muted-foreground">
                ({fleetMetrics.primaryCh}P · {fleetMetrics.replicaCh}R · {fleetMetrics.manifestCh}M)
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-0 text-[11px] text-muted-foreground tabular-nums">
            {fleetMetrics.totalChunks.toLocaleString()} chunks · {formatBytes(fleetMetrics.totalStored)} stored
          </CardContent>
        </Card>

        <Card size="sm">
          <CardHeader className="pb-1">
            <CardDescription className="flex items-center justify-between text-xs">
              <span>Background Migrations</span>
              <ArrowRightLeftIcon className="size-3.5 text-muted-foreground" />
            </CardDescription>
            <CardTitle className="flex items-center gap-2 text-lg font-semibold tabular-nums">
              {activeMigrationList.length > 0 ? (
                <>
                  <Spinner className="size-4 text-primary" />
                  <span>{activeMigrationList.length} active</span>
                  {activeMigrationPct !== null && (
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      {activeMigrationPct.toFixed(1)}%
                    </Badge>
                  )}
                </>
              ) : (
                <span>Idle</span>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-2 pt-0 text-[11px] text-muted-foreground">
            <span>Re-chunk, pool migrate &amp; scrub</span>
            <Button
              variant="link"
              size="xs"
              className="h-auto p-0 text-[11px]"
              onClick={() => setActiveTab("migrations")}
            >
              Manage
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* Storage Pools Section */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold tracking-tight">Storage Pools</h2>
            {effectivePoolFilter !== "all" && (
              <Badge variant="secondary" className="gap-1 text-[11px]">
                <FilterIcon className="size-3" />
                Filtered: {poolNameById.get(effectivePoolFilter)}
                <Button
                  variant="ghost"
                  size="icon-xs"
                  className="ml-0.5 size-4 rounded-full p-0"
                  aria-label="Clear pool filter"
                  onClick={() => setSelectedPoolFilter("all")}
                >
                  <XIcon className="size-3" />
                </Button>
              </Badge>
            )}
          </div>
          {pools.length > 1 && (
            <p className="text-xs text-muted-foreground">
              Click the filter icon on any pool to scope the Bot Pool and Storage Channels views below.
            </p>
          )}
        </div>

        {poolsQuery.isLoading ? (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {Array.from({ length: 2 }).map((_, i) => (
              <Card key={i} size="sm">
                <CardHeader className="space-y-2 pb-2">
                  <Skeleton className="h-4 w-40" />
                  <Skeleton className="h-3 w-52" />
                </CardHeader>
                <CardContent className="grid grid-cols-2 gap-2 pt-0">
                  <Skeleton className="h-7 w-full" />
                  <Skeleton className="h-7 w-full" />
                </CardContent>
              </Card>
            ))}
          </div>
        ) : pools.length === 0 ? (
          <Card>
            <CardContent className="py-8">
              <Empty>
                <EmptyMedia variant="icon">
                  <ServerIcon />
                </EmptyMedia>
                <EmptyHeader>
                  <EmptyTitle>No storage pools configured</EmptyTitle>
                  <EmptyDescription>
                    Create a storage pool to bind a Telegram transport, bots, and private storage channels.
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            </CardContent>
          </Card>
        ) : (
          <div className="planefs-stagger grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {pools.map((p) => {
              const effectiveBytes = p.effectiveChunkSizeBytes ?? p.chunkSizeBytes;
              const transportCap = p.transportMaxChunkBytes ?? effectiveBytes;
              const isClamped = p.chunkSizeBytes > 0 && p.chunkSizeBytes > transportCap;
              const chunkOptions = [
                { value: "0", label: `Auto (${formatBytes(transportCap, 0)})` },
                ...POOL_CHUNK_PRESETS.slice(1),
              ];
              const currentSelectVal = chunkOptions.some((o) => Number(o.value) === p.chunkSizeBytes)
                ? String(p.chunkSizeBytes)
                : "0";
              const poolPrimaries = p.channels.filter((c) => c.role === "primary").length;
              const poolReplicas = p.channels.filter((c) => c.role === "replica").length;
              const poolManifests = p.channels.filter((c) => c.role === "manifest").length;
              const poolChunks = p.channels.reduce((s, c) => s + Number(c.chunkCount || 0), 0);
              const poolStoredBytes = p.channels.reduce((s, c) => s + Number(c.storedBytes || 0), 0);
              const enabledPoolBots = p.bots.filter((b) => b.enabled).length;
              const isFiltered = effectivePoolFilter === p.id;
              const needsSetup = enabledPoolBots === 0 || poolPrimaries === 0;

              return (
                <Card
                  key={p.id}
                  size="sm"
                  className={
                    isFiltered
                      ? "ring-2 ring-primary/50"
                      : "transition-shadow hover:ring-foreground/20"
                  }
                >
                  <CardHeader className="pb-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <CardTitle className="truncate text-sm" title={p.name}>
                          {p.name}
                        </CardTitle>
                        {p.isDefault && (
                          <Badge variant="secondary" className="shrink-0 text-[10px]">
                            Default
                          </Badge>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {transportBadgeLabel(p)}
                        </Badge>
                        {pools.length > 1 && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant={isFiltered ? "secondary" : "ghost"}
                                  size="icon-xs"
                                  aria-label={`Filter by pool ${p.name}`}
                                  onClick={() =>
                                    setSelectedPoolFilter((cur) => (cur === p.id ? "all" : p.id))
                                  }
                                >
                                  <FilterIcon className="size-3.5" />
                                </Button>
                              }
                            />
                            <TooltipContent>
                              {isFiltered ? "Show all pools" : "Filter bots & channels to this pool"}
                            </TooltipContent>
                          </Tooltip>
                        )}
                        {isAdmin && (
                          <>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label={`Edit pool ${p.name}`}
                                    onClick={() => openEditPool(p)}
                                  >
                                    <PencilIcon className="size-3.5" />
                                  </Button>
                                }
                              />
                              <TooltipContent>Edit pool settings &amp; default status</TooltipContent>
                            </Tooltip>
                            {pools.length > 1 && (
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
                          </>
                        )}
                      </div>
                    </div>
                    <CardDescription className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs tabular-nums">
                      <span>
                        {enabledPoolBots}/{p.bots.length} bots
                      </span>
                      <span>·</span>
                      <span>
                        {poolPrimaries}P / {poolReplicas}R / {poolManifests}M ch
                      </span>
                      <span>·</span>
                      <span className="font-medium text-foreground">
                        {formatBytes(effectiveBytes, 0)}
                      </span>
                      {poolChunks > 0 && (
                        <>
                          <span>·</span>
                          <span>
                            {poolChunks.toLocaleString()} chunks ({formatBytes(poolStoredBytes)})
                          </span>
                        </>
                      )}
                    </CardDescription>
                  </CardHeader>

                  {isAdmin && (
                    <CardContent className="space-y-2.5 pt-1">
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <div className="min-w-0 space-y-1">
                          <span className="block text-[11px] text-muted-foreground">Transport</span>
                          <Select
                            items={transportRouteItems}
                            value={p.processorNodeId ?? "auto"}
                            onValueChange={(val) => {
                              if (val !== null) void handleUpdatePoolTransportRoute(p.id, val);
                            }}
                            disabled={updatingPoolId === p.id}
                          >
                            <SelectTrigger size="sm" className="h-7 w-full min-w-0 text-xs">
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

                        <div className="min-w-0 space-y-1">
                          <span className="block text-[11px] text-muted-foreground">Chunk size</span>
                          <Select
                            items={chunkOptions}
                            value={currentSelectVal}
                            onValueChange={(val) => {
                              if (val !== null) void handleUpdatePoolChunkSize(p.id, val);
                            }}
                            disabled={updatingPoolId === p.id}
                          >
                            <SelectTrigger size="sm" className="h-7 w-full min-w-0 text-xs">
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
                      </div>

                      {p.transportError && (
                        <div className="flex items-start gap-1.5 rounded-md bg-destructive/10 px-2 py-1.5 text-[11px] text-destructive">
                          <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
                          <span className="min-w-0 break-words">{p.transportError}</span>
                        </div>
                      )}

                      {isClamped && (
                        <p className="text-[11px] text-amber-600 dark:text-amber-400">
                          Configured {formatBytes(p.chunkSizeBytes, 0)} is clamped to {formatBytes(transportCap, 0)} by
                          the active transport ceiling.
                        </p>
                      )}

                      {needsSetup && (
                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-dashed bg-muted/30 px-2.5 py-1.5 text-[11px] text-muted-foreground">
                          <span>
                            Add{" "}
                            {enabledPoolBots === 0 && poolPrimaries === 0
                              ? "a bot & primary channel"
                              : enabledPoolBots === 0
                                ? "an enabled bot"
                                : "a primary channel"}{" "}
                            to activate this pool
                          </span>
                          <div className="flex items-center gap-1">
                            {enabledPoolBots === 0 && (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => {
                                  setBotPoolId(p.id);
                                  setBotProbe(null);
                                  setAddBotOpen(true);
                                }}
                              >
                                + Bot
                              </Button>
                            )}
                            {poolPrimaries === 0 && (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => {
                                  setChPoolId(p.id);
                                  setAddChannelOpen(true);
                                }}
                              >
                                + Channel
                              </Button>
                            )}
                          </div>
                        </div>
                      )}
                    </CardContent>
                  )}
                </Card>
              );
            })}
          </div>
        )}
      </div>

      {/* Main Management Tabs */}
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
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <div className="w-full overflow-x-auto pb-1">
            <TabsList>
              <TabsTrigger value="bots">
                <BotIcon className="mr-1.5 size-3.5" />
                Bot Pool ({filteredBots.length})
              </TabsTrigger>
              <TabsTrigger value="channels">
                <HashIcon className="mr-1.5 size-3.5" />
                Storage Channels ({filteredChannels.length})
              </TabsTrigger>
              <TabsTrigger value="migrations">
                {activeMigrationList.length > 0 ? (
                  <Spinner className="mr-1.5 size-3.5" />
                ) : (
                  <ArrowRightLeftIcon className="mr-1.5 size-3.5" />
                )}
                Migrations &amp; Re-Chunk
                {activeMigrationList.length > 0 && activeMigrationPct !== null && (
                  <Badge variant="secondary" className="ml-1.5 h-4 px-1.5 font-mono text-[10px] tabular-nums">
                    {activeMigrationPct.toFixed(0)}%
                  </Badge>
                )}
              </TabsTrigger>
              <TabsTrigger value="snapshots">
                <ShieldCheckIcon className="mr-1.5 size-3.5" />
                Snapshots &amp; DR ({snapshots.length})
              </TabsTrigger>
            </TabsList>
          </div>

          {/* BOT POOL TAB */}
          <TabsContent value="bots" className="mt-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative w-full sm:w-56">
                  <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    className="h-8 pl-8 text-xs"
                    placeholder="Filter bots..."
                    value={botSearch}
                    onChange={(e) => setBotSearch(e.target.value)}
                  />
                </div>
                {pools.length > 1 && (
                  <Select
                    items={poolFilterItems}
                    value={effectivePoolFilter}
                    onValueChange={(v) => v && setSelectedPoolFilter(v)}
                  >
                    <SelectTrigger size="sm" className="h-8 w-[190px] text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {poolFilterItems.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>

              {isAdmin && (
                <div className="flex flex-wrap items-center gap-2">
                  {allBots.length > 0 && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setLogoutCloudScope(effectivePoolFilter);
                        setLogoutCloudOpen(true);
                      }}
                    >
                      <LogOutIcon className="size-3.5" />
                      Cloud logOut
                    </Button>
                  )}
                  <Button
                    size="sm"
                    onClick={() => {
                      setBotPoolId(defaultPoolForModal);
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
                <AlertTitle className="flex items-center justify-between gap-2 text-xs font-medium">
                  <span>Telegram Cloud logOut Summary</span>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    aria-label="Dismiss summary"
                    onClick={() => setLogoutCloudResults(null)}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </AlertTitle>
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

            {filteredBots.length === 0 ? (
              <Card>
                <CardContent className="py-10">
                  <Empty>
                    <EmptyMedia variant="icon">
                      <BotIcon />
                    </EmptyMedia>
                    <EmptyHeader>
                      <EmptyTitle>
                        {allBots.length === 0 ? "No Telegram bots registered" : "No bots match this filter"}
                      </EmptyTitle>
                      <EmptyDescription>
                        {allBots.length === 0
                          ? "Add one or more BotFather tokens to parallelize chunk uploads and avoid FloodWait limits."
                          : "Clear your search or pool filter to view all registered bots."}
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
                      {pools.length > 1 && <TableHead>Pool</TableHead>}
                      <TableHead>Token Hint</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="text-right">Concurrency / Weight</TableHead>
                      <TableHead className="text-right">Transferred</TableHead>
                      <TableHead>Enabled</TableHead>
                      {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredBots.map((bot) => {
                      const inFw = bot.floodWaitUntil > nowTs;
                      const isProbingThis = probingBotId === bot.id;
                      return (
                        <TableRow key={bot.id}>
                          <TableCell>
                            <div className="font-mono text-xs font-medium">@{bot.username}</div>
                            <div className="max-w-[180px] truncate text-[11px] text-muted-foreground">
                              {bot.label}
                            </div>
                          </TableCell>
                          {pools.length > 1 && (
                            <TableCell>
                              <Badge variant="outline" className="max-w-[140px] truncate text-[10px]">
                                {poolNameById.get(bot.poolId) ?? bot.poolId}
                              </Badge>
                            </TableCell>
                          )}
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {bot.tokenHint}
                          </TableCell>
                          <TableCell>
                            <div className="space-y-0.5">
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
                              {bot.lastHealthCheckAt && (
                                <div className="text-[10px] text-muted-foreground tabular-nums">
                                  Checked {formatRelativeTime(bot.lastHealthCheckAt)}
                                </div>
                              )}
                            </div>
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
                              <div className="flex items-center justify-end gap-1">
                                <Tooltip>
                                  <TooltipTrigger
                                    render={
                                      <Button
                                        variant="ghost"
                                        size="icon-xs"
                                        disabled={isProbingThis}
                                        aria-label={`Probe @${bot.username}`}
                                        onClick={() => void handleProbeEnrolledBot(bot)}
                                      >
                                        {isProbingThis ? (
                                          <Spinner className="size-3.5" />
                                        ) : (
                                          <ActivityIcon className="size-3.5" />
                                        )}
                                      </Button>
                                    }
                                  />
                                  <TooltipContent>Live getMe health probe</TooltipContent>
                                </Tooltip>
                                <Tooltip>
                                  <TooltipTrigger
                                    render={
                                      <Button
                                        variant="ghost"
                                        size="icon-xs"
                                        aria-label={`Edit @${bot.username}`}
                                        onClick={() => openEditBot(bot)}
                                      >
                                        <PencilIcon className="size-3.5" />
                                      </Button>
                                    }
                                  />
                                  <TooltipContent>Edit label, concurrency &amp; weight</TooltipContent>
                                </Tooltip>
                                <Tooltip>
                                  <TooltipTrigger
                                    render={
                                      <Button
                                        variant="ghost"
                                        size="icon-xs"
                                        onClick={() => setDeleteBot(bot)}
                                        aria-label={`Remove @${bot.username}`}
                                      >
                                        <Trash2Icon className="size-3.5 text-destructive" />
                                      </Button>
                                    }
                                  />
                                  <TooltipContent>Remove bot</TooltipContent>
                                </Tooltip>
                              </div>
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
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative w-full sm:w-56">
                  <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    className="h-8 pl-8 text-xs"
                    placeholder="Filter channels..."
                    value={channelSearch}
                    onChange={(e) => setChannelSearch(e.target.value)}
                  />
                </div>
                {pools.length > 1 && (
                  <Select
                    items={poolFilterItems}
                    value={effectivePoolFilter}
                    onValueChange={(v) => v && setSelectedPoolFilter(v)}
                  >
                    <SelectTrigger size="sm" className="h-8 w-[190px] text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {poolFilterItems.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>
              {isAdmin && (
                <Button
                  size="sm"
                  onClick={() => {
                    setChPoolId(defaultPoolForModal);
                    setAddChannelOpen(true);
                  }}
                >
                  <PlusIcon className="size-4" />
                  Add Storage Channel
                </Button>
              )}
            </div>

            {filteredChannels.length === 0 ? (
              <Card>
                <CardContent className="py-10">
                  <Empty>
                    <EmptyMedia variant="icon">
                      <HashIcon />
                    </EmptyMedia>
                    <EmptyHeader>
                      <EmptyTitle>
                        {allChannels.length === 0
                          ? "No storage channels configured"
                          : "No channels match this filter"}
                      </EmptyTitle>
                      <EmptyDescription>
                        {allChannels.length === 0
                          ? "Register a private Telegram channel Chat ID (e.g. -100...) where your bots are admins."
                          : "Clear your search or pool filter to view all registered channels."}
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
                      {pools.length > 1 && <TableHead>Pool</TableHead>}
                      <TableHead>Chat ID</TableHead>
                      <TableHead>Role</TableHead>
                      <TableHead className="text-right">Chunks / Stored</TableHead>
                      <TableHead>Last Verified</TableHead>
                      {isAdmin && <TableHead className="text-right">Actions</TableHead>}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredChannels.map((ch) => (
                      <TableRow key={ch.id}>
                        <TableCell className="max-w-[200px] truncate font-medium" title={ch.title}>
                          {ch.title}
                        </TableCell>
                        {pools.length > 1 && (
                          <TableCell>
                            <Badge variant="outline" className="max-w-[140px] truncate text-[10px]">
                              {poolNameById.get(ch.poolId) ?? ch.poolId}
                            </Badge>
                          </TableCell>
                        )}
                        <TableCell>
                          <div className="flex items-center gap-1">
                            <span className="font-mono text-xs tabular-nums">{ch.chatId}</span>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label="Copy Chat ID"
                                    onClick={() => void copyText(ch.chatId, "Chat ID")}
                                  >
                                    <CopyIcon className="size-3 text-muted-foreground" />
                                  </Button>
                                }
                              />
                              <TooltipContent>Copy Chat ID</TooltipContent>
                            </Tooltip>
                          </div>
                        </TableCell>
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
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {Number(ch.chunkCount ?? 0).toLocaleString()} · {formatBytes(ch.storedBytes ?? 0)}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">
                          {formatRelativeTime(ch.lastVerifiedAt)}
                        </TableCell>
                        {isAdmin && (
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1">
                              <Tooltip>
                                <TooltipTrigger
                                  render={
                                    <Button
                                      variant="outline"
                                      size="xs"
                                      onClick={() => void handleRunChannelProbe(ch)}
                                    >
                                      <ActivityIcon className="size-3" />
                                      Probe
                                    </Button>
                                  }
                                />
                                <TooltipContent>Run 5-stage upload/read/SHA-256/delete probe</TooltipContent>
                              </Tooltip>
                              <Tooltip>
                                <TooltipTrigger
                                  render={
                                    <Button
                                      variant="ghost"
                                      size="icon-xs"
                                      aria-label={`Edit channel ${ch.title}`}
                                      onClick={() => openEditChannel(ch)}
                                    >
                                      <PencilIcon className="size-3.5" />
                                    </Button>
                                  }
                                />
                                <TooltipContent>Edit channel title &amp; role</TooltipContent>
                              </Tooltip>
                              <Tooltip>
                                <TooltipTrigger
                                  render={
                                    <Button
                                      variant="ghost"
                                      size="icon-xs"
                                      onClick={() => setDeleteChannel(ch)}
                                      aria-label={`Remove channel ${ch.title}`}
                                    >
                                      <Trash2Icon className="size-3.5 text-destructive" />
                                    </Button>
                                  }
                                />
                                <TooltipContent>Remove channel</TooltipContent>
                              </Tooltip>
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
                  Pin a PFENC1-encrypted portable snapshot of your entire metadata index directly into your Telegram
                  Manifest channel(s), or export &amp; import an ML-DSA-65 signed portable JSON archive between hosts.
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
                      Export Metadata JSON
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setImportMetaJson("");
                        setImportFileName(null);
                        setImportMetaOpen(true);
                      }}
                    >
                      <UploadIcon className="size-3.5" />
                      Import Metadata JSON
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
                    <TableHead>Manifest Channel</TableHead>
                    <TableHead className="text-right">Objects / Chunks</TableHead>
                    <TableHead className="text-right">Encrypted Size</TableHead>
                    <TableHead>SHA-256 Digest</TableHead>
                    <TableHead>Created</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {snapshots.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="py-8 text-center text-xs text-muted-foreground">
                        No encrypted manifest snapshots pinned yet.
                      </TableCell>
                    </TableRow>
                  ) : (
                    snapshots.map((snap) => (
                      <TableRow key={snap.id}>
                        <TableCell className="font-mono text-xs font-medium tabular-nums">
                          Msg #{snap.messageId}
                        </TableCell>
                        <TableCell className="max-w-[160px] truncate text-xs text-muted-foreground">
                          {channelTitleById.get(snap.channelId) ?? snap.channelId}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {snap.objectCount} objs · {snap.chunkCount} chunks
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {formatBytes(snap.sizeBytes)}
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1">
                            <span className="max-w-36 truncate font-mono text-[11px] text-muted-foreground">
                              {snap.checksumSha256}
                            </span>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label="Copy SHA-256 digest"
                                    onClick={() => void copyText(snap.checksumSha256, "SHA-256 digest")}
                                  >
                                    <CopyIcon className="size-3 text-muted-foreground" />
                                  </Button>
                                }
                              />
                              <TooltipContent>Copy SHA-256 digest</TooltipContent>
                            </Tooltip>
                          </div>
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

      {/* Create Storage Pool Dialog */}
      <Dialog open={createPoolOpen} onOpenChange={setCreatePoolOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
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
                  items={POOL_CHUNK_PRESETS}
                  value={newPoolChunkSize}
                  onValueChange={(v) => v && setNewPoolChunkSize(v)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {POOL_CHUNK_PRESETS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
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

      {/* Edit Storage Pool Dialog */}
      <Dialog open={Boolean(editPoolTarget)} onOpenChange={(o) => !o && setEditPoolTarget(null)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <form onSubmit={(e) => void handleSaveEditPool(e)}>
            <DialogHeader>
              <DialogTitle>Edit Storage Pool</DialogTitle>
              <DialogDescription className="font-mono text-xs">{editPoolTarget?.id}</DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="edit-pool-name">Pool Name</FieldLabel>
                <Input
                  id="edit-pool-name"
                  value={editPoolName}
                  onChange={(e) => setEditPoolName(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel>Transport Routing</FieldLabel>
                <Select
                  items={transportRouteItems}
                  value={editPoolRoute}
                  onValueChange={(v) => v && setEditPoolRoute(v)}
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
              </Field>
              <Field>
                <FieldLabel>Target Chunk Size</FieldLabel>
                <Select
                  items={POOL_CHUNK_PRESETS}
                  value={editPoolChunkSize}
                  onValueChange={(v) => v && setEditPoolChunkSize(v)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {POOL_CHUNK_PRESETS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 p-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium">Default storage pool</div>
                  <div className="text-[11px] text-muted-foreground">
                    {editPoolTarget?.isDefault
                      ? "This pool is currently the instance default"
                      : "Promote this pool to be the default for new buckets"}
                  </div>
                </div>
                <Switch
                  checked={editPoolDefault}
                  disabled={Boolean(editPoolTarget?.isDefault)}
                  onCheckedChange={setEditPoolDefault}
                />
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setEditPoolTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={savingPool || !editPoolName.trim()}>
                {savingPool && <Spinner className="size-4" />}
                Save Changes
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Add Bot Dialog */}
      <Dialog open={addBotOpen} onOpenChange={setAddBotOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <form onSubmit={(e) => void handleAddBot(e)}>
            <DialogHeader>
              <DialogTitle>Add Telegram Bot</DialogTitle>
              <DialogDescription>
                Verify the BotFather token live against the target pool&apos;s transport before encrypting it.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              {pools.length > 1 && (
                <Field>
                  <FieldLabel>Storage Pool</FieldLabel>
                  <Select
                    items={poolSelectItems}
                    value={botPoolId || defaultPoolId}
                    onValueChange={(v) => v && setBotPoolId(v)}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {poolSelectItems.map((p) => (
                        <SelectItem key={p.value} value={p.value}>
                          {p.label}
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

      {/* Edit Bot Dialog */}
      <Dialog open={Boolean(editBotTarget)} onOpenChange={(o) => !o && setEditBotTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleSaveEditBot(e)}>
            <DialogHeader>
              <DialogTitle>Edit @{editBotTarget?.username}</DialogTitle>
              <DialogDescription>
                Tune display label, concurrent upload slots, and weighted round-robin share.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="edit-bot-label">Display Label</FieldLabel>
                <Input
                  id="edit-bot-label"
                  value={editBotLabel}
                  onChange={(e) => setEditBotLabel(e.target.value)}
                  required
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="edit-bot-conc">Max Concurrency</FieldLabel>
                  <Input
                    id="edit-bot-conc"
                    type="number"
                    min={1}
                    max={16}
                    value={editBotConcurrency}
                    onChange={(e) => setEditBotConcurrency(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="edit-bot-weight">Round-Robin Weight</FieldLabel>
                  <Input
                    id="edit-bot-weight"
                    type="number"
                    min={1}
                    max={100}
                    value={editBotWeight}
                    onChange={(e) => setEditBotWeight(e.target.value)}
                  />
                </Field>
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setEditBotTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={savingBot}>
                {savingBot && <Spinner className="size-4" />}
                Save Bot
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Add Channel Dialog */}
      <Dialog open={addChannelOpen} onOpenChange={setAddChannelOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-md">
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
                    items={poolSelectItems}
                    value={chPoolId || defaultPoolId}
                    onValueChange={(v) => v && setChPoolId(v)}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {poolSelectItems.map((p) => (
                        <SelectItem key={p.value} value={p.value}>
                          {p.label}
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
                  items={CHANNEL_ROLE_ITEMS}
                  value={chRole}
                  onValueChange={(v) => v && setChRole(v as "primary" | "replica" | "manifest")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CHANNEL_ROLE_ITEMS.map((r) => (
                      <SelectItem key={r.value} value={r.value}>
                        {r.label}
                      </SelectItem>
                    ))}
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

      {/* Edit Channel Dialog */}
      <Dialog open={Boolean(editChannelTarget)} onOpenChange={(o) => !o && setEditChannelTarget(null)}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleSaveEditChannel(e)}>
            <DialogHeader>
              <DialogTitle>Edit Storage Channel</DialogTitle>
              <DialogDescription className="font-mono text-xs">
                {editChannelTarget?.chatId}
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="edit-ch-title">Channel Title</FieldLabel>
                <Input
                  id="edit-ch-title"
                  value={editChTitle}
                  onChange={(e) => setEditChTitle(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel>Channel Role</FieldLabel>
                <Select
                  items={CHANNEL_ROLE_ITEMS}
                  value={editChRole}
                  onValueChange={(v) => v && setEditChRole(v as "primary" | "replica" | "manifest")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CHANNEL_ROLE_ITEMS.map((r) => (
                      <SelectItem key={r.value} value={r.value}>
                        {r.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setEditChannelTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={savingChannel || !editChTitle.trim()}>
                {savingChannel && <Spinner className="size-4" />}
                Save Channel
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* 5-Stage Channel Round-Trip Probe Dialog */}
      <Dialog
        open={Boolean(probeChannelTarget)}
        onOpenChange={(o) => !o && setProbeChannelTarget(null)}
      >
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>5-Stage Round-Trip Channel Probe</DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {probeChannelTarget?.title} ({probeChannelTarget?.chatId})
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2.5 py-2">
            {probing ? (
              <div className="flex flex-col items-center justify-center gap-2 py-8 text-xs text-muted-foreground">
                <Spinner className="size-6" />
                <span>Executing transport health → getMe → upload → download/SHA-256 → cleanup...</span>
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

      {/* Pool-Scoped Cloud logOut Migration Dialog */}
      <Dialog open={logoutCloudOpen} onOpenChange={(o) => !loggingOutCloud && setLogoutCloudOpen(o)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Migrate Bots to Local Bot API (Cloud logOut)</DialogTitle>
            <DialogDescription>
              Calls Telegram&apos;s official <span className="font-mono text-foreground">logOut</span> on{" "}
              <span className="font-mono text-foreground">api.telegram.org</span> and clears stale cached{" "}
              <span className="font-mono text-foreground">file_path</span> pointers.
            </DialogDescription>
          </DialogHeader>
          <FieldGroup className="my-3">
            {pools.length > 1 && (
              <Field>
                <FieldLabel>Target Pool Scope</FieldLabel>
                <Select
                  items={poolFilterItems}
                  value={logoutCloudScope}
                  onValueChange={(v) => v && setLogoutCloudScope(v)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {poolFilterItems.map((o) => (
                      <SelectItem key={o.value} value={o.value}>
                        {o.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FieldDescription>
                  In Dual-Pool setups, select ONLY your Local Bot API pool so your Direct Public Bot API bots stay
                  connected to api.telegram.org.
                </FieldDescription>
              </Field>
            )}
            <Alert>
              <AlertTriangleIcon className="size-4 text-amber-500" />
              <AlertTitle className="text-xs">10-Minute Telegram Cooldown</AlertTitle>
              <AlertDescription className="text-xs">
                Existing 16 MiB chunks remain readable with zero data migration, and Telegram enforces a 10-minute
                cooldown before a logged-out token can log back into the public cloud API.
              </AlertDescription>
            </Alert>
          </FieldGroup>
          <DialogFooter>
            <Button variant="outline" disabled={loggingOutCloud} onClick={() => setLogoutCloudOpen(false)}>
              Cancel
            </Button>
            <Button disabled={loggingOutCloud} onClick={() => void handleLogOutBotsFromCloud()}>
              {loggingOutCloud && <Spinner className="size-3.5" />}
              Run Cloud logOut
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Import Portable Metadata JSON Dialog */}
      <Dialog open={importMetaOpen} onOpenChange={(o) => !importingMeta && setImportMetaOpen(o)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <UploadIcon className="size-4" />
              Import Portable Metadata JSON
            </DialogTitle>
            <DialogDescription>
              Restore buckets, object versions, chunks, and pool references from an exported PlaneFS metadata snapshot
              without re-uploading Telegram blobs. ML-DSA-65 signed snapshots are cryptographically verified before
              import.
            </DialogDescription>
          </DialogHeader>
          <FieldGroup className="my-3">
            <FileDropzone
              compact
              multiple={false}
              accept=".json,application/json"
              disabled={importingMeta}
              title={importFileName ? `Selected: ${importFileName}` : "Drop exported planefs-metadata-*.json here"}
              description="Or click to browse a portable JSON snapshot"
              onFilesSelected={(files) => void handleImportMetadataFile(files)}
            />
            <Field>
              <FieldLabel htmlFor="import-meta-json">Snapshot JSON Payload</FieldLabel>
              <Textarea
                id="import-meta-json"
                rows={7}
                className="font-mono text-xs"
                placeholder='{"format":"planefs-metadata-v1", ...}'
                value={importMetaJson}
                onChange={(e) => setImportMetaJson(e.target.value)}
              />
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button variant="outline" disabled={importingMeta} onClick={() => setImportMetaOpen(false)}>
              Cancel
            </Button>
            <Button
              disabled={importingMeta || !importMetaJson.trim()}
              onClick={() => void handleImportMetadataSubmit()}
            >
              {importingMeta && <Spinner className="size-3.5" />}
              Verify &amp; Import Snapshot
            </Button>
          </DialogFooter>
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
              Removing a channel stops PlaneFS from routing new chunks to it. Deletion is blocked automatically if live
              chunk replicas are still stored here (migrate objects or run GC cleanup first). Messages inside Telegram
              are not deleted.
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
