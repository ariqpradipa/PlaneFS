import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangleIcon,
  ArrowRightLeftIcon,
  CheckCircle2Icon,
  ClockIcon,
  EyeIcon,
  FastForwardIcon,
  GaugeIcon,
  InfoIcon,
  PauseIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  SparklesIcon,
  SquareIcon,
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
import { Card, CardContent } from "@/components/ui/card";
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
import { Progress } from "@/components/ui/progress";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import {
  api,
  type StorageMigrationJobDTO,
  type StorageMigrationKind,
  type StorageMigrationPlanDTO,
  type StorageMigrationStatus,
  type StoragePoolDTO,
} from "@/lib/api";
import { formatBytes, formatDurationSec, formatEtaClock, formatRelativeTime } from "@/lib/format";

interface StorageMigrationsPanelProps {
  isAdmin: boolean;
  pools: StoragePoolDTO[];
}

const KIND_OPTIONS: Array<{ value: StorageMigrationKind; label: string; help: string }> = [
  {
    value: "rechunk",
    label: "Re-Chunk Objects",
    help: "Re-shard existing chunks (e.g. 64 MiB Local Bot API -> 16 MiB Cloudflare Direct, or 16 -> 64 MiB) with SHA-256 verification and ref-counted Telegram GC.",
  },
  {
    value: "pool_migrate",
    label: "Migrate Storage Pool",
    help: "Move objects from one Telegram storage pool / transport to another without downtime, optionally switching the bucket default pool upon zero-error completion.",
  },
  {
    value: "replicate_repair",
    label: "Replicate & Repair",
    help: "Heal under-replicated chunks (1x -> 2x/3x across distinct channels & bots) or safely prune excess replicas.",
  },
  {
    value: "verify_scrub",
    label: "Cryptographic Integrity Scrub",
    help: "Stream-decrypt every object version and verify PFENC1 authentication tags, exact byte length, and ETag/SHA-256 without mutating data.",
  },
];

const KIND_FILTER_ITEMS = [
  { value: "all", label: "All kinds" },
  { value: "rechunk", label: "Re-Chunk" },
  { value: "pool_migrate", label: "Pool Migrate" },
  { value: "replicate_repair", label: "Replicate & Repair" },
  { value: "verify_scrub", label: "Integrity Scrub" },
];

const STATUS_FILTER_ITEMS = [
  { value: "all", label: "All statuses" },
  { value: "queued", label: "Queued" },
  { value: "running", label: "Running" },
  { value: "paused", label: "Paused" },
  { value: "completed", label: "Completed" },
  { value: "completed_with_errors", label: "Completed (with errors)" },
  { value: "cancelled", label: "Cancelled" },
  { value: "failed", label: "Failed" },
];

const CHUNK_PRESET_ITEMS = [
  { value: "auto", label: "Auto (Target Pool Effective)" },
  { value: String(16 * 1024 * 1024), label: "16 MiB (Cloudflare Direct / Public Bot API)" },
  { value: String(32 * 1024 * 1024), label: "32 MiB (Local Bot API)" },
  { value: String(64 * 1024 * 1024), label: "64 MiB (Local Bot API Recommended)" },
  { value: String(128 * 1024 * 1024), label: "128 MiB (Bulk Archives)" },
  { value: String(256 * 1024 * 1024), label: "256 MiB (Cold Archives)" },
];

const REPLICATION_ITEMS = [
  { value: "inherit", label: "Keep bucket setting" },
  { value: "1", label: "1x (Single primary copy)" },
  { value: "2", label: "2x (Multi-channel HA)" },
  { value: "3", label: "3x (Triple redundancy)" },
];

const GC_MODE_ITEMS = [
  { value: "deferred", label: "Deferred (15 min grace window)" },
  { value: "immediate", label: "Immediate (delete old Telegram messages progressively)" },
];

const CONCURRENCY_ITEMS = [
  { value: "1", label: "1 at a time — Lowest RAM & disk (Recommended)" },
  { value: "2", label: "2 in parallel — Balanced (3–5 bots)" },
  { value: "3", label: "3 in parallel — Fast (4+ GB RAM)" },
  { value: "4", label: "4 in parallel — Max throughput (4+ GB RAM)" },
];

const ITEM_STATUS_ITEMS = [
  { value: "all", label: "All items" },
  { value: "completed", label: "Completed" },
  { value: "pending", label: "Pending" },
  { value: "running", label: "Running" },
  { value: "skipped", label: "Skipped" },
  { value: "failed", label: "Failed" },
];

function kindLabel(kind: StorageMigrationKind): string {
  switch (kind) {
    case "rechunk":
      return "Re-Chunk";
    case "pool_migrate":
      return "Pool Migrate";
    case "replicate_repair":
      return "Replicate & Repair";
    case "verify_scrub":
      return "Integrity Scrub";
  }
}

function statusBadgeVariant(status: StorageMigrationStatus): "default" | "secondary" | "outline" | "destructive" {
  switch (status) {
    case "completed":
      return "default";
    case "running":
    case "queued":
      return "secondary";
    case "failed":
    case "completed_with_errors":
      return "destructive";
    default:
      return "outline";
  }
}

export function StorageMigrationsPanel({ isAdmin, pools }: StorageMigrationsPanelProps) {
  const queryClient = useQueryClient();

  // Paginated Jobs table state
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(15);
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [kindFilter, setKindFilter] = React.useState("all");

  const jobsQuery = useQuery({
    queryKey: ["storage-migrations", page, pageSize, statusFilter, kindFilter],
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listStorageMigrations({
        page,
        pageSize,
        status: statusFilter,
        kind: kindFilter,
      }),
    refetchInterval: (q) => {
      const list = q.state.data?.jobs ?? [];
      return list.some((j) => j.status === "queued" || j.status === "running") ? 2000 : false;
    },
  });

  // Always track active background jobs regardless of current table filter/page
  const activeSummaryQuery = useQuery({
    queryKey: ["storage-migrations-active-summary"],
    queryFn: async () => {
      const [running, queued] = await Promise.all([
        api.listStorageMigrations({ page: 1, pageSize: 20, status: "running" }),
        api.listStorageMigrations({ page: 1, pageSize: 20, status: "queued" }),
      ]);
      const byId = new Map<string, StorageMigrationJobDTO>();
      for (const j of [...running.jobs, ...queued.jobs]) byId.set(j.id, j);
      return Array.from(byId.values());
    },
    refetchInterval: (q) => {
      const active = q.state.data ?? [];
      return active.length > 0 ? 2000 : 15000;
    },
  });

  const activeJobs = React.useMemo(() => activeSummaryQuery.data ?? [], [activeSummaryQuery.data]);

  const bucketsQuery = useQuery({
    queryKey: ["buckets-for-migrations"],
    queryFn: () => api.listBuckets({ page: 1, pageSize: 100 }),
    enabled: isAdmin,
  });

  const jobs = jobsQuery.data?.jobs ?? [];
  const pagination = jobsQuery.data?.pagination;
  const buckets = React.useMemo(() => bucketsQuery.data?.buckets ?? [], [bucketsQuery.data]);

  // Wizard dialog state
  const [createOpen, setCreateOpen] = React.useState(false);
  const [kind, setKind] = React.useState<StorageMigrationKind>("rechunk");
  const [bucket, setBucket] = React.useState("");
  const [prefix, setPrefix] = React.useState("");
  const [targetPoolId, setTargetPoolId] = React.useState("inherit");
  const [chunkPreset, setChunkPreset] = React.useState(String(16 * 1024 * 1024));
  const [replicationVal, setReplicationVal] = React.useState("inherit");
  const [pruneExcess, setPruneExcess] = React.useState(false);
  const [includeVersions, setIncludeVersions] = React.useState(false);
  const [verifyAfterWrite, setVerifyAfterWrite] = React.useState(true);
  const [switchBucketPool, setSwitchBucketPool] = React.useState(false);
  const [gcMode, setGcMode] = React.useState<"deferred" | "immediate">("deferred");
  const [concurrencyVal, setConcurrencyVal] = React.useState("1");
  const [plan, setPlan] = React.useState<StorageMigrationPlanDTO | null>(null);
  const [planning, setPlanning] = React.useState(false);
  const [creating, setCreating] = React.useState(false);

  // Action busy states
  const [busyJobId, setBusyJobId] = React.useState<string | null>(null);
  const [runningGc, setRunningGc] = React.useState(false);
  const [deleteTarget, setDeleteTarget] = React.useState<StorageMigrationJobDTO | null>(null);

  // Inspect Items dialog state
  const [inspectJob, setInspectJob] = React.useState<StorageMigrationJobDTO | null>(null);
  const [itemsPage, setItemsPage] = React.useState(1);
  const [itemsPageSize, setItemsPageSize] = React.useState(20);
  const [itemsStatus, setItemsStatus] = React.useState("all");
  const [itemsSearch, setItemsSearch] = React.useState("");

  const inspectJobLiveQuery = useQuery({
    queryKey: ["storage-migration-detail", inspectJob?.id],
    enabled: Boolean(inspectJob),
    queryFn: () => api.getStorageMigration(inspectJob!.id),
    refetchInterval: (q) => {
      const st = q.state.data?.job.status ?? inspectJob?.status;
      return st === "queued" || st === "running" ? 2000 : false;
    },
  });

  const liveInspectJob = inspectJobLiveQuery.data?.job ?? inspectJob;

  const itemsQuery = useQuery({
    queryKey: ["storage-migration-items", inspectJob?.id, itemsPage, itemsPageSize, itemsStatus, itemsSearch],
    enabled: Boolean(inspectJob),
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listStorageMigrationItems(inspectJob!.id, {
        page: itemsPage,
        pageSize: itemsPageSize,
        status: itemsStatus,
        search: itemsSearch.trim() || undefined,
      }),
    refetchInterval: () => {
      const st = liveInspectJob?.status;
      return st === "queued" || st === "running" ? 2000 : false;
    },
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["storage-migrations"] });
    void queryClient.invalidateQueries({ queryKey: ["storage-migrations-active-summary"] });
    void queryClient.invalidateQueries({ queryKey: ["storage-migration-detail"] });
    void queryClient.invalidateQueries({ queryKey: ["storage-migration-items"] });
    void queryClient.invalidateQueries({ queryKey: ["telegram-pools"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  const buildPayload = () => {
    const selectedBucket = bucket || buckets[0]?.name || "";
    const targetChunkBytes =
      kind === "rechunk" || kind === "pool_migrate"
        ? chunkPreset === "auto"
          ? undefined
          : Number(chunkPreset)
        : undefined;
    const targetReplicationFactor = replicationVal === "inherit" ? undefined : Number(replicationVal);
    return {
      kind,
      bucket: selectedBucket,
      prefix: prefix.trim(),
      ...(targetPoolId !== "inherit" ? { targetPoolId } : {}),
      ...(targetChunkBytes ? { targetChunkBytes } : {}),
      ...(targetReplicationFactor ? { targetReplicationFactor } : {}),
      pruneExcessReplicas: kind === "replicate_repair" ? pruneExcess : false,
      includeNonLatestVersions: includeVersions,
      verifyAfterWrite,
      switchBucketPoolOnComplete: switchBucketPool,
      gcMode,
      concurrency: Math.max(1, Math.min(4, Number(concurrencyVal) || 1)),
    };
  };

  const handlePreviewPlan = async () => {
    const payload = buildPayload();
    if (!payload.bucket) {
      toast.error("Select a bucket first");
      return;
    }
    setPlanning(true);
    setPlan(null);
    try {
      const res = await api.planStorageMigration(payload);
      setPlan(res.plan);
      if (!res.plan.canStart) {
        toast.warning("Pre-flight checks found blocking requirements — review warnings below.");
      } else {
        toast.success(`Dry-run ready: ${res.plan.eligibleObjects} eligible object(s)`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Pre-flight plan failed");
    } finally {
      setPlanning(false);
    }
  };

  const handleCreateJob = async () => {
    const payload = buildPayload();
    if (!payload.bucket) {
      toast.error("Select a bucket first");
      return;
    }
    setCreating(true);
    try {
      const res = await api.createStorageMigration(payload);
      toast.success(
        res.job.totalObjects === 0
          ? "All objects are already compliant (job completed immediately)."
          : `Migration job ${res.job.id} queued (${res.job.totalObjects} object(s))`,
      );
      setCreateOpen(false);
      setPlan(null);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to start migration job");
    } finally {
      setCreating(false);
    }
  };

  const runJobAction = async (
    jobId: string,
    fn: () => Promise<unknown>,
    successMsg: string,
  ) => {
    setBusyJobId(jobId);
    try {
      await fn();
      toast.success(successMsg);
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action failed");
    } finally {
      setBusyJobId(null);
    }
  };

  const handleRunGcSweep = async () => {
    setRunningGc(true);
    try {
      const res = await api.runGcSweep(true);
      toast.success(
        `GC sweep complete: deleted ${res.deletedChunks} old chunk(s) (${res.deletedMessages} Telegram message(s))`,
      );
      invalidate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "GC sweep failed");
    } finally {
      setRunningGc(false);
    }
  };

  const poolSelectItems = React.useMemo(
    () => [
      { value: "inherit", label: "Keep bucket's current pool" },
      ...pools.map((p) => ({
        value: p.id,
        label: `${p.name} (${formatBytes(p.effectiveChunkSizeBytes ?? p.chunkSizeBytes, 0)})`,
      })),
    ],
    [pools],
  );

  const bucketSelectItems = React.useMemo(
    () => buckets.map((b) => ({ value: b.name, label: `${b.name} (${b.objectCount} objs)` })),
    [buckets],
  );

  const selectedKindMeta = KIND_OPTIONS.find((k) => k.value === kind) ?? KIND_OPTIONS[0]!;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-xs text-muted-foreground">
          Zero-downtime Copy → SHA-256 Verify → Atomic Swap → Ref-Counted Telegram GC. Safely re-chunk existing files
          between 64 MiB Local Bot API and 16 MiB Cloudflare Direct, migrate pools, repair replication, or run integrity
          scrubs.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={KIND_FILTER_ITEMS}
            value={kindFilter}
            onValueChange={(v) => {
              if (v) {
                setKindFilter(v);
                setPage(1);
              }
            }}
          >
            <SelectTrigger size="sm" className="h-8 w-[155px] text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {KIND_FILTER_ITEMS.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select
            items={STATUS_FILTER_ITEMS}
            value={statusFilter}
            onValueChange={(v) => {
              if (v) {
                setStatusFilter(v);
                setPage(1);
              }
            }}
          >
            <SelectTrigger size="sm" className="h-8 w-[165px] text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {STATUS_FILTER_ITEMS.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {isAdmin && (
            <>
              <Button
                variant="outline"
                size="sm"
                disabled={runningGc}
                onClick={() => void handleRunGcSweep()}
              >
                {runningGc ? <Spinner className="size-3.5" /> : <SparklesIcon className="size-3.5" />}
                Purge Pending GC
              </Button>
              <Button
                size="sm"
                onClick={() => {
                  setBucket(buckets[0]?.name ?? "");
                  setPlan(null);
                  setCreateOpen(true);
                }}
              >
                <PlusIcon className="size-4" />
                New Migration / Re-Chunk
              </Button>
            </>
          )}
        </div>
      </div>

      {/* Live Background Activity Banner */}
      {activeJobs.length > 0 && (
        <Alert className="border-primary/30 bg-primary/5">
          <Spinner className="size-4 text-primary" />
          <AlertTitle className="flex flex-wrap items-center justify-between gap-2 text-xs font-medium">
            <span>
              {activeJobs.length} background migration job{activeJobs.length > 1 ? "s" : ""} running on the server —
              safe to navigate away or close this tab
            </span>
            <Badge variant="secondary" className="font-mono text-[11px] tabular-nums">
              {(() => {
                const totB = activeJobs.reduce((s, j) => s + j.totalBytes, 0);
                const procB = activeJobs.reduce((s, j) => s + j.processedBytes, 0);
                if (totB > 0) return `${Math.min(99.9, (procB / totB) * 100).toFixed(1)}%`;
                const avg = activeJobs.reduce((s, j) => s + j.progressPct, 0) / activeJobs.length;
                return `${avg.toFixed(1)}%`;
              })()}
            </Badge>
          </AlertTitle>
          <AlertDescription className="mt-2 space-y-2 text-xs">
            {activeJobs.slice(0, 3).map((aj) => (
              <div key={aj.id} className="space-y-1 rounded-md border bg-background/70 p-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <Badge variant="outline" className="shrink-0 text-[10px]">
                      {kindLabel(aj.kind)}
                    </Badge>
                    <span className="truncate font-mono text-xs font-medium">
                      {aj.bucketName}
                      {aj.prefix ? `/${aj.prefix}` : ""}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
                    <span className="font-semibold text-foreground">{aj.progressPct.toFixed(1)}%</span>
                    {aj.bytesPerSecond > 0 && (
                      <span className="text-muted-foreground">{formatBytes(aj.bytesPerSecond)}/s</span>
                    )}
                    <span className="text-muted-foreground">
                      {aj.etaSeconds !== null
                        ? `ETA ${formatDurationSec(aj.etaSeconds)}${aj.estimatedCompletionAt ? ` (~${formatEtaClock(aj.estimatedCompletionAt)})` : ""}`
                        : "Estimating ETA…"}
                    </span>
                  </div>
                </div>
                <Progress value={aj.progressPct} className="w-full" />
                {aj.currentItemKey && (
                  <div className="truncate font-mono text-[10px] text-muted-foreground" title={aj.currentItemKey}>
                    Processing: {aj.currentItemKey}
                  </div>
                )}
              </div>
            ))}
          </AlertDescription>
        </Alert>
      )}

      {jobs.length === 0 && !jobsQuery.isLoading ? (
        <Card>
          <CardContent className="py-10">
            <Empty>
              <EmptyMedia variant="icon">
                <ArrowRightLeftIcon />
              </EmptyMedia>
              <EmptyHeader>
                <EmptyTitle>No storage migration jobs yet</EmptyTitle>
                <EmptyDescription>
                  Create a dry-run migration plan to re-chunk 64 MiB files to 16 MiB for direct Cloudflare downloads,
                  migrate buckets across pools, heal 2x replication, or scrub cryptographic integrity.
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
                <TableHead>Job &amp; Type</TableHead>
                <TableHead>Scope &amp; Target</TableHead>
                <TableHead className="min-w-[200px]">Progress</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobs.map((job) => {
                const isActive = job.status === "queued" || job.status === "running";
                const isPaused = job.status === "paused";
                const canRetry = job.failedObjects > 0 && job.status !== "running";
                const isBusy = busyJobId === job.id;
                return (
                  <TableRow key={job.id}>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant="outline" className="text-[11px]">
                          {kindLabel(job.kind)}
                        </Badge>
                        {job.gcMode === "immediate" && (
                          <Badge variant="secondary" className="text-[10px]">
                            Immediate GC
                          </Badge>
                        )}
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-muted-foreground">{job.id}</div>
                    </TableCell>
                    <TableCell>
                      <div className="max-w-[210px] truncate font-mono text-xs font-medium">
                        {job.bucketName}
                        {job.prefix ? `/${job.prefix}` : ""}
                      </div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground tabular-nums">
                        {job.targetChunkBytes ? `${formatBytes(job.targetChunkBytes, 0)} chunks` : "In-place"}
                        {job.targetReplicationFactor ? ` · ${job.targetReplicationFactor}x` : ""}
                        {job.gcDeletedMessages > 0 ? ` · GC -${job.gcDeletedMessages} msgs` : ""}
                      </div>
                    </TableCell>
                    <TableCell className="min-w-[240px]">
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2 text-xs tabular-nums">
                          <span className="font-mono font-semibold text-foreground">
                            {job.progressPct.toFixed(1)}%
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {formatBytes(job.processedBytes)} / {formatBytes(job.totalBytes)}
                          </span>
                        </div>
                        <Progress value={job.progressPct} className="w-full" />
                        <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground tabular-nums">
                          <span>
                            {job.processedObjects}/{job.totalObjects} objs
                          </span>
                          {isActive ? (
                            <span className="inline-flex items-center gap-1.5 font-mono">
                              {job.bytesPerSecond > 0 && (
                                <span className="inline-flex items-center gap-0.5">
                                  <GaugeIcon className="size-3" />
                                  {formatBytes(job.bytesPerSecond)}/s
                                </span>
                              )}
                              <span className="inline-flex items-center gap-0.5">
                                <ClockIcon className="size-3" />
                                {job.etaSeconds !== null
                                  ? `ETA ${formatDurationSec(job.etaSeconds)}${job.estimatedCompletionAt ? ` (~${formatEtaClock(job.estimatedCompletionAt)})` : ""}`
                                  : "Estimating…"}
                              </span>
                            </span>
                          ) : job.status === "completed" || job.status === "completed_with_errors" ? (
                            <span className="font-mono">
                              Done in {formatDurationSec(job.elapsedSeconds)}
                              {job.bytesPerSecond > 0 ? ` · ${formatBytes(job.bytesPerSecond)}/s` : ""}
                            </span>
                          ) : (
                            <span className="font-mono">
                              Elapsed {formatDurationSec(job.elapsedSeconds)}
                            </span>
                          )}
                        </div>
                        {isActive && job.currentItemKey && (
                          <div
                            className="max-w-[260px] truncate font-mono text-[10px] text-muted-foreground"
                            title={job.currentItemKey}
                          >
                            Working on: {job.currentItemKey}
                          </div>
                        )}
                        {job.failedObjects > 0 && (
                          <div className="text-[11px] text-destructive">
                            {job.failedObjects} failed
                            {job.lastError ? ` · ${job.lastError.slice(0, 80)}` : ""}
                          </div>
                        )}
                        {job.failedObjects === 0 && job.lastError && (
                          <div
                            className={
                              job.status === "paused"
                                ? "max-w-[280px] truncate text-[11px] text-amber-500"
                                : "max-w-[280px] truncate text-[11px] text-destructive"
                            }
                            title={job.lastError}
                          >
                            {job.lastError}
                          </div>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant={statusBadgeVariant(job.status)} className="text-[11px] capitalize">
                        {job.status.replaceAll("_", " ")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground tabular-nums">
                      {formatRelativeTime(job.updatedAt)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Tooltip>
                          <TooltipTrigger
                            render={
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label="Inspect objects"
                                onClick={() => {
                                  setInspectJob(job);
                                  setItemsPage(1);
                                  setItemsStatus("all");
                                  setItemsSearch("");
                                }}
                              >
                                <EyeIcon className="size-3.5" />
                              </Button>
                            }
                          />
                          <TooltipContent>Inspect per-object items</TooltipContent>
                        </Tooltip>

                        {isAdmin && isActive && (
                          <>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    disabled={isBusy}
                                    aria-label="Run step now"
                                    onClick={() =>
                                      void runJobAction(
                                        job.id,
                                        () => api.stepStorageMigration(job.id, 5),
                                        `Executed migration batch for ${job.id}`,
                                      )
                                    }
                                  >
                                    <FastForwardIcon className="size-3.5" />
                                  </Button>
                                }
                              />
                              <TooltipContent>Execute next batch immediately</TooltipContent>
                            </Tooltip>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    disabled={isBusy}
                                    aria-label="Pause job"
                                    onClick={() =>
                                      void runJobAction(
                                        job.id,
                                        () => api.pauseStorageMigration(job.id),
                                        `Paused ${job.id}`,
                                      )
                                    }
                                  >
                                    <PauseIcon className="size-3.5" />
                                  </Button>
                                }
                              />
                              <TooltipContent>Pause job</TooltipContent>
                            </Tooltip>
                          </>
                        )}

                        {isAdmin && isPaused && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  disabled={isBusy}
                                  aria-label="Resume job"
                                  onClick={() =>
                                    void runJobAction(
                                      job.id,
                                      () => api.resumeStorageMigration(job.id),
                                      `Resumed ${job.id}`,
                                    )
                                  }
                                >
                                  <PlayIcon className="size-3.5" />
                                </Button>
                              }
                            />
                            <TooltipContent>Resume job</TooltipContent>
                          </Tooltip>
                        )}

                        {isAdmin && canRetry && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  disabled={isBusy}
                                  aria-label="Retry failed items"
                                  onClick={() =>
                                    void runJobAction(
                                      job.id,
                                      () => api.retryStorageMigration(job.id),
                                      `Re-queued failed items for ${job.id}`,
                                    )
                                  }
                                >
                                  <RotateCcwIcon className="size-3.5" />
                                </Button>
                              }
                            />
                            <TooltipContent>Retry failed items</TooltipContent>
                          </Tooltip>
                        )}

                        {isAdmin && (isActive || isPaused) && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  disabled={isBusy}
                                  aria-label="Cancel job"
                                  onClick={() =>
                                    void runJobAction(
                                      job.id,
                                      () => api.cancelStorageMigration(job.id),
                                      `Cancelled ${job.id}`,
                                    )
                                  }
                                >
                                  <SquareIcon className="size-3.5 text-amber-500" />
                                </Button>
                              }
                            />
                            <TooltipContent>Cancel job</TooltipContent>
                          </Tooltip>
                        )}

                        {isAdmin && !isActive && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  disabled={isBusy}
                                  aria-label="Delete job history"
                                  onClick={() => setDeleteTarget(job)}
                                >
                                  <Trash2Icon className="size-3.5 text-destructive" />
                                </Button>
                              }
                            />
                            <TooltipContent>Delete job history</TooltipContent>
                          </Tooltip>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
          {pagination && (
            <DataPagination
              page={pagination.page}
              pageSize={pagination.pageSize}
              total={pagination.total}
              totalPages={pagination.totalPages}
              pageSizeOptions={[10, 15, 25, 50]}
              itemLabel="jobs"
              isFetching={jobsQuery.isFetching}
              onPageChange={setPage}
              onPageSizeChange={(sz) => {
                setPageSize(sz);
                setPage(1);
              }}
            />
          )}
        </Card>
      )}

      {/* New Migration / Re-Chunk Wizard Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ArrowRightLeftIcon className="size-4" />
              New Storage Migration / Re-Chunk Job
            </DialogTitle>
            <DialogDescription>
              Preview exact object counts, chunk splits, and transport compatibility with Dry Run before starting.
            </DialogDescription>
          </DialogHeader>

          <FieldGroup className="my-2">
            <Field>
              <FieldLabel>Operation</FieldLabel>
              <Select
                items={KIND_OPTIONS.map((k) => ({ value: k.value, label: k.label }))}
                value={kind}
                onValueChange={(v) => {
                  if (v) {
                    setKind(v as StorageMigrationKind);
                    setPlan(null);
                  }
                }}
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {KIND_OPTIONS.map((k) => (
                    <SelectItem key={k.value} value={k.value}>
                      {k.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <FieldDescription>{selectedKindMeta.help}</FieldDescription>
            </Field>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel>Bucket</FieldLabel>
                <Select
                  items={bucketSelectItems}
                  value={bucket || buckets[0]?.name || ""}
                  onValueChange={(v) => {
                    if (v) {
                      setBucket(v);
                      setPlan(null);
                    }
                  }}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue placeholder="Select bucket..." />
                  </SelectTrigger>
                  <SelectContent>
                    {bucketSelectItems.map((b) => (
                      <SelectItem key={b.value} value={b.value}>
                        {b.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>

              <Field>
                <FieldLabel htmlFor="mig-prefix">Key Prefix (optional)</FieldLabel>
                <Input
                  id="mig-prefix"
                  className="font-mono text-xs"
                  placeholder="e.g. tv/ or backups/"
                  value={prefix}
                  onChange={(e) => {
                    setPrefix(e.target.value);
                    setPlan(null);
                  }}
                />
              </Field>
            </div>

            {kind !== "verify_scrub" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Target Storage Pool</FieldLabel>
                  <Select
                    items={poolSelectItems}
                    value={targetPoolId}
                    onValueChange={(v) => {
                      if (v) {
                        setTargetPoolId(v);
                        setPlan(null);
                      }
                    }}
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

                {(kind === "rechunk" || kind === "pool_migrate") && (
                  <Field>
                    <FieldLabel>Target Chunk Size</FieldLabel>
                    <Select
                      items={CHUNK_PRESET_ITEMS}
                      value={chunkPreset}
                      onValueChange={(v) => {
                        if (v) {
                          setChunkPreset(v);
                          setPlan(null);
                        }
                      }}
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {CHUNK_PRESET_ITEMS.map((c) => (
                          <SelectItem key={c.value} value={c.value}>
                            {c.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                )}

                {kind === "replicate_repair" && (
                  <Field>
                    <FieldLabel>Target Replication Factor</FieldLabel>
                    <Select
                      items={REPLICATION_ITEMS}
                      value={replicationVal}
                      onValueChange={(v) => {
                        if (v) {
                          setReplicationVal(v);
                          setPlan(null);
                        }
                      }}
                    >
                      <SelectTrigger className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {REPLICATION_ITEMS.map((r) => (
                          <SelectItem key={r.value} value={r.value}>
                            {r.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                )}
              </div>
            )}

            {(kind === "rechunk" || kind === "pool_migrate") && (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Target Replication</FieldLabel>
                  <Select
                    items={REPLICATION_ITEMS}
                    value={replicationVal}
                    onValueChange={(v) => {
                      if (v) {
                        setReplicationVal(v);
                        setPlan(null);
                      }
                    }}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {REPLICATION_ITEMS.map((r) => (
                        <SelectItem key={r.value} value={r.value}>
                          {r.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel>Old Telegram Chunk Cleanup (GC)</FieldLabel>
                  <Select
                    items={GC_MODE_ITEMS}
                    value={gcMode}
                    onValueChange={(v) => {
                      if (v) setGcMode(v as "deferred" | "immediate");
                    }}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {GC_MODE_ITEMS.map((g) => (
                        <SelectItem key={g.value} value={g.value}>
                          {g.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              </div>
            )}

            <Field>
              <FieldLabel>Parallelism (Local RAM &amp; Disk Footprint)</FieldLabel>
              <Select
                items={CONCURRENCY_ITEMS}
                value={concurrencyVal}
                onValueChange={(v) => {
                  if (v) setConcurrencyVal(v);
                }}
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="max-w-[calc(100vw-2rem)]">
                  {CONCURRENCY_ITEMS.map((c) => (
                    <SelectItem key={c.value} value={c.value}>
                      {c.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <FieldDescription>
                Streams 1 chunk at a time, bypasses the local disk micro-cache, unlinks ephemeral Local Bot API files
                immediately after each chunk, and auto-pauses cleanly if free disk drops below the safety floor — so
                100 GB+ buckets re-chunk safely on a 20–30 GB VPS.
              </FieldDescription>
            </Field>

            <div className="grid gap-2.5 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
              {kind !== "verify_scrub" && kind !== "replicate_repair" && (
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium">Verify SHA-256 before swap</div>
                    <div className="text-[11px] text-muted-foreground">
                      Read back and decrypt new chunks prior to atomic pointer flip
                    </div>
                  </div>
                  <Switch checked={verifyAfterWrite} onCheckedChange={setVerifyAfterWrite} />
                </div>
              )}

              {kind !== "verify_scrub" && (
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium">Switch bucket default on completion</div>
                    <div className="text-[11px] text-muted-foreground">
                      Route new uploads to target pool after zero-error finish
                    </div>
                  </div>
                  <Switch checked={switchBucketPool} onCheckedChange={setSwitchBucketPool} />
                </div>
              )}

              {kind === "replicate_repair" && (
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium">Prune excess replicas</div>
                    <div className="text-[11px] text-muted-foreground">
                      Delete extra copies from Telegram when scaling down (e.g. 2x → 1x)
                    </div>
                  </div>
                  <Switch checked={pruneExcess} onCheckedChange={setPruneExcess} />
                </div>
              )}

              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-xs font-medium">Include historical versions</div>
                  <div className="text-[11px] text-muted-foreground">
                    Also process non-latest versions in versioned buckets
                  </div>
                </div>
                <Switch checked={includeVersions} onCheckedChange={setIncludeVersions} />
              </div>
            </div>

            {/* Dry-Run Pre-Flight Plan Preview */}
            {plan && (
              <div className="space-y-2.5 rounded-lg border bg-card p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-medium">
                    <ShieldCheckIcon className="size-4 text-emerald-500" />
                    Pre-Flight Dry-Run Summary
                  </div>
                  <Badge variant={plan.canStart ? "default" : "destructive"} className="text-[11px]">
                    {plan.canStart ? "Ready to Start" : "Blocked"}
                  </Badge>
                </div>

                <div className="grid gap-2 sm:grid-cols-3">
                  <div className="rounded-md bg-muted/40 p-2">
                    <div className="text-[11px] text-muted-foreground">Eligible Objects</div>
                    <div className="font-mono text-sm font-semibold tabular-nums">
                      {plan.eligibleObjects} ({formatBytes(plan.eligibleBytes)})
                    </div>
                  </div>
                  <div className="rounded-md bg-muted/40 p-2">
                    <div className="text-[11px] text-muted-foreground">Already Compliant / Inline</div>
                    <div className="font-mono text-sm font-semibold tabular-nums">
                      {plan.alreadyCompliantObjects} / {plan.inlineSkippedObjects}
                    </div>
                  </div>
                  <div className="rounded-md bg-muted/40 p-2">
                    <div className="text-[11px] text-muted-foreground">Chunk Forecast</div>
                    <div className="font-mono text-sm font-semibold tabular-nums">
                      {plan.estimatedSourceChunks} → {plan.estimatedTargetChunks}
                    </div>
                  </div>
                </div>

                <div className="text-[11px] text-muted-foreground">
                  Route: <span className="font-medium text-foreground">{plan.sourcePoolName}</span> →{" "}
                  <span className="font-medium text-foreground">{plan.targetPoolName}</span> (
                  <span className="font-mono">{plan.targetTransportKind}</span>, effective{" "}
                  <span className="font-mono">{formatBytes(plan.effectiveTargetChunkBytes, 0)}</span>,{" "}
                  {plan.targetReplicationFactor}x)
                </div>

                {plan.warnings.length > 0 && (
                  <div className="space-y-1.5">
                    {plan.warnings.map((w, idx) => (
                      <Alert key={idx} variant={w.severity === "blocker" ? "destructive" : "default"}>
                        {w.severity === "blocker" ? (
                          <AlertTriangleIcon className="size-4" />
                        ) : w.severity === "warn" ? (
                          <AlertTriangleIcon className="size-4 text-amber-500" />
                        ) : (
                          <InfoIcon className="size-4" />
                        )}
                        <AlertTitle className="text-xs uppercase">{w.severity}</AlertTitle>
                        <AlertDescription className="text-xs">{w.message}</AlertDescription>
                      </Alert>
                    ))}
                  </div>
                )}
              </div>
            )}
          </FieldGroup>

          <DialogFooter className="flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="secondary"
              disabled={planning || !(bucket || buckets[0]?.name)}
              onClick={() => void handlePreviewPlan()}
            >
              {planning ? <Spinner className="size-3.5" /> : <RefreshCwIcon className="size-3.5" />}
              Preview Plan (Dry Run)
            </Button>
            <Button
              type="button"
              disabled={creating || !(bucket || buckets[0]?.name) || plan?.canStart === false}
              onClick={() => void handleCreateJob()}
            >
              {creating ? <Spinner className="size-3.5" /> : <CheckCircle2Icon className="size-3.5" />}
              Start Migration Job
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Inspect Per-Object Items Dialog */}
      <Dialog open={Boolean(inspectJob)} onOpenChange={(o) => !o && setInspectJob(null)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle className="flex flex-wrap items-center gap-2">
              <span>Migration Objects</span>
              {liveInspectJob && (
                <Badge variant="outline" className="font-mono text-[11px]">
                  {liveInspectJob.id}
                </Badge>
              )}
              {liveInspectJob && (
                <Badge variant={statusBadgeVariant(liveInspectJob.status)} className="text-[11px] capitalize">
                  {liveInspectJob.status.replaceAll("_", " ")}
                </Badge>
              )}
            </DialogTitle>
            <DialogDescription>
              {liveInspectJob
                ? `${kindLabel(liveInspectJob.kind)} on ${liveInspectJob.bucketName}${liveInspectJob.prefix ? `/${liveInspectJob.prefix}` : ""} — ${liveInspectJob.migratedObjects} migrated, ${liveInspectJob.skippedObjects} skipped, ${liveInspectJob.failedObjects} failed`
                : ""}
            </DialogDescription>
          </DialogHeader>

          {liveInspectJob && (
            <div className="space-y-1.5 rounded-lg border bg-muted/20 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 tabular-nums">
                <span className="font-mono font-semibold">
                  {liveInspectJob.progressPct.toFixed(1)}% ({liveInspectJob.processedObjects}/{liveInspectJob.totalObjects} objs)
                </span>
                <span className="font-mono text-[11px] text-muted-foreground">
                  {formatBytes(liveInspectJob.processedBytes)} / {formatBytes(liveInspectJob.totalBytes)}
                  {liveInspectJob.bytesPerSecond > 0 ? ` · ${formatBytes(liveInspectJob.bytesPerSecond)}/s` : ""}
                  {liveInspectJob.status === "running" || liveInspectJob.status === "queued"
                    ? liveInspectJob.etaSeconds !== null
                      ? ` · ETA ${formatDurationSec(liveInspectJob.etaSeconds)}${liveInspectJob.estimatedCompletionAt ? ` (~${formatEtaClock(liveInspectJob.estimatedCompletionAt)})` : ""}`
                      : " · Estimating ETA…"
                    : ` · Elapsed ${formatDurationSec(liveInspectJob.elapsedSeconds)}`}
                </span>
              </div>
              <Progress value={liveInspectJob.progressPct} className="w-full" />
              {liveInspectJob.currentItemKey && (
                <div className="truncate font-mono text-[11px] text-muted-foreground" title={liveInspectJob.currentItemKey}>
                  Currently processing: {liveInspectJob.currentItemKey}
                </div>
              )}
            </div>
          )}

          <div className="space-y-3 py-1">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="h-8 max-w-xs text-xs"
                placeholder="Filter by object key..."
                value={itemsSearch}
                onChange={(e) => {
                  setItemsSearch(e.target.value);
                  setItemsPage(1);
                }}
              />
              <Select
                items={ITEM_STATUS_ITEMS}
                value={itemsStatus}
                onValueChange={(v) => {
                  if (v) {
                    setItemsStatus(v);
                    setItemsPage(1);
                  }
                }}
              >
                <SelectTrigger size="sm" className="h-8 w-[145px] text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ITEM_STATUS_ITEMS.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Object Key</TableHead>
                    <TableHead className="text-right">Size</TableHead>
                    <TableHead className="text-right">Chunks</TableHead>
                    <TableHead>Status &amp; Verification</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(itemsQuery.data?.items ?? []).length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="py-6 text-center text-xs text-muted-foreground">
                        No items match this filter.
                      </TableCell>
                    </TableRow>
                  ) : (
                    (itemsQuery.data?.items ?? []).map((it) => (
                      <TableRow key={it.id}>
                        <TableCell className="max-w-[260px]">
                          <div className="truncate font-mono text-xs font-medium" title={it.key}>
                            {it.key}
                          </div>
                          {it.verifiedSha256 && (
                            <div className="truncate font-mono text-[10px] text-muted-foreground">
                              sha256: {it.verifiedSha256.slice(0, 16)}…
                            </div>
                          )}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {it.status === "running" && it.bytesMigrated > 0
                            ? `${formatBytes(it.bytesMigrated)} / ${formatBytes(it.sizeBytes)}`
                            : formatBytes(it.sizeBytes)}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {it.sourceChunkCount} → {it.targetChunkCount}
                        </TableCell>
                        <TableCell className="max-w-[240px]">
                          <Badge
                            variant={
                              it.status === "completed"
                                ? "default"
                                : it.status === "failed"
                                  ? "destructive"
                                  : "outline"
                            }
                            className="text-[10px] capitalize"
                          >
                            {it.status}
                          </Badge>
                          {(it.errorMessage || it.reason) && (
                            <div
                              className={
                                it.errorMessage
                                  ? "mt-0.5 text-[11px] break-words text-destructive"
                                  : "mt-0.5 text-[11px] break-words text-muted-foreground"
                              }
                            >
                              {it.errorMessage || it.reason}
                            </div>
                          )}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
              {itemsQuery.data?.pagination && (
                <DataPagination
                  page={itemsQuery.data.pagination.page}
                  pageSize={itemsQuery.data.pagination.pageSize}
                  total={itemsQuery.data.pagination.total}
                  totalPages={itemsQuery.data.pagination.totalPages}
                  pageSizeOptions={[10, 20, 50]}
                  itemLabel="objects"
                  isFetching={itemsQuery.isFetching}
                  onPageChange={setItemsPage}
                  onPageSizeChange={(sz) => {
                    setItemsPageSize(sz);
                    setItemsPage(1);
                  }}
                />
              )}
            </Card>
          </div>
          <DialogFooter showCloseButton />
        </DialogContent>
      </Dialog>

      {/* Delete Job History AlertDialog */}
      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete migration job history?</AlertDialogTitle>
            <AlertDialogDescription>
              Deletes the audit record for <span className="font-mono text-foreground">{deleteTarget?.id}</span>. Your
              migrated objects and chunks are not affected.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (!deleteTarget) return;
                const id = deleteTarget.id;
                setDeleteTarget(null);
                void runJobAction(id, () => api.deleteStorageMigration(id), `Deleted job ${id}`);
              }}
            >
              Delete Record
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
