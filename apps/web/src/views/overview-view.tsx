import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import type { SystemStatusDTO } from "@planefs/contracts";
import {
  ActivityIcon,
  ArrowUpRightIcon,
  BotIcon,
  CopyIcon,
  DatabaseIcon,
  FolderOpenIcon,
  HardDriveIcon,
  RefreshCwIcon,
  ServerIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  type ChartConfig,
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import {
  cacheTierLabels,
  copyToClipboard,
  deploymentProfileLabel,
  formatBytes,
  formatBytesShort,
  formatDurationSec,
  formatRatio,
  formatRelativeTime,
} from "@/lib/format";
import { useRouter } from "@/lib/router";

const trafficChartConfig = {
  ingressBytes: {
    label: "Ingress",
    color: "var(--chart-3)",
  },
  telegramEgressBytes: {
    label: "Telegram Egress",
    color: "var(--chart-1)",
  },
  r2CacheEgressBytes: {
    label: "R2 Cache Egress",
    color: "var(--chart-2)",
  },
} satisfies ChartConfig;

const opsChartConfig = {
  s3Ops: {
    label: "S3 Operations",
    color: "var(--chart-4)",
  },
} satisfies ChartConfig;

interface OverviewViewProps {
  status: SystemStatusDTO;
}

export function OverviewView({ status }: OverviewViewProps) {
  const { navigate } = useRouter();
  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);
  const dynamicTrafficChartConfig = useMemo<ChartConfig>(
    () => ({
      ...trafficChartConfig,
      r2CacheEgressBytes: {
        ...trafficChartConfig.r2CacheEgressBytes,
        label: cacheLabels.egressLabel,
      },
    }),
    [cacheLabels.egressLabel],
  );
  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: () => api.getOverview(),
    refetchInterval: 20_000,
  });

  const data = overviewQuery.data;

  if (overviewQuery.isLoading || !data) {
    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-2">
            <Skeleton className="h-6 w-56" />
            <Skeleton className="h-4 w-80 max-w-full" />
          </div>
          <div className="flex items-center gap-2">
            <Skeleton className="h-8 w-24 rounded-lg" />
            <Skeleton className="h-8 w-28 rounded-lg" />
          </div>
        </div>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Card key={i}>
              <CardHeader className="pb-2">
                <Skeleton className="h-3.5 w-28" />
                <Skeleton className="mt-1 h-7 w-24" />
              </CardHeader>
              <CardContent>
                <Skeleton className="h-3.5 w-full" />
              </CardContent>
            </Card>
          ))}
        </div>
        <div className="grid gap-4 lg:grid-cols-7">
          <Card className="lg:col-span-4">
            <CardHeader>
              <Skeleton className="h-4 w-48" />
              <Skeleton className="h-3.5 w-64" />
            </CardHeader>
            <CardContent>
              <Skeleton className="h-64 w-full rounded-lg" />
            </CardContent>
          </Card>
          <Card className="lg:col-span-3">
            <CardHeader>
              <Skeleton className="h-4 w-36" />
              <Skeleton className="h-3.5 w-52" />
            </CardHeader>
            <CardContent>
              <Skeleton className="h-64 w-full rounded-lg" />
            </CardContent>
          </Card>
        </div>
        <div className="grid gap-4 lg:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <Card key={i}>
              <CardHeader>
                <Skeleton className="h-4 w-36" />
                <Skeleton className="h-3.5 w-48" />
              </CardHeader>
              <CardContent className="space-y-2.5">
                <Skeleton className="h-12 w-full rounded-lg" />
                <Skeleton className="h-12 w-full rounded-lg" />
                <Skeleton className="h-12 w-full rounded-lg" />
              </CardContent>
            </Card>
          ))}
        </div>
      </div>
    );
  }

  const r2UsagePct =
    data.r2CacheCapBytes > 0 ? Math.min(100, Math.round((data.r2CacheBytes / data.r2CacheCapBytes) * 100)) : 0;
  const hasTrafficData = data.trafficSeries.some(
    (pt) => pt.ingressBytes > 0 || pt.telegramEgressBytes > 0 || pt.r2CacheEgressBytes > 0,
  );
  const hasS3OpsData = data.trafficSeries.some((pt) => pt.s3Ops > 0);

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Storage Telemetry &amp; Overview</h1>
          <p className="text-sm text-muted-foreground">{cacheLabels.overviewSubtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="font-mono text-xs">
            {deploymentProfileLabel(status.deploymentProfile)}
          </Badge>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void overviewQuery.refetch()}
            disabled={overviewQuery.isFetching}
          >
            <RefreshCwIcon className={overviewQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
            Refresh
          </Button>
          <Button size="sm" onClick={() => navigate("/buckets")}>
            <FolderOpenIcon className="size-3.5" />
            Browse Buckets
          </Button>
        </div>
      </div>

      {/* 4 KPI Cards */}
      <div className="planefs-stagger grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Card className="hover:ring-foreground/20">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center justify-between">
              <span>Stored in Telegram</span>
              <DatabaseIcon className="size-4 text-sky-500" />
            </CardDescription>
            <CardTitle className="text-2xl font-semibold tracking-tight tabular-nums">
              {formatBytes(data.totalTelegramBytes)}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground tabular-nums">
            <span>Logical: {formatBytes(data.totalLogicalBytes)}</span>
            <Badge variant="secondary" className="font-mono text-[11px]">
              {data.totalChunks.toLocaleString()} chunks
            </Badge>
          </CardContent>
        </Card>

        <Card className="hover:ring-foreground/20">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center justify-between">
              <span>{cacheLabels.footprint}</span>
              <ZapIcon className="size-4 text-violet-500" />
            </CardDescription>
            <CardTitle className="flex items-baseline gap-2 text-2xl font-semibold tracking-tight tabular-nums">
              <span>{formatBytes(data.r2CacheBytes)}</span>
              <Badge variant="outline" className="font-mono text-[11px] text-violet-500">
                {formatRatio(data.telegramToR2Ratio)} amp
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-xs text-muted-foreground tabular-nums">
            <Progress value={r2UsagePct} className="gap-0" />
            <div className="flex items-center justify-between">
              <span>
                {data.r2CacheCapBytes > 0 ? `Cap: ${formatBytes(data.r2CacheCapBytes)}` : "Pure Telegram Mode"}
              </span>
              <span>Hit ratio: {Math.round(data.r2CacheHitRatio * 100)}%</span>
            </div>
          </CardContent>
        </Card>

        <Card className="hover:ring-foreground/20">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center justify-between">
              <span>Objects &amp; Buckets</span>
              <HardDriveIcon className="size-4 text-emerald-500" />
            </CardDescription>
            <CardTitle className="text-2xl font-semibold tracking-tight tabular-nums">
              {data.totalObjects.toLocaleString()}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground tabular-nums">
            <span>Across {data.totalBuckets} bucket{data.totalBuckets === 1 ? "" : "s"}</span>
            <Button variant="link" size="xs" className="h-auto p-0 text-xs" onClick={() => navigate("/buckets")}>
              Open explorer
              <ArrowUpRightIcon className="size-3" />
            </Button>
          </CardContent>
        </Card>

        <Card className="hover:ring-foreground/20">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center justify-between">
              <span>Telegram Engine Health</span>
              <BotIcon className="size-4 text-amber-500" />
            </CardDescription>
            <CardTitle className="flex items-baseline gap-2 text-2xl font-semibold tracking-tight tabular-nums">
              <span>
                {data.botsHealthy}/{data.botsTotal}
              </span>
              <span className="text-sm font-normal text-muted-foreground">bots online</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground tabular-nums">
            <span className="flex items-center gap-1">
              <ServerIcon className="size-3.5" />
              Nodes: {data.processorNodesHealthy}/{data.processorNodesTotal}
            </span>
            {data.botsInFloodWait > 0 ? (
              <Badge variant="destructive" className="text-[11px]">
                {data.botsInFloodWait} FloodWait
              </Badge>
            ) : (
              <Badge variant="secondary" className="text-[11px] text-emerald-500">
                0 FloodWait
              </Badge>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Charts Row */}
      <div className="grid gap-4 lg:grid-cols-7">
        <Card className="lg:col-span-4">
          <CardHeader>
            <CardTitle className="text-base">Bandwidth &amp; Cache Tier Traffic</CardTitle>
            <CardDescription>{cacheLabels.trafficSubtitle}</CardDescription>
          </CardHeader>
          <CardContent>
            {!hasTrafficData ? (
              <div className="flex h-64 flex-col items-center justify-center gap-2 rounded-lg border border-dashed text-center text-xs text-muted-foreground">
                <ActivityIcon className="size-5 opacity-50" />
                <p className="font-medium text-foreground/80">No bandwidth traffic in the last 24 hours</p>
                <p className="max-w-xs">Upload or stream objects via S3, WebDAV, SMB, NFS, or the Console to see live traffic.</p>
              </div>
            ) : (
            <ChartContainer config={dynamicTrafficChartConfig} className="h-64 w-full">
              <AreaChart data={data.trafficSeries} margin={{ left: 4, right: 8, top: 8 }}>
                <defs>
                  <linearGradient id="fillIngress" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-ingressBytes)" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="var(--color-ingressBytes)" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="fillTelegram" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-telegramEgressBytes)" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="var(--color-telegramEgressBytes)" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="fillR2" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-r2CacheEgressBytes)" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="var(--color-r2CacheEgressBytes)" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis dataKey="bucket" tickLine={false} axisLine={false} tickMargin={8} />
                <YAxis
                  tickLine={false}
                  axisLine={false}
                  width={48}
                  tickFormatter={(v) => formatBytesShort(Number(v))}
                />
                <ChartTooltip
                  content={
                    <ChartTooltipContent
                      formatter={(value, name) => (
                        <div className="flex w-full items-center justify-between gap-4">
                          <span className="text-muted-foreground">
                            {dynamicTrafficChartConfig[name as keyof typeof trafficChartConfig]?.label ?? name}
                          </span>
                          <span className="font-mono font-medium tabular-nums">
                            {formatBytes(Number(value))}
                          </span>
                        </div>
                      )}
                    />
                  }
                />
                <Area
                  dataKey="ingressBytes"
                  type="monotone"
                  stroke="var(--color-ingressBytes)"
                  fill="url(#fillIngress)"
                  strokeWidth={2}
                />
                <Area
                  dataKey="telegramEgressBytes"
                  type="monotone"
                  stroke="var(--color-telegramEgressBytes)"
                  fill="url(#fillTelegram)"
                  strokeWidth={2}
                />
                <Area
                  dataKey="r2CacheEgressBytes"
                  type="monotone"
                  stroke="var(--color-r2CacheEgressBytes)"
                  fill="url(#fillR2)"
                  strokeWidth={2}
                />
                <ChartLegend content={<ChartLegendContent />} />
              </AreaChart>
            </ChartContainer>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle className="text-base">S3 API Operations</CardTitle>
            <CardDescription>SigV4 object reads, multipart commits, and metadata lookups</CardDescription>
          </CardHeader>
          <CardContent>
            {!hasS3OpsData ? (
              <div className="flex h-64 flex-col items-center justify-center gap-2 rounded-lg border border-dashed text-center text-xs text-muted-foreground">
                <ServerIcon className="size-5 opacity-50" />
                <p className="font-medium text-foreground/80">No S3 API operations in the last 24 hours</p>
                <p className="max-w-xs">Operations appear here as soon as objects are read, written, or modified.</p>
              </div>
            ) : (
            <ChartContainer config={opsChartConfig} className="h-64 w-full">
              <BarChart data={data.trafficSeries} margin={{ left: 0, right: 8, top: 8 }}>
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis dataKey="bucket" tickLine={false} axisLine={false} tickMargin={8} />
                <YAxis tickLine={false} axisLine={false} width={36} allowDecimals={false} />
                <ChartTooltip content={<ChartTooltipContent />} />
                <Bar dataKey="s3Ops" fill="var(--color-s3Ops)" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ChartContainer>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom Telemetry Grid */}
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Live Bot Pool */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Bot Pool Live Status</CardTitle>
            <CardDescription>Weighted round-robin &amp; FloodWait avoidance</CardDescription>
            <CardAction>
              <Button variant="ghost" size="xs" onClick={() => navigate("/telegram")}>
                Manage
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent>
            {data.botPool.length === 0 ? (
              <div className="py-6 text-center text-xs text-muted-foreground">
                No bots configured yet. Add bots in Telegram Engine.
              </div>
            ) : (
              <div className="space-y-2.5">
                {data.botPool.map((bot) => (
                  <div
                    key={bot.id}
                    className="flex items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="relative flex size-2">
                          {bot.status === "healthy" && (
                            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
                          )}
                          <span
                            className={
                              bot.status === "healthy"
                                ? "relative inline-flex size-2 rounded-full bg-emerald-500"
                                : bot.status === "floodwait"
                                  ? "relative inline-flex size-2 rounded-full bg-amber-500"
                                  : bot.status === "error"
                                    ? "relative inline-flex size-2 rounded-full bg-destructive"
                                    : "relative inline-flex size-2 rounded-full bg-muted-foreground"
                            }
                          />
                        </span>
                        <span className="truncate font-mono text-xs font-medium">@{bot.username}</span>
                      </div>
                      <div className="truncate text-[11px] text-muted-foreground tabular-nums">
                        {bot.label} · {bot.requestsLastMinute} req/m · {formatBytes(bot.totalBytesTransferred)}
                      </div>
                    </div>
                    <Badge
                      variant={
                        bot.status === "healthy"
                          ? "secondary"
                          : bot.status === "floodwait"
                            ? "outline"
                            : "destructive"
                      }
                      className="shrink-0 text-[10px] tabular-nums"
                    >
                      {bot.status === "floodwait"
                        ? `FW ${formatDurationSec(bot.floodWaitRemainingSec)}`
                        : bot.status}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Recent Audit Activity */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ActivityIcon className="size-4 text-muted-foreground" />
              Recent Activity
            </CardTitle>
            <CardDescription>Latest audit &amp; storage mutations</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-60 px-5">
              {data.recentEvents.length === 0 ? (
                <div className="py-10 text-center text-xs text-muted-foreground">
                  No recent events recorded yet.
                </div>
              ) : (
                <div className="space-y-2 pb-4">
                  {data.recentEvents.map((ev) => (
                    <div key={ev.id} className="flex items-start justify-between gap-2 rounded-lg border p-2.5 text-xs">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-1.5">
                          <Badge
                            variant={
                              ev.status === "error"
                                ? "destructive"
                                : ev.status === "warn"
                                  ? "outline"
                                  : "secondary"
                            }
                            className="h-4 px-1.5 font-mono text-[10px]"
                          >
                            {ev.action}
                          </Badge>
                        </div>
                        <div className="truncate font-mono text-[11px] text-foreground">{ev.target}</div>
                        <div className="truncate text-[11px] text-muted-foreground">{ev.actor}</div>
                      </div>
                      <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                        {formatRelativeTime(ev.createdAt)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Tenant Quota & Endpoint Card */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Workspace Quota &amp; Endpoint</CardTitle>
            <CardDescription>Current tenant limits and S3 connection details</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {data.quota ? (
              <div className="space-y-3 text-xs tabular-nums">
                <div className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Telegram Backing</span>
                    <span className="font-medium">
                      {formatBytes(data.quota.usedTelegramBytes)} /{" "}
                      {data.quota.maxTelegramBytes > 0 ? formatBytes(data.quota.maxTelegramBytes) : "Unlimited"}
                    </span>
                  </div>
                  <Progress
                    value={
                      data.quota.maxTelegramBytes > 0
                        ? Math.min(100, Math.round((data.quota.usedTelegramBytes / data.quota.maxTelegramBytes) * 100))
                        : 5
                    }
                    className="gap-0"
                  />
                </div>
                <div className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{cacheLabels.shareLabel}</span>
                    <span className="font-medium">
                      {formatBytes(data.quota.usedR2CacheBytes)} /{" "}
                      {data.quota.maxR2CacheBytes > 0 ? formatBytes(data.quota.maxR2CacheBytes) : "N/A"}
                    </span>
                  </div>
                  <Progress
                    value={
                      data.quota.maxR2CacheBytes > 0
                        ? Math.min(100, Math.round((data.quota.usedR2CacheBytes / data.quota.maxR2CacheBytes) * 100))
                        : 0
                    }
                    className="gap-0"
                  />
                </div>
                <div className="space-y-1">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Buckets</span>
                    <span className="font-medium">
                      {data.quota.usedBuckets} / {data.quota.maxBuckets}
                    </span>
                  </div>
                  <Progress
                    value={
                      data.quota.maxBuckets > 0
                        ? Math.min(100, Math.round((data.quota.usedBuckets / data.quota.maxBuckets) * 100))
                        : 0
                    }
                    className="gap-0"
                  />
                </div>
              </div>
            ) : (
              <div className="rounded-lg border bg-muted/30 p-3 text-xs text-muted-foreground">
                Unlimited administrator workspace quota.
              </div>
            )}

            <div className="space-y-2 rounded-lg border bg-muted/30 p-3.5 text-xs">
              <div className="flex min-w-0 items-center justify-between gap-2">
                <span className="shrink-0 text-muted-foreground">S3 Endpoint</span>
                <div className="flex min-w-0 items-center gap-1">
                  <span className="truncate font-mono text-foreground">{status.s3Endpoint}</span>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    aria-label="Copy S3 endpoint"
                    onClick={() => {
                      void copyToClipboard(status.s3Endpoint);
                      toast.success("Copied S3 endpoint");
                    }}
                  >
                    <CopyIcon className="size-3" />
                  </Button>
                </div>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">MCP Endpoint</span>
                <div className="flex items-center gap-1">
                  <span className="max-w-40 truncate font-mono text-foreground">/_planefs/mcp</span>
                  <Button
                    variant="ghost"
                    size="icon-xs"
                    aria-label="Copy MCP endpoint"
                    onClick={() => {
                      void copyToClipboard(`${(status.s3Endpoint || window.location.origin).replace(/\/$/, "")}/_planefs/mcp`);
                      toast.success("Copied MCP endpoint URL");
                    }}
                  >
                    <CopyIcon className="size-3" />
                  </Button>
                </div>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Region</span>
                <span className="font-mono text-foreground">{status.region}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Part Size</span>
                <span className="font-mono text-foreground tabular-nums">
                  {formatBytes(status.capabilities.recommendedPartSizeBytes, 0)}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Transport</span>
                <Badge variant="outline" className="h-4.5 px-1.5 font-mono text-[10px]">
                  {status.capabilities.transportMode}
                </Badge>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
