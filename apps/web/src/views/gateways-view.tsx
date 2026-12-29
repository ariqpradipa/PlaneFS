import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import type {
  GatewayCredentialDTO,
  GatewayProtocolAvailabilityDTO,
  GatewayProtocolKind,
  GatewaySupportLevel,
  IscsiLunDTO,
  IscsiSnapshotDTO,
  NfsExportDTO,
  NfsSquashMode,
  SystemStatusDTO,
} from "@planefs/contracts";
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CameraIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  DatabaseIcon,
  GlobeIcon,
  HardDriveIcon,
  KeyRoundIcon,
  LayersIcon,
  LockIcon,
  MoreHorizontalIcon,
  NetworkIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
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
import { CodeBlock } from "@/components/ui/code-block";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { DataPagination } from "@/components/ui/data-pagination";
import { usePaginationState } from "@/hooks/use-pagination-state";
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
  EmptyContent,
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
import { Separator } from "@/components/ui/separator";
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
import { api } from "@/lib/api";
import { copyToClipboard, deploymentProfileLabel, formatBytes, formatDate, formatRelativeTime } from "@/lib/format";
import {
  buildFuseSnippets,
  buildIscsiSnippets,
  buildNfsSnippets,
  buildSmbSnippets,
  buildWebdavSnippets,
  buildWebdavUrl,
  extractGatewayHost,
  type FuseCacheMode,
} from "@/lib/gateway-snippets";

interface GatewaysViewProps {
  status: SystemStatusDTO;
}

const FUSE_CACHE_ITEMS: Record<FuseCacheMode, string> = {
  full: "full — Read + Write Local Cache",
  writes: "writes — Write-Back Staging Only",
  off: "off — Direct Streaming (Zero Disk)",
};

const NFS_SQUASH_ITEMS: Record<NfsSquashMode, string> = {
  all_squash: "all_squash (Map all UIDs to anonymous)",
  root_squash: "root_squash (Map root UID 0 only)",
  no_root_squash: "no_root_squash (Preserve client root UID)",
};

const ISCSI_LBA_ITEMS: Record<string, string> = {
  "4096": "4096 B (4Kn — Recommended)",
  "512": "512 B (512e — Legacy Compatibility)",
};

const PROTOCOL_META: Record<
  GatewayProtocolKind,
  { label: string; tab: GatewayProtocolKind; icon: React.ComponentType<{ className?: string }>; iconColor: string }
> = {
  fuse: {
    label: "FUSE Mount",
    tab: "fuse",
    icon: TerminalIcon,
    iconColor: "text-sky-500",
  },
  webdav: {
    label: "WebDAV (HTTPS)",
    tab: "webdav",
    icon: GlobeIcon,
    iconColor: "text-cyan-500",
  },
  nfs: {
    label: "NFSv3 + TLS",
    tab: "nfs",
    icon: ServerIcon,
    iconColor: "text-emerald-500",
  },
  smb: {
    label: "SMB 3.1.1",
    tab: "smb",
    icon: NetworkIcon,
    iconColor: "text-violet-500",
  },
  iscsi: {
    label: "iSCSI Block LUNs",
    tab: "iscsi",
    icon: DatabaseIcon,
    iconColor: "text-amber-500",
  },
};

const PROTOCOL_ORDER: Record<GatewayProtocolKind, number> = {
  fuse: 0,
  webdav: 1,
  nfs: 2,
  smb: 3,
  iscsi: 4,
};

function parseCommaList(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function SupportStatusBadge({
  level,
  protocol,
}: {
  level: GatewaySupportLevel;
  protocol?: GatewayProtocolKind;
}) {
  if (level === "native") {
    return (
      <Badge
        variant="outline"
        className="border-emerald-500/30 bg-emerald-500/12 text-[11px] text-emerald-600 dark:text-emerald-400"
      >
        {protocol === "webdav" ? "Native HTTPS" : "Native"}
      </Badge>
    );
  }
  if (level === "client_side") {
    return (
      <Badge
        variant="outline"
        className="border-sky-500/30 bg-sky-500/12 text-[11px] text-sky-600 dark:text-sky-400"
      >
        Client-Side HTTPS
      </Badge>
    );
  }
  return (
    <Badge
      variant="outline"
      className="border-amber-500/35 bg-amber-500/10 text-[11px] text-amber-600 dark:text-amber-400"
    >
      Requires VPS / Docker
    </Badge>
  );
}

function CidrBadges({ cidrs }: { cidrs: string[] }) {
  if (cidrs.length === 0) {
    return <span className="text-xs text-muted-foreground">Any CIDR</span>;
  }
  const first = cidrs[0]!;
  if (cidrs.length === 1) {
    return (
      <Badge variant="outline" className="font-mono text-[10px]">
        {first}
      </Badge>
    );
  }
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <span className="inline-flex cursor-help items-center gap-1">
            <Badge variant="outline" className="font-mono text-[10px]">
              {first}
            </Badge>
            <Badge variant="secondary" className="font-mono text-[10px]">
              +{cidrs.length - 1}
            </Badge>
          </span>
        }
      />
      <TooltipContent side="top" className="max-w-xs font-mono text-[11px]">
        {cidrs.join(", ")}
      </TooltipContent>
    </Tooltip>
  );
}

function formatGiB(bytes: number): string {
  const gib = bytes / (1024 * 1024 * 1024);
  if (gib >= 1) {
    return Number.isInteger(gib) ? `${gib} GiB` : `${gib.toFixed(1)} GiB`;
  }
  return formatBytes(bytes, 0);
}

function isLeaseLive(lun: IscsiLunDTO): boolean {
  if (!lun.activeInitiatorIqn || !lun.activeLeaseExpiresAt) return false;
  const exp = new Date(lun.activeLeaseExpiresAt).getTime();
  return !Number.isNaN(exp) && exp > Date.now();
}

export function GatewaysView({ status }: GatewaysViewProps) {
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = React.useState<GatewayProtocolKind>("fuse");

  // Independent server-side pagination states per gateway table
  const [webdavPage, setWebdavPage] = React.useState(1);
  const [webdavPageSize, setWebdavPageSize] = React.useState(15);
  const [nfsPage, setNfsPage] = React.useState(1);
  const [nfsPageSize, setNfsPageSize] = React.useState(15);
  const [mtlsPage, setMtlsPage] = React.useState(1);
  const [mtlsPageSize, setMtlsPageSize] = React.useState(15);
  const [smbPage, setSmbPage] = React.useState(1);
  const [smbPageSize, setSmbPageSize] = React.useState(15);
  const [lunPage, setLunPage] = React.useState(1);
  const [lunPageSize, setLunPageSize] = React.useState(15);
  const [chapPage, setChapPage] = React.useState(1);
  const [chapPageSize, setChapPageSize] = React.useState(15);

  // Queries
  const summaryQuery = useQuery({
    queryKey: ["gateways", "summary"],
    queryFn: () => api.getGatewaySummary(),
  });

  const bucketsQuery = useQuery({
    queryKey: ["buckets", "selector"],
    queryFn: () => api.listBuckets({ page: 1, pageSize: 200 }),
  });

  const webdavCredsQuery = useQuery({
    queryKey: ["gateways", "credentials", "webdav", webdavPage, webdavPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listGatewayCredentials({ kind: "webdav", page: webdavPage, pageSize: webdavPageSize }),
  });

  const nfsMtlsCredsQuery = useQuery({
    queryKey: ["gateways", "credentials", "nfs_mtls", mtlsPage, mtlsPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listGatewayCredentials({ kind: "nfs_mtls", page: mtlsPage, pageSize: mtlsPageSize }),
  });

  const smbCredsQuery = useQuery({
    queryKey: ["gateways", "credentials", "smb", smbPage, smbPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listGatewayCredentials({ kind: "smb", page: smbPage, pageSize: smbPageSize }),
  });

  const chapCredsQuery = useQuery({
    queryKey: ["gateways", "credentials", "iscsi_chap", chapPage, chapPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listGatewayCredentials({ kind: "iscsi_chap", page: chapPage, pageSize: chapPageSize }),
  });

  const nfsExportsQuery = useQuery({
    queryKey: ["gateways", "nfs-exports", nfsPage, nfsPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listNfsExports({ page: nfsPage, pageSize: nfsPageSize }),
  });

  const iscsiLunsQuery = useQuery({
    queryKey: ["gateways", "iscsi-luns", lunPage, lunPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listIscsiLuns({ page: lunPage, pageSize: lunPageSize }),
  });

  const buckets = React.useMemo(() => bucketsQuery.data?.buckets ?? [], [bucketsQuery.data]);
  const bucketItems = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const b of buckets) map[b.name] = b.name;
    if (Object.keys(map).length === 0) map["my-bucket"] = "my-bucket";
    return map;
  }, [buckets]);

  const webdavCreds = React.useMemo(() => webdavCredsQuery.data?.credentials ?? [], [webdavCredsQuery.data]);
  const webdavPagination = webdavCredsQuery.data?.pagination;
  const nfsMtlsCreds = React.useMemo(() => nfsMtlsCredsQuery.data?.credentials ?? [], [nfsMtlsCredsQuery.data]);
  const mtlsPagination = nfsMtlsCredsQuery.data?.pagination;
  const smbCreds = React.useMemo(() => smbCredsQuery.data?.credentials ?? [], [smbCredsQuery.data]);
  const smbPagination = smbCredsQuery.data?.pagination;
  const chapCreds = React.useMemo(() => chapCredsQuery.data?.credentials ?? [], [chapCredsQuery.data]);
  const chapPagination = chapCredsQuery.data?.pagination;

  const nfsExports = React.useMemo(() => nfsExportsQuery.data?.exports ?? [], [nfsExportsQuery.data]);
  const nfsPagination = nfsExportsQuery.data?.pagination;
  const iscsiLuns = React.useMemo(() => iscsiLunsQuery.data?.luns ?? [], [iscsiLunsQuery.data]);
  const lunsPagination = iscsiLunsQuery.data?.pagination;

  const endpoint = summaryQuery.data?.s3Endpoint || status.s3Endpoint || window.location.origin;
  const gatewayHost = React.useMemo(() => extractGatewayHost(endpoint), [endpoint]);
  const defaultBucket = buckets[0]?.name || "my-bucket";

  // ---------------------------------------------------------------------------
  // Tab 1 — FUSE Interactive Controls
  // ---------------------------------------------------------------------------
  const [fuseBucket, setFuseBucket] = React.useState("");
  const [fuseCacheMode, setFuseCacheMode] = React.useState<FuseCacheMode>("full");
  const [fuseReadOnly, setFuseReadOnly] = React.useState(false);

  const effectiveFuseBucket = fuseBucket || defaultBucket;
  const fuseSnippets = React.useMemo(
    () =>
      buildFuseSnippets({
        endpoint,
        bucket: effectiveFuseBucket,
        cacheMode: fuseCacheMode,
        readOnly: fuseReadOnly,
      }),
    [endpoint, effectiveFuseBucket, fuseCacheMode, fuseReadOnly]
  );

  // ---------------------------------------------------------------------------
  // Tab 2 — WebDAV (HTTPS / RFC 4918 Class 2) State
  // ---------------------------------------------------------------------------
  const [createWebdavOpen, setCreateWebdavOpen] = React.useState(false);
  const [webdavLabel, setWebdavLabel] = React.useState("");
  const [webdavUsername, setWebdavUsername] = React.useState("");
  const [webdavBucket, setWebdavBucket] = React.useState("");
  const [webdavPrefix, setWebdavPrefix] = React.useState("/");
  const [webdavCidrs, setWebdavCidrs] = React.useState("");
  const [webdavReadOnly, setWebdavReadOnly] = React.useState(false);
  const [creatingWebdav, setCreatingWebdav] = React.useState(false);
  const [revealedWebdav, setRevealedWebdav] = React.useState<{
    credential: GatewayCredentialDTO;
    secret: string;
    mountUrl: string;
  } | null>(null);
  const [webdavSnippetBucket, setWebdavSnippetBucket] = React.useState("");
  const [webdavSnippetCredId, setWebdavSnippetCredId] = React.useState("");

  const effectiveWebdavBucket = webdavSnippetBucket || webdavCreds[0]?.bucket || defaultBucket;

  const selectedWebdavCred = React.useMemo(() => {
    if (webdavSnippetCredId) {
      const found = webdavCreds.find((c) => c.id === webdavSnippetCredId);
      if (found) return found;
    }
    return (
      webdavCreds.find((c) => c.bucket === effectiveWebdavBucket && c.enabled) ??
      webdavCreds.find((c) => c.bucket === effectiveWebdavBucket) ??
      null
    );
  }, [webdavCreds, webdavSnippetCredId, effectiveWebdavBucket]);

  const webdavCredSelectItems = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const c of webdavCreds) {
      map[c.id] = `${c.username} (${c.label})`;
    }
    map["__example__"] = "pfs_dav_username (Example)";
    return map;
  }, [webdavCreds]);

  const effectiveWebdavUrl = React.useMemo(
    () => buildWebdavUrl(endpoint, effectiveWebdavBucket),
    [endpoint, effectiveWebdavBucket]
  );

  const webdavSnippets = React.useMemo(
    () =>
      buildWebdavSnippets({
        endpoint,
        bucket: effectiveWebdavBucket,
        username: selectedWebdavCred?.username || "pfs_dav_username",
      }),
    [endpoint, effectiveWebdavBucket, selectedWebdavCred]
  );

  // ---------------------------------------------------------------------------
  // Tab 3 — NFSv3 + RFC 9289 TLS State
  // ---------------------------------------------------------------------------
  const [createNfsOpen, setCreateNfsOpen] = React.useState(false);
  const [nfsName, setNfsName] = React.useState("");
  const [nfsExportPath, setNfsExportPath] = React.useState("/exports/media");
  const [nfsBucket, setNfsBucket] = React.useState("");
  const [nfsPrefix, setNfsPrefix] = React.useState("/");
  const [nfsSquashMode, setNfsSquashMode] = React.useState<NfsSquashMode>("all_squash");
  const [nfsCidrs, setNfsCidrs] = React.useState("");
  const [nfsRequireTls, setNfsRequireTls] = React.useState(true);
  const [nfsPortmapCompat, setNfsPortmapCompat] = React.useState(false);
  const [nfsReadOnly, setNfsReadOnly] = React.useState(false);
  const [creatingNfs, setCreatingNfs] = React.useState(false);

  const [nfsMountTarget, setNfsMountTarget] = React.useState<NfsExportDTO | null>(null);
  const [deleteNfsTarget, setDeleteNfsTarget] = React.useState<NfsExportDTO | null>(null);
  const [deletingNfs, setDeletingNfs] = React.useState(false);
  const [nfsSnippetExportId, setNfsSnippetExportId] = React.useState("");

  // NFS mTLS Client Certificates Collapsible & Dialog
  const [mtlsSectionOpen, setMtlsSectionOpen] = React.useState(true);
  const [createMtlsOpen, setCreateMtlsOpen] = React.useState(false);
  const [mtlsLabel, setMtlsLabel] = React.useState("");
  const [mtlsUsername, setMtlsUsername] = React.useState("");
  const [mtlsBucket, setMtlsBucket] = React.useState("");
  const [mtlsPrefix, setMtlsPrefix] = React.useState("/");
  const [mtlsFingerprint, setMtlsFingerprint] = React.useState("");
  const [mtlsCidrs, setMtlsCidrs] = React.useState("");
  const [mtlsReadOnly, setMtlsReadOnly] = React.useState(false);
  const [creatingMtls, setCreatingMtls] = React.useState(false);

  const selectedNfsForSnippet = React.useMemo(() => {
    if (nfsSnippetExportId) {
      const found = nfsExports.find((e) => e.id === nfsSnippetExportId);
      if (found) return found;
    }
    return nfsExports[0] ?? null;
  }, [nfsExports, nfsSnippetExportId]);

  const nfsExportSelectItems = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const exp of nfsExports) {
      map[exp.id] = `${exp.exportPath} (${exp.name})`;
    }
    if (Object.keys(map).length === 0) {
      map["__example__"] = "/exports/media (Example)";
    }
    return map;
  }, [nfsExports]);

  const inlineNfsSnippets = React.useMemo(
    () => buildNfsSnippets({ host: gatewayHost, exportItem: selectedNfsForSnippet }),
    [gatewayHost, selectedNfsForSnippet]
  );

  const dialogNfsSnippets = React.useMemo(
    () => buildNfsSnippets({ host: gatewayHost, exportItem: nfsMountTarget }),
    [gatewayHost, nfsMountTarget]
  );

  // ---------------------------------------------------------------------------
  // Tab 3 — SMB 3.1.1 Shares State
  // ---------------------------------------------------------------------------
  const [createSmbOpen, setCreateSmbOpen] = React.useState(false);
  const [smbLabel, setSmbLabel] = React.useState("");
  const [smbUsername, setSmbUsername] = React.useState("");
  const [smbBucket, setSmbBucket] = React.useState("");
  const [smbPrefix, setSmbPrefix] = React.useState("/");
  const [smbCidrs, setSmbCidrs] = React.useState("");
  const [smbReadOnly, setSmbReadOnly] = React.useState(false);
  const [creatingSmb, setCreatingSmb] = React.useState(false);
  const [revealedSmb, setRevealedSmb] = React.useState<{
    credential: GatewayCredentialDTO;
    secret: string;
  } | null>(null);
  const [smbSnippetCredId, setSmbSnippetCredId] = React.useState("");

  const selectedSmbForSnippet = React.useMemo(() => {
    if (smbSnippetCredId) {
      const found = smbCreds.find((c) => c.id === smbSnippetCredId);
      if (found) return found;
    }
    return smbCreds[0] ?? null;
  }, [smbCreds, smbSnippetCredId]);

  const smbCredSelectItems = React.useMemo(() => {
    const map: Record<string, string> = {};
    for (const c of smbCreds) {
      map[c.id] = `${c.username} → ${c.bucket} (${c.label})`;
    }
    if (Object.keys(map).length === 0) {
      map["__example__"] = `pfs_smb_username → ${defaultBucket}`;
    }
    return map;
  }, [smbCreds, defaultBucket]);

  const smbSnippets = React.useMemo(
    () =>
      buildSmbSnippets({
        host: gatewayHost,
        share: selectedSmbForSnippet?.bucket || defaultBucket,
        username: selectedSmbForSnippet?.username || "pfs_smb_username",
      }),
    [gatewayHost, selectedSmbForSnippet, defaultBucket]
  );

  // ---------------------------------------------------------------------------
  // Tab 4 — iSCSI Block LUNs, Snapshots & Mutual CHAP State
  // ---------------------------------------------------------------------------
  const [createLunOpen, setCreateLunOpen] = React.useState(false);
  const [lunName, setLunName] = React.useState("");
  const [lunBucket, setLunBucket] = React.useState("");
  const [lunPrefix, setLunPrefix] = React.useState("/");
  const [lunSizeGiB, setLunSizeGiB] = React.useState("50");
  const [lunBlockSize, setLunBlockSize] = React.useState<"512" | "4096">("4096");
  const [lunReadOnly, setLunReadOnly] = React.useState(false);
  const [lunAllowedIqns, setLunAllowedIqns] = React.useState("");
  const [lunCidrs, setLunCidrs] = React.useState("");
  const [creatingLun, setCreatingLun] = React.useState(false);

  const [connectLunTarget, setConnectLunTarget] = React.useState<IscsiLunDTO | null>(null);
  const [deleteLunTarget, setDeleteLunTarget] = React.useState<IscsiLunDTO | null>(null);
  const [deletingLun, setDeletingLun] = React.useState(false);

  // Snapshots Dialog
  const [snapshotsLunId, setSnapshotsLunId] = React.useState<string | null>(null);
  const snapshotsLun = React.useMemo(
    () => iscsiLuns.find((l) => l.id === snapshotsLunId) ?? null,
    [iscsiLuns, snapshotsLunId]
  );
  const [newSnapshotName, setNewSnapshotName] = React.useState("");
  const [creatingSnapshot, setCreatingSnapshot] = React.useState(false);
  const [deleteSnapshotTarget, setDeleteSnapshotTarget] = React.useState<IscsiSnapshotDTO | null>(null);
  const [deletingSnapshot, setDeletingSnapshot] = React.useState(false);

  const {
    page: snapPage,
    pageSize: snapPageSize,
    setPage: setSnapPage,
    setPageSize: setSnapPageSize,
  } = usePaginationState(snapshotsLunId ?? "", 15);

  const snapshotsQuery = useQuery({
    queryKey: ["gateways", "iscsi-snapshots", snapshotsLunId, snapPage, snapPageSize],
    placeholderData: keepPreviousData,
    queryFn: () => api.listIscsiSnapshots(snapshotsLunId!, { page: snapPage, pageSize: snapPageSize }),
    enabled: Boolean(snapshotsLunId),
  });
  const snapsPagination = snapshotsQuery.data?.pagination;

  // Mutual CHAP Dialog
  const [createChapOpen, setCreateChapOpen] = React.useState(false);
  const [chapLabel, setChapLabel] = React.useState("");
  const [chapUsername, setChapUsername] = React.useState("");
  const [chapBucket, setChapBucket] = React.useState("");
  const [chapPrefix, setChapPrefix] = React.useState("/");
  const [chapCidrs, setChapCidrs] = React.useState("");
  const [chapReadOnly, setChapReadOnly] = React.useState(false);
  const [creatingChap, setCreatingChap] = React.useState(false);
  const [revealedChap, setRevealedChap] = React.useState<{
    credential: GatewayCredentialDTO;
    targetSecret: string;
    initiatorSecret: string;
  } | null>(null);

  // Shared Revoke Credential AlertDialog Target (covers NFS mTLS, SMB, iSCSI Mutual CHAP)
  const [revokeCredTarget, setRevokeCredTarget] = React.useState<GatewayCredentialDTO | null>(null);
  const [revokingCred, setRevokingCred] = React.useState(false);

  const connectLunSnippets = React.useMemo(() => {
    if (!connectLunTarget) return null;
    const matchingChap = chapCreds.find((c) => c.bucket === connectLunTarget.bucket && c.enabled);
    return buildIscsiSnippets({
      host: gatewayHost,
      lun: connectLunTarget,
      chapUsername: matchingChap?.username,
    });
  }, [gatewayHost, connectLunTarget, chapCreds]);

  // ---------------------------------------------------------------------------
  // Refresh & Invalidation Helpers
  // ---------------------------------------------------------------------------
  const isRefreshing =
    summaryQuery.isFetching ||
    webdavCredsQuery.isFetching ||
    nfsMtlsCredsQuery.isFetching ||
    smbCredsQuery.isFetching ||
    chapCredsQuery.isFetching ||
    nfsExportsQuery.isFetching ||
    iscsiLunsQuery.isFetching;

  const refreshAll = () => {
    void summaryQuery.refetch();
    void bucketsQuery.refetch();
    void webdavCredsQuery.refetch();
    void nfsMtlsCredsQuery.refetch();
    void smbCredsQuery.refetch();
    void chapCredsQuery.refetch();
    void nfsExportsQuery.refetch();
    void iscsiLunsQuery.refetch();
    if (snapshotsLunId) {
      void snapshotsQuery.refetch();
    }
  };

  const invalidateGatewayQueries = async () => {
    await queryClient.invalidateQueries({ queryKey: ["gateways"] });
  };

  // ---------------------------------------------------------------------------
  // Mutations: NFS Exports
  // ---------------------------------------------------------------------------
  const handleCreateNfsExport = async (e: React.FormEvent) => {
    e.preventDefault();
    const bucket = nfsBucket || buckets[0]?.name || "";
    if (!nfsName.trim() || !bucket) {
      toast.error("Provide a name and select a backing bucket");
      return;
    }
    const cleanPath = nfsExportPath.trim();
    if (!cleanPath.startsWith("/")) {
      toast.error("Export path must start with '/' (e.g. /exports/media)");
      return;
    }
    setCreatingNfs(true);
    try {
      await api.createNfsExport({
        name: nfsName.trim(),
        exportPath: cleanPath,
        bucket,
        prefix: nfsPrefix.trim() || "/",
        squashMode: nfsSquashMode,
        allowedCidrs: parseCommaList(nfsCidrs),
        requireTls: nfsRequireTls,
        portmapCompat: nfsPortmapCompat,
        readOnly: nfsReadOnly,
      });
      toast.success(`NFS export "${cleanPath}" created`);
      setCreateNfsOpen(false);
      setNfsName("");
      setNfsExportPath("/exports/media");
      setNfsPrefix("/");
      setNfsCidrs("");
      setNfsSquashMode("all_squash");
      setNfsRequireTls(true);
      setNfsPortmapCompat(false);
      setNfsReadOnly(false);
      await invalidateGatewayQueries();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create NFS export");
    } finally {
      setCreatingNfs(false);
    }
  };

  const handleToggleNfsExport = async (exp: NfsExportDTO, enabled: boolean) => {
    try {
      await api.updateNfsExport(exp.id, { enabled });
      await invalidateGatewayQueries();
      toast.success(`Export "${exp.exportPath}" ${enabled ? "enabled" : "disabled"}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update NFS export");
    }
  };

  const handleDeleteNfsExport = async () => {
    if (!deleteNfsTarget) return;
    setDeletingNfs(true);
    try {
      await api.deleteNfsExport(deleteNfsTarget.id);
      toast.success(`Deleted NFS export "${deleteNfsTarget.exportPath}"`);
      setDeleteNfsTarget(null);
      await invalidateGatewayQueries();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete NFS export");
    } finally {
      setDeletingNfs(false);
    }
  };

  // ---------------------------------------------------------------------------
  // Mutations: Gateway Credentials (WebDAV, NFS mTLS, SMB 3.1.1, iSCSI Mutual CHAP)
  // ---------------------------------------------------------------------------
  const handleCreateWebdavCred = async (e: React.FormEvent) => {
    e.preventDefault();
    const bucket = webdavBucket || buckets[0]?.name || "";
    if (!webdavLabel.trim() || !bucket) {
      toast.error("Provide a label and select a backing bucket");
      return;
    }
    setCreatingWebdav(true);
    try {
      const res = await api.createGatewayCredential({
        kind: "webdav",
        label: webdavLabel.trim(),
        username: webdavUsername.trim() || undefined,
        bucket,
        prefix: webdavPrefix.trim() || "/",
        allowedCidrs: parseCommaList(webdavCidrs),
        readOnly: webdavReadOnly,
      });
      if (res.secret) {
        setRevealedWebdav({
          credential: res.credential,
          secret: res.secret,
          mountUrl: buildWebdavUrl(endpoint, res.credential.bucket),
        });
      } else {
        setCreateWebdavOpen(false);
      }
      setWebdavLabel("");
      setWebdavUsername("");
      setWebdavPrefix("/");
      setWebdavCidrs("");
      setWebdavReadOnly(false);
      await invalidateGatewayQueries();
      toast.success("WebDAV credential created");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create WebDAV credential");
    } finally {
      setCreatingWebdav(false);
    }
  };
  const handleCreateMtlsCert = async (e: React.FormEvent) => {
    e.preventDefault();
    const bucket = mtlsBucket || buckets[0]?.name || "";
    const fp = mtlsFingerprint
      .trim()
      .replace(/^.*=/, "")
      .replace(/[:\s]/g, "")
      .toLowerCase();
    if (!mtlsLabel.trim() || !bucket) {
      toast.error("Provide a label and select a bucket");
      return;
    }
    if (!/^[0-9a-f]{64}$/.test(fp)) {
      toast.error("SHA-256 fingerprint must be exactly 64 hexadecimal characters");
      return;
    }
    setCreatingMtls(true);
    try {
      await api.createGatewayCredential({
        kind: "nfs_mtls",
        label: mtlsLabel.trim(),
        username: mtlsUsername.trim() || undefined,
        bucket,
        prefix: mtlsPrefix.trim() || "/",
        certFingerprintSha256: fp,
        allowedCidrs: parseCommaList(mtlsCidrs),
        readOnly: mtlsReadOnly,
      });
      toast.success("NFS mTLS client certificate pinned");
      setCreateMtlsOpen(false);
      setMtlsLabel("");
      setMtlsUsername("");
      setMtlsPrefix("/");
      setMtlsFingerprint("");
      setMtlsCidrs("");
      setMtlsReadOnly(false);
      await invalidateGatewayQueries();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to add mTLS certificate");
    } finally {
      setCreatingMtls(false);
    }
  };

  const handleCreateSmbCred = async (e: React.FormEvent) => {
    e.preventDefault();
    const bucket = smbBucket || buckets[0]?.name || "";
    if (!smbLabel.trim() || !bucket) {
      toast.error("Provide a label and select a backing bucket");
      return;
    }
    setCreatingSmb(true);
    try {
      const res = await api.createGatewayCredential({
        kind: "smb",
        label: smbLabel.trim(),
        username: smbUsername.trim() || undefined,
        bucket,
        prefix: smbPrefix.trim() || "/",
        allowedCidrs: parseCommaList(smbCidrs),
        readOnly: smbReadOnly,
      });
      if (res.secret) {
        setRevealedSmb({ credential: res.credential, secret: res.secret });
      }
      setSmbLabel("");
      setSmbUsername("");
      setSmbPrefix("/");
      setSmbCidrs("");
      setSmbReadOnly(false);
      await invalidateGatewayQueries();
      toast.success("SMB 3.1.1 credential created");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create SMB credential");
    } finally {
      setCreatingSmb(false);
    }
  };

  const handleCreateChapCred = async (e: React.FormEvent) => {
    e.preventDefault();
    const bucket = chapBucket || buckets[0]?.name || "";
    if (!chapLabel.trim() || !bucket) {
      toast.error("Provide a label and select a backing bucket");
      return;
    }
    setCreatingChap(true);
    try {
      const res = await api.createGatewayCredential({
        kind: "iscsi_chap",
        label: chapLabel.trim(),
        username: chapUsername.trim() || undefined,
        bucket,
        prefix: chapPrefix.trim() || "/",
        allowedCidrs: parseCommaList(chapCidrs),
        readOnly: chapReadOnly,
      });
      if (res.targetSecret && res.initiatorSecret) {
        setRevealedChap({
          credential: res.credential,
          targetSecret: res.targetSecret,
          initiatorSecret: res.initiatorSecret,
        });
      }
      setChapLabel("");
      setChapUsername("");
      setChapPrefix("/");
      setChapCidrs("");
      setChapReadOnly(false);
      await invalidateGatewayQueries();
      toast.success("iSCSI Mutual CHAP secrets minted");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to mint Mutual CHAP credential");
    } finally {
      setCreatingChap(false);
    }
  };

  const handleToggleCredential = async (cred: GatewayCredentialDTO, enabled: boolean) => {
    try {
      await api.updateGatewayCredential(cred.id, { enabled });
      await invalidateGatewayQueries();
      toast.success(`Credential "${cred.label}" ${enabled ? "enabled" : "disabled"}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update credential");
    }
  };

  const handleRevokeCredential = async () => {
    if (!revokeCredTarget) return;
    setRevokingCred(true);
    try {
      await api.revokeGatewayCredential(revokeCredTarget.id);
      toast.success(`Revoked "${revokeCredTarget.label}"`);
      setRevokeCredTarget(null);
      await invalidateGatewayQueries();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke credential");
    } finally {
      setRevokingCred(false);
    }
  };

  // ---------------------------------------------------------------------------
  // Mutations: iSCSI Block LUNs & Snapshots
  // ---------------------------------------------------------------------------
  const handleCreateIscsiLun = async (e: React.FormEvent) => {
    e.preventDefault();
    const bucket = lunBucket || buckets[0]?.name || "";
    const gib = Number(lunSizeGiB);
    if (!lunName.trim() || !bucket) {
      toast.error("Provide a LUN name and select a backing bucket");
      return;
    }
    if (!Number.isFinite(gib) || gib < 0.02) {
      toast.error("LUN size must be at least 1 GiB (minimum 16 MiB)");
      return;
    }
    const sizeBytes = Math.max(16 * 1024 * 1024, Math.round(gib * 1024 * 1024 * 1024));
    setCreatingLun(true);
    try {
      await api.createIscsiLun({
        name: lunName.trim(),
        bucket,
        prefix: lunPrefix.trim() || "/",
        sizeBytes,
        logicalBlockSize: lunBlockSize === "512" ? 512 : 4096,
        readOnly: lunReadOnly,
        allowedInitiatorIqns: parseCommaList(lunAllowedIqns),
        allowedCidrs: parseCommaList(lunCidrs),
      });
      toast.success(`iSCSI LUN "${lunName.trim()}" provisioned`);
      setCreateLunOpen(false);
      setLunName("");
      setLunPrefix("/");
      setLunSizeGiB("50");
      setLunBlockSize("4096");
      setLunReadOnly(false);
      setLunAllowedIqns("");
      setLunCidrs("");
      await invalidateGatewayQueries();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create iSCSI LUN");
    } finally {
      setCreatingLun(false);
    }
  };

  const handleToggleIscsiLun = async (lun: IscsiLunDTO, enabled: boolean) => {
    try {
      await api.updateIscsiLun(lun.id, { enabled });
      await invalidateGatewayQueries();
      toast.success(`LUN "${lun.name}" ${enabled ? "enabled" : "disabled"}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update LUN");
    }
  };

  const handleDeleteIscsiLun = async () => {
    if (!deleteLunTarget) return;
    setDeletingLun(true);
    try {
      await api.deleteIscsiLun(deleteLunTarget.id);
      toast.success(`Deleted iSCSI LUN "${deleteLunTarget.name}"`);
      if (snapshotsLunId === deleteLunTarget.id) setSnapshotsLunId(null);
      setDeleteLunTarget(null);
      await invalidateGatewayQueries();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete LUN");
    } finally {
      setDeletingLun(false);
    }
  };

  const handleCreateSnapshot = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!snapshotsLunId) return;
    setCreatingSnapshot(true);
    try {
      const res = await api.createIscsiSnapshot(snapshotsLunId, newSnapshotName.trim() || undefined);
      setNewSnapshotName("");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["gateways", "iscsi-snapshots", snapshotsLunId] }),
        queryClient.invalidateQueries({ queryKey: ["gateways", "iscsi-luns"] }),
        queryClient.invalidateQueries({ queryKey: ["gateways", "summary"] }),
      ]);
      toast.success(`Captured O(1) CoW snapshot "${res.snapshot.name}" (LUN now gen ${res.lunGeneration})`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create snapshot");
    } finally {
      setCreatingSnapshot(false);
    }
  };

  const handleDeleteSnapshot = async () => {
    if (!snapshotsLunId || !deleteSnapshotTarget) return;
    setDeletingSnapshot(true);
    try {
      await api.deleteIscsiSnapshot(snapshotsLunId, deleteSnapshotTarget.id);
      toast.success(`Deleted snapshot "${deleteSnapshotTarget.name}"`);
      setDeleteSnapshotTarget(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["gateways", "iscsi-snapshots", snapshotsLunId] }),
        queryClient.invalidateQueries({ queryKey: ["gateways", "summary"] }),
      ]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete snapshot");
    } finally {
      setDeletingSnapshot(false);
    }
  };

  const protocols = React.useMemo<GatewayProtocolAvailabilityDTO[]>(() => {
    const raw = summaryQuery.data?.protocols ?? [];
    return [...raw].sort((a, b) => (PROTOCOL_ORDER[a.protocol] ?? 99) - (PROTOCOL_ORDER[b.protocol] ?? 99));
  }, [summaryQuery.data?.protocols]);
  const protocolByKind = React.useMemo(() => {
    const map: Partial<Record<GatewayProtocolKind, GatewayProtocolAvailabilityDTO>> = {};
    for (const p of protocols) map[p.protocol] = p;
    return map;
  }, [protocols]);
  const counts = summaryQuery.data?.counts;
  const effectiveProfile = summaryQuery.data?.deploymentProfile ?? status.deploymentProfile;
  const snapshots = snapshotsQuery.data?.snapshots ?? [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Protocol Gateways</h1>
          <p className="text-sm text-muted-foreground">
            Mount PlaneFS buckets over FUSE, WebDAV (HTTPS), NFSv3 + TLS, SMB 3.1.1, and iSCSI block LUNs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="font-mono text-xs">
            {deploymentProfileLabel(effectiveProfile)}
          </Badge>
          <Button variant="outline" size="sm" onClick={refreshAll} disabled={isRefreshing}>
            <RefreshCwIcon className={isRefreshing ? "size-3.5 animate-spin" : "size-3.5"} />
            Refresh
          </Button>
        </div>
      </div>

      {/* Deployment Compatibility Overview Strip */}
      {summaryQuery.isLoading ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <Card key={i}>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Skeleton className="h-4 w-28" />
                  <Skeleton className="h-5 w-24 rounded-full" />
                </div>
                <Skeleton className="mt-2 h-3.5 w-20" />
              </CardHeader>
              <CardContent className="space-y-2">
                <Skeleton className="h-3.5 w-full" />
                <Skeleton className="h-3.5 w-5/6" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : summaryQuery.isError ? (
        <Alert variant="destructive">
          <AlertTriangleIcon className="size-4" />
          <AlertTitle>Unable to load protocol gateway matrix</AlertTitle>
          <AlertDescription>
            {summaryQuery.error instanceof Error
              ? summaryQuery.error.message
              : "Check gateway permissions or server connectivity."}
          </AlertDescription>
        </Alert>
      ) : (
        <div className="planefs-stagger grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
          {protocols.map((proto) => {
            const meta = PROTOCOL_META[proto.protocol];
            const Icon = meta.icon;
            const portLabel =
              proto.protocol === "webdav"
                ? "/_planefs/dav/*"
                : proto.defaultPort
                  ? `:${proto.defaultPort}`
                  : "443 HTTPS";
            const isSelected = activeTab === meta.tab;

            let metricPill: string | null = null;
            if (counts) {
              const webdavTotal = webdavPagination?.total ?? webdavCreds.length;
              const smbTotal = smbPagination?.total ?? smbCreds.length;
              if (proto.protocol === "webdav") {
                metricPill = `${webdavTotal} cred${webdavTotal === 1 ? "" : "s"}`;
              } else if (proto.protocol === "nfs") {
                metricPill = `${counts.nfsExports} export${counts.nfsExports === 1 ? "" : "s"}`;
              } else if (proto.protocol === "smb") {
                metricPill = `${smbTotal} share cred${smbTotal === 1 ? "" : "s"}`;
              } else if (proto.protocol === "iscsi") {
                metricPill = `${counts.iscsiLuns} LUN${counts.iscsiLuns === 1 ? "" : "s"} · ${counts.iscsiSnapshots} snap${counts.iscsiSnapshots === 1 ? "" : "s"}`;
              } else {
                metricPill = "Zero-VPS CLI";
              }
            }

            return (
              <Card
                key={proto.protocol}
                className={
                  isSelected
                    ? "flex min-w-0 flex-col justify-between ring-1 ring-ring/50 transition-shadow hover:ring-ring/70"
                    : "flex min-w-0 flex-col justify-between transition-shadow hover:ring-foreground/20"
                }
              >
                <CardHeader className="pb-2">
                  <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
                    <CardTitle className="flex min-w-0 items-center gap-2 text-sm font-semibold">
                      <Icon className={`size-4 shrink-0 ${meta.iconColor}`} />
                      <span className="truncate">{meta.label}</span>
                    </CardTitle>
                    <SupportStatusBadge level={proto.supported} protocol={proto.protocol} />
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    <Badge variant="secondary" className="h-4.5 max-w-full truncate px-1.5 font-mono text-[10px]">
                      {portLabel}
                    </Badge>
                    {metricPill && (
                      <Badge
                        variant="outline"
                        className="h-4.5 max-w-full truncate px-1.5 font-mono text-[10px] text-muted-foreground"
                      >
                        {metricPill}
                      </Badge>
                    )}
                    {proto.protocol === "webdav" && (
                      <Badge
                        variant="outline"
                        className="h-4.5 border-emerald-500/30 bg-emerald-500/8 px-1.5 font-mono text-[10px] text-emerald-600 dark:text-emerald-400"
                      >
                        CF Free · $0/mo
                      </Badge>
                    )}
                    {proto.requiresLocalNvmeWal && (
                      <Badge variant="outline" className="h-4.5 border-amber-500/30 px-1.5 font-mono text-[10px] text-amber-600 dark:text-amber-400">
                        NVMe WAL
                      </Badge>
                    )}
                  </div>
                </CardHeader>
                <CardContent className="flex min-w-0 flex-1 flex-col justify-between gap-3 text-xs">
                  <div className="min-w-0 space-y-1">
                    <p className="font-medium text-foreground/85 break-words">{proto.transportHint}</p>
                    <p className="leading-relaxed text-muted-foreground break-words">{proto.notes}</p>
                  </div>
                  <div className="flex items-center justify-end">
                    <Button
                      variant={isSelected ? "secondary" : "ghost"}
                      size="xs"
                      onClick={() => setActiveTab(meta.tab)}
                      className="max-w-full gap-1 text-xs"
                    >
                      <span className="truncate">{isSelected ? "Active Tab" : `Open ${meta.label}`}</span>
                      <ArrowRightIcon className="size-3 shrink-0" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* 5 Protocol Tabs */}
      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as GatewayProtocolKind)}>
        <TabsList className="flex-wrap">
          <TabsTrigger value="fuse">FUSE Mount</TabsTrigger>
          <TabsTrigger value="webdav">WebDAV (HTTPS) ({webdavPagination?.total ?? webdavCreds.length})</TabsTrigger>
          <TabsTrigger value="nfs">NFSv3 + TLS ({nfsPagination?.total ?? nfsExports.length})</TabsTrigger>
          <TabsTrigger value="smb">SMB 3.1.1 ({smbPagination?.total ?? smbCreds.length})</TabsTrigger>
          <TabsTrigger value="iscsi">iSCSI Block LUNs ({lunsPagination?.total ?? iscsiLuns.length})</TabsTrigger>
        </TabsList>

        {/* ===================================================================
            TAB 1: FUSE MOUNT (`planefs mount`)
           =================================================================== */}
        <TabsContent value="fuse" className="mt-4 space-y-4">
          <Alert className="border-sky-500/30 bg-sky-500/8">
            <ShieldCheckIcon className="size-4 text-sky-500" />
            <AlertTitle>Client-Side HTTPS Mount — Works Across All 4 Deployment Profiles</AlertTitle>
            <AlertDescription>
              <span className="font-mono text-xs text-foreground">planefs mount</span> authenticates via{" "}
              <span className="font-mono text-xs text-foreground">planefs login</span> (Better Auth Device Flow) and
              streams PFENC1-encrypted objects over standard HTTPS (<span className="font-mono text-xs">:443</span>).
              Works natively on <span className="font-medium text-foreground">Cloudflare Workers Free</span> with zero
              VPS sidecars or raw TCP ports required.
            </AlertDescription>
          </Alert>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <TerminalIcon className="size-4 text-sky-500" />
                Mount Command Generator
              </CardTitle>
              <CardDescription>
                Configure bucket, local disk cache strategy, and read-only mode to generate OS-native mount commands
                against <span className="font-mono text-xs">{endpoint}</span>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <div className="grid gap-4 md:grid-cols-3">
                <Field>
                  <FieldLabel>Target Bucket</FieldLabel>
                  <Select
                    value={effectiveFuseBucket}
                    items={bucketItems}
                    onValueChange={(v) => v && setFuseBucket(v)}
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
                  <FieldDescription>
                    {buckets.length === 0
                      ? "No buckets created yet — showing example bucket name."
                      : "Any bucket accessible in your active workspace."}
                  </FieldDescription>
                </Field>

                <Field>
                  <FieldLabel>Local Cache Mode</FieldLabel>
                  <Select
                    value={fuseCacheMode}
                    items={FUSE_CACHE_ITEMS}
                    onValueChange={(v) => v && setFuseCacheMode(v as FuseCacheMode)}
                  >
                    <SelectTrigger className="w-full text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="full">full — Read + Write Local Cache</SelectItem>
                      <SelectItem value="writes">writes — Write-Back Staging Only</SelectItem>
                      <SelectItem value="off">off — Direct Streaming (Zero Disk)</SelectItem>
                    </SelectContent>
                  </Select>
                  <FieldDescription>
                    <span className="font-mono">full</span> caches hot chunks locally;{" "}
                    <span className="font-mono">writes</span> stages uploads;{" "}
                    <span className="font-mono">off</span> streams directly.
                  </FieldDescription>
                </Field>

                <Field>
                  <FieldLabel>Access Mode</FieldLabel>
                  <div className="flex h-8 items-center justify-between rounded-lg border px-3">
                    <span className="text-xs font-medium">
                      {fuseReadOnly ? "Read-Only (--read-only)" : "Read / Write"}
                    </span>
                    <Switch checked={fuseReadOnly} onCheckedChange={setFuseReadOnly} />
                  </div>
                  <FieldDescription>
                    Mounts the local filesystem immutable to prevent accidental writes.
                  </FieldDescription>
                </Field>
              </div>

              <Separator />

              <div className="space-y-4">
                <CodeBlock
                  title={fuseSnippets.linux.title}
                  language={fuseSnippets.linux.language}
                  code={fuseSnippets.linux.code}
                />
                <CodeBlock
                  title={fuseSnippets.macos.title}
                  language={fuseSnippets.macos.language}
                  code={fuseSnippets.macos.code}
                />
                <CodeBlock
                  title={fuseSnippets.windows.title}
                  language={fuseSnippets.windows.language}
                  code={fuseSnippets.windows.code}
                />
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===================================================================
            TAB 2: WEBDAV (HTTPS / RFC 4918 CLASS 2)
           =================================================================== */}
        <TabsContent value="webdav" className="mt-4 space-y-4">
          <Alert className="border-emerald-500/30 bg-emerald-500/8">
            <GlobeIcon className="size-4 text-emerald-500" />
            <AlertTitle>Native HTTPS WebDAV (RFC 4918 Class 2) — Works Across All 4 Deployment Modes</AlertTitle>
            <AlertDescription>
              Served directly at <span className="font-mono text-xs text-foreground">/_planefs/dav/&lt;bucket&gt;/</span>{" "}
              over standard HTTPS (<span className="font-mono text-xs">:443</span>) — including{" "}
              <span className="font-medium text-foreground">Cloudflare Workers Free ($0/mo, zero VPS)</span>. Mount
              natively in macOS Finder (<span className="font-mono text-xs">Cmd+K</span>), Windows Explorer, Linux{" "}
              <span className="font-mono text-xs">davfs2</span>, Infuse, VLC, Kodi, Obsidian, Zotero, and{" "}
              <span className="font-mono text-xs">rclone</span> with zero kernel extensions.
            </AlertDescription>
          </Alert>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-muted-foreground">
              HTTPS Basic Auth credentials scoped per bucket &amp; prefix. Only <span className="font-mono">pfk2</span>
              -wrapped salted SHA-256 verifiers are stored; plaintext passwords are discarded immediately.
            </div>
            <Button
              size="sm"
              onClick={() => {
                setRevealedWebdav(null);
                setWebdavBucket(buckets[0]?.name ?? "");
                setCreateWebdavOpen(true);
              }}
            >
              <PlusIcon className="size-4" />
              Create WebDAV Credential
            </Button>
          </div>

          {webdavCredsQuery.isLoading ? (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Username &amp; Label</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>CIDRs</TableHead>
                    <TableHead>Mode</TableHead>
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
                          <Skeleton className="h-3 w-40" />
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-4 w-28" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-24 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-20 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-6 rounded-md" /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>
          ) : webdavCreds.length === 0 ? (
            <Card>
              <CardContent className="py-10">
                <Empty>
                  <EmptyMedia variant="icon">
                    <GlobeIcon />
                  </EmptyMedia>
                  <EmptyHeader>
                    <EmptyTitle>No WebDAV credentials yet</EmptyTitle>
                    <EmptyDescription>
                      Create a scoped WebDAV credential to mount buckets over HTTPS in macOS Finder, Windows Explorer,
                      Linux davfs2, Infuse, VLC, or Obsidian — zero VPS required.
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setRevealedWebdav(null);
                        setWebdavBucket(buckets[0]?.name ?? "");
                        setCreateWebdavOpen(true);
                      }}
                    >
                      <PlusIcon className="size-4" />
                      Create WebDAV Credential
                    </Button>
                  </EmptyContent>
                </Empty>
              </CardContent>
            </Card>
          ) : (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Username &amp; Label</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>CIDRs</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Revoke</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {webdavCreds.map((cred) => {
                    const credMountUrl = buildWebdavUrl(endpoint, cred.bucket);
                    return (
                      <TableRow key={cred.id}>
                        <TableCell>
                          <div className="font-medium">{cred.label}</div>
                          <div className="flex items-center gap-1 font-mono text-xs text-muted-foreground">
                            <span>{cred.username}</span>
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label="Copy WebDAV username"
                              onClick={() => {
                                void copyToClipboard(cred.username);
                                toast.success("Copied WebDAV username");
                              }}
                            >
                              <CopyIcon className="size-3" />
                            </Button>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1 font-mono text-xs">
                            <span>{cred.bucket}</span>
                            <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                              {cred.prefix}
                            </Badge>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label="Copy WebDAV mount URL"
                                    onClick={() => {
                                      void copyToClipboard(credMountUrl);
                                      toast.success("Copied WebDAV mount URL");
                                    }}
                                  />
                                }
                              >
                                <GlobeIcon className="size-3 text-cyan-500" />
                              </TooltipTrigger>
                              <TooltipContent className="font-mono text-[11px]">{credMountUrl}</TooltipContent>
                            </Tooltip>
                          </div>
                        </TableCell>
                        <TableCell>
                          <CidrBadges cidrs={cred.allowedCidrs} />
                        </TableCell>
                        <TableCell>
                          {cred.readOnly ? (
                            <Badge variant="outline" className="font-mono text-[10px]">
                              RO Class 1
                            </Badge>
                          ) : (
                            <Badge
                              variant="secondary"
                              className="border border-emerald-500/25 bg-emerald-500/10 font-mono text-[10px] text-emerald-600 dark:text-emerald-400"
                            >
                              RW Class 2
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={cred.enabled}
                            onCheckedChange={(v) => void handleToggleCredential(cred, v)}
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label="Revoke WebDAV credential"
                            onClick={() => setRevokeCredTarget(cred)}
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              {webdavPagination && (
                <DataPagination
                  page={webdavPagination.page}
                  pageSize={webdavPagination.pageSize}
                  total={webdavPagination.total}
                  totalPages={webdavPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="WebDAV credentials"
                  isFetching={webdavCredsQuery.isFetching}
                  onPageChange={setWebdavPage}
                  onPageSizeChange={(sz) => {
                    setWebdavPageSize(sz);
                    setWebdavPage(1);
                  }}
                />
              )}
            </Card>
          )}

          {/* Interactive WebDAV Connection Snippets */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <GlobeIcon className="size-4 text-cyan-500" />
                    Connect via WebDAV (HTTPS)
                  </CardTitle>
                  <CardDescription>
                    Copy-ready connection recipes for macOS Finder (<span className="font-mono">Cmd+K</span>), Windows
                    Explorer (<span className="font-mono">net use</span>), Linux{" "}
                    <span className="font-mono">davfs2</span> / <span className="font-mono">rclone</span>, and media &amp;
                    sync apps.
                  </CardDescription>
                </div>
                <div className="grid w-full gap-2 sm:w-auto sm:grid-cols-2">
                  <div className="sm:w-48">
                    <Select
                      value={effectiveWebdavBucket}
                      items={bucketItems}
                      onValueChange={(v) => {
                        if (!v) return;
                        setWebdavSnippetBucket(v);
                        const match =
                          webdavCreds.find((c) => c.bucket === v && c.enabled) ??
                          webdavCreds.find((c) => c.bucket === v);
                        setWebdavSnippetCredId(match?.id ?? "");
                      }}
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
                  </div>
                  <div className="sm:w-56">
                    <Select
                      value={selectedWebdavCred?.id ?? "__example__"}
                      items={webdavCredSelectItems}
                      onValueChange={(v) => {
                        if (!v) return;
                        if (v === "__example__") {
                          setWebdavSnippetCredId("");
                          return;
                        }
                        setWebdavSnippetCredId(v);
                        const cred = webdavCreds.find((c) => c.id === v);
                        if (cred) setWebdavSnippetBucket(cred.bucket);
                      }}
                    >
                      <SelectTrigger className="w-full font-mono text-xs">
                        <SelectValue placeholder="Select credential" />
                      </SelectTrigger>
                      <SelectContent>
                        {webdavCreds.map((c) => (
                          <SelectItem key={c.id} value={c.id}>
                            {c.username} ({c.label})
                          </SelectItem>
                        ))}
                        <SelectItem value="__example__">pfs_dav_username (Example)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/40 px-3 py-2">
                <div className="flex min-w-0 items-center gap-2 font-mono text-xs">
                  <Badge variant="secondary" className="h-4.5 shrink-0 px-1.5 font-mono text-[10px]">
                    WebDAV URL
                  </Badge>
                  <span className="truncate text-foreground">{effectiveWebdavUrl}</span>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => {
                    void copyToClipboard(effectiveWebdavUrl);
                    toast.success("Copied WebDAV mount URL");
                  }}
                >
                  <CopyIcon className="size-3" />
                  Copy URL
                </Button>
              </div>

              <Tabs defaultValue="macos">
                <TabsList className="flex-wrap">
                  <TabsTrigger value="macos">macOS Finder</TabsTrigger>
                  <TabsTrigger value="windows">Windows Explorer</TabsTrigger>
                  <TabsTrigger value="linux">Linux (davfs2 / rclone)</TabsTrigger>
                  <TabsTrigger value="mediaSync">Infuse / VLC / Obsidian</TabsTrigger>
                </TabsList>
                <TabsContent value="macos" className="mt-3">
                  <CodeBlock
                    title={webdavSnippets.macos.title}
                    language={webdavSnippets.macos.language}
                    code={webdavSnippets.macos.code}
                  />
                </TabsContent>
                <TabsContent value="windows" className="mt-3">
                  <CodeBlock
                    title={webdavSnippets.windows.title}
                    language={webdavSnippets.windows.language}
                    code={webdavSnippets.windows.code}
                  />
                </TabsContent>
                <TabsContent value="linux" className="mt-3">
                  <CodeBlock
                    title={webdavSnippets.linux.title}
                    language={webdavSnippets.linux.language}
                    code={webdavSnippets.linux.code}
                  />
                </TabsContent>
                <TabsContent value="mediaSync" className="mt-3">
                  <CodeBlock
                    title={webdavSnippets.mediaSync.title}
                    language={webdavSnippets.mediaSync.language}
                    code={webdavSnippets.mediaSync.code}
                  />
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===================================================================
            TAB 3: NFSv3 + RFC 9289 TLS
           =================================================================== */}
        <TabsContent value="nfs" className="mt-4 space-y-4">
          {protocolByKind.nfs?.supported === "requires_vps_or_docker" && (
            <Alert className="border-amber-500/35 bg-amber-500/8">
              <AlertTriangleIcon className="size-4 text-amber-500" />
              <AlertTitle>VPS or Self-Hosted Docker Gateway Required for TCP/2049</AlertTitle>
              <AlertDescription className="text-xs">
                You can configure NFS exports and pin mTLS certificates now. To serve TCP/2049 mounts, attach a VPS
                processor node or run <span className="font-mono text-foreground">docker compose --profile nfs up -d</span>.
              </AlertDescription>
            </Alert>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-muted-foreground">
              POSIX NFSv3 exports on TCP/2049 with RFC 9289 TLS 1.3 transport security, squash policies, and CIDR allowlists.
            </div>
            <Button
              size="sm"
              onClick={() => {
                setNfsBucket(buckets[0]?.name ?? "");
                setCreateNfsOpen(true);
              }}
            >
              <PlusIcon className="size-4" />
              New NFS Export
            </Button>
          </div>

          {nfsExportsQuery.isLoading ? (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Export Path</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>Security</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {Array.from({ length: 3 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell>
                        <div className="space-y-1.5">
                          <Skeleton className="h-4 w-36" />
                          <Skeleton className="h-3 w-24" />
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-4 w-28" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-44 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-12 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-7 w-20 rounded-md" /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>
          ) : nfsExports.length === 0 ? (
            <Card>
              <CardContent className="py-10">
                <Empty>
                  <EmptyMedia variant="icon">
                    <ServerIcon />
                  </EmptyMedia>
                  <EmptyHeader>
                    <EmptyTitle>No NFS exports configured</EmptyTitle>
                    <EmptyDescription>
                      Create an NFSv3 + RFC 9289 TLS export to mount buckets on Linux, macOS, Proxmox VE, or Kubernetes.
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setNfsBucket(buckets[0]?.name ?? "");
                        setCreateNfsOpen(true);
                      }}
                    >
                      <PlusIcon className="size-4" />
                      New NFS Export
                    </Button>
                  </EmptyContent>
                </Empty>
              </CardContent>
            </Card>
          ) : (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Export Path</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>Security</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {nfsExports.map((exp) => (
                    <TableRow key={exp.id}>
                      <TableCell>
                        <div className="flex items-center gap-1 font-mono text-xs font-medium">
                          <span>{exp.exportPath}</span>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label="Copy export path"
                            onClick={() => {
                              void copyToClipboard(exp.exportPath);
                              toast.success("Copied export path");
                            }}
                          >
                            <CopyIcon className="size-3" />
                          </Button>
                        </div>
                        <div className="text-xs text-muted-foreground">{exp.name}</div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1 font-mono text-xs">
                          <span>{exp.bucket}</span>
                          <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                            {exp.prefix}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          {exp.requireTls ? (
                            <Badge
                              variant="outline"
                              className="border-emerald-500/30 bg-emerald-500/10 text-[10px] text-emerald-600 dark:text-emerald-400"
                            >
                              <LockIcon className="size-2.5" />
                              TLS 1.3 Required
                            </Badge>
                          ) : (
                            <Badge
                              variant="outline"
                              className="border-amber-500/35 bg-amber-500/10 text-[10px] text-amber-600 dark:text-amber-400"
                            >
                              Plain TCP
                            </Badge>
                          )}
                          <Badge variant="outline" className="font-mono text-[10px]">
                            {exp.squashMode}
                          </Badge>
                          <CidrBadges cidrs={exp.allowedCidrs} />
                          {exp.portmapCompat && (
                            <Badge variant="secondary" className="font-mono text-[10px]">
                              PORTMAP :111
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={exp.readOnly ? "outline" : "secondary"} className="font-mono text-[10px]">
                          {exp.readOnly ? "RO" : "RW"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={exp.enabled}
                          onCheckedChange={(v) => void handleToggleNfsExport(exp, v)}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="outline"
                                  size="xs"
                                  onClick={() => setNfsMountTarget(exp)}
                                />
                              }
                            >
                              <TerminalIcon className="size-3" />
                              Mount
                            </TooltipTrigger>
                            <TooltipContent>View Linux, macOS, Proxmox &amp; K8s mount snippets</TooltipContent>
                          </Tooltip>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label="Delete NFS export"
                            onClick={() => setDeleteNfsTarget(exp)}
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {nfsPagination && (
                <DataPagination
                  page={nfsPagination.page}
                  pageSize={nfsPagination.pageSize}
                  total={nfsPagination.total}
                  totalPages={nfsPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="NFS exports"
                  isFetching={nfsExportsQuery.isFetching}
                  onPageChange={setNfsPage}
                  onPageSizeChange={(sz) => {
                    setNfsPageSize(sz);
                    setNfsPage(1);
                  }}
                />
              )}
            </Card>
          )}

          {/* Collapsible NFS mTLS Client Certificates */}
          <Collapsible open={mtlsSectionOpen} onOpenChange={setMtlsSectionOpen}>
            <Card className="overflow-hidden py-0">
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
                <CollapsibleTrigger
                  render={
                    <Button variant="ghost" size="sm" className="-ml-2 gap-2 px-2 font-medium" />
                  }
                >
                  {mtlsSectionOpen ? (
                    <ChevronDownIcon className="size-4 text-muted-foreground" />
                  ) : (
                    <ChevronRightIcon className="size-4 text-muted-foreground" />
                  )}
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  <span>NFS mTLS Client Certificates</span>
                  <Badge variant="secondary" className="h-4.5 px-1.5 font-mono text-[10px]">
                    {mtlsPagination?.total ?? nfsMtlsCreds.length}
                  </Badge>
                </CollapsibleTrigger>
                <Button
                  size="xs"
                  variant="outline"
                  onClick={() => {
                    setMtlsBucket(buckets[0]?.name ?? "");
                    setCreateMtlsOpen(true);
                  }}
                >
                  <PlusIcon className="size-3.5" />
                  Add mTLS Certificate
                </Button>
              </div>
              <CollapsibleContent>
                <Separator />
                {nfsMtlsCredsQuery.isLoading ? (
                  <div className="space-y-2 p-4">
                    <Skeleton className="h-8 w-full" />
                    <Skeleton className="h-8 w-full" />
                  </div>
                ) : nfsMtlsCreds.length === 0 ? (
                  <div className="px-4 py-6 text-center text-xs text-muted-foreground">
                    No client certificates pinned yet. Pin a client X.509 SHA-256 fingerprint to authenticate Linux{" "}
                    <span className="font-mono">xprtsec=mtls</span> mounts.
                  </div>
                ) : (
                  <>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Label &amp; Identity</TableHead>
                        <TableHead>Bucket &amp; Prefix</TableHead>
                        <TableHead>SHA-256 Fingerprint</TableHead>
                        <TableHead>Mode</TableHead>
                        <TableHead>Enabled</TableHead>
                        <TableHead className="text-right">Revoke</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {nfsMtlsCreds.map((cred) => {
                        const fp = cred.certFingerprintSha256 || "";
                        return (
                          <TableRow key={cred.id}>
                            <TableCell>
                              <div className="font-medium">{cred.label}</div>
                              <div className="font-mono text-xs text-muted-foreground">{cred.username}</div>
                            </TableCell>
                            <TableCell>
                              <div className="flex flex-wrap items-center gap-1 font-mono text-xs">
                                <span>{cred.bucket}</span>
                                <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                                  {cred.prefix}
                                </Badge>
                              </div>
                            </TableCell>
                            <TableCell>
                              <div className="flex items-center gap-1 font-mono text-xs">
                                <Tooltip>
                                  <TooltipTrigger
                                    render={
                                      <span className="cursor-help text-muted-foreground">
                                        {fp ? `${fp.slice(0, 16)}…${fp.slice(-8)}` : "—"}
                                      </span>
                                    }
                                  />
                                  <TooltipContent className="max-w-sm break-all font-mono text-[11px]">
                                    {fp}
                                  </TooltipContent>
                                </Tooltip>
                                {fp && (
                                  <Button
                                    variant="ghost"
                                    size="icon-xs"
                                    aria-label="Copy SHA-256 fingerprint"
                                    onClick={() => {
                                      void copyToClipboard(fp);
                                      toast.success("Copied SHA-256 fingerprint");
                                    }}
                                  >
                                    <CopyIcon className="size-3" />
                                  </Button>
                                )}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant={cred.readOnly ? "outline" : "secondary"} className="font-mono text-[10px]">
                                {cred.readOnly ? "RO" : "RW"}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <Switch
                                checked={cred.enabled}
                                onCheckedChange={(v) => void handleToggleCredential(cred, v)}
                              />
                            </TableCell>
                            <TableCell className="text-right">
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label="Revoke mTLS certificate"
                                onClick={() => setRevokeCredTarget(cred)}
                              >
                                <Trash2Icon className="size-3.5 text-destructive" />
                              </Button>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                  {mtlsPagination && (
                    <DataPagination
                      compact
                      page={mtlsPagination.page}
                      pageSize={mtlsPagination.pageSize}
                      total={mtlsPagination.total}
                      totalPages={mtlsPagination.totalPages}
                      itemLabel="mTLS certificates"
                      isFetching={nfsMtlsCredsQuery.isFetching}
                      onPageChange={setMtlsPage}
                      onPageSizeChange={(sz) => {
                        setMtlsPageSize(sz);
                        setMtlsPage(1);
                      }}
                    />
                  )}
                  </>
                )}
              </CollapsibleContent>
            </Card>
          </Collapsible>

          {/* Copy-Ready NFS Client Recipes */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <TerminalIcon className="size-4 text-emerald-500" />
                    NFSv3 Client Mount Commands
                  </CardTitle>
                  <CardDescription>
                    Copy-ready snippets for Linux (RFC 9289 mTLS), macOS, Proxmox VE, and Kubernetes PersistentVolume.
                  </CardDescription>
                </div>
                <div className="w-full sm:w-64">
                  <Select
                    value={selectedNfsForSnippet?.id ?? "__example__"}
                    items={nfsExportSelectItems}
                    onValueChange={(v) => v && v !== "__example__" && setNfsSnippetExportId(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select export" />
                    </SelectTrigger>
                    <SelectContent>
                      {nfsExports.length === 0 ? (
                        <SelectItem value="__example__">/exports/media (Example)</SelectItem>
                      ) : (
                        nfsExports.map((exp) => (
                          <SelectItem key={exp.id} value={exp.id}>
                            {exp.exportPath} ({exp.name})
                          </SelectItem>
                        ))
                      )}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <Tabs defaultValue="linux">
                <TabsList className="flex-wrap">
                  <TabsTrigger value="linux">Linux (mTLS)</TabsTrigger>
                  <TabsTrigger value="macos">macOS</TabsTrigger>
                  <TabsTrigger value="proxmox">Proxmox VE</TabsTrigger>
                  <TabsTrigger value="kubernetes">Kubernetes PV YAML</TabsTrigger>
                </TabsList>
                <TabsContent value="linux" className="mt-3">
                  <CodeBlock
                    title={inlineNfsSnippets.linux.title}
                    language={inlineNfsSnippets.linux.language}
                    code={inlineNfsSnippets.linux.code}
                  />
                </TabsContent>
                <TabsContent value="macos" className="mt-3">
                  <CodeBlock
                    title={inlineNfsSnippets.macos.title}
                    language={inlineNfsSnippets.macos.language}
                    code={inlineNfsSnippets.macos.code}
                  />
                </TabsContent>
                <TabsContent value="proxmox" className="mt-3">
                  <CodeBlock
                    title={inlineNfsSnippets.proxmox.title}
                    language={inlineNfsSnippets.proxmox.language}
                    code={inlineNfsSnippets.proxmox.code}
                  />
                </TabsContent>
                <TabsContent value="kubernetes" className="mt-3">
                  <CodeBlock
                    title={inlineNfsSnippets.kubernetes.title}
                    language={inlineNfsSnippets.kubernetes.language}
                    code={inlineNfsSnippets.kubernetes.code}
                  />
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===================================================================
            TAB 3: SMB 3.1.1 SHARES
           =================================================================== */}
        <TabsContent value="smb" className="mt-4 space-y-4">
          {protocolByKind.smb?.supported === "requires_vps_or_docker" && (
            <Alert className="border-amber-500/35 bg-amber-500/8">
              <AlertTriangleIcon className="size-4 text-amber-500" />
              <AlertTitle>VPS or Self-Hosted Docker Gateway Required for TCP/445</AlertTitle>
              <AlertDescription className="text-xs">
                You can mint and manage SMB credentials now. To accept SMB 3.1.1 connections, attach a VPS gateway or
                start <span className="font-mono text-foreground">docker compose --profile smb up -d planefs-smb</span>.
              </AlertDescription>
            </Alert>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-muted-foreground">
              SMB 3.1.1 AES-256-GCM encrypted shares. Only <span className="font-mono">pfk2</span>-wrapped NT hashes are
              persisted; plaintext passwords are discarded immediately.
            </div>
            <Button
              size="sm"
              onClick={() => {
                setRevealedSmb(null);
                setSmbBucket(buckets[0]?.name ?? "");
                setCreateSmbOpen(true);
              }}
            >
              <PlusIcon className="size-4" />
              Create SMB Credential
            </Button>
          </div>

          {smbCredsQuery.isLoading ? (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Username &amp; Label</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>CIDRs</TableHead>
                    <TableHead>Mode</TableHead>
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
                          <Skeleton className="h-3 w-40" />
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-4 w-28" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-24 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-12 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-6 rounded-md" /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>
          ) : smbCreds.length === 0 ? (
            <Card>
              <CardContent className="py-10">
                <Empty>
                  <EmptyMedia variant="icon">
                    <NetworkIcon />
                  </EmptyMedia>
                  <EmptyHeader>
                    <EmptyTitle>No SMB 3.1.1 credentials yet</EmptyTitle>
                    <EmptyDescription>
                      Mint an SMB share credential to mount PlaneFS natively in Windows Explorer, macOS Finder, iOS Files, or Linux CIFS.
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setRevealedSmb(null);
                        setSmbBucket(buckets[0]?.name ?? "");
                        setCreateSmbOpen(true);
                      }}
                    >
                      <PlusIcon className="size-4" />
                      Create SMB Credential
                    </Button>
                  </EmptyContent>
                </Empty>
              </CardContent>
            </Card>
          ) : (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Username &amp; Label</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>CIDRs</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Revoke</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {smbCreds.map((cred) => (
                    <TableRow key={cred.id}>
                      <TableCell>
                        <div className="font-medium">{cred.label}</div>
                        <div className="flex items-center gap-1 font-mono text-xs text-muted-foreground">
                          <span>{cred.username}</span>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label="Copy SMB username"
                            onClick={() => {
                              void copyToClipboard(cred.username);
                              toast.success("Copied SMB username");
                            }}
                          >
                            <CopyIcon className="size-3" />
                          </Button>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1 font-mono text-xs">
                          <span>{cred.bucket}</span>
                          <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                            {cred.prefix}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell>
                        <CidrBadges cidrs={cred.allowedCidrs} />
                      </TableCell>
                      <TableCell>
                        <Badge variant={cred.readOnly ? "outline" : "secondary"} className="font-mono text-[10px]">
                          {cred.readOnly ? "RO" : "RW"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={cred.enabled}
                          onCheckedChange={(v) => void handleToggleCredential(cred, v)}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label="Revoke SMB credential"
                          onClick={() => setRevokeCredTarget(cred)}
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {smbPagination && (
                <DataPagination
                  page={smbPagination.page}
                  pageSize={smbPagination.pageSize}
                  total={smbPagination.total}
                  totalPages={smbPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="SMB credentials"
                  isFetching={smbCredsQuery.isFetching}
                  onPageChange={setSmbPage}
                  onPageSizeChange={(sz) => {
                    setSmbPageSize(sz);
                    setSmbPage(1);
                  }}
                />
              )}
            </Card>
          )}

          {/* SMB Client Snippets + Docker Startup */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <TerminalIcon className="size-4 text-violet-500" />
                    Connect to SMB 3.1.1 Shares
                  </CardTitle>
                  <CardDescription>
                    Pre-filled for Windows 11 24H2 (including <span className="font-mono">/TCPPORT:1445</span>), macOS
                    Finder, iOS Files, Linux CIFS, and Docker <span className="font-mono">--profile smb</span>.
                  </CardDescription>
                </div>
                <div className="w-full sm:w-72">
                  <Select
                    value={selectedSmbForSnippet?.id ?? "__example__"}
                    items={smbCredSelectItems}
                    onValueChange={(v) => v && v !== "__example__" && setSmbSnippetCredId(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select SMB credential" />
                    </SelectTrigger>
                    <SelectContent>
                      {smbCreds.length === 0 ? (
                        <SelectItem value="__example__">
                          pfs_smb_username → {defaultBucket}
                        </SelectItem>
                      ) : (
                        smbCreds.map((c) => (
                          <SelectItem key={c.id} value={c.id}>
                            {c.username} → {c.bucket} ({c.label})
                          </SelectItem>
                        ))
                      )}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <Tabs defaultValue="windows">
                <TabsList className="flex-wrap">
                  <TabsTrigger value="windows">Windows 11 24H2</TabsTrigger>
                  <TabsTrigger value="macosIos">macOS Finder &amp; iOS Files</TabsTrigger>
                  <TabsTrigger value="linux">Linux (mount.cifs)</TabsTrigger>
                  <TabsTrigger value="docker">Docker (--profile smb)</TabsTrigger>
                </TabsList>
                <TabsContent value="windows" className="mt-3">
                  <CodeBlock
                    title={smbSnippets.windows.title}
                    language={smbSnippets.windows.language}
                    code={smbSnippets.windows.code}
                  />
                </TabsContent>
                <TabsContent value="macosIos" className="mt-3">
                  <CodeBlock
                    title={smbSnippets.macosIos.title}
                    language={smbSnippets.macosIos.language}
                    code={smbSnippets.macosIos.code}
                  />
                </TabsContent>
                <TabsContent value="linux" className="mt-3">
                  <CodeBlock
                    title={smbSnippets.linux.title}
                    language={smbSnippets.linux.language}
                    code={smbSnippets.linux.code}
                  />
                </TabsContent>
                <TabsContent value="docker" className="mt-3">
                  <CodeBlock
                    title={smbSnippets.docker.title}
                    language={smbSnippets.docker.language}
                    code={smbSnippets.docker.code}
                  />
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===================================================================
            TAB 4: iSCSI BLOCK LUNs
           =================================================================== */}
        <TabsContent value="iscsi" className="mt-4 space-y-5">
          {/* Prominent Workload Safety Alert */}
          <Alert className="border-amber-500/40 bg-amber-500/10">
            <AlertTriangleIcon className="size-4 text-amber-500" />
            <AlertTitle className="text-amber-700 dark:text-amber-400">
              iSCSI Block Storage — Workload &amp; Local NVMe WAL Guidance
            </AlertTitle>
            <AlertDescription className="mt-1 space-y-1 text-xs leading-relaxed text-foreground/85">
              <div>
                <span className="font-semibold text-emerald-600 dark:text-emerald-400">Great for:</span> Backup targets
                (Proxmox PBS, Veeam, Time Machine), cold/warm archives, and read-mostly media or game libraries.
              </div>
              <div>
                <span className="font-semibold text-destructive">Do NOT use for:</span> Live OLTP databases (PostgreSQL,
                MySQL) or high-IOPS VM boot disks where sub-millisecond random sync writes are required.
              </div>
              <div>
                <span className="font-semibold text-amber-600 dark:text-amber-400">Durability requirement:</span>{" "}
                Read-Write LUNs require a persistent local NVMe/SSD Write-Ahead Log (WAL) on your gateway node and
                enforce strict single-writer lease fencing.
              </div>
            </AlertDescription>
          </Alert>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-muted-foreground">
              RFC 7143 iSCSI targets backed by 64 KiB PFENC1-aligned slabs, exclusive writer leases, and O(1) CoW snapshots.
            </div>
            <Button
              size="sm"
              onClick={() => {
                setLunBucket(buckets[0]?.name ?? "");
                setCreateLunOpen(true);
              }}
            >
              <PlusIcon className="size-4" />
              Create iSCSI LUN
            </Button>
          </div>

          {iscsiLunsQuery.isLoading ? (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name &amp; IQN</TableHead>
                    <TableHead>Backing Bucket &amp; Size</TableHead>
                    <TableHead>Writer Lease &amp; WAL Telemetry</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {Array.from({ length: 3 }).map((_, i) => (
                    <TableRow key={i}>
                      <TableCell>
                        <div className="space-y-1.5">
                          <Skeleton className="h-4 w-36" />
                          <Skeleton className="h-3 w-52" />
                        </div>
                      </TableCell>
                      <TableCell><Skeleton className="h-4 w-32" /></TableCell>
                      <TableCell><Skeleton className="h-6 w-44" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-24 rounded-full" /></TableCell>
                      <TableCell><Skeleton className="h-5 w-9 rounded-full" /></TableCell>
                      <TableCell className="text-right"><Skeleton className="ml-auto h-7 w-24 rounded-md" /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Card>
          ) : iscsiLuns.length === 0 ? (
            <Card>
              <CardContent className="py-10">
                <Empty>
                  <EmptyMedia variant="icon">
                    <HardDriveIcon />
                  </EmptyMedia>
                  <EmptyHeader>
                    <EmptyTitle>No iSCSI block LUNs provisioned</EmptyTitle>
                    <EmptyDescription>
                      Provision a thin-backed iSCSI LUN with 64 KiB PFENC1 encryption alignment and O(1) copy-on-write snapshots.
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setLunBucket(buckets[0]?.name ?? "");
                        setCreateLunOpen(true);
                      }}
                    >
                      <PlusIcon className="size-4" />
                      Create iSCSI LUN
                    </Button>
                  </EmptyContent>
                </Empty>
              </CardContent>
            </Card>
          ) : (
            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name &amp; IQN</TableHead>
                    <TableHead>Backing Bucket &amp; Size</TableHead>
                    <TableHead>Writer Lease &amp; WAL Telemetry</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {iscsiLuns.map((lun) => {
                    const leaseLive = isLeaseLive(lun);
                    const walPct = Math.min(100, Math.max(0, Math.round(lun.telemetry.walUtilizationPct)));
                    return (
                      <TableRow key={lun.id}>
                        <TableCell>
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium">{lun.name}</span>
                            <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                              LUN #{lun.lunNumber}
                            </Badge>
                          </div>
                          <div className="mt-0.5 flex items-center gap-1 font-mono text-[11px] text-muted-foreground">
                            <span className="max-w-[240px] truncate">{lun.iqn}</span>
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label="Copy IQN"
                              onClick={() => {
                                void copyToClipboard(lun.iqn);
                                toast.success("Copied target IQN");
                              }}
                            >
                              <CopyIcon className="size-3" />
                            </Button>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1.5 font-mono text-xs font-medium tabular-nums">
                            <span>{formatGiB(lun.sizeBytes)}</span>
                            <span className="text-muted-foreground">·</span>
                            <span>{lun.bucket}</span>
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1">
                            <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                              64 KiB PFENC1
                            </Badge>
                            <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                              {lun.logicalBlockSize}B LBA
                            </Badge>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="min-w-[190px] space-y-1.5">
                            <div className="flex items-center justify-between gap-2 text-[11px]">
                              {leaseLive ? (
                                <Tooltip>
                                  <TooltipTrigger
                                    render={
                                      <Badge
                                        variant="outline"
                                        className="max-w-[140px] truncate border-emerald-500/30 bg-emerald-500/10 font-mono text-[10px] text-emerald-600 dark:text-emerald-400"
                                      >
                                        Leased: {lun.activeInitiatorIqn}
                                      </Badge>
                                    }
                                  />
                                  <TooltipContent className="font-mono text-[11px]">
                                    Writer: {lun.activeInitiatorIqn} · expires {formatDate(lun.activeLeaseExpiresAt)}
                                  </TooltipContent>
                                </Tooltip>
                              ) : (
                                <span className="text-muted-foreground">Lease idle</span>
                              )}
                              <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px] tabular-nums">
                                gen {lun.generation}
                              </Badge>
                            </div>
                            <Progress value={walPct} className="gap-0" />
                            <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground tabular-nums">
                              <span>Dirty {formatBytes(lun.telemetry.dirtyBytes, 0)}</span>
                              <span>WAL {walPct}%</span>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell>
                          {lun.readOnly ? (
                            <Badge variant="outline" className="font-mono text-[10px]">
                              RO
                            </Badge>
                          ) : (
                            <Badge
                              variant="secondary"
                              className="border border-amber-500/25 bg-amber-500/10 font-mono text-[10px] text-amber-600 dark:text-amber-400"
                            >
                              {lun.walRequired ? "RW + NVMe WAL" : "RW"}
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={lun.enabled}
                            onCheckedChange={(v) => void handleToggleIscsiLun(lun, v)}
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1">
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="outline"
                                    size="xs"
                                    onClick={() => {
                                      setNewSnapshotName("");
                                      setSnapshotsLunId(lun.id);
                                    }}
                                  />
                                }
                              >
                                <CameraIcon className="size-3" />
                                Snapshots
                              </TooltipTrigger>
                              <TooltipContent>Manage O(1) copy-on-write snapshots</TooltipContent>
                            </Tooltip>
                            <Tooltip>
                              <TooltipTrigger
                                render={
                                  <Button
                                    variant="outline"
                                    size="xs"
                                    onClick={() => setConnectLunTarget(lun)}
                                  />
                                }
                              >
                                <TerminalIcon className="size-3" />
                                Connect
                              </TooltipTrigger>
                              <TooltipContent>View Linux, Windows &amp; Proxmox connect commands</TooltipContent>
                            </Tooltip>
                            <DropdownMenu>
                              <DropdownMenuTrigger
                                render={
                                  <Button variant="ghost" size="icon-xs" aria-label="More LUN actions" />
                                }
                              >
                                <MoreHorizontalIcon className="size-4" />
                              </DropdownMenuTrigger>
                              <DropdownMenuContent align="end">
                                <DropdownMenuItem
                                  onClick={() => {
                                    void copyToClipboard(lun.iqn);
                                    toast.success("Copied target IQN");
                                  }}
                                >
                                  <CopyIcon className="size-4" />
                                  <span>Copy Target IQN</span>
                                </DropdownMenuItem>
                                <DropdownMenuItem onClick={() => setConnectLunTarget(lun)}>
                                  <TerminalIcon className="size-4" />
                                  <span>Connect Commands</span>
                                </DropdownMenuItem>
                                <DropdownMenuItem
                                  onClick={() => {
                                    setNewSnapshotName("");
                                    setSnapshotsLunId(lun.id);
                                  }}
                                >
                                  <LayersIcon className="size-4" />
                                  <span>O(1) CoW Snapshots</span>
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem
                                  variant="destructive"
                                  onClick={() => setDeleteLunTarget(lun)}
                                >
                                  <Trash2Icon className="size-4" />
                                  <span>Delete LUN</span>
                                </DropdownMenuItem>
                              </DropdownMenuContent>
                            </DropdownMenu>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              {lunsPagination && (
                <DataPagination
                  page={lunsPagination.page}
                  pageSize={lunsPagination.pageSize}
                  total={lunsPagination.total}
                  totalPages={lunsPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="iSCSI LUNs"
                  isFetching={iscsiLunsQuery.isFetching}
                  onPageChange={setLunPage}
                  onPageSizeChange={(sz) => {
                    setLunPageSize(sz);
                    setLunPage(1);
                  }}
                />
              )}
            </Card>
          )}

          {/* iSCSI Mutual CHAP Credentials Section */}
          <Card className="overflow-hidden py-0">
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
              <div className="flex items-center gap-2">
                <KeyRoundIcon className="size-4 text-amber-500" />
                <div>
                  <div className="flex items-center gap-2 text-sm font-semibold">
                    <span>iSCSI Mutual CHAP Credentials</span>
                    <Badge variant="secondary" className="h-4.5 px-1.5 font-mono text-[10px]">
                      {chapPagination?.total ?? chapCreds.length}
                    </Badge>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Bidirectional RFC 7143 CHAP target &amp; initiator secrets wrapped under <span className="font-mono">pfk2</span>.
                  </p>
                </div>
              </div>
              <Button
                size="xs"
                variant="outline"
                onClick={() => {
                  setRevealedChap(null);
                  setChapBucket(buckets[0]?.name ?? "");
                  setCreateChapOpen(true);
                }}
              >
                <PlusIcon className="size-3.5" />
                Mint Mutual CHAP
              </Button>
            </div>
            <Separator />
            {chapCredsQuery.isLoading ? (
              <div className="space-y-2 p-4">
                <Skeleton className="h-8 w-full" />
                <Skeleton className="h-8 w-full" />
              </div>
            ) : chapCreds.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-muted-foreground">
                No Mutual CHAP credentials minted yet. Mint a pair of distinct target &amp; initiator secrets before connecting iSCSI initiators.
              </div>
            ) : (
              <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Username &amp; Label</TableHead>
                    <TableHead>Bucket &amp; Prefix</TableHead>
                    <TableHead>CIDRs</TableHead>
                    <TableHead>Mode</TableHead>
                    <TableHead>Enabled</TableHead>
                    <TableHead className="text-right">Revoke</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {chapCreds.map((cred) => (
                    <TableRow key={cred.id}>
                      <TableCell>
                        <div className="font-medium">{cred.label}</div>
                        <div className="flex items-center gap-1 font-mono text-xs text-muted-foreground">
                          <span>{cred.username}</span>
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            aria-label="Copy CHAP username"
                            onClick={() => {
                              void copyToClipboard(cred.username);
                              toast.success("Copied CHAP username");
                            }}
                          >
                            <CopyIcon className="size-3" />
                          </Button>
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1 font-mono text-xs">
                          <span>{cred.bucket}</span>
                          <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                            {cred.prefix}
                          </Badge>
                        </div>
                      </TableCell>
                      <TableCell>
                        <CidrBadges cidrs={cred.allowedCidrs} />
                      </TableCell>
                      <TableCell>
                        <Badge variant={cred.readOnly ? "outline" : "secondary"} className="font-mono text-[10px]">
                          {cred.readOnly ? "RO" : "RW"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Switch
                          checked={cred.enabled}
                          onCheckedChange={(v) => void handleToggleCredential(cred, v)}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label="Revoke Mutual CHAP credential"
                          onClick={() => setRevokeCredTarget(cred)}
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {chapPagination && (
                <DataPagination
                  page={chapPagination.page}
                  pageSize={chapPagination.pageSize}
                  total={chapPagination.total}
                  totalPages={chapPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="CHAP credentials"
                  isFetching={chapCredsQuery.isFetching}
                  onPageChange={setChapPage}
                  onPageSizeChange={(sz) => {
                    setChapPageSize(sz);
                    setChapPage(1);
                  }}
                />
              )}
              </>
            )}
          </Card>
        </TabsContent>
      </Tabs>

      {/* =====================================================================
          DIALOGS & ALERT DIALOGS
         ===================================================================== */}

      {/* New NFS Export Dialog */}
      <Dialog open={createNfsOpen} onOpenChange={setCreateNfsOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleCreateNfsExport(e)}>
            <DialogHeader>
              <DialogTitle>New NFSv3 Export</DialogTitle>
              <DialogDescription>
                Expose a PlaneFS bucket over TCP/2049 with RFC 9289 TLS 1.3 and CIDR isolation.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="nfs-name">Export Name</FieldLabel>
                  <Input
                    id="nfs-name"
                    placeholder="Media Archive"
                    value={nfsName}
                    onChange={(e) => setNfsName(e.target.value)}
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="nfs-path">Export Path</FieldLabel>
                  <Input
                    id="nfs-path"
                    className="font-mono text-xs"
                    placeholder="/exports/media"
                    value={nfsExportPath}
                    onChange={(e) => setNfsExportPath(e.target.value)}
                    required
                  />
                </Field>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Backing Bucket</FieldLabel>
                  <Select
                    value={nfsBucket || buckets[0]?.name || ""}
                    items={bucketItems}
                    onValueChange={(v) => v && setNfsBucket(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select bucket" />
                    </SelectTrigger>
                    <SelectContent>
                      {buckets.map((b) => (
                        <SelectItem key={b.id} value={b.name}>
                          {b.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {buckets.length === 0 && (
                    <FieldDescription className="text-amber-600 dark:text-amber-400">
                      Create a bucket first before provisioning an export.
                    </FieldDescription>
                  )}
                </Field>
                <Field>
                  <FieldLabel htmlFor="nfs-prefix">Key Prefix</FieldLabel>
                  <Input
                    id="nfs-prefix"
                    className="font-mono text-xs"
                    placeholder="/"
                    value={nfsPrefix}
                    onChange={(e) => setNfsPrefix(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>UID Squash Mode</FieldLabel>
                  <Select
                    value={nfsSquashMode}
                    items={NFS_SQUASH_ITEMS}
                    onValueChange={(v) => v && setNfsSquashMode(v as NfsSquashMode)}
                  >
                    <SelectTrigger className="w-full text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all_squash">all_squash (Map all UIDs to anonymous)</SelectItem>
                      <SelectItem value="root_squash">root_squash (Map root UID 0 only)</SelectItem>
                      <SelectItem value="no_root_squash">no_root_squash (Preserve client root UID)</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor="nfs-cidrs">Allowed CIDRs (optional)</FieldLabel>
                  <Input
                    id="nfs-cidrs"
                    className="font-mono text-xs"
                    placeholder="10.0.0.0/24, 192.168.1.0/24"
                    value={nfsCidrs}
                    onChange={(e) => setNfsCidrs(e.target.value)}
                  />
                </Field>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                  <div>
                    <div className="text-xs font-medium">Require RFC 9289 TLS 1.3 (mTLS)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Rejects unencrypted NFS connections unless client presents a pinned certificate.
                    </div>
                  </div>
                  <Switch checked={nfsRequireTls} onCheckedChange={setNfsRequireTls} />
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                  <div>
                    <div className="text-xs font-medium">PORTMAP :111 Compatibility</div>
                    <div className="text-[11px] text-muted-foreground">
                      Advertise RPC portmapper bindings for legacy NFS clients.
                    </div>
                  </div>
                  <Switch checked={nfsPortmapCompat} onCheckedChange={setNfsPortmapCompat} />
                </div>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                  <div>
                    <div className="text-xs font-medium">Read-Only Export</div>
                    <div className="text-[11px] text-muted-foreground">
                      Denies all write, rename, and unlink RPCs from mounted clients.
                    </div>
                  </div>
                  <Switch checked={nfsReadOnly} onCheckedChange={setNfsReadOnly} />
                </div>
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateNfsOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingNfs || !nfsName.trim() || buckets.length === 0}>
                {creatingNfs && <Spinner className="size-4" />}
                Create Export
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Per-Export NFS Mount Commands Dialog */}
      <Dialog open={Boolean(nfsMountTarget)} onOpenChange={(o) => !o && setNfsMountTarget(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <TerminalIcon className="size-4 text-emerald-500" />
              Mount Commands — <span className="font-mono">{nfsMountTarget?.exportPath}</span>
            </DialogTitle>
            <DialogDescription>
              Bucket <span className="font-mono">{nfsMountTarget?.bucket}</span> ·{" "}
              {nfsMountTarget?.requireTls ? "RFC 9289 TLS 1.3 Required" : "Plain TCP/2049"} ·{" "}
              {nfsMountTarget?.readOnly ? "Read-Only" : "Read-Write"}
            </DialogDescription>
          </DialogHeader>
          <Tabs defaultValue="linux">
            <TabsList className="flex-wrap">
              <TabsTrigger value="linux">Linux (mTLS)</TabsTrigger>
              <TabsTrigger value="macos">macOS</TabsTrigger>
              <TabsTrigger value="proxmox">Proxmox VE</TabsTrigger>
              <TabsTrigger value="kubernetes">Kubernetes PV</TabsTrigger>
            </TabsList>
            <TabsContent value="linux" className="mt-3">
              <CodeBlock
                title={dialogNfsSnippets.linux.title}
                language={dialogNfsSnippets.linux.language}
                code={dialogNfsSnippets.linux.code}
              />
            </TabsContent>
            <TabsContent value="macos" className="mt-3">
              <CodeBlock
                title={dialogNfsSnippets.macos.title}
                language={dialogNfsSnippets.macos.language}
                code={dialogNfsSnippets.macos.code}
              />
            </TabsContent>
            <TabsContent value="proxmox" className="mt-3">
              <CodeBlock
                title={dialogNfsSnippets.proxmox.title}
                language={dialogNfsSnippets.proxmox.language}
                code={dialogNfsSnippets.proxmox.code}
              />
            </TabsContent>
            <TabsContent value="kubernetes" className="mt-3">
              <CodeBlock
                title={dialogNfsSnippets.kubernetes.title}
                language={dialogNfsSnippets.kubernetes.language}
                code={dialogNfsSnippets.kubernetes.code}
              />
            </TabsContent>
          </Tabs>
          <DialogFooter showCloseButton />
        </DialogContent>
      </Dialog>

      {/* Add NFS mTLS Client Certificate Dialog */}
      <Dialog open={createMtlsOpen} onOpenChange={setCreateMtlsOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleCreateMtlsCert(e)}>
            <DialogHeader>
              <DialogTitle>Pin NFS mTLS Client Certificate</DialogTitle>
              <DialogDescription>
                Authorize an X.509 client certificate by its 64-character hex SHA-256 fingerprint.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="mtls-label">Client Label</FieldLabel>
                  <Input
                    id="mtls-label"
                    placeholder="Proxmox Node 01"
                    value={mtlsLabel}
                    onChange={(e) => setMtlsLabel(e.target.value)}
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="mtls-user">Identity (optional)</FieldLabel>
                  <Input
                    id="mtls-user"
                    className="font-mono text-xs"
                    placeholder="Auto-generated pfs_nfs_..."
                    value={mtlsUsername}
                    onChange={(e) => setMtlsUsername(e.target.value)}
                  />
                </Field>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Backing Bucket</FieldLabel>
                  <Select
                    value={mtlsBucket || buckets[0]?.name || ""}
                    items={bucketItems}
                    onValueChange={(v) => v && setMtlsBucket(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select bucket" />
                    </SelectTrigger>
                    <SelectContent>
                      {buckets.map((b) => (
                        <SelectItem key={b.id} value={b.name}>
                          {b.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor="mtls-prefix">Prefix</FieldLabel>
                  <Input
                    id="mtls-prefix"
                    className="font-mono text-xs"
                    value={mtlsPrefix}
                    onChange={(e) => setMtlsPrefix(e.target.value)}
                  />
                </Field>
              </div>
              <Field>
                <FieldLabel htmlFor="mtls-fp">Certificate SHA-256 Fingerprint</FieldLabel>
                <Input
                  id="mtls-fp"
                  className="font-mono text-xs"
                  placeholder="64 lowercase hex characters (colons automatically stripped)"
                  value={mtlsFingerprint}
                  onChange={(e) => setMtlsFingerprint(e.target.value)}
                  required
                />
                <FieldDescription>
                  Extract via:{" "}
                  <span className="font-mono text-[11px]">
                    openssl x509 -in client.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d &apos;:&apos;
                  </span>
                </FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="mtls-cidrs">Allowed CIDRs (optional)</FieldLabel>
                <Input
                  id="mtls-cidrs"
                  className="font-mono text-xs"
                  placeholder="10.10.0.0/16"
                  value={mtlsCidrs}
                  onChange={(e) => setMtlsCidrs(e.target.value)}
                />
              </Field>
              <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                <div>
                  <div className="text-xs font-medium">Read-Only Certificate</div>
                  <div className="text-[11px] text-muted-foreground">
                    Restricts mounts authenticated with this certificate to read-only access.
                  </div>
                </div>
                <Switch checked={mtlsReadOnly} onCheckedChange={setMtlsReadOnly} />
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateMtlsOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingMtls || !mtlsLabel.trim() || buckets.length === 0}>
                {creatingMtls && <Spinner className="size-4" />}
                Pin Certificate
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Create WebDAV Credential Dialog (with One-Time Secret Reveal) */}
      <Dialog
        open={createWebdavOpen}
        onOpenChange={(open) => {
          setCreateWebdavOpen(open);
          if (!open) setRevealedWebdav(null);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {revealedWebdav ? (
            <>
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  WebDAV Credential Created
                </DialogTitle>
                <DialogDescription>
                  Save this password right now. It is wiped on close and will never be displayed again.
                </DialogDescription>
              </DialogHeader>
              <Alert className="border-amber-500/40 bg-amber-500/10">
                <AlertTriangleIcon className="size-4 text-amber-500" />
                <AlertTitle>One-Time Secret Reveal — Zero Plaintext Stored</AlertTitle>
                <AlertDescription className="mt-2 space-y-2.5">
                  <p className="text-xs leading-relaxed text-foreground/85">
                    PlaneFS stores <span className="font-medium">ONLY</span> a{" "}
                    <span className="font-mono">pfk2</span>-wrapped salted SHA-256 verifier (ML-KEM-768 + AES-256-GCM)
                    and discards this 32-character password immediately.
                  </p>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">URL</span>
                      <span>{revealedWebdav.mountUrl}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedWebdav.mountUrl);
                        toast.success("Copied WebDAV mount URL");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">User</span>
                      <span>{revealedWebdav.credential.username}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedWebdav.credential.username);
                        toast.success("Copied WebDAV username");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">Pass</span>
                      <span>{revealedWebdav.secret}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedWebdav.secret);
                        toast.success("Copied WebDAV password");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
              <DialogFooter>
                <Button onClick={() => setCreateWebdavOpen(false)}>I Have Saved This Password</Button>
              </DialogFooter>
            </>
          ) : (
            <form onSubmit={(e) => void handleCreateWebdavCred(e)}>
              <DialogHeader>
                <DialogTitle>Create WebDAV Credential</DialogTitle>
                <DialogDescription>
                  Generates a 32-character high-entropy HTTPS Basic Auth password for native{" "}
                  <span className="font-mono">/_planefs/dav/&lt;bucket&gt;/</span> mounts.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="webdav-label">Credential Label</FieldLabel>
                    <Input
                      id="webdav-label"
                      placeholder="MacBook Finder / Infuse TV"
                      value={webdavLabel}
                      onChange={(e) => setWebdavLabel(e.target.value)}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="webdav-user">Username (optional)</FieldLabel>
                    <Input
                      id="webdav-user"
                      className="font-mono text-xs"
                      placeholder="Auto-generated pfs_dav_..."
                      value={webdavUsername}
                      onChange={(e) => setWebdavUsername(e.target.value)}
                    />
                  </Field>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel>Target Bucket</FieldLabel>
                    <Select
                      value={webdavBucket || buckets[0]?.name || ""}
                      items={bucketItems}
                      onValueChange={(v) => v && setWebdavBucket(v)}
                    >
                      <SelectTrigger className="w-full font-mono text-xs">
                        <SelectValue placeholder="Select bucket" />
                      </SelectTrigger>
                      <SelectContent>
                        {buckets.map((b) => (
                          <SelectItem key={b.id} value={b.name}>
                            {b.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    {buckets.length === 0 && (
                      <FieldDescription className="text-amber-600 dark:text-amber-400">
                        Create a bucket first before minting a WebDAV credential.
                      </FieldDescription>
                    )}
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="webdav-prefix">Prefix</FieldLabel>
                    <Input
                      id="webdav-prefix"
                      className="font-mono text-xs"
                      value={webdavPrefix}
                      onChange={(e) => setWebdavPrefix(e.target.value)}
                    />
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor="webdav-cidrs">Allowed CIDRs (optional)</FieldLabel>
                  <Input
                    id="webdav-cidrs"
                    className="font-mono text-xs"
                    placeholder="192.168.1.0/24, 100.64.0.0/10"
                    value={webdavCidrs}
                    onChange={(e) => setWebdavCidrs(e.target.value)}
                  />
                </Field>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                  <div>
                    <div className="text-xs font-medium">Read-Only Mode (RFC 4918 Class 1)</div>
                    <div className="text-[11px] text-muted-foreground">
                      Restricts client to GET/HEAD/PROPFIND; leave off for full RW Class 2 locking.
                    </div>
                  </div>
                  <Switch checked={webdavReadOnly} onCheckedChange={setWebdavReadOnly} />
                </div>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateWebdavOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingWebdav || !webdavLabel.trim() || buckets.length === 0}>
                  {creatingWebdav && <Spinner className="size-4" />}
                  Mint WebDAV Credential
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* Create SMB Credential Dialog (with One-Time Secret Reveal) */}
      <Dialog
        open={createSmbOpen}
        onOpenChange={(open) => {
          setCreateSmbOpen(open);
          if (!open) setRevealedSmb(null);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {revealedSmb ? (
            <>
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  SMB 3.1.1 Credential Created
                </DialogTitle>
                <DialogDescription>
                  Save this password right now. It will never be displayed again.
                </DialogDescription>
              </DialogHeader>
              <Alert className="border-amber-500/40 bg-amber-500/10">
                <AlertTriangleIcon className="size-4 text-amber-500" />
                <AlertTitle>One-Time Secret Reveal — Zero Plaintext Stored</AlertTitle>
                <AlertDescription className="mt-2 space-y-2.5">
                  <p className="text-xs leading-relaxed text-foreground/85">
                    PlaneFS derived the NTLM NT hash in memory, wrapped <span className="font-medium">ONLY</span> the NT
                    hash under <span className="font-mono">pfk2</span> (ML-KEM-768 + AES-256-GCM), and discarded this
                    plaintext password permanently.
                  </p>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">User</span>
                      <span>{revealedSmb.credential.username}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedSmb.credential.username);
                        toast.success("Copied SMB username");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">Pass</span>
                      <span>{revealedSmb.secret}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedSmb.secret);
                        toast.success("Copied SMB password");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
              <DialogFooter>
                <Button onClick={() => setCreateSmbOpen(false)}>I Have Saved This Password</Button>
              </DialogFooter>
            </>
          ) : (
            <form onSubmit={(e) => void handleCreateSmbCred(e)}>
              <DialogHeader>
                <DialogTitle>Create SMB 3.1.1 Credential</DialogTitle>
                <DialogDescription>
                  Generates a 32-character high-entropy password and stores only its pfk2-wrapped NT hash.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="smb-label">Credential Label</FieldLabel>
                    <Input
                      id="smb-label"
                      placeholder="Mac Studio Video Share"
                      value={smbLabel}
                      onChange={(e) => setSmbLabel(e.target.value)}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="smb-user">Username (optional)</FieldLabel>
                    <Input
                      id="smb-user"
                      className="font-mono text-xs"
                      placeholder="Auto-generated pfs_smb_..."
                      value={smbUsername}
                      onChange={(e) => setSmbUsername(e.target.value)}
                    />
                  </Field>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel>Target Bucket</FieldLabel>
                    <Select
                      value={smbBucket || buckets[0]?.name || ""}
                      items={bucketItems}
                      onValueChange={(v) => v && setSmbBucket(v)}
                    >
                      <SelectTrigger className="w-full font-mono text-xs">
                        <SelectValue placeholder="Select bucket" />
                      </SelectTrigger>
                      <SelectContent>
                        {buckets.map((b) => (
                          <SelectItem key={b.id} value={b.name}>
                            {b.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="smb-prefix">Prefix</FieldLabel>
                    <Input
                      id="smb-prefix"
                      className="font-mono text-xs"
                      value={smbPrefix}
                      onChange={(e) => setSmbPrefix(e.target.value)}
                    />
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor="smb-cidrs">Allowed CIDRs (optional)</FieldLabel>
                  <Input
                    id="smb-cidrs"
                    className="font-mono text-xs"
                    placeholder="192.168.1.0/24, 100.64.0.0/10"
                    value={smbCidrs}
                    onChange={(e) => setSmbCidrs(e.target.value)}
                  />
                </Field>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                  <div>
                    <div className="text-xs font-medium">Read-Only Share</div>
                    <div className="text-[11px] text-muted-foreground">
                      Prevents SMB clients from modifying or deleting objects in this bucket.
                    </div>
                  </div>
                  <Switch checked={smbReadOnly} onCheckedChange={setSmbReadOnly} />
                </div>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateSmbOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingSmb || !smbLabel.trim() || buckets.length === 0}>
                  {creatingSmb && <Spinner className="size-4" />}
                  Mint SMB Credential
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* Create iSCSI LUN Dialog */}
      <Dialog open={createLunOpen} onOpenChange={setCreateLunOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleCreateIscsiLun(e)}>
            <DialogHeader>
              <DialogTitle>Create iSCSI Block LUN</DialogTitle>
              <DialogDescription>
                Provision a thin block volume aligned to 64 KiB PFENC1 chunks with exclusive writer lease fencing.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="lun-name">LUN Name</FieldLabel>
                <Input
                  id="lun-name"
                  placeholder="Proxmox Backup Vault"
                  value={lunName}
                  onChange={(e) => setLunName(e.target.value)}
                  required
                />
                <FieldDescription>
                  Automatically generates a unique RFC 7143 IQN scoped to your workspace.
                </FieldDescription>
              </Field>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Backing Bucket</FieldLabel>
                  <Select
                    value={lunBucket || buckets[0]?.name || ""}
                    items={bucketItems}
                    onValueChange={(v) => v && setLunBucket(v)}
                  >
                    <SelectTrigger className="w-full font-mono text-xs">
                      <SelectValue placeholder="Select bucket" />
                    </SelectTrigger>
                    <SelectContent>
                      {buckets.map((b) => (
                        <SelectItem key={b.id} value={b.name}>
                          {b.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor="lun-prefix">Key Prefix</FieldLabel>
                  <Input
                    id="lun-prefix"
                    className="font-mono text-xs"
                    value={lunPrefix}
                    onChange={(e) => setLunPrefix(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="lun-size">Virtual Size (GiB)</FieldLabel>
                  <Input
                    id="lun-size"
                    type="number"
                    min={1}
                    max={65536}
                    step="1"
                    value={lunSizeGiB}
                    onChange={(e) => setLunSizeGiB(e.target.value)}
                    required
                  />
                  <FieldDescription>Thin-provisioned in 4 MiB slabs (64 KiB PFENC1 aligned).</FieldDescription>
                </Field>
                <Field>
                  <FieldLabel>Logical Block Size</FieldLabel>
                  <Select
                    value={lunBlockSize}
                    items={ISCSI_LBA_ITEMS}
                    onValueChange={(v) => v && setLunBlockSize(v === "512" ? "512" : "4096")}
                  >
                    <SelectTrigger className="w-full text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="4096">4096 B (4Kn — Recommended)</SelectItem>
                      <SelectItem value="512">512 B (512e — Legacy Compatibility)</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                <div>
                  <div className="text-xs font-medium">Read-Only Block LUN</div>
                  <div className="text-[11px] text-muted-foreground">
                    {lunReadOnly
                      ? "Immutable archive volume (no local NVMe WAL required)."
                      : "Read-Write volume — requires persistent local NVMe/SSD WAL on gateway."}
                  </div>
                </div>
                <Switch checked={lunReadOnly} onCheckedChange={setLunReadOnly} />
              </div>

              <Field>
                <FieldLabel htmlFor="lun-iqns">Allowed Initiator IQNs (optional)</FieldLabel>
                <Input
                  id="lun-iqns"
                  className="font-mono text-xs"
                  placeholder="iqn.1993-08.org.debian:01:proxmox01"
                  value={lunAllowedIqns}
                  onChange={(e) => setLunAllowedIqns(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="lun-cidrs">Allowed CIDRs (optional)</FieldLabel>
                <Input
                  id="lun-cidrs"
                  className="font-mono text-xs"
                  placeholder="10.20.0.0/24"
                  value={lunCidrs}
                  onChange={(e) => setLunCidrs(e.target.value)}
                />
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateLunOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingLun || !lunName.trim() || buckets.length === 0}>
                {creatingLun && <Spinner className="size-4" />}
                Provision LUN
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Mint iSCSI Mutual CHAP Dialog (One-Time Reveal) */}
      <Dialog
        open={createChapOpen}
        onOpenChange={(open) => {
          setCreateChapOpen(open);
          if (!open) setRevealedChap(null);
        }}
      >
        <DialogContent className="sm:max-w-lg">
          {revealedChap ? (
            <>
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  iSCSI Mutual CHAP Secrets Minted
                </DialogTitle>
                <DialogDescription>
                  Copy both secrets now. They are pfk2-wrapped server-side and shown only once.
                </DialogDescription>
              </DialogHeader>
              <Alert className="border-amber-500/40 bg-amber-500/10">
                <AlertTriangleIcon className="size-4 text-amber-500" />
                <AlertTitle>One-Time Mutual CHAP Reveal</AlertTitle>
                <AlertDescription className="mt-2 space-y-2">
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">User</span>
                      <span>{revealedChap.credential.username}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedChap.credential.username);
                        toast.success("Copied CHAP username");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">Target</span>
                      <span>{revealedChap.targetSecret}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedChap.targetSecret);
                        toast.success("Copied Target Secret");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                  <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border bg-background/85 px-2.5 py-1.5 font-mono text-xs">
                    <div className="min-w-0 truncate">
                      <span className="mr-2 text-[10px] uppercase text-muted-foreground">Initiator</span>
                      <span>{revealedChap.initiatorSecret}</span>
                    </div>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="shrink-0"
                      onClick={() => {
                        void copyToClipboard(revealedChap.initiatorSecret);
                        toast.success("Copied Initiator Secret");
                      }}
                    >
                      <CopyIcon className="size-3" />
                      Copy
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
              <DialogFooter>
                <Button onClick={() => setCreateChapOpen(false)}>I Have Saved These Secrets</Button>
              </DialogFooter>
            </>
          ) : (
            <form onSubmit={(e) => void handleCreateChapCred(e)}>
              <DialogHeader>
                <DialogTitle>Mint iSCSI Mutual CHAP Credentials</DialogTitle>
                <DialogDescription>
                  Generates distinct 24-character target &amp; initiator secrets for bidirectional CHAP authentication.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="chap-label">Label</FieldLabel>
                    <Input
                      id="chap-label"
                      placeholder="Proxmox Cluster Initiator"
                      value={chapLabel}
                      onChange={(e) => setChapLabel(e.target.value)}
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="chap-user">Username (optional)</FieldLabel>
                    <Input
                      id="chap-user"
                      className="font-mono text-xs"
                      placeholder="Auto-generated pfs_chap_..."
                      value={chapUsername}
                      onChange={(e) => setChapUsername(e.target.value)}
                    />
                  </Field>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel>Scope Bucket</FieldLabel>
                    <Select
                      value={chapBucket || buckets[0]?.name || ""}
                      items={bucketItems}
                      onValueChange={(v) => v && setChapBucket(v)}
                    >
                      <SelectTrigger className="w-full font-mono text-xs">
                        <SelectValue placeholder="Select bucket" />
                      </SelectTrigger>
                      <SelectContent>
                        {buckets.map((b) => (
                          <SelectItem key={b.id} value={b.name}>
                            {b.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="chap-prefix">Prefix</FieldLabel>
                    <Input
                      id="chap-prefix"
                      className="font-mono text-xs"
                      value={chapPrefix}
                      onChange={(e) => setChapPrefix(e.target.value)}
                    />
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor="chap-cidrs">Allowed CIDRs (optional)</FieldLabel>
                  <Input
                    id="chap-cidrs"
                    className="font-mono text-xs"
                    placeholder="10.20.0.0/24"
                    value={chapCidrs}
                    onChange={(e) => setChapCidrs(e.target.value)}
                  />
                </Field>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2.5">
                  <div>
                    <div className="text-xs font-medium">Read-Only Credential</div>
                    <div className="text-[11px] text-muted-foreground">
                      Allows read-only iSCSI logins without acquiring a write lease.
                    </div>
                  </div>
                  <Switch checked={chapReadOnly} onCheckedChange={setChapReadOnly} />
                </div>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateChapOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingChap || !chapLabel.trim() || buckets.length === 0}>
                  {creatingChap && <Spinner className="size-4" />}
                  Mint Mutual CHAP
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {/* iSCSI Snapshots Dialog */}
      <Dialog open={Boolean(snapshotsLunId)} onOpenChange={(o) => !o && setSnapshotsLunId(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex flex-wrap items-center gap-2">
              <CameraIcon className="size-4 text-amber-500" />
              <span>O(1) CoW Snapshots — {snapshotsLun?.name}</span>
              {snapshotsLun && (
                <Badge variant="secondary" className="font-mono text-[10px]">
                  current gen {snapshotsLun.generation}
                </Badge>
              )}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {snapshotsLun?.iqn}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleCreateSnapshot(e)} className="flex flex-wrap items-center gap-2">
            <Input
              className="flex-1 font-mono text-xs"
              placeholder={`snap-gen-${snapshotsLun?.generation ?? 1} (optional custom name)`}
              value={newSnapshotName}
              onChange={(e) => setNewSnapshotName(e.target.value)}
            />
            <Button type="submit" size="sm" disabled={creatingSnapshot}>
              {creatingSnapshot ? <Spinner className="size-3.5" /> : <CameraIcon className="size-3.5" />}
              Create O(1) CoW Snapshot
            </Button>
          </form>

          {snapshotsQuery.isLoading ? (
            <div className="space-y-2">
              <Skeleton className="h-9 w-full" />
              <Skeleton className="h-9 w-full" />
            </div>
          ) : snapshots.length === 0 ? (
            <div className="rounded-xl border border-dashed px-4 py-8 text-center text-xs text-muted-foreground">
              No snapshots taken yet. Creating a snapshot atomically increments the LUN generation in O(1) time without copying slabs.
            </div>
          ) : (
            <div className="max-h-72 overflow-auto rounded-xl border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Snapshot Name</TableHead>
                    <TableHead>Generation</TableHead>
                    <TableHead>Size</TableHead>
                    <TableHead>Captured</TableHead>
                    <TableHead className="text-right">Delete</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {snapshots.map((snap) => (
                    <TableRow key={snap.id}>
                      <TableCell className="font-mono text-xs font-medium">{snap.name}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          gen {snap.generation}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs tabular-nums">
                        {formatGiB(snap.sizeBytes)}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatRelativeTime(snap.createdAt)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          aria-label="Delete snapshot"
                          onClick={() => setDeleteSnapshotTarget(snap)}
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              {snapsPagination && (
                <DataPagination
                  compact
                  page={snapsPagination.page}
                  pageSize={snapsPagination.pageSize}
                  total={snapsPagination.total}
                  totalPages={snapsPagination.totalPages}
                  itemLabel="snapshots"
                  isFetching={snapshotsQuery.isFetching}
                  onPageChange={setSnapPage}
                  onPageSizeChange={(sz) => {
                    setSnapPageSize(sz);
                    setSnapPage(1);
                  }}
                />
              )}
            </div>
          )}

          <DialogFooter showCloseButton />
        </DialogContent>
      </Dialog>

      {/* iSCSI Connect Commands Dialog */}
      <Dialog open={Boolean(connectLunTarget)} onOpenChange={(o) => !o && setConnectLunTarget(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <TerminalIcon className="size-4 text-amber-500" />
              Connect iSCSI LUN — {connectLunTarget?.name}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {connectLunTarget?.iqn} · TCP/3260 · {connectLunTarget ? formatGiB(connectLunTarget.sizeBytes) : ""}
            </DialogDescription>
          </DialogHeader>
          {connectLunSnippets && (
            <Tabs defaultValue="linux">
              <TabsList className="flex-wrap">
                <TabsTrigger value="linux">Linux (open-iscsi)</TabsTrigger>
                <TabsTrigger value="windows">Windows PowerShell</TabsTrigger>
                <TabsTrigger value="proxmox">Proxmox VE</TabsTrigger>
                <TabsTrigger value="docker">Docker (--profile iscsi)</TabsTrigger>
              </TabsList>
              <TabsContent value="linux" className="mt-3">
                <CodeBlock
                  title={connectLunSnippets.linux.title}
                  language={connectLunSnippets.linux.language}
                  code={connectLunSnippets.linux.code}
                />
              </TabsContent>
              <TabsContent value="windows" className="mt-3">
                <CodeBlock
                  title={connectLunSnippets.windows.title}
                  language={connectLunSnippets.windows.language}
                  code={connectLunSnippets.windows.code}
                />
              </TabsContent>
              <TabsContent value="proxmox" className="mt-3">
                <CodeBlock
                  title={connectLunSnippets.proxmox.title}
                  language={connectLunSnippets.proxmox.language}
                  code={connectLunSnippets.proxmox.code}
                />
              </TabsContent>
              <TabsContent value="docker" className="mt-3">
                <CodeBlock
                  title={connectLunSnippets.docker.title}
                  language={connectLunSnippets.docker.language}
                  code={connectLunSnippets.docker.code}
                />
              </TabsContent>
            </Tabs>
          )}
          <DialogFooter showCloseButton />
        </DialogContent>
      </Dialog>

      {/* Delete NFS Export AlertDialog */}
      <AlertDialog open={Boolean(deleteNfsTarget)} onOpenChange={(o) => !o && setDeleteNfsTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete NFS Export &quot;{deleteNfsTarget?.exportPath}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Clients currently mounted against <span className="font-mono">{deleteNfsTarget?.exportPath}</span> will
              receive stale filehandle errors on next gateway sync. Underlying objects in{" "}
              <span className="font-mono">{deleteNfsTarget?.bucket}</span> are preserved.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deletingNfs}
              onClick={() => void handleDeleteNfsExport()}
            >
              {deletingNfs && <Spinner className="size-4" />}
              Delete Export
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Revoke Gateway Credential AlertDialog (WebDAV / NFS mTLS / SMB / iSCSI Mutual CHAP) */}
      <AlertDialog open={Boolean(revokeCredTarget)} onOpenChange={(o) => !o && setRevokeCredTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Revoke{" "}
              {revokeCredTarget?.kind === "webdav"
                ? "WebDAV Credential"
                : revokeCredTarget?.kind === "smb"
                  ? "SMB Credential"
                  : revokeCredTarget?.kind === "iscsi_chap"
                    ? "iSCSI Mutual CHAP Credential"
                    : "NFS mTLS Certificate"}{" "}
              &quot;{revokeCredTarget?.label}&quot;?
            </AlertDialogTitle>
            <AlertDialogDescription>
              This permanently revokes <span className="font-mono">{revokeCredTarget?.username}</span> and immediately{" "}
              {revokeCredTarget?.kind === "webdav"
                ? "blocks further WebDAV HTTPS Basic Auth requests using this credential."
                : "removes it from gateway sync bundles."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={revokingCred}
              onClick={() => void handleRevokeCredential()}
            >
              {revokingCred && <Spinner className="size-4" />}
              Revoke Credential
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete iSCSI LUN AlertDialog */}
      <AlertDialog open={Boolean(deleteLunTarget)} onOpenChange={(o) => !o && setDeleteLunTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete iSCSI LUN &quot;{deleteLunTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Removes target <span className="font-mono">{deleteLunTarget?.iqn}</span> and its snapshot catalog entries.
              Disconnect all active iSCSI initiators before deleting a block volume.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deletingLun}
              onClick={() => void handleDeleteIscsiLun()}
            >
              {deletingLun && <Spinner className="size-4" />}
              Delete LUN
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Delete iSCSI Snapshot AlertDialog */}
      <AlertDialog
        open={Boolean(deleteSnapshotTarget)}
        onOpenChange={(o) => !o && setDeleteSnapshotTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete Snapshot &quot;{deleteSnapshotTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Removes point-in-time CoW snapshot metadata for generation{" "}
              <span className="font-mono">gen {deleteSnapshotTarget?.generation}</span>. This action cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deletingSnapshot}
              onClick={() => void handleDeleteSnapshot()}
            >
              {deletingSnapshot && <Spinner className="size-4" />}
              Delete Snapshot
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
