import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeftIcon,
  CheckCircle2Icon,
  ChevronLeftIcon,
  ChevronRightIcon,
  DownloadIcon,
  EyeIcon,
  FileArchiveIcon,
  FileAudioIcon,
  FileCodeIcon,
  FileIcon,
  FileImageIcon,
  FileTextIcon,
  FileVideoIcon,
  FolderIcon,
  FolderPlusIcon,
  InfoIcon,
  LayoutGridIcon,
  ListIcon,
  LockIcon,
  MoreHorizontalIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  Share2Icon,
  ShieldCheckIcon,
  Trash2Icon,
  UploadCloudIcon,
  ZapIcon,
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
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { CodeBlock } from "@/components/ui/code-block";
import { DataPagination } from "@/components/ui/data-pagination";
import { useDebouncedValue } from "@/hooks/use-debounced-value";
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
import { FileDropzone } from "@/components/ui/file-dropzone";
import { PlanefsImageViewer } from "@/components/image-viewer";
import { PlanefsMediaPlayer } from "@/components/media-player";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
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
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import {
  api,
  type ObjectListEntryDTO,
  type ObjectVerifyResultDTO,
} from "@/lib/api";
import type { SystemStatusDTO } from "@planefs/contracts";
import {
  cacheTierLabels,
  copyToClipboard,
  type FileCategory,
  formatBytes,
  formatDate,
  getFileCategory,
} from "@/lib/format";
import { useRouter } from "@/lib/router";
import { useUploadStore } from "@/store/upload-store";

function FileTypeIcon({ category, className = "size-4" }: { category: FileCategory; className?: string }) {
  switch (category) {
    case "image":
      return <FileImageIcon className={`${className} text-sky-500`} />;
    case "video":
      return <FileVideoIcon className={`${className} text-violet-500`} />;
    case "audio":
      return <FileAudioIcon className={`${className} text-pink-500`} />;
    case "pdf":
      return <FileTextIcon className={`${className} text-rose-500`} />;
    case "code":
      return <FileCodeIcon className={`${className} text-emerald-500`} />;
    case "archive":
      return <FileArchiveIcon className={`${className} text-amber-500`} />;
    case "document":
      return <FileTextIcon className={`${className} text-blue-500`} />;
    default:
      return <FileIcon className={`${className} text-muted-foreground`} />;
  }
}

interface ObjectBrowserViewProps {
  bucket: string;
  status: SystemStatusDTO;
}

export function ObjectBrowserView({ bucket, status }: ObjectBrowserViewProps) {
  const { navigate } = useRouter();
  const queryClient = useQueryClient();
  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);
  const enqueueFiles = useUploadStore((s) => s.enqueueFiles);

  const [prefix, setPrefix] = React.useState("");
  const [search, setSearch] = React.useState("");
  const debouncedSearch = useDebouncedValue(search, 250);
  const { page, pageSize, setPage, setPageSize } = usePaginationState(
    `${bucket}:${prefix}:${debouncedSearch}`,
    50,
  );
  const [viewMode, setViewMode] = React.useState<"list" | "grid">("list");
  const [showDropzone, setShowDropzone] = React.useState(false);
  const [selectedKeys, setSelectedKeys] = React.useState<Set<string>>(new Set());

  // New folder dialog
  const [folderOpen, setFolderOpen] = React.useState(false);
  const [folderName, setFolderName] = React.useState("");
  const [creatingFolder, setCreatingFolder] = React.useState(false);

  // Bulk delete dialog
  const [deleteKeys, setDeleteKeys] = React.useState<string[] | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  // Object Detail & Chunk Map Sheet
  const [inspectTarget, setInspectTarget] = React.useState<{ key: string; versionId?: string } | null>(null);
  const [verifyResult, setVerifyResult] = React.useState<ObjectVerifyResultDTO | null>(null);
  const [verifying, setVerifying] = React.useState(false);
  const [metaDraft, setMetaDraft] = React.useState<{
    versionId: string;
    contentType: string;
    meta: Array<{ k: string; v: string }>;
    tags: Array<{ k: string; v: string }>;
  } | null>(null);
  const [savingMeta, setSavingMeta] = React.useState(false);

  // Rich Media Preview Dialog
  const [previewTarget, setPreviewTarget] = React.useState<ObjectListEntryDTO | null>(null);
  const [previewUrl, setPreviewUrl] = React.useState<string | null>(null);
  const [previewStreamMeta, setPreviewStreamMeta] = React.useState<{
    contentType: string;
    isHls: boolean;
    vlcCommand: string;
    mpvCommand: string;
  } | null>(null);
  const [previewText, setPreviewText] = React.useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = React.useState(false);

  // Share Presigned URL Dialog
  const [shareTarget, setShareTarget] = React.useState<ObjectListEntryDTO | null>(null);
  const [shareTtl, setShareTtl] = React.useState("3600");
  const [shareFilename, setShareFilename] = React.useState("");
  const [shareInline, setShareInline] = React.useState(false);
  const [shareUrl, setShareUrl] = React.useState<string | null>(null);
  const [sharing, setSharing] = React.useState(false);

  const objectsQuery = useQuery({
    queryKey: ["objects", bucket, prefix, debouncedSearch, page, pageSize],
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listObjects(bucket, {
        prefix: prefix || undefined,
        search: debouncedSearch.trim() || undefined,
        page,
        pageSize,
      }),
  });
  const objectsPagination = objectsQuery.data?.pagination;

  const detailQuery = useQuery({
    queryKey: ["object-detail", bucket, inspectTarget?.key, inspectTarget?.versionId],
    queryFn: () => api.getObjectDetail(bucket, inspectTarget!.key, inspectTarget!.versionId),
    enabled: Boolean(inspectTarget),
  });

  const detail = detailQuery.data;
  const activeMeta = React.useMemo(() => {
    if (!detail) {
      return { contentType: "", meta: [] as Array<{ k: string; v: string }>, tags: [] as Array<{ k: string; v: string }> };
    }
    if (metaDraft && metaDraft.versionId === detail.versionId) {
      return metaDraft;
    }
    return {
      contentType: detail.contentType || "",
      meta: Object.entries(detail.metadata || {}).map(([k, v]) => ({ k, v })),
      tags: Object.entries(detail.tags || {}).map(([k, v]) => ({ k, v })),
    };
  }, [detail, metaDraft]);

  const updateActiveMeta = (
    updater: (cur: { contentType: string; meta: Array<{ k: string; v: string }>; tags: Array<{ k: string; v: string }> }) => {
      contentType: string;
      meta: Array<{ k: string; v: string }>;
      tags: Array<{ k: string; v: string }>;
    }
  ) => {
    if (!detail) return;
    const next = updater({
      contentType: activeMeta.contentType,
      meta: activeMeta.meta,
      tags: activeMeta.tags,
    });
    setMetaDraft({ versionId: detail.versionId, ...next });
  };

  const invalidateAll = React.useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ["objects", bucket] });
    void queryClient.invalidateQueries({ queryKey: ["buckets"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  }, [bucket, queryClient]);

  const handleFilesSelected = React.useCallback(
    (files: File[]) => {
      enqueueFiles(bucket, prefix, files, invalidateAll);
      toast.info(`Queued ${files.length} file${files.length === 1 ? "" : "s"} for upload`);
    },
    [bucket, prefix, enqueueFiles, invalidateAll]
  );

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = folderName.trim().replace(/^\/+|\/+$/g, "");
    if (!clean) return;
    setCreatingFolder(true);
    try {
      await api.createFolder(bucket, `${prefix}${clean}/`);
      toast.success(`Folder "${clean}" created`);
      setFolderOpen(false);
      setFolderName("");
      invalidateAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create folder");
    } finally {
      setCreatingFolder(false);
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deleteKeys || deleteKeys.length === 0) return;
    setDeleting(true);
    try {
      const res = await api.deleteObjects(bucket, deleteKeys);
      toast.success(`Deleted ${res.deleted} object${res.deleted === 1 ? "" : "s"}`);
      setDeleteKeys(null);
      setSelectedKeys(new Set());
      invalidateAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setDeleting(false);
    }
  };

  const handleDownload = async (obj: ObjectListEntryDTO) => {
    try {
      const { url } = await api.presignObject({
        bucket,
        key: obj.key,
        expiresSeconds: 600,
        downloadFilename: obj.name,
        inline: false,
      });
      window.open(url, "_blank", "noopener,noreferrer");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to generate download link");
    }
  };

  const handleOpenPreview = async (obj: ObjectListEntryDTO) => {
    setPreviewTarget(obj);
    setPreviewUrl(null);
    setPreviewStreamMeta(null);
    setPreviewText(null);
    setPreviewLoading(true);
    try {
      const cat = getFileCategory(obj.key, obj.contentType);
      if (cat === "video" || cat === "audio" || cat === "image" || cat === "pdf") {
        // Use the dedicated universal Media Streaming Gateway (adaptive 206 seeking, prefetch, HLS rewriting, 304 ETag caching, exact MIME!)
        const streamRes = await api.createStreamUrl({
          bucket,
          key: obj.key,
          expiresSeconds: 21600,
        });
        setPreviewUrl(streamRes.streamUrl);
        setPreviewStreamMeta({
          contentType: streamRes.contentType,
          isHls: streamRes.isHls,
          vlcCommand: streamRes.vlcCommand,
          mpvCommand: streamRes.mpvCommand,
        });
        return;
      }

      const { url } = await api.presignObject({
        bucket,
        key: obj.key,
        expiresSeconds: 900,
        downloadFilename: obj.name,
        inline: true,
      });
      setPreviewUrl(url);
      if (cat === "code" && obj.size <= 2 * 1024 * 1024) {
        const res = await fetch(url);
        if (res.ok) {
          setPreviewText(await res.text());
        }
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Preview unavailable");
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleOpenShare = (obj: ObjectListEntryDTO) => {
    setShareTarget(obj);
    setShareTtl("3600");
    setShareFilename(obj.name);
    setShareInline(false);
    setShareUrl(null);
  };

  const handleGenerateShareUrl = async () => {
    if (!shareTarget) return;
    setSharing(true);
    try {
      const res = await api.presignObject({
        bucket,
        key: shareTarget.key,
        expiresSeconds: Number(shareTtl) || 3600,
        downloadFilename: shareFilename.trim() || undefined,
        inline: shareInline,
      });
      setShareUrl(res.url);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to sign URL");
    } finally {
      setSharing(false);
    }
  };

  const handleVerifyIntegrity = async () => {
    if (!inspectTarget) return;
    setVerifying(true);
    setVerifyResult(null);
    try {
      const res = await api.verifyObject(bucket, inspectTarget.key);
      setVerifyResult(res);
      if (res.ok) toast.success("Chunk integrity verified against Telegram!");
      else toast.error("Integrity mismatch detected!");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Verification failed");
    } finally {
      setVerifying(false);
    }
  };

  const handleSaveMeta = async () => {
    if (!inspectTarget) return;
    setSavingMeta(true);
    try {
      const metadata: Record<string, string> = {};
      for (const row of activeMeta.meta) {
        if (row.k.trim()) metadata[row.k.trim()] = row.v;
      }
      const tags: Record<string, string> = {};
      for (const row of activeMeta.tags) {
        if (row.k.trim()) tags[row.k.trim()] = row.v;
      }
      await api.updateObjectMeta(bucket, {
        key: inspectTarget.key,
        contentType: activeMeta.contentType.trim() || undefined,
        metadata,
        tags,
      });
      toast.success("Metadata & tags saved");
      setMetaDraft(null);
      await queryClient.invalidateQueries({ queryKey: ["object-detail", bucket, inspectTarget.key] });
      invalidateAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update metadata");
    } finally {
      setSavingMeta(false);
    }
  };

  const prefixSegments = React.useMemo(() => {
    if (!prefix) return [];
    const parts = prefix.split("/").filter(Boolean);
    return parts.map((name, idx) => ({
      name,
      prefix: `${parts.slice(0, idx + 1).join("/")}/`,
    }));
  }, [prefix]);

  const folders = objectsQuery.data?.folders ?? [];
  const objects = objectsQuery.data?.objects ?? [];
  const allSelected = objects.length > 0 && selectedKeys.size === objects.length;

  const toggleAll = (checked: boolean) => {
    if (checked) setSelectedKeys(new Set(objects.map((o) => o.key)));
    else setSelectedKeys(new Set());
  };

  const toggleOne = (key: string, checked: boolean) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
  };

  const r2ChunkCount = detail ? detail.chunks.filter((c) => c.isHotInR2).length : 0;
  const r2ChunkPct = detail && detail.chunks.length > 0 ? Math.round((r2ChunkCount / detail.chunks.length) * 100) : 0;

  return (
    <div className="space-y-4">
      {/* Header & Interactive Breadcrumb */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2">
          <Button variant="ghost" size="icon-sm" onClick={() => navigate("/buckets")} aria-label="Back to buckets">
            <ArrowLeftIcon className="size-4" />
          </Button>
          <Breadcrumb className="min-w-0">
            <BreadcrumbList>
              <BreadcrumbItem>
                <BreadcrumbLink
                  href={`/_planefs/buckets/${encodeURIComponent(bucket)}`}
                  className="font-mono font-medium"
                  onClick={(e) => {
                    e.preventDefault();
                    setPrefix("");
                    setSelectedKeys(new Set());
                  }}
                >
                  s3://{bucket}
                </BreadcrumbLink>
              </BreadcrumbItem>
              {prefixSegments.map((seg, i) => {
                const isLast = i === prefixSegments.length - 1;
                return (
                  <React.Fragment key={seg.prefix}>
                    <BreadcrumbSeparator />
                    <BreadcrumbItem>
                      {isLast ? (
                        <BreadcrumbPage className="font-mono font-medium">{seg.name}</BreadcrumbPage>
                      ) : (
                        <BreadcrumbLink
                          href="#"
                          className="font-mono"
                          onClick={(e) => {
                            e.preventDefault();
                            setPrefix(seg.prefix);
                            setSelectedKeys(new Set());
                          }}
                        >
                          {seg.name}
                        </BreadcrumbLink>
                      )}
                    </BreadcrumbItem>
                  </React.Fragment>
                );
              })}
            </BreadcrumbList>
          </Breadcrumb>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void objectsQuery.refetch()}
            disabled={objectsQuery.isFetching}
          >
            <RefreshCwIcon className={objectsQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
            Refresh
          </Button>
          <Button variant="outline" size="sm" onClick={() => setFolderOpen(true)}>
            <FolderPlusIcon className="size-4" />
            New Folder
          </Button>
          <Button size="sm" onClick={() => setShowDropzone((v) => !v)}>
            <UploadCloudIcon className="size-4" />
            Upload Files
          </Button>
        </div>
      </div>

      {/* Upload Dropzone */}
      {showDropzone && (
        <FileDropzone
          compact
          onFilesSelected={handleFilesSelected}
          title={`Upload to s3://${bucket}/${prefix}`}
          description="Files > 16 MiB automatically stream via parallel resumable S3 multipart chunks"
        />
      )}

      {/* Search, Bulk Selection, & View Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-1 items-center gap-2">
          <InputGroup className="max-w-sm">
            <InputGroupAddon>
              <SearchIcon className="size-4" />
            </InputGroupAddon>
            <InputGroupInput
              placeholder="Search object keys..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </InputGroup>

          {selectedKeys.size > 0 && (
            <div className="flex items-center gap-2 rounded-lg border bg-muted/60 px-2.5 py-1 text-xs">
              <span className="font-medium tabular-nums">{selectedKeys.size} selected</span>
              <Button
                size="xs"
                variant="destructive"
                onClick={() => setDeleteKeys(Array.from(selectedKeys))}
              >
                <Trash2Icon className="size-3" />
                Delete
              </Button>
            </div>
          )}
        </div>

        <ToggleGroup
          variant="outline"
          size="sm"
          spacing={0}
          value={[viewMode]}
          onValueChange={(vals) => {
            if (vals[0] === "list" || vals[0] === "grid") setViewMode(vals[0]);
          }}
        >
          <ToggleGroupItem value="list" aria-label="List view">
            <ListIcon className="size-3.5" />
          </ToggleGroupItem>
          <ToggleGroupItem value="grid" aria-label="Grid view">
            <LayoutGridIcon className="size-3.5" />
          </ToggleGroupItem>
        </ToggleGroup>
      </div>

      {/* Object List / Grid */}
      {objectsQuery.isLoading ? (
        viewMode === "grid" ? (
          <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4">
            {Array.from({ length: 8 }).map((_, i) => (
              <Card key={i} size="sm">
                <CardContent className="space-y-3 p-3">
                  <Skeleton className="h-28 w-full rounded-lg" />
                  <Skeleton className="h-4 w-3/4" />
                  <Skeleton className="h-3 w-1/2" />
                </CardContent>
              </Card>
            ))}
          </div>
        ) : (
          <Card className="overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-10" />
                  <TableHead>Name</TableHead>
                  <TableHead className="text-right">Size</TableHead>
                  <TableHead>Tier &amp; Encryption</TableHead>
                  <TableHead>Modified</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {Array.from({ length: 6 }).map((_, i) => (
                  <TableRow key={i}>
                    <TableCell><Skeleton className="size-4 rounded" /></TableCell>
                    <TableCell><Skeleton className="h-4 w-48" /></TableCell>
                    <TableCell className="text-right"><Skeleton className="ml-auto h-3.5 w-16" /></TableCell>
                    <TableCell><Skeleton className="h-5 w-24 rounded-full" /></TableCell>
                    <TableCell><Skeleton className="h-3.5 w-20" /></TableCell>
                    <TableCell className="text-right"><Skeleton className="ml-auto h-7 w-16 rounded-md" /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        )
      ) : folders.length === 0 && objects.length === 0 ? (
        <Card>
          <CardContent className="space-y-4 py-8">
            <Empty>
              <EmptyMedia variant="icon">
                <UploadCloudIcon />
              </EmptyMedia>
              <EmptyHeader>
                <EmptyTitle>{search ? "No matching objects" : "This prefix is empty"}</EmptyTitle>
                <EmptyDescription>
                  {search
                    ? "Clear your search query to browse folders and objects."
                    : "Drag and drop files below to store encrypted objects in Telegram."}
                </EmptyDescription>
              </EmptyHeader>
              {!search && (
                <EmptyContent className="max-w-lg">
                  <FileDropzone onFilesSelected={handleFilesSelected} />
                </EmptyContent>
              )}
            </Empty>
          </CardContent>
        </Card>
      ) : viewMode === "list" ? (
        <Card className="overflow-hidden py-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={allSelected}
                    onCheckedChange={(v) => toggleAll(Boolean(v))}
                    aria-label="Select all objects"
                  />
                </TableHead>
                <TableHead>Name</TableHead>
                <TableHead className="text-right">Size</TableHead>
                <TableHead>Storage Tier</TableHead>
                <TableHead>Modified</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {folders.map((folder) => (
                <TableRow
                  key={folder.prefix}
                  className="cursor-pointer"
                  onClick={() => {
                    setPrefix(folder.prefix);
                    setSelectedKeys(new Set());
                  }}
                >
                  <TableCell />
                  <TableCell className="font-mono font-medium">
                    <div className="flex items-center gap-2">
                      <FolderIcon className="size-4 shrink-0 text-amber-500" />
                      <span>{folder.name}/</span>
                    </div>
                  </TableCell>
                  <TableCell className="text-right text-xs text-muted-foreground">—</TableCell>
                  <TableCell>
                    <Badge variant="outline" className="text-[10px]">
                      Folder
                    </Badge>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">—</TableCell>
                  <TableCell />
                </TableRow>
              ))}

              {objects.map((obj) => {
                const cat = getFileCategory(obj.key, obj.contentType);
                const checked = selectedKeys.has(obj.key);
                return (
                  <TableRow key={obj.key} data-state={checked ? "selected" : undefined}>
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(v) => toggleOne(obj.key, Boolean(v))}
                        aria-label={`Select ${obj.name}`}
                      />
                    </TableCell>
                    <TableCell
                      className="max-w-xs cursor-pointer truncate font-mono text-xs font-medium hover:underline"
                      onClick={() => {
                        setVerifyResult(null);
                        setInspectTarget({ key: obj.key });
                      }}
                    >
                      <div className="flex items-center gap-2">
                        <FileTypeIcon category={cat} className="size-4 shrink-0" />
                        <span className="truncate">{obj.name}</span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs tabular-nums">
                      {formatBytes(obj.size)}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1">
                        {obj.isInline ? (
                          <Badge variant="secondary" className="text-[10px]">
                            Inline DB
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
                            TG · {obj.chunkCount}c
                          </Badge>
                        )}
                        {obj.isHotInR2 && (
                          <Badge variant="secondary" className="gap-0.5 text-[10px] text-violet-500">
                            <ZapIcon className="size-2.5" />
                            {cacheLabels.hotBadge}
                          </Badge>
                        )}
                        {obj.encrypted && (
                          <LockIcon className="size-3 text-emerald-500" aria-label="PFENC1 Encrypted" />
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground tabular-nums">
                      {formatDate(obj.lastModified)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1">
                        <Tooltip>
                          <TooltipTrigger
                            render={
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label="Preview"
                                onClick={() => void handleOpenPreview(obj)}
                              />
                            }
                          >
                            <EyeIcon className="size-3.5" />
                          </TooltipTrigger>
                          <TooltipContent>Preview</TooltipContent>
                        </Tooltip>
                        <Tooltip>
                          <TooltipTrigger
                            render={
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label="Telegram Chunk Map & Details"
                                onClick={() => {
                                  setVerifyResult(null);
                                  setInspectTarget({ key: obj.key });
                                }}
                              />
                            }
                          >
                            <InfoIcon className="size-3.5" />
                          </TooltipTrigger>
                          <TooltipContent>Chunk Map &amp; Details</TooltipContent>
                        </Tooltip>
                        <DropdownMenu>
                          <DropdownMenuTrigger
                            render={<Button variant="ghost" size="icon-xs" aria-label="Object actions" />}
                          >
                            <MoreHorizontalIcon className="size-3.5" />
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem onClick={() => void handleDownload(obj)}>
                              <DownloadIcon className="size-4" />
                              Download
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => handleOpenShare(obj)}>
                              <Share2Icon className="size-4" />
                              Share Presigned URL
                            </DropdownMenuItem>
                            <DropdownMenuItem
                              onClick={() => {
                                setVerifyResult(null);
                                setInspectTarget({ key: obj.key });
                              }}
                            >
                              <InfoIcon className="size-4" />
                              Inspect Chunks &amp; Meta
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem
                              variant="destructive"
                              onClick={() => setDeleteKeys([obj.key])}
                            >
                              <Trash2Icon className="size-4" />
                              Delete Object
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
          {objectsPagination && (
            <DataPagination
              page={objectsPagination.page}
              pageSize={objectsPagination.pageSize}
              total={objectsPagination.total}
              totalPages={objectsPagination.totalPages}
              pageSizeOptions={[25, 50, 100, 200]}
              itemLabel="entries"
              isFetching={objectsQuery.isFetching}
              onPageChange={(next) => {
                setPage(next);
                setSelectedKeys(new Set());
              }}
              onPageSizeChange={(sz) => {
                setPageSize(sz);
                setPage(1);
                setSelectedKeys(new Set());
              }}
            />
          )}
        </Card>
      ) : (
        <div className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {folders.map((folder) => (
            <Card
              key={folder.prefix}
              size="sm"
              className="cursor-pointer transition-colors hover:bg-muted/40"
              onClick={() => {
                setPrefix(folder.prefix);
                setSelectedKeys(new Set());
              }}
            >
              <CardContent className="flex items-center gap-3">
                <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-amber-500/10 text-amber-500">
                  <FolderIcon className="size-5" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="truncate font-mono text-sm font-medium">{folder.name}/</div>
                  <div className="text-xs text-muted-foreground">Folder</div>
                </div>
              </CardContent>
            </Card>
          ))}
          {objects.map((obj) => {
            const cat = getFileCategory(obj.key, obj.contentType);
            const encodedKey = obj.key
              .split("/")
              .map((s) => encodeURIComponent(s))
              .join("/");
            const thumbSrc = `/_planefs/stream/${encodeURIComponent(bucket)}/${encodedKey}?thumb=1&w=320&h=180`;
            return (
              <Card key={obj.key} size="sm" className="group overflow-hidden transition-colors hover:bg-muted/30">
                <CardContent className="space-y-3">
                  {cat === "image" && (
                    <div
                      className="flex aspect-video w-full cursor-pointer items-center justify-center overflow-hidden rounded-lg border bg-muted/30"
                      onClick={() => void handleOpenPreview(obj)}
                    >
                      <img
                        src={thumbSrc}
                        alt={obj.name}
                        loading="lazy"
                        className="size-full object-cover transition-transform duration-200 group-hover:scale-[1.03]"
                      />
                    </div>
                  )}
                  <div className="flex items-start justify-between gap-2">
                    <div
                      className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5"
                      onClick={() => void handleOpenPreview(obj)}
                    >
                      <div className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-background">
                        <FileTypeIcon category={cat} className="size-4" />
                      </div>
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs font-medium">{obj.name}</div>
                        <div className="text-[11px] text-muted-foreground tabular-nums">
                          {formatBytes(obj.size)}
                        </div>
                      </div>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      onClick={() => {
                        setVerifyResult(null);
                        setInspectTarget({ key: obj.key });
                      }}
                    >
                      <InfoIcon className="size-3.5" />
                    </Button>
                  </div>
                  <div className="flex items-center justify-between gap-1">
                    <div className="flex items-center gap-1">
                      <Badge variant="outline" className="text-[10px]">
                        {obj.isInline ? "Inline" : `${obj.chunkCount}c TG`}
                      </Badge>
                      {obj.isHotInR2 && (
                        <Badge variant="secondary" className="text-[10px] text-violet-500">
                          {cacheLabels.compactBadge}
                        </Badge>
                      )}
                    </div>
                    <div className="flex items-center gap-1">
                      <Button variant="ghost" size="icon-xs" onClick={() => handleOpenShare(obj)}>
                        <Share2Icon className="size-3" />
                      </Button>
                      <Button variant="ghost" size="icon-xs" onClick={() => void handleDownload(obj)}>
                        <DownloadIcon className="size-3" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
        {objectsPagination && objectsPagination.total > 0 && (
          <Card className="overflow-hidden py-0">
            <DataPagination
              className="border-t-0"
              page={objectsPagination.page}
              pageSize={objectsPagination.pageSize}
              total={objectsPagination.total}
              totalPages={objectsPagination.totalPages}
              pageSizeOptions={[25, 50, 100, 200]}
              itemLabel="entries"
              isFetching={objectsQuery.isFetching}
              onPageChange={(next) => {
                setPage(next);
                setSelectedKeys(new Set());
              }}
              onPageSizeChange={(sz) => {
                setPageSize(sz);
                setPage(1);
                setSelectedKeys(new Set());
              }}
            />
          </Card>
        )}
        </div>
      )}

      {/* New Folder Dialog */}
      <Dialog open={folderOpen} onOpenChange={setFolderOpen}>
        <DialogContent className="sm:max-w-sm">
          <form onSubmit={(e) => void handleCreateFolder(e)}>
            <DialogHeader>
              <DialogTitle>Create Folder</DialogTitle>
              <DialogDescription className="font-mono text-xs">
                s3://{bucket}/{prefix}
              </DialogDescription>
            </DialogHeader>
            <Field className="my-4">
              <FieldLabel htmlFor="folder-name">Folder Name</FieldLabel>
              <Input
                id="folder-name"
                className="font-mono"
                placeholder="datasets"
                value={folderName}
                onChange={(e) => setFolderName(e.target.value)}
                required
              />
            </Field>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setFolderOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingFolder || !folderName.trim()}>
                {creatingFolder && <Spinner className="size-4" />}
                Create
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Bulk / Single Delete AlertDialog */}
      <AlertDialog open={Boolean(deleteKeys)} onOpenChange={(o) => !o && setDeleteKeys(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Delete {deleteKeys?.length ?? 0} object{(deleteKeys?.length ?? 0) === 1 ? "" : "s"}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              Deleted objects are immediately removed from listings and their unreferenced Telegram chunks are scheduled
              for garbage collection.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={deleting} onClick={() => void handleDeleteConfirm()}>
              {deleting ? "Deleting..." : "Delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Object Detail & Telegram Chunk Map Sheet */}
      <Sheet open={Boolean(inspectTarget)} onOpenChange={(o) => !o && setInspectTarget(null)}>
        <SheetContent
          side="right"
          className="w-full gap-0 bg-background p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
        >
          <SheetHeader className="border-b px-5 py-4 pr-12">
            <SheetTitle className="truncate font-mono text-sm">{inspectTarget?.key}</SheetTitle>
            <SheetDescription className="text-xs">
              Telegram chunk topology, PFENC1 envelope specs, metadata, and versions.
            </SheetDescription>
          </SheetHeader>

          <ScrollArea className="min-h-0 flex-1">
            <div className="min-w-0 space-y-4 p-5">
              {detailQuery.isLoading || !detail ? (
                <div className="space-y-3">
                  <Skeleton className="h-24 w-full rounded-xl" />
                  <Skeleton className="h-44 w-full rounded-xl" />
                </div>
              ) : (
                <Tabs defaultValue="chunks">
                  <TabsList className="grid w-full grid-cols-3">
                    <TabsTrigger value="chunks">Chunks &amp; Map ({detail.chunks.length})</TabsTrigger>
                    <TabsTrigger value="meta">Metadata &amp; Tags</TabsTrigger>
                    <TabsTrigger value="versions">Versions ({detail.versions.length})</TabsTrigger>
                  </TabsList>

                  <TabsContent value="chunks" className="mt-4 space-y-4">
                    {/* Properties Summary Grid */}
                    <div className="grid grid-cols-2 gap-3 rounded-xl border bg-muted/30 p-3.5 text-xs sm:grid-cols-3 [&>*]:min-w-0">
                      <div>
                        <div className="text-muted-foreground">Logical Size</div>
                        <div className="font-mono font-medium tabular-nums">{formatBytes(detail.size)}</div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">ETag</div>
                        <Tooltip>
                          <TooltipTrigger
                            render={
                              <div className="truncate font-mono font-medium tabular-nums">
                                {detail.etag}
                              </div>
                            }
                          />
                          <TooltipContent className="max-w-xs break-all font-mono text-[11px]">
                            {detail.etag}
                          </TooltipContent>
                        </Tooltip>
                      </div>
                      <div>
                        <div className="text-muted-foreground">Encryption</div>
                        <div className="font-mono font-medium text-emerald-500">
                          {detail.encryptionAlgorithm || "PFENC1"}
                        </div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">Content-Type</div>
                        <div className="truncate font-mono">{detail.contentType}</div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">Storage Mode</div>
                        <div className="font-medium">
                          {detail.isInline ? "Inline SQLite/D1" : `${detail.chunks.length} Telegram Chunk(s)`}
                        </div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">Last Modified</div>
                        <div className="tabular-nums">{formatDate(detail.lastModified)}</div>
                      </div>
                    </div>

                    {/* Integrity Verification Action */}
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border p-3">
                      <div className="space-y-0.5">
                        <div className="text-xs font-medium">End-to-End Chunk Integrity Verification</div>
                        <div className="text-[11px] text-muted-foreground">
                          Re-downloads &amp; decrypts every chunk from Telegram and verifies SHA-256 + ETag.
                        </div>
                      </div>
                      <Button size="sm" variant="outline" disabled={verifying} onClick={() => void handleVerifyIntegrity()}>
                        {verifying ? <Spinner className="size-3.5" /> : <ShieldCheckIcon className="size-3.5" />}
                        Verify Integrity
                      </Button>
                    </div>

                    {verifyResult && (
                      <Alert variant={verifyResult.ok ? "default" : "destructive"}>
                        <CheckCircle2Icon className="size-4 text-emerald-500" />
                        <AlertTitle>
                          {verifyResult.ok ? "Integrity Verified" : "Integrity Mismatch"}
                        </AlertTitle>
                        <AlertDescription className="space-y-1 font-mono text-[11px] tabular-nums">
                          <div>
                            Bytes Checked: {formatBytes(verifyResult.bytesChecked)} · Size OK:{" "}
                            {String(verifyResult.sizeVerified)} · ETag Match: {String(verifyResult.etagMatch)}
                          </div>
                          <div className="break-all">SHA-256: {verifyResult.sha256}</div>
                        </AlertDescription>
                      </Alert>
                    )}

                    {/* Cache vs Telegram Tier Bar */}
                    {!detail.isInline && detail.chunks.length > 0 && (
                      <div className="space-y-1.5 rounded-xl border p-3 text-xs tabular-nums">
                        <div className="flex items-center justify-between">
                          <span className="font-medium">{cacheLabels.coverageTitle}</span>
                          <span className="text-muted-foreground">
                            {r2ChunkCount}/{detail.chunks.length} {cacheLabels.coverageSuffix} ({r2ChunkPct}%)
                          </span>
                        </div>
                        <Progress value={r2ChunkPct} className="gap-0" />
                      </div>
                    )}

                    {/* Chunk Map Table */}
                    {detail.isInline ? (
                      <Alert>
                        <AlertTitle className="text-xs">Inline Small Object</AlertTitle>
                        <AlertDescription className="text-xs">
                          Stored directly inside the metadata database (&lt; inline threshold) for instant sub-5ms
                          access with zero Telegram Bot API round-trips.
                        </AlertDescription>
                      </Alert>
                    ) : (
                      <div className="overflow-x-auto rounded-xl border">
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>Part / Idx</TableHead>
                              <TableHead>Offset &amp; Size</TableHead>
                              <TableHead>Tier &amp; Cipher</TableHead>
                              <TableHead>Telegram Replicas</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {detail.chunks.map((chunk) => (
                              <TableRow key={`${chunk.partNumber}-${chunk.chunkIndex}`}>
                                <TableCell className="font-mono text-xs tabular-nums">
                                  P{chunk.partNumber} · #{chunk.chunkIndex}
                                </TableCell>
                                <TableCell className="font-mono text-[11px] tabular-nums">
                                  <div>@{formatBytes(chunk.logicalOffset, 0)}</div>
                                  <div className="text-muted-foreground">{formatBytes(chunk.storedSize)}</div>
                                </TableCell>
                                <TableCell>
                                  <div className="flex flex-col gap-1">
                                    <Badge
                                      variant={chunk.isHotInR2 ? "default" : "outline"}
                                      className="w-fit text-[10px]"
                                    >
                                      {chunk.isHotInR2 ? cacheLabels.hotChunkBadge : "Telegram"}
                                    </Badge>
                                    <span className="font-mono text-[10px] text-muted-foreground">
                                      {chunk.cipherSpec}
                                    </span>
                                  </div>
                                </TableCell>
                                <TableCell>
                                  <div className="space-y-1">
                                    {chunk.replicas.map((rep) => (
                                      <div
                                        key={rep.id}
                                        className="rounded border bg-muted/40 px-2 py-1 font-mono text-[10px] tabular-nums"
                                      >
                                        <div className="font-medium text-foreground">
                                          {rep.channelTitle} ({rep.channelRole})
                                        </div>
                                        <div className="text-muted-foreground">
                                          Msg #{rep.messageId} · @{rep.botUsername}
                                        </div>
                                      </div>
                                    ))}
                                  </div>
                                </TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </div>
                    )}
                  </TabsContent>

                  <TabsContent value="meta" className="mt-4 space-y-4">
                    <Field>
                      <FieldLabel htmlFor="meta-ct">Content-Type</FieldLabel>
                      <Input
                        id="meta-ct"
                        className="font-mono text-xs"
                        value={activeMeta.contentType}
                        onChange={(e) =>
                          updateActiveMeta((cur) => ({ ...cur, contentType: e.target.value }))
                        }
                      />
                    </Field>

                    <Separator />

                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <FieldLabel>Custom Metadata (x-amz-meta-*)</FieldLabel>
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          onClick={() =>
                            updateActiveMeta((cur) => ({ ...cur, meta: [...cur.meta, { k: "", v: "" }] }))
                          }
                        >
                          <PlusIcon className="size-3" />
                          Add Pair
                        </Button>
                      </div>
                      {activeMeta.meta.length === 0 ? (
                        <div className="text-xs text-muted-foreground">No custom metadata headers.</div>
                      ) : (
                        activeMeta.meta.map((row, idx) => (
                          <div key={idx} className="flex items-center gap-2">
                            <Input
                              placeholder="key"
                              className="font-mono text-xs"
                              value={row.k}
                              onChange={(e) =>
                                updateActiveMeta((cur) => ({
                                  ...cur,
                                  meta: cur.meta.map((item, i) => (i === idx ? { ...item, k: e.target.value } : item)),
                                }))
                              }
                            />
                            <Input
                              placeholder="value"
                              className="font-mono text-xs"
                              value={row.v}
                              onChange={(e) =>
                                updateActiveMeta((cur) => ({
                                  ...cur,
                                  meta: cur.meta.map((item, i) => (i === idx ? { ...item, v: e.target.value } : item)),
                                }))
                              }
                            />
                            <Button
                              type="button"
                              size="icon-xs"
                              variant="ghost"
                              onClick={() =>
                                updateActiveMeta((cur) => ({
                                  ...cur,
                                  meta: cur.meta.filter((_, i) => i !== idx),
                                }))
                              }
                            >
                              <Trash2Icon className="size-3.5" />
                            </Button>
                          </div>
                        ))
                      )}
                    </div>

                    <Separator />

                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <FieldLabel>Object Tags</FieldLabel>
                        <Button
                          type="button"
                          size="xs"
                          variant="outline"
                          onClick={() =>
                            updateActiveMeta((cur) => ({ ...cur, tags: [...cur.tags, { k: "", v: "" }] }))
                          }
                        >
                          <PlusIcon className="size-3" />
                          Add Tag
                        </Button>
                      </div>
                      {activeMeta.tags.length === 0 ? (
                        <div className="text-xs text-muted-foreground">No tags attached.</div>
                      ) : (
                        activeMeta.tags.map((row, idx) => (
                          <div key={idx} className="flex items-center gap-2">
                            <Input
                              placeholder="tag key"
                              className="font-mono text-xs"
                              value={row.k}
                              onChange={(e) =>
                                updateActiveMeta((cur) => ({
                                  ...cur,
                                  tags: cur.tags.map((item, i) => (i === idx ? { ...item, k: e.target.value } : item)),
                                }))
                              }
                            />
                            <Input
                              placeholder="tag value"
                              className="font-mono text-xs"
                              value={row.v}
                              onChange={(e) =>
                                updateActiveMeta((cur) => ({
                                  ...cur,
                                  tags: cur.tags.map((item, i) => (i === idx ? { ...item, v: e.target.value } : item)),
                                }))
                              }
                            />
                            <Button
                              type="button"
                              size="icon-xs"
                              variant="ghost"
                              onClick={() =>
                                updateActiveMeta((cur) => ({
                                  ...cur,
                                  tags: cur.tags.filter((_, i) => i !== idx),
                                }))
                              }
                            >
                              <Trash2Icon className="size-3.5" />
                            </Button>
                          </div>
                        ))
                      )}
                    </div>

                    <div className="flex justify-end pt-2">
                      <Button size="sm" disabled={savingMeta} onClick={() => void handleSaveMeta()}>
                        {savingMeta && <Spinner className="size-3.5" />}
                        Save Metadata &amp; Tags
                      </Button>
                    </div>
                  </TabsContent>

                  <TabsContent value="versions" className="mt-4">
                    <div className="overflow-hidden rounded-xl border">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Version ID</TableHead>
                            <TableHead className="text-right">Size</TableHead>
                            <TableHead>State</TableHead>
                            <TableHead>Created</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {detail.versions.map((ver) => (
                            <TableRow
                              key={ver.versionId}
                              className="cursor-pointer"
                              onClick={() =>
                                setInspectTarget({ key: detail.key, versionId: ver.versionId })
                              }
                            >
                              <TableCell className="max-w-32 truncate font-mono text-xs">
                                {ver.versionId}
                              </TableCell>
                              <TableCell className="text-right font-mono text-xs tabular-nums">
                                {formatBytes(ver.size)}
                              </TableCell>
                              <TableCell>
                                <div className="flex items-center gap-1">
                                  {ver.isLatest && (
                                    <Badge variant="default" className="text-[10px]">
                                      Latest
                                    </Badge>
                                  )}
                                  {ver.isDeleteMarker && (
                                    <Badge variant="destructive" className="text-[10px]">
                                      Delete Marker
                                    </Badge>
                                  )}
                                </div>
                              </TableCell>
                              <TableCell className="text-xs text-muted-foreground tabular-nums">
                                {formatDate(ver.createdAt)}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  </TabsContent>
                </Tabs>
              )}
            </div>
          </ScrollArea>
        </SheetContent>
      </Sheet>

      {/* Rich Media Preview Dialog */}
      <Dialog open={Boolean(previewTarget)} onOpenChange={(o) => !o && setPreviewTarget(null)}>
        <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-4xl">
          <DialogHeader className="shrink-0 border-b px-6 py-4 pr-12">
            <DialogTitle className="truncate font-mono text-sm">{previewTarget?.key}</DialogTitle>
            <DialogDescription className="truncate text-xs tabular-nums">
              {previewTarget ? `${formatBytes(previewTarget.size)} · ${previewTarget.contentType}` : ""}
            </DialogDescription>
          </DialogHeader>
          <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden overflow-y-auto px-6 py-4">
            {previewLoading || !previewTarget ? (
              <div className="flex h-56 items-center justify-center">
                <Spinner className="size-6" />
              </div>
            ) : !previewUrl ? (
              <div className="py-12 text-center text-sm text-muted-foreground">Unable to load preview.</div>
            ) : (() => {
                const cat = getFileCategory(previewTarget.key, previewTarget.contentType);
                if (cat === "image") {
                  return (
                    <PlanefsImageViewer
                      key={previewTarget.key}
                      src={previewUrl}
                      filename={previewTarget.name}
                      contentType={previewStreamMeta?.contentType ?? previewTarget.contentType}
                      sizeBytes={previewTarget.size}
                    />
                  );
                }
                if (cat === "video") {
                  return (
                    <PlanefsMediaPlayer
                      key={previewTarget.key}
                      kind="video"
                      src={previewUrl}
                      filename={previewTarget.name}
                      contentType={previewStreamMeta?.contentType ?? previewTarget.contentType}
                      sizeBytes={previewTarget.size}
                      isHls={previewStreamMeta?.isHls}
                      vlcCommand={previewStreamMeta?.vlcCommand}
                      mpvCommand={previewStreamMeta?.mpvCommand}
                    />
                  );
                }
                if (cat === "audio") {
                  return (
                    <PlanefsMediaPlayer
                      key={previewTarget.key}
                      kind="audio"
                      src={previewUrl}
                      filename={previewTarget.name}
                      contentType={previewStreamMeta?.contentType ?? previewTarget.contentType}
                      sizeBytes={previewTarget.size}
                      isHls={previewStreamMeta?.isHls}
                      vlcCommand={previewStreamMeta?.vlcCommand}
                      mpvCommand={previewStreamMeta?.mpvCommand}
                    />
                  );
                }
                if (cat === "pdf") {
                  return (
                    <iframe
                      src={previewUrl}
                      title={previewTarget.name}
                      className="h-[min(58dvh,560px)] w-full rounded-lg border"
                    />
                  );
                }
                if (cat === "code" && previewText !== null) {
                  return (
                    <CodeBlock
                      title={previewTarget.name}
                      language={previewTarget.name.split(".").pop()}
                      code={previewText}
                      maxHeightClassName="max-h-[min(52dvh,500px)]"
                    />
                  );
                }
                return (
                  <div className="flex flex-col items-center justify-center gap-3 rounded-xl border bg-muted/30 py-12 text-center">
                    <FileTypeIcon category={cat} className="size-10" />
                    <div className="text-sm font-medium">Inline preview not supported for this binary type</div>
                    <Button size="sm" onClick={() => void handleDownload(previewTarget)}>
                      <DownloadIcon className="size-4" />
                      Download File
                    </Button>
                  </div>
                );
              })()}
          </div>
          <DialogFooter className="m-0 shrink-0 flex-row flex-wrap items-center justify-between gap-2 rounded-b-xl border-t bg-muted/40 px-6 py-3.5 sm:justify-between">
            {previewTarget && (() => {
              const curIdx = objects.findIndex((o) => o.key === previewTarget.key);
              const prevObj = curIdx > 0 ? objects[curIdx - 1] : null;
              const nextObj = curIdx >= 0 && curIdx < objects.length - 1 ? objects[curIdx + 1] : null;
              return (
                <>
                  <div className="flex items-center gap-1">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={!prevObj}
                      onClick={() => prevObj && void handleOpenPreview(prevObj)}
                    >
                      <ChevronLeftIcon className="size-3.5" />
                      Prev
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={!nextObj}
                      onClick={() => nextObj && void handleOpenPreview(nextObj)}
                    >
                      Next
                      <ChevronRightIcon className="size-3.5" />
                    </Button>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button variant="outline" size="sm" onClick={() => handleOpenShare(previewTarget)}>
                      <Share2Icon className="size-3.5" />
                      Share URL
                    </Button>
                    <Button size="sm" onClick={() => void handleDownload(previewTarget)}>
                      <DownloadIcon className="size-3.5" />
                      Download
                    </Button>
                  </div>
                </>
              );
            })()}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Share Presigned URL Dialog */}
      <Dialog open={Boolean(shareTarget)} onOpenChange={(o) => !o && setShareTarget(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Share Presigned S3 URL</DialogTitle>
            <DialogDescription className="truncate font-mono text-xs">
              s3://{bucket}/{shareTarget?.key}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup className="my-2">
            <Field>
              <FieldLabel>Link Expiration (TTL)</FieldLabel>
              <ToggleGroup
                variant="outline"
                size="sm"
                value={[shareTtl]}
                onValueChange={(vals) => {
                  if (vals[0]) setShareTtl(vals[0]);
                }}
              >
                <ToggleGroupItem value="900">15m</ToggleGroupItem>
                <ToggleGroupItem value="3600">1 hour</ToggleGroupItem>
                <ToggleGroupItem value="86400">24 hours</ToggleGroupItem>
                <ToggleGroupItem value="604800">7 days</ToggleGroupItem>
              </ToggleGroup>
            </Field>
            <Field>
              <FieldLabel htmlFor="share-filename">Custom Download Filename</FieldLabel>
              <Input
                id="share-filename"
                value={shareFilename}
                onChange={(e) => setShareFilename(e.target.value)}
                placeholder="optional-filename.ext"
              />
              <FieldDescription>Sets response-content-disposition header for recipients.</FieldDescription>
            </Field>
            <div className="flex items-center justify-between rounded-lg border p-3">
              <div>
                <div className="text-sm font-medium">Inline Browser Render</div>
                <div className="text-xs text-muted-foreground">Display inside browser instead of download prompt</div>
              </div>
              <Switch checked={shareInline} onCheckedChange={setShareInline} />
            </div>

            {shareUrl && (
              <CodeBlock title="SigV4 Presigned URL" language="url" code={shareUrl} wrap />
            )}
          </FieldGroup>
          <DialogFooter>
            {shareUrl && (
              <Button
                variant="outline"
                onClick={() => {
                  void copyToClipboard(shareUrl);
                  toast.success("Presigned URL copied");
                }}
              >
                Copy URL
              </Button>
            )}
            <Button disabled={sharing} onClick={() => void handleGenerateShareUrl()}>
              {sharing && <Spinner className="size-4" />}
              {shareUrl ? "Regenerate Link" : "Generate Signed Link"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
