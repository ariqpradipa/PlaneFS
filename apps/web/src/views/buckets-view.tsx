import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Building2Icon,
  FolderOpenIcon,
  GlobeIcon,
  HardDriveIcon,
  LockIcon,
  MoreHorizontalIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  Settings2Icon,
  Trash2Icon,
  UserIcon,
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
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
import type { SystemStatusDTO } from "@planefs/contracts";
import { parseStoredCorsRules } from "@planefs/contracts/cors";
import { BucketCorsSheet } from "@/components/bucket-cors-sheet";
import { api, type BucketSummaryDTO } from "@/lib/api";
import { cacheTierLabels, formatBytes, formatDate, validateBucketName } from "@/lib/format";
import { useRouter } from "@/lib/router";

export function BucketsView({ status }: { status: SystemStatusDTO }) {
  const { navigate } = useRouter();
  const queryClient = useQueryClient();
  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);

  const [search, setSearch] = React.useState("");
  const debouncedSearch = useDebouncedValue(search, 250);
  const { page, pageSize, setPage, setPageSize } = usePaginationState(debouncedSearch, 20);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [editBucket, setEditBucket] = React.useState<BucketSummaryDTO | null>(null);
  const [corsBucket, setCorsBucket] = React.useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<BucketSummaryDTO | null>(null);
  const [forceDelete, setForceDelete] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  // Create form state
  const [newName, setNewName] = React.useState("");
  const [newVersioning, setNewVersioning] = React.useState<"disabled" | "enabled" | "suspended">("disabled");
  const [newEncryption, setNewEncryption] = React.useState(true);
  const [newDedup, setNewDedup] = React.useState(false);
  const [newReplication, setNewReplication] = React.useState("1");
  const [newInlineKb, setNewInlineKb] = React.useState("16");
  const [creating, setCreating] = React.useState(false);

  // Edit form state
  const [editVersioning, setEditVersioning] = React.useState<"disabled" | "enabled" | "suspended">("disabled");
  const [editEncryption, setEditEncryption] = React.useState(true);
  const [editDedup, setEditDedup] = React.useState(false);
  const [editReplication, setEditReplication] = React.useState("1");
  const [savingEdit, setSavingEdit] = React.useState(false);

  const bucketsQuery = useQuery({
    queryKey: ["buckets", debouncedSearch, page, pageSize],
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listBuckets({
        search: debouncedSearch.trim() || undefined,
        page,
        pageSize,
      }),
  });

  const nameError = newName ? validateBucketName(newName.trim().toLowerCase()) : null;

  const filteredBuckets = bucketsQuery.data?.buckets ?? [];
  const bucketsPagination = bucketsQuery.data?.pagination;

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newName.trim().toLowerCase();
    const err = validateBucketName(clean);
    if (err) {
      toast.error(err);
      return;
    }
    setCreating(true);
    try {
      await api.createBucket({
        name: clean,
        versioning: newVersioning,
        encryptionEnabled: newEncryption,
        dedupEnabled: newDedup,
        replicationFactor: Number(newReplication) || 1,
        inlineThresholdBytes: Math.min(65536, Math.max(0, Math.round(Number(newInlineKb || "16") * 1024))),
      });
      toast.success(`Bucket "${clean}" created`);
      setCreateOpen(false);
      setNewName("");
      await queryClient.invalidateQueries({ queryKey: ["buckets"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (e2) {
      toast.error(e2 instanceof Error ? e2.message : "Failed to create bucket");
    } finally {
      setCreating(false);
    }
  };

  const openEdit = (b: BucketSummaryDTO) => {
    setEditBucket(b);
    setEditVersioning(b.versioningStatus);
    setEditEncryption(Boolean(b.encryptionEnabled));
    setEditDedup(Boolean(b.dedupEnabled));
    setEditReplication(String(b.replicationFactor || 1));
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editBucket) return;
    setSavingEdit(true);
    try {
      await api.updateBucket(editBucket.name, {
        versioningStatus: editVersioning,
        encryptionEnabled: editEncryption,
        dedupEnabled: editDedup,
        replicationFactor: Number(editReplication) || 1,
      });
      toast.success(`Updated "${editBucket.name}"`);
      setEditBucket(null);
      await queryClient.invalidateQueries({ queryKey: ["buckets"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to update bucket");
    } finally {
      setSavingEdit(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteBucket(deleteTarget.name, forceDelete);
      toast.success(`Bucket "${deleteTarget.name}" deleted`);
      setDeleteTarget(null);
      setForceDelete(false);
      await queryClient.invalidateQueries({ queryKey: ["buckets"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to delete bucket");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">S3 Buckets</h1>
          <p className="text-sm text-muted-foreground">
            Manage S3 buckets, PFENC1 encryption, versioning, and Telegram pool replication policies.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void bucketsQuery.refetch()}
            disabled={bucketsQuery.isFetching}
          >
            <RefreshCwIcon className={bucketsQuery.isFetching ? "size-3.5 animate-spin" : "size-3.5"} />
            Refresh
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <PlusIcon className="size-4" />
            Create Bucket
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <InputGroup className="max-w-sm">
          <InputGroupAddon>
            <SearchIcon className="size-4" />
          </InputGroupAddon>
          <InputGroupInput
            placeholder="Filter buckets..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </InputGroup>
        <div className="text-xs text-muted-foreground tabular-nums">
          {(bucketsPagination?.total ?? filteredBuckets.length).toLocaleString()} bucket
          {(bucketsPagination?.total ?? filteredBuckets.length) === 1 ? "" : "s"}
        </div>
      </div>

      {bucketsQuery.isLoading ? (
        <Card className="overflow-hidden py-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Bucket</TableHead>
                <TableHead>Scope</TableHead>
                <TableHead className="text-right">Objects</TableHead>
                <TableHead className="text-right">Logical Size</TableHead>
                <TableHead>Policies</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {Array.from({ length: 5 }).map((_, i) => (
                <TableRow key={i}>
                  <TableCell><Skeleton className="h-4 w-36" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-16 rounded-full" /></TableCell>
                  <TableCell className="text-right"><Skeleton className="ml-auto h-4 w-12" /></TableCell>
                  <TableCell className="text-right"><Skeleton className="ml-auto h-4 w-16" /></TableCell>
                  <TableCell><Skeleton className="h-5 w-24 rounded-full" /></TableCell>
                  <TableCell className="text-right"><Skeleton className="ml-auto h-7 w-16 rounded-md" /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      ) : filteredBuckets.length === 0 ? (
        <Card>
          <CardContent className="py-10">
            <Empty>
              <EmptyMedia variant="icon">
                <HardDriveIcon />
              </EmptyMedia>
              <EmptyHeader>
                <EmptyTitle>{search ? "No buckets match your search" : "No S3 buckets yet"}</EmptyTitle>
                <EmptyDescription>
                  {search
                    ? "Try adjusting your filter query."
                    : "Create your first bucket to start uploading encrypted objects to Telegram."}
                </EmptyDescription>
              </EmptyHeader>
              {!search && (
                <EmptyContent>
                  <Button size="sm" onClick={() => setCreateOpen(true)}>
                    <PlusIcon className="size-4" />
                    Create First Bucket
                  </Button>
                </EmptyContent>
              )}
            </Empty>
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden py-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Bucket</TableHead>
                <TableHead>Scope</TableHead>
                <TableHead className="text-right">Objects</TableHead>
                <TableHead className="text-right">Logical Size</TableHead>
                <TableHead className="text-right">{cacheLabels.short}</TableHead>
                <TableHead>Policies</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredBuckets.map((b) => (
                <TableRow
                  key={b.id}
                  className="cursor-pointer"
                  onClick={() => navigate(`/buckets/${encodeURIComponent(b.name)}`)}
                >
                  <TableCell className="font-mono font-medium">
                    <div className="flex items-center gap-2">
                      <FolderOpenIcon className="size-4 shrink-0 text-sky-500" />
                      <span>{b.name}</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className="gap-1 text-[11px]">
                      {b.ownerType === "organization" ? (
                        <Building2Icon className="size-3" />
                      ) : (
                        <UserIcon className="size-3" />
                      )}
                      {b.ownerType === "organization" ? "Org" : "Personal"}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-right font-mono tabular-nums">
                    {b.objectCount.toLocaleString()}
                  </TableCell>
                  <TableCell className="text-right font-mono tabular-nums">
                    {formatBytes(b.totalBytes)}
                  </TableCell>
                  <TableCell className="text-right font-mono text-muted-foreground tabular-nums">
                    {b.r2CachedBytes > 0 ? formatBytes(b.r2CachedBytes) : "—"}
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap items-center gap-1">
                      {b.encryptionEnabled && (
                        <Badge variant="secondary" className="gap-1 text-[10px]">
                          <LockIcon className="size-2.5 text-emerald-500" />
                          PFENC1
                        </Badge>
                      )}
                      {b.versioningStatus !== "disabled" && (
                        <Badge variant="outline" className="text-[10px]">
                          v:{b.versioningStatus}
                        </Badge>
                      )}
                      {b.replicationFactor > 1 && (
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {b.replicationFactor}x rep
                        </Badge>
                      )}
                      {b.dedupEnabled && (
                        <Badge variant="outline" className="text-[10px]">
                          dedup
                        </Badge>
                      )}
                      {Boolean(parseStoredCorsRules(b.corsJson)?.length) && (
                        <Badge variant="outline" className="gap-1 text-[10px]">
                          <GlobeIcon className="size-2.5 text-sky-500" />
                          CORS
                        </Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground tabular-nums">
                    {formatDate(b.createdAt)}
                  </TableCell>
                  <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                    <div className="flex items-center justify-end gap-1">
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={() => navigate(`/buckets/${encodeURIComponent(b.name)}`)}
                      >
                        Browse
                      </Button>
                      <DropdownMenu>
                        <DropdownMenuTrigger
                          render={
                            <Button variant="ghost" size="icon-xs" aria-label={`Actions for ${b.name}`} />
                          }
                        >
                          <MoreHorizontalIcon className="size-4" />
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-44">
                          <DropdownMenuItem onClick={() => navigate(`/buckets/${encodeURIComponent(b.name)}`)}>
                            <FolderOpenIcon className="size-4" />
                            <span>Browse Objects</span>
                          </DropdownMenuItem>
                          <DropdownMenuItem onClick={() => openEdit(b)}>
                            <Settings2Icon className="size-4" />
                            <span>Bucket Settings</span>
                          </DropdownMenuItem>
                          <DropdownMenuItem onClick={() => setCorsBucket(b.name)}>
                            <GlobeIcon className="size-4" />
                            <span>CORS Rules</span>
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem
                            variant="destructive"
                            onClick={() => {
                              setDeleteTarget(b);
                              setForceDelete(false);
                            }}
                          >
                            <Trash2Icon className="size-4" />
                            <span>Delete Bucket</span>
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {bucketsPagination && (
            <DataPagination
              page={bucketsPagination.page}
              pageSize={bucketsPagination.pageSize}
              total={bucketsPagination.total}
              totalPages={bucketsPagination.totalPages}
              pageSizeOptions={[10, 20, 50, 100]}
              itemLabel="buckets"
              isFetching={bucketsQuery.isFetching}
              onPageChange={setPage}
              onPageSizeChange={(sz) => {
                setPageSize(sz);
                setPage(1);
              }}
            />
          )}
        </Card>
      )}

      {/* Create Bucket Dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={(e) => void handleCreate(e)}>
            <DialogHeader>
              <DialogTitle>Create S3 Bucket</DialogTitle>
              <DialogDescription>
                Buckets are isolated namespaces stored across your active Telegram Storage Pool.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="bucket-name">Bucket Name</FieldLabel>
                <Input
                  id="bucket-name"
                  className="font-mono"
                  placeholder="backups-prod"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value.toLowerCase())}
                  aria-invalid={Boolean(nameError)}
                  required
                />
                {nameError ? (
                  <FieldError>{nameError}</FieldError>
                ) : (
                  <FieldDescription>DNS-compliant lowercase letters, digits, hyphens, and dots (3–63 chars).</FieldDescription>
                )}
              </Field>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field>
                  <FieldLabel>Object Versioning</FieldLabel>
                  <Select
                    value={newVersioning}
                    onValueChange={(v) => v && setNewVersioning(v as "disabled" | "enabled" | "suspended")}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="disabled">Disabled</SelectItem>
                      <SelectItem value="enabled">Enabled</SelectItem>
                      <SelectItem value="suspended">Suspended</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel>Channel Replication</FieldLabel>
                  <Select value={newReplication} onValueChange={(v) => v && setNewReplication(v)}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1">1x (Primary Channel)</SelectItem>
                      <SelectItem value="2">2x (Primary + Replica)</SelectItem>
                      <SelectItem value="3">3x (High Durability)</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <Field>
                <FieldLabel htmlFor="inline-kb">Inline Small-Object Threshold (KiB)</FieldLabel>
                <Input
                  id="inline-kb"
                  type="number"
                  min={0}
                  max={64}
                  value={newInlineKb}
                  onChange={(e) => setNewInlineKb(e.target.value)}
                />
                <FieldDescription>
                  Objects smaller than this threshold stay directly in SQLite/D1 for sub-5ms reads (max 64 KiB).
                </FieldDescription>
              </Field>

              <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium">PFENC1 AES-256-GCM Encryption</div>
                  <div className="text-xs text-muted-foreground">Encrypt every chunk before uploading to Telegram</div>
                </div>
                <Switch checked={newEncryption} onCheckedChange={setNewEncryption} />
              </div>

              <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium">Content-Addressed Deduplication</div>
                  <div className="text-xs text-muted-foreground">Share identical chunk hashes across objects</div>
                </div>
                <Switch checked={newDedup} onCheckedChange={setNewDedup} />
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creating || !newName.trim() || Boolean(nameError)}>
                {creating && <Spinner className="size-4" />}
                Create Bucket
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Edit Bucket Dialog */}
      <Dialog open={Boolean(editBucket)} onOpenChange={(o) => !o && setEditBucket(null)}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleSaveEdit(e)}>
            <DialogHeader>
              <DialogTitle>Bucket Settings</DialogTitle>
              <DialogDescription className="font-mono">{editBucket?.name}</DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel>Versioning Status</FieldLabel>
                <Select
                  value={editVersioning}
                  onValueChange={(v) => v && setEditVersioning(v as "disabled" | "enabled" | "suspended")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="disabled">Disabled</SelectItem>
                    <SelectItem value="enabled">Enabled</SelectItem>
                    <SelectItem value="suspended">Suspended</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <Field>
                <FieldLabel>Replication Factor</FieldLabel>
                <Select value={editReplication} onValueChange={(v) => v && setEditReplication(v)}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="1">1x</SelectItem>
                    <SelectItem value="2">2x</SelectItem>
                    <SelectItem value="3">3x</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <span className="text-sm font-medium">PFENC1 Encryption</span>
                <Switch checked={editEncryption} onCheckedChange={setEditEncryption} />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <span className="text-sm font-medium">Chunk Deduplication</span>
                <Switch checked={editDedup} onCheckedChange={setEditDedup} />
              </div>
              <div className="flex items-center justify-between gap-3 rounded-lg border p-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium">CORS Rules</div>
                  <div className="text-xs text-muted-foreground">
                    {parseStoredCorsRules(editBucket?.corsJson)?.length ? "Configured for browser apps" : "Not configured"}
                  </div>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="shrink-0"
                  onClick={() => {
                    const name = editBucket?.name ?? null;
                    setEditBucket(null);
                    setCorsBucket(name);
                  }}
                >
                  <GlobeIcon className="size-3.5" />
                  Manage
                </Button>
              </div>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setEditBucket(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={savingEdit}>
                {savingEdit && <Spinner className="size-4" />}
                Save Changes
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Bucket CORS rules (Access-Control-Allow-Origin) */}
      <BucketCorsSheet bucket={corsBucket} onOpenChange={(o) => !o && setCorsBucket(null)} />

      {/* Delete Bucket AlertDialog */}
      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete bucket &quot;{deleteTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              This permanently removes the bucket record.{" "}
              {(deleteTarget?.objectCount ?? 0) > 0
                ? `This bucket currently contains ${deleteTarget?.objectCount} object(s). Enable Force Delete to remove all objects as well.`
                : "This bucket is empty and can be deleted immediately."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {(deleteTarget?.objectCount ?? 0) > 0 && (
            <div className="flex items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/5 p-3">
              <Checkbox
                id="force-delete-bucket"
                checked={forceDelete}
                onCheckedChange={(v) => setForceDelete(Boolean(v))}
              />
              <FieldLabel htmlFor="force-delete-bucket" className="text-xs font-normal text-foreground">
                Force delete all {deleteTarget?.objectCount} object(s) inside this bucket
              </FieldLabel>
            </div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting || ((deleteTarget?.objectCount ?? 0) > 0 && !forceDelete)}
              onClick={() => void handleDelete()}
            >
              {deleting ? "Deleting..." : "Delete Bucket"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
