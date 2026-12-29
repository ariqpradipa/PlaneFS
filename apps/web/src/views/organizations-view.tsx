import * as React from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { planefsRoles, planefsStatement, type PlanefsOrgRole } from "@planefs/contracts/permissions";
import {
  Building2Icon,
  CheckIcon,
  PlusIcon,
  SearchIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UserPlusIcon,
  UsersIcon,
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
  EmptyContent,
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
import { api } from "@/lib/api";
import { authClient } from "@/lib/auth-client";

const ROLE_LIST: PlanefsOrgRole[] = ["owner", "admin", "uploader", "readonly"];
const RESOURCE_KEYS = ["bucket", "object", "s3Key", "telegramPool", "quota", "processorNode"] as const;

export function OrganizationsView() {
  const queryClient = useQueryClient();
  const orgsHook = authClient.useListOrganizations();
  const activeOrgHook = authClient.useActiveOrganization();

  const orgs = orgsHook.data ?? [];
  const activeOrg = activeOrgHook.data;

  // Create Org Dialog
  const [createOrgOpen, setCreateOrgOpen] = React.useState(false);
  const [orgName, setOrgName] = React.useState("");
  const [orgSlug, setOrgSlug] = React.useState("");
  const [creatingOrg, setCreatingOrg] = React.useState(false);

  // Invite Member Dialog
  const [inviteOpen, setInviteOpen] = React.useState(false);
  const [inviteEmail, setInviteEmail] = React.useState("");
  const [inviteRole, setInviteRole] = React.useState<PlanefsOrgRole>("uploader");
  const [inviting, setInviting] = React.useState(false);

  // Create Team Dialog & Destructive confirmations
  const [teamOpen, setTeamOpen] = React.useState(false);
  const [teamName, setTeamName] = React.useState("");
  const [creatingTeam, setCreatingTeam] = React.useState(false);
  const [removeMemberTarget, setRemoveMemberTarget] = React.useState<{ id: string; label: string } | null>(null);
  const [cancelInviteTarget, setCancelInviteTarget] = React.useState<{ id: string; email: string } | null>(null);
  const [removeTeamTarget, setRemoveTeamTarget] = React.useState<{ id: string; name: string } | null>(null);

  // Server-side pagination for Workspace Members
  const [memberSearch, setMemberSearch] = React.useState("");
  const debouncedMemberSearch = useDebouncedValue(memberSearch, 250);
  const {
    page: memberPage,
    pageSize: memberPageSize,
    setPage: setMemberPage,
    setPageSize: setMemberPageSize,
  } = usePaginationState(`${activeOrg?.id ?? ""}:${debouncedMemberSearch}`, 15);

  const membersQuery = useQuery({
    queryKey: ["workspace-members", activeOrg?.id, debouncedMemberSearch, memberPage, memberPageSize],
    enabled: Boolean(activeOrg?.id),
    placeholderData: keepPreviousData,
    queryFn: () =>
      api.listWorkspaceMembers(activeOrg!.id, {
        search: debouncedMemberSearch.trim() || undefined,
        page: memberPage,
        pageSize: memberPageSize,
      }),
  });

  const paginatedMembers = membersQuery.data?.members ?? [];
  const membersPagination = membersQuery.data?.pagination;

  const teamsQuery = useQuery({
    queryKey: ["org-teams", activeOrg?.id],
    enabled: Boolean(activeOrg?.id),
    queryFn: async () => {
      const res = await authClient.organization.listTeams({
        query: { organizationId: activeOrg!.id },
      });
      if (res.error) throw new Error(res.error.message || "Failed to list teams");
      return (res.data ?? []) as Array<{ id: string; name: string; createdAt?: string | Date }>;
    },
  });

  const handleSwitchOrg = async (organizationId: string | null) => {
    try {
      await authClient.organization.setActive({ organizationId });
      await queryClient.invalidateQueries();
      toast.success(organizationId ? "Active organization switched" : "Switched to Personal Workspace");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Switch failed");
    }
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgName.trim()) return;
    setCreatingOrg(true);
    try {
      const slug =
        orgSlug.trim() ||
        orgName
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-|-$/g, "");
      const res = await authClient.organization.create({
        name: orgName.trim(),
        slug: slug || `org-${Date.now()}`,
      });
      if (res.error) {
        toast.error(res.error.message || "Failed to create organization");
        return;
      }
      if (res.data?.id) {
        await authClient.organization.setActive({ organizationId: res.data.id });
      }
      setCreateOrgOpen(false);
      setOrgName("");
      setOrgSlug("");
      await queryClient.invalidateQueries();
      toast.success("Organization created");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create organization");
    } finally {
      setCreatingOrg(false);
    }
  };

  const handleInviteMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrg?.id || !inviteEmail.trim()) return;
    setInviting(true);
    try {
      const res = await authClient.organization.inviteMember({
        organizationId: activeOrg.id,
        email: inviteEmail.trim(),
        role: inviteRole,
      });
      if (res.error) {
        toast.error(res.error.message || "Invitation failed");
        return;
      }
      setInviteOpen(false);
      setInviteEmail("");
      activeOrgHook.refetch();
      toast.success(`Invited ${inviteEmail.trim()} as ${inviteRole}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Invitation failed");
    } finally {
      setInviting(false);
    }
  };

  const handleUpdateRole = async (memberId: string, role: PlanefsOrgRole) => {
    if (!activeOrg?.id) return;
    try {
      const res = await authClient.organization.updateMemberRole({
        organizationId: activeOrg.id,
        memberId,
        role,
      });
      if (res.error) {
        toast.error(res.error.message || "Role update failed");
        return;
      }
      activeOrgHook.refetch();
      await queryClient.invalidateQueries({ queryKey: ["workspace-members", activeOrg.id] });
      toast.success("Member role updated");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Role update failed");
    }
  };

  const handleRemoveMember = async (memberIdOrEmail: string) => {
    if (!activeOrg?.id) return;
    try {
      const res = await authClient.organization.removeMember({
        organizationId: activeOrg.id,
        memberIdOrEmail,
      });
      if (res.error) {
        toast.error(res.error.message || "Remove failed");
        return;
      }
      activeOrgHook.refetch();
      await queryClient.invalidateQueries({ queryKey: ["workspace-members", activeOrg.id] });
      toast.success("Member removed");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Remove failed");
    }
  };

  const handleCancelInvitation = async (invitationId: string) => {
    try {
      const res = await authClient.organization.cancelInvitation({ invitationId });
      if (res.error) {
        toast.error(res.error.message || "Failed to cancel invitation");
        return;
      }
      activeOrgHook.refetch();
      toast.success("Invitation cancelled");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Cancel failed");
    }
  };

  const handleCreateTeam = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrg?.id || !teamName.trim()) return;
    setCreatingTeam(true);
    try {
      const res = await authClient.organization.createTeam({
        organizationId: activeOrg.id,
        name: teamName.trim(),
      });
      if (res.error) {
        toast.error(res.error.message || "Failed to create team");
        return;
      }
      setTeamOpen(false);
      setTeamName("");
      await queryClient.invalidateQueries({ queryKey: ["org-teams", activeOrg.id] });
      toast.success(`Team "${teamName.trim()}" created`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create team");
    } finally {
      setCreatingTeam(false);
    }
  };

  const handleRemoveTeam = async (teamId: string) => {
    if (!activeOrg?.id) return;
    try {
      const res = await authClient.organization.removeTeam({
        organizationId: activeOrg.id,
        teamId,
      });
      if (res.error) {
        toast.error(res.error.message || "Failed to remove team");
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["org-teams", activeOrg.id] });
      toast.success("Team removed");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Remove team failed");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Organizations, Teams &amp; RBAC</h1>
          <p className="text-sm text-muted-foreground">
            Multi-tenant workspace isolation with per-organization PFENC1 wrapping keys and fine-grained Better Auth
            roles.
          </p>
        </div>
        <Button size="sm" onClick={() => setCreateOrgOpen(true)}>
          <PlusIcon className="size-4" />
          Create Organization
        </Button>
      </div>

      {/* Organization Selector Cards */}
      <div className="planefs-stagger grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <Card
          size="sm"
          className={!activeOrg ? "ring-2 ring-primary" : "cursor-pointer hover:bg-muted/40 hover:ring-foreground/20"}
          onClick={() => void handleSwitchOrg(null)}
        >
          <CardHeader className="pb-1">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm">Personal Workspace</CardTitle>
              {!activeOrg && <Badge className="text-[10px]">Active</Badge>}
            </div>
            <CardDescription className="text-xs">Private buckets &amp; personal S3 keys</CardDescription>
          </CardHeader>
        </Card>

        {orgsHook.isPending
          ? Array.from({ length: 2 }).map((_, i) => (
              <Card key={i} size="sm">
                <CardHeader className="space-y-2 pb-1">
                  <Skeleton className="h-4 w-32" />
                  <Skeleton className="h-3 w-24" />
                </CardHeader>
              </Card>
            ))
          : orgs.map((org) => {
              const isCurrent = activeOrg?.id === org.id;
              return (
                <Card
                  key={org.id}
                  size="sm"
                  className={isCurrent ? "ring-2 ring-primary" : "cursor-pointer hover:bg-muted/40 hover:ring-foreground/20"}
                  onClick={() => void handleSwitchOrg(org.id)}
                >
                  <CardHeader className="pb-1">
                    <div className="flex items-center justify-between gap-2">
                      <CardTitle className="flex items-center gap-1.5 truncate text-sm">
                        <Building2Icon className="size-3.5 shrink-0 text-sky-500" />
                        <span className="truncate">{org.name}</span>
                      </CardTitle>
                      {isCurrent && <Badge className="text-[10px]">Active</Badge>}
                    </div>
                    <CardDescription className="font-mono text-xs">{org.slug}</CardDescription>
                  </CardHeader>
                </Card>
              );
            })}
      </div>

      {!activeOrg ? (
        <Card>
          <CardContent className="py-10">
            <Empty>
              <EmptyMedia variant="icon">
                <Building2Icon />
              </EmptyMedia>
              <EmptyHeader>
                <EmptyTitle>Select or create an organization</EmptyTitle>
                <EmptyDescription>
                  Click an organization card above to manage its members, teams, and shared bucket permissions.
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button size="sm" onClick={() => setCreateOrgOpen(true)}>
                  <PlusIcon className="size-4" />
                  Create Organization
                </Button>
              </EmptyContent>
            </Empty>
          </CardContent>
        </Card>
      ) : (
        <Tabs defaultValue="members">
          <TabsList>
            <TabsTrigger value="members">
              Members ({membersPagination?.total ?? activeOrg.members?.length ?? 0})
            </TabsTrigger>
            <TabsTrigger value="teams">
              Teams ({teamsQuery.data?.length ?? 0})
            </TabsTrigger>
            <TabsTrigger value="rbac">RBAC Permission Matrix</TabsTrigger>
          </TabsList>

          {/* MEMBERS & INVITATIONS */}
          <TabsContent value="members" className="mt-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <InputGroup className="max-w-xs">
                <InputGroupAddon>
                  <SearchIcon className="size-3.5" />
                </InputGroupAddon>
                <InputGroupInput
                  placeholder="Search members by name or email..."
                  value={memberSearch}
                  onChange={(e) => setMemberSearch(e.target.value)}
                />
              </InputGroup>
              <Button size="sm" onClick={() => setInviteOpen(true)}>
                <UserPlusIcon className="size-4" />
                Invite Member
              </Button>
            </div>

            <Card className="overflow-hidden py-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Member</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead className="text-right">Remove</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {membersQuery.isLoading ? (
                    Array.from({ length: 3 }).map((_, i) => (
                      <TableRow key={i}>
                        <TableCell><Skeleton className="h-4 w-44" /></TableCell>
                        <TableCell><Skeleton className="h-7 w-28" /></TableCell>
                        <TableCell className="text-right"><Skeleton className="ml-auto h-6 w-6" /></TableCell>
                      </TableRow>
                    ))
                  ) : paginatedMembers.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={3} className="py-8 text-center text-xs text-muted-foreground">
                        {memberSearch ? "No members match your search." : "No members in this organization."}
                      </TableCell>
                    </TableRow>
                  ) : (
                    paginatedMembers.map((m) => (
                      <TableRow key={m.id}>
                        <TableCell>
                          <div className="flex items-center gap-2.5">
                            <Avatar size="sm">
                              <AvatarFallback className="text-[11px]">
                                {(m.name || m.email || "M").slice(0, 2).toUpperCase()}
                              </AvatarFallback>
                            </Avatar>
                            <div>
                              <div className="text-sm font-medium">{m.name || "Member"}</div>
                              <div className="text-xs text-muted-foreground">{m.email}</div>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Select
                            value={m.role}
                            onValueChange={(v) => v && void handleUpdateRole(m.id, v as PlanefsOrgRole)}
                          >
                            <SelectTrigger size="sm" className="w-36 capitalize">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {ROLE_LIST.map((r) => (
                                <SelectItem key={r} value={r} className="capitalize">
                                  {r}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            onClick={() =>
                              setRemoveMemberTarget({
                                id: m.id,
                                label: m.email || m.name || "this member",
                              })
                            }
                            aria-label="Remove member"
                          >
                            <Trash2Icon className="size-3.5 text-destructive" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
              {membersPagination && (
                <DataPagination
                  page={membersPagination.page}
                  pageSize={membersPagination.pageSize}
                  total={membersPagination.total}
                  totalPages={membersPagination.totalPages}
                  pageSizeOptions={[10, 15, 25, 50]}
                  itemLabel="members"
                  isFetching={membersQuery.isFetching}
                  onPageChange={setMemberPage}
                  onPageSizeChange={(sz) => {
                    setMemberPageSize(sz);
                    setMemberPage(1);
                  }}
                />
              )}
            </Card>

            {(activeOrg.invitations?.length ?? 0) > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">Pending Invitations</CardTitle>
                </CardHeader>
                <CardContent className="p-0">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Email</TableHead>
                        <TableHead>Role</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead className="text-right">Action</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {activeOrg.invitations!.map((inv) => (
                        <TableRow key={inv.id}>
                          <TableCell className="font-mono text-xs">{inv.email}</TableCell>
                          <TableCell>
                            <Badge variant="outline" className="capitalize">
                              {inv.role}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge variant="secondary">{inv.status}</Badge>
                          </TableCell>
                          <TableCell className="text-right">
                            {inv.status === "pending" && (
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => setCancelInviteTarget({ id: inv.id, email: inv.email })}
                              >
                                Cancel
                              </Button>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            )}
          </TabsContent>

          {/* TEAMS */}
          <TabsContent value="teams" className="mt-4 space-y-4">
            <div className="flex items-center justify-between">
              <div className="text-xs text-muted-foreground">
                Group members into functional teams (e.g. Infrastructure, Media, Backups) for scoped bucket ownership.
              </div>
              <Button size="sm" onClick={() => setTeamOpen(true)}>
                <PlusIcon className="size-4" />
                Create Team
              </Button>
            </div>

            {teamsQuery.isLoading ? (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {Array.from({ length: 3 }).map((_, i) => (
                  <Card key={i} size="sm">
                    <CardHeader className="space-y-2 pb-1">
                      <Skeleton className="h-4 w-28" />
                      <Skeleton className="h-3 w-36" />
                    </CardHeader>
                  </Card>
                ))}
              </div>
            ) : (teamsQuery.data?.length ?? 0) === 0 ? (
              <Card>
                <CardContent className="py-10">
                  <Empty>
                    <EmptyMedia variant="icon">
                      <UsersIcon />
                    </EmptyMedia>
                    <EmptyHeader>
                      <EmptyTitle>No teams in {activeOrg.name}</EmptyTitle>
                      <EmptyDescription>Create a team to organize buckets and access scopes.</EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                </CardContent>
              </Card>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {teamsQuery.data!.map((t) => (
                  <Card key={t.id} size="sm">
                    <CardHeader className="pb-1">
                      <div className="flex items-center justify-between">
                        <CardTitle className="flex items-center gap-1.5 text-sm">
                          <UsersIcon className="size-3.5 text-sky-500" />
                          {t.name}
                        </CardTitle>
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => setRemoveTeamTarget({ id: t.id, name: t.name })}
                          aria-label="Remove team"
                        >
                          <Trash2Icon className="size-3.5 text-destructive" />
                        </Button>
                      </div>
                      <CardDescription className="font-mono text-[11px]">{t.id}</CardDescription>
                    </CardHeader>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          {/* RBAC PERMISSION MATRIX */}
          <TabsContent value="rbac" className="mt-4">
            <Card className="overflow-hidden py-0">
              <CardHeader className="border-b py-4">
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldCheckIcon className="size-4 text-emerald-500" />
                  PlaneFS Organization RBAC Matrix
                </CardTitle>
                <CardDescription>
                  Enforced via Better Auth Access Control (<span className="font-mono">@planefs/contracts/permissions</span>)
                </CardDescription>
              </CardHeader>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Resource &amp; Actions</TableHead>
                    {ROLE_LIST.map((r) => (
                      <TableHead key={r} className="capitalize">
                        {r}
                      </TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {RESOURCE_KEYS.map((resource) => {
                    const allActions = planefsStatement[resource] as readonly string[];
                    return (
                      <TableRow key={resource}>
                        <TableCell>
                          <div className="font-mono text-xs font-medium">{resource}</div>
                          <div className="text-[11px] text-muted-foreground">{allActions.join(", ")}</div>
                        </TableCell>
                        {ROLE_LIST.map((roleName) => {
                          const roleObj = planefsRoles[roleName];
                          const allowed = ((roleObj.statements as Record<string, readonly string[]>)[resource] ?? []);
                          return (
                            <TableCell key={roleName}>
                              {allowed.length === 0 ? (
                                <span className="text-xs text-muted-foreground">—</span>
                              ) : (
                                <div className="flex flex-wrap gap-1">
                                  {allowed.map((act) => (
                                    <Badge key={act} variant="secondary" className="gap-0.5 font-mono text-[10px]">
                                      <CheckIcon className="size-2.5 text-emerald-500" />
                                      {act}
                                    </Badge>
                                  ))}
                                </div>
                              )}
                            </TableCell>
                          );
                        })}
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </Card>
          </TabsContent>
        </Tabs>
      )}

      {/* Create Organization Dialog */}
      <Dialog open={createOrgOpen} onOpenChange={setCreateOrgOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleCreateOrg(e)}>
            <DialogHeader>
              <DialogTitle>Create Organization</DialogTitle>
              <DialogDescription>
                Provisions an isolated workspace with its own wrapped PFENC1 tenant encryption key.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="orgs-create-name">Organization Name</FieldLabel>
                <Input
                  id="orgs-create-name"
                  placeholder="Engineering Infra"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="orgs-create-slug">Slug</FieldLabel>
                <Input
                  id="orgs-create-slug"
                  className="font-mono"
                  placeholder="engineering-infra"
                  value={orgSlug}
                  onChange={(e) => setOrgSlug(e.target.value)}
                />
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOrgOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingOrg || !orgName.trim()}>
                {creatingOrg && <Spinner className="size-4" />}
                Create
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Invite Member Dialog */}
      <Dialog open={inviteOpen} onOpenChange={setInviteOpen}>
        <DialogContent className="sm:max-w-md">
          <form onSubmit={(e) => void handleInviteMember(e)}>
            <DialogHeader>
              <DialogTitle>Invite Member to {activeOrg?.name}</DialogTitle>
              <DialogDescription>
                Invited emails are automatically permitted during invite-only sign-up.
              </DialogDescription>
            </DialogHeader>
            <FieldGroup className="my-4">
              <Field>
                <FieldLabel htmlFor="inv-email">Email Address</FieldLabel>
                <Input
                  id="inv-email"
                  type="email"
                  placeholder="teammate@company.com"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  required
                />
              </Field>
              <Field>
                <FieldLabel>Organization Role</FieldLabel>
                <Select value={inviteRole} onValueChange={(v) => v && setInviteRole(v as PlanefsOrgRole)}>
                  <SelectTrigger className="w-full capitalize">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ROLE_LIST.map((r) => (
                      <SelectItem key={r} value={r} className="capitalize">
                        {r}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FieldDescription>
                  Uploader can read/write/presign objects; Readonly is strictly read-only.
                </FieldDescription>
              </Field>
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setInviteOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={inviting || !inviteEmail.trim()}>
                {inviting && <Spinner className="size-4" />}
                Send Invitation
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Create Team Dialog */}
      <Dialog open={teamOpen} onOpenChange={setTeamOpen}>
        <DialogContent className="sm:max-w-sm">
          <form onSubmit={(e) => void handleCreateTeam(e)}>
            <DialogHeader>
              <DialogTitle>Create Team</DialogTitle>
              <DialogDescription>Add a team inside {activeOrg?.name}.</DialogDescription>
            </DialogHeader>
            <Field className="my-4">
              <FieldLabel htmlFor="team-name">Team Name</FieldLabel>
              <Input
                id="team-name"
                placeholder="Platform Storage"
                value={teamName}
                onChange={(e) => setTeamName(e.target.value)}
                required
              />
            </Field>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setTeamOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={creatingTeam || !teamName.trim()}>
                {creatingTeam && <Spinner className="size-4" />}
                Create Team
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Remove Member Confirmation AlertDialog */}
      <AlertDialog open={Boolean(removeMemberTarget)} onOpenChange={(o) => !o && setRemoveMemberTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {removeMemberTarget?.label}?</AlertDialogTitle>
            <AlertDialogDescription>
              This user will immediately lose access to all buckets, S3 keys, and MCP tokens scoped to{" "}
              <span className="font-medium text-foreground">{activeOrg?.name}</span>.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (removeMemberTarget) {
                  void handleRemoveMember(removeMemberTarget.id);
                  setRemoveMemberTarget(null);
                }
              }}
            >
              Remove Member
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Cancel Invitation Confirmation AlertDialog */}
      <AlertDialog open={Boolean(cancelInviteTarget)} onOpenChange={(o) => !o && setCancelInviteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Cancel invitation for {cancelInviteTarget?.email}?</AlertDialogTitle>
            <AlertDialogDescription>
              The pending workspace invitation will be revoked immediately.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (cancelInviteTarget) {
                  void handleCancelInvitation(cancelInviteTarget.id);
                  setCancelInviteTarget(null);
                }
              }}
            >
              Cancel Invitation
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Remove Team Confirmation AlertDialog */}
      <AlertDialog open={Boolean(removeTeamTarget)} onOpenChange={(o) => !o && setRemoveTeamTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete team &quot;{removeTeamTarget?.name}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Removes the team from {activeOrg?.name}. Existing workspace buckets remain intact.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (removeTeamTarget) {
                  void handleRemoveTeam(removeTeamTarget.id);
                  setRemoveTeamTarget(null);
                }
              }}
            >
              Delete Team
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
