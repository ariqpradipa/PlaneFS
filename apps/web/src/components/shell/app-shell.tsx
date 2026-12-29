import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ActivityIcon,
  AlertTriangleIcon,
  BotIcon,
  Building2Icon,
  CheckIcon,
  ChevronsUpDownIcon,
  HardDriveIcon,
  KeyRoundIcon,
  LogOutIcon,
  MonitorIcon,
  MoonIcon,
  NetworkIcon,
  PlusIcon,
  SearchIcon,
  SettingsIcon,
  ShieldAlertIcon,
  SunIcon,
  UserIcon,
} from "lucide-react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import { PlanefsLogo } from "@/components/brand/planefs-logo";
import { CommandPalette } from "@/components/shell/command-palette";
import { FloatingUploadDock, UploadQueuePopover } from "@/components/shell/upload-queue-popover";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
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
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Kbd, KbdGroup } from "@/components/ui/kbd";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarSeparator,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { authClient } from "@/lib/auth-client";
import { cacheTierLabels, deploymentProfileLabel, formatBytes } from "@/lib/format";
import { matchBucketRoute, useRouter } from "@/lib/router";
import type { SystemStatusDTO } from "@planefs/contracts";

interface AppShellProps {
  children: React.ReactNode;
  user: {
    id: string;
    name: string;
    email: string;
    role?: string | null;
  };
  session: {
    id: string;
    activeOrganizationId?: string | null;
    impersonatedBy?: string | null;
  };
  status: SystemStatusDTO;
}

export function AppShell(props: AppShellProps) {
  return (
    <SidebarProvider>
      <AppShellInner {...props} />
    </SidebarProvider>
  );
}

function AppShellInner({ children, user, session, status }: AppShellProps) {
  const { path, navigate } = useRouter();
  const { state: sidebarState, isMobile, setOpenMobile } = useSidebar();
  const queryClient = useQueryClient();
  const { theme, setTheme } = useTheme();
  const [cmdOpen, setCmdOpen] = React.useState(false);
  const [createOrgOpen, setCreateOrgOpen] = React.useState(false);
  const [orgName, setOrgName] = React.useState("");
  const [orgSlug, setOrgSlug] = React.useState("");
  const [creatingOrg, setCreatingOrg] = React.useState(false);
  const [stoppingImpersonation, setStoppingImpersonation] = React.useState(false);

  const navigateAndClose = React.useCallback(
    (to: string) => {
      navigate(to);
      if (isMobile) setOpenMobile(false);
    },
    [navigate, isMobile, setOpenMobile],
  );

  const isAdmin = user.role === "admin";
  const orgsState = authClient.useListOrganizations();
  const activeOrgState = authClient.useActiveOrganization();

  const overviewQuery = useQuery({
    queryKey: ["overview", session.activeOrganizationId ?? "personal"],
    queryFn: () => api.getOverview(),
    refetchInterval: 30_000,
  });

  const overview = overviewQuery.data;
  const r2Pct =
    overview && overview.r2CacheCapBytes > 0
      ? Math.min(100, Math.round((overview.r2CacheBytes / overview.r2CacheCapBytes) * 100))
      : 0;
  const botHealthPct =
    overview && overview.botsTotal > 0 ? Math.round((overview.botsHealthy / overview.botsTotal) * 100) : 0;

  const activeBucket = matchBucketRoute(path);

  const initials = (user.name || user.email || "U")
    .split(/\s+/)
    .map((p) => p[0])
    .join("")
    .toUpperCase()
    .slice(0, 2);

  const switchWorkspace = async (organizationId: string | null) => {
    try {
      await authClient.organization.setActive({ organizationId });
      await queryClient.invalidateQueries();
      toast.success(organizationId ? "Switched organization workspace" : "Switched to Personal Workspace");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to switch workspace");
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
      toast.success(`Organization "${orgName.trim()}" created`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create organization");
    } finally {
      setCreatingOrg(false);
    }
  };

  const handleStopImpersonating = async () => {
    setStoppingImpersonation(true);
    try {
      await authClient.admin.stopImpersonating();
      await queryClient.invalidateQueries();
      window.location.reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to stop impersonation");
      setStoppingImpersonation(false);
    }
  };

  const handleSignOut = async () => {
    try {
      await authClient.signOut();
      queryClient.clear();
      navigate("/login", { replace: true });
    } catch {
      navigate("/login", { replace: true });
    }
  };

  const breadcrumbTrail = React.useMemo(() => {
    if (path === "/") return [{ label: "Overview", to: "/" }];
    if (activeBucket) {
      return [
        { label: "Buckets", to: "/buckets" },
        { label: activeBucket, to: `/buckets/${encodeURIComponent(activeBucket)}`, mono: true },
      ];
    }
    const labels: Record<string, string> = {
      "/buckets": "Buckets",
      "/telegram": "Telegram Engine",
      "/gateways": "Protocol Gateways",
      "/access": "Access & Keys",
      "/organizations": "Organizations",
      "/admin": "Super Admin",
      "/settings": "Account & Security",
    };
    return [{ label: labels[path] || "Console", to: path }];
  }, [path, activeBucket]);

  const activeOrgName = activeOrgState.data?.name || "Personal Workspace";
  const isCollapsedDesktop = sidebarState === "collapsed" && !isMobile;
  const cacheLabels = cacheTierLabels(status.deploymentProfile, status.capabilities.databaseDialect);
  const profileLabel = deploymentProfileLabel(status.deploymentProfile);

  return (
    <>
      <Sidebar variant="inset" collapsible="icon">
        <SidebarHeader className="pb-1 group-data-[collapsible=icon]:pb-2">
          <SidebarMenu>
            <SidebarMenuItem>
              <DropdownMenu>
                <Tooltip>
                  <TooltipTrigger
                    render={
                      <DropdownMenuTrigger
                        render={
                          <SidebarMenuButton
                            size="lg"
                            aria-label={`PlaneFS workspace switcher (${activeOrgName})`}
                            className="data-open:bg-sidebar-accent data-open:text-sidebar-accent-foreground"
                          />
                        }
                      />
                    }
                  >
                    <PlanefsLogo className="size-8 shrink-0" />
                    <div className="grid min-w-0 flex-1 text-left text-sm leading-tight group-data-[collapsible=icon]:hidden">
                      <span className="truncate font-semibold tracking-tight text-sidebar-foreground">PlaneFS</span>
                      <span className="truncate text-xs text-muted-foreground">{activeOrgName}</span>
                    </div>
                    <ChevronsUpDownIcon className="ml-auto size-4 shrink-0 text-muted-foreground group-data-[collapsible=icon]:hidden" />
                  </TooltipTrigger>
                  <TooltipContent side="right" align="center" hidden={!isCollapsedDesktop}>
                    PlaneFS · {activeOrgName}
                  </TooltipContent>
                </Tooltip>
                <DropdownMenuContent
                  className="w-64"
                  side={isCollapsedDesktop ? "right" : "bottom"}
                  align="start"
                  sideOffset={8}
                >
                  <DropdownMenuGroup>
                    <DropdownMenuLabel>Workspaces</DropdownMenuLabel>
                    <DropdownMenuItem onClick={() => void switchWorkspace(null)}>
                      <UserIcon className="size-4" />
                      <span className="flex-1 truncate">Personal Workspace</span>
                      {!session.activeOrganizationId && <CheckIcon className="size-4 text-primary" />}
                    </DropdownMenuItem>
                    {(orgsState.data ?? []).map((org) => (
                      <DropdownMenuItem key={org.id} onClick={() => void switchWorkspace(org.id)}>
                        <Building2Icon className="size-4" />
                        <span className="flex-1 truncate">{org.name}</span>
                        {session.activeOrganizationId === org.id && (
                          <CheckIcon className="size-4 text-primary" />
                        )}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuGroup>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={() => setCreateOrgOpen(true)}>
                    <PlusIcon className="size-4" />
                    <span>Create Organization</span>
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>

        <SidebarContent>
          <SidebarGroup>
            <SidebarGroupLabel>Storage</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/"}
                    tooltip="Overview"
                    onClick={() => navigateAndClose("/")}
                  >
                    <ActivityIcon />
                    <span className="group-data-[collapsible=icon]:hidden">Overview</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/buckets" || Boolean(activeBucket)}
                    tooltip={overview ? `Buckets (${overview.totalBuckets})` : "Buckets"}
                    onClick={() => navigateAndClose("/buckets")}
                  >
                    <HardDriveIcon />
                    <span className="group-data-[collapsible=icon]:hidden">Buckets</span>
                  </SidebarMenuButton>
                  {overview && (
                    <SidebarMenuBadge>{overview.totalBuckets}</SidebarMenuBadge>
                  )}
                </SidebarMenuItem>
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>

          <SidebarSeparator className="mx-auto my-0.5 hidden w-5 group-data-[collapsible=icon]:block" />

          <SidebarGroup>
            <SidebarGroupLabel>Engine &amp; Access</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/telegram"}
                    tooltip={
                      overview && overview.botsInFloodWait > 0
                        ? `Telegram Engine (${overview.botsInFloodWait} flood-wait)`
                        : "Telegram Engine"
                    }
                    onClick={() => navigateAndClose("/telegram")}
                  >
                    <BotIcon />
                    <span className="group-data-[collapsible=icon]:hidden">Telegram Engine</span>
                  </SidebarMenuButton>
                  {overview && overview.botsInFloodWait > 0 && (
                    <SidebarMenuBadge className="bg-amber-500/15 text-amber-600 dark:text-amber-400">
                      {overview.botsInFloodWait} FW
                    </SidebarMenuBadge>
                  )}
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/gateways"}
                    tooltip="Protocol Gateways"
                    onClick={() => navigateAndClose("/gateways")}
                  >
                    <NetworkIcon />
                    <span className="group-data-[collapsible=icon]:hidden">Protocol Gateways</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/access"}
                    tooltip="Access & Keys"
                    onClick={() => navigateAndClose("/access")}
                  >
                    <KeyRoundIcon />
                    <span className="group-data-[collapsible=icon]:hidden">Access &amp; Keys</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/organizations"}
                    tooltip="Organizations"
                    onClick={() => navigateAndClose("/organizations")}
                  >
                    <Building2Icon />
                    <span className="group-data-[collapsible=icon]:hidden">Organizations</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>

          <SidebarSeparator className="mx-auto my-0.5 hidden w-5 group-data-[collapsible=icon]:block" />

          <SidebarGroup>
            <SidebarGroupLabel>Platform</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {isAdmin && (
                  <SidebarMenuItem>
                    <SidebarMenuButton
                      isActive={path === "/admin"}
                      tooltip="Super Admin"
                      onClick={() => navigateAndClose("/admin")}
                    >
                      <ShieldAlertIcon />
                      <span className="group-data-[collapsible=icon]:hidden">Super Admin</span>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                )}
                <SidebarMenuItem>
                  <SidebarMenuButton
                    isActive={path === "/settings"}
                    tooltip="Account & Security"
                    onClick={() => navigateAndClose("/settings")}
                  >
                    <SettingsIcon />
                    <span className="group-data-[collapsible=icon]:hidden">Account &amp; Security</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        </SidebarContent>

        <SidebarFooter>
          {/* Compact collapsed telemetry pill */}
          <SidebarMenu className="hidden group-data-[collapsible=icon]:flex">
            <SidebarMenuItem>
              <SidebarMenuButton
                onClick={() => navigateAndClose("/telegram")}
                aria-label="Pool Telemetry"
                tooltip={{
                  children: (
                    <div className="space-y-1 text-xs">
                      <div className="font-medium">{profileLabel}</div>
                      <div className="text-muted-foreground tabular-nums">
                        Bots: {overview ? `${overview.botsHealthy}/${overview.botsTotal}` : "—"} ·{" "}
                        {cacheLabels.isSelfHosted ? "Local" : "R2"}:{" "}
                        {overview
                          ? overview.r2CacheCapBytes > 0
                            ? `${formatBytes(overview.r2CacheBytes, 0)} / ${formatBytes(overview.r2CacheCapBytes, 0)}`
                            : "Pure TG"
                          : "—"}
                      </div>
                    </div>
                  ),
                }}
              >
                <span className="relative flex size-4 items-center justify-center">
                  <span
                    className={
                      overview && overview.botsInFloodWait > 0
                        ? "size-2.5 rounded-full bg-amber-500 ring-4 ring-amber-500/20"
                        : overview && overview.botsHealthy > 0
                          ? "size-2.5 rounded-full bg-emerald-500 ring-4 ring-emerald-500/20"
                          : "size-2.5 rounded-full bg-muted-foreground/50 ring-4 ring-muted-foreground/15"
                    }
                  />
                </span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>

          {/* Expanded telemetry card */}
          <div className="space-y-2.5 rounded-xl border border-sidebar-border bg-card/70 p-3 text-xs group-data-[collapsible=icon]:hidden">
            <div className="flex min-w-0 items-center justify-between gap-2">
              <span className="flex shrink-0 items-center gap-1.5 font-medium text-foreground">
                <span
                  className={
                    overview && overview.botsInFloodWait > 0
                      ? "size-1.5 rounded-full bg-amber-500"
                      : overview && overview.botsHealthy > 0
                        ? "size-1.5 rounded-full bg-emerald-500"
                        : "size-1.5 rounded-full bg-muted-foreground/50"
                  }
                />
                Telemetry
              </span>
              <Badge variant="outline" className="h-4.5 max-w-[132px] truncate px-1.5 font-mono text-[10px]">
                {profileLabel}
              </Badge>
            </div>
            {overviewQuery.isLoading ? (
              <div className="space-y-2 pt-0.5">
                <Skeleton className="h-2.5 w-full rounded-full" />
                <Skeleton className="h-2.5 w-4/5 rounded-full" />
              </div>
            ) : (
              <>
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                    <span>Bot Pool</span>
                    <span className="font-mono font-medium text-foreground">
                      {overview ? `${overview.botsHealthy}/${overview.botsTotal}` : "—"}
                    </span>
                  </div>
                  <Progress value={botHealthPct} className="gap-0" />
                </div>
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                    <span>{cacheLabels.isSelfHosted ? "Local Cache" : "R2 Cache"}</span>
                    <span className="font-mono font-medium text-foreground">
                      {overview
                        ? overview.r2CacheCapBytes > 0
                          ? `${formatBytes(overview.r2CacheBytes, 0)} / ${formatBytes(overview.r2CacheCapBytes, 0)}`
                          : "Pure TG"
                        : "—"}
                    </span>
                  </div>
                  <Progress value={r2Pct} className="gap-0" />
                </div>
              </>
            )}
          </div>
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>

      <SidebarInset className="min-w-0 overflow-x-clip">
        {session.impersonatedBy && (
          <Alert className="rounded-none border-x-0 border-t-0 border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400">
            <AlertTriangleIcon className="size-4" />
            <AlertTitle>Admin Impersonation Active</AlertTitle>
            <AlertDescription className="text-amber-700/90 dark:text-amber-300/90">
              You are currently viewing PlaneFS as <span className="font-medium">{user.email}</span>.
            </AlertDescription>
            <AlertAction>
              <Button
                size="xs"
                variant="outline"
                disabled={stoppingImpersonation}
                onClick={() => void handleStopImpersonating()}
              >
                Stop Impersonating
              </Button>
            </AlertAction>
          </Alert>
        )}

        <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center gap-2 border-b bg-background/85 px-4 backdrop-blur-md sm:px-6 md:px-8">
          <Tooltip>
            <TooltipTrigger render={<SidebarTrigger className="-ml-1" />} />
            <TooltipContent side="bottom" align="start" className="flex items-center gap-2">
              <span>Toggle Sidebar</span>
              <KbdGroup>
                <Kbd>⌘</Kbd>
                <Kbd>B</Kbd>
              </KbdGroup>
            </TooltipContent>
          </Tooltip>
          <Separator orientation="vertical" className="mr-1 h-4" />

          <Breadcrumb className="min-w-0 flex-1">
            <BreadcrumbList>
              {breadcrumbTrail.map((item, idx) => {
                const isLast = idx === breadcrumbTrail.length - 1;
                return (
                  <React.Fragment key={item.to}>
                    {idx > 0 && <BreadcrumbSeparator />}
                    <BreadcrumbItem className="min-w-0">
                      {isLast ? (
                        <BreadcrumbPage
                          className={item.mono ? "truncate font-mono font-medium" : "truncate font-medium"}
                        >
                          {item.label}
                        </BreadcrumbPage>
                      ) : (
                        <BreadcrumbLink
                          href={`/_planefs${item.to}`}
                          onClick={(e) => {
                            e.preventDefault();
                            navigate(item.to);
                          }}
                        >
                          {item.label}
                        </BreadcrumbLink>
                      )}
                    </BreadcrumbItem>
                  </React.Fragment>
                );
              })}
            </BreadcrumbList>
          </Breadcrumb>

          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setCmdOpen(true)}
              className="hidden h-8 w-52 justify-between px-2.5 text-xs text-muted-foreground lg:flex"
            >
              <span className="flex items-center gap-1.5">
                <SearchIcon className="size-3.5" />
                Quick jump...
              </span>
              <KbdGroup>
                <Kbd>⌘</Kbd>
                <Kbd>K</Kbd>
              </KbdGroup>
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={() => setCmdOpen(true)}
              className="lg:hidden"
              aria-label="Open command palette"
            >
              <SearchIcon className="size-4" />
            </Button>

            <UploadQueuePopover />

            <DropdownMenu>
              <DropdownMenuTrigger
                render={<Button variant="ghost" size="icon-sm" aria-label="Theme preference" />}
              >
                {theme === "light" ? (
                  <SunIcon className="size-4" />
                ) : theme === "system" ? (
                  <MonitorIcon className="size-4" />
                ) : (
                  <MoonIcon className="size-4" />
                )}
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuGroup>
                  <DropdownMenuLabel>Theme</DropdownMenuLabel>
                  <DropdownMenuItem onClick={() => setTheme("dark")}>
                    <MoonIcon className="size-4" />
                    <span className="flex-1">Dark</span>
                    {theme === "dark" && <CheckIcon className="size-3.5" />}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => setTheme("light")}>
                    <SunIcon className="size-4" />
                    <span className="flex-1">Light</span>
                    {theme === "light" && <CheckIcon className="size-3.5" />}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => setTheme("system")}>
                    <MonitorIcon className="size-4" />
                    <span className="flex-1">System</span>
                    {theme === "system" && <CheckIcon className="size-3.5" />}
                  </DropdownMenuItem>
                </DropdownMenuGroup>
              </DropdownMenuContent>
            </DropdownMenu>

            <DropdownMenu>
              <DropdownMenuTrigger
                render={
                  <Button variant="ghost" size="sm" className="gap-2 pl-1.5 pr-2" aria-label="Account menu" />
                }
              >
                <Avatar size="sm">
                  <AvatarFallback className="bg-primary/15 text-[11px] font-medium text-foreground">
                    {initials}
                  </AvatarFallback>
                </Avatar>
                <span className="hidden max-w-28 truncate text-xs font-medium md:inline">
                  {user.name || user.email}
                </span>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuGroup>
                  <DropdownMenuLabel className="font-normal">
                    <div className="flex flex-col space-y-0.5">
                      <span className="truncate text-sm font-medium text-foreground">{user.name}</span>
                      <span className="truncate text-xs text-muted-foreground">{user.email}</span>
                    </div>
                  </DropdownMenuLabel>
                </DropdownMenuGroup>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => navigate("/settings")}>
                  <SettingsIcon className="size-4" />
                  <span>Account & Security</span>
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => navigate("/access")}>
                  <KeyRoundIcon className="size-4" />
                  <span>S3 & API Keys</span>
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => navigate("/device")}>
                  <BotIcon className="size-4" />
                  <span>Authorize CLI Device</span>
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive" onClick={() => void handleSignOut()}>
                  <LogOutIcon className="size-4" />
                  <span>Sign Out</span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        <div className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 md:px-8 md:py-7">
          <div key={path} className="planefs-page-enter min-w-0">
            {children}
          </div>
        </div>

        <FloatingUploadDock />
        <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} isAdmin={isAdmin} />

        <Dialog open={createOrgOpen} onOpenChange={setCreateOrgOpen}>
          <DialogContent className="sm:max-w-md">
            <form onSubmit={(e) => void handleCreateOrg(e)}>
              <DialogHeader>
                <DialogTitle>Create Organization</DialogTitle>
                <DialogDescription>
                  Organizations isolate buckets, S3 access keys, teams, and per-tenant PFENC1 keys.
                </DialogDescription>
              </DialogHeader>
              <FieldGroup className="my-4">
                <Field>
                  <FieldLabel htmlFor="new-org-name">Organization Name</FieldLabel>
                  <Input
                    id="new-org-name"
                    placeholder="Acme Cloud Storage"
                    value={orgName}
                    onChange={(e) => {
                      setOrgName(e.target.value);
                      if (!orgSlug) {
                        // preview only via placeholder
                      }
                    }}
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="new-org-slug">Workspace Slug</FieldLabel>
                  <Input
                    id="new-org-slug"
                    className="font-mono"
                    placeholder={
                      orgName
                        ? orgName
                            .toLowerCase()
                            .replace(/[^a-z0-9]+/g, "-")
                            .replace(/^-|-$/g, "")
                        : "acme-cloud"
                    }
                    value={orgSlug}
                    onChange={(e) => setOrgSlug(e.target.value)}
                  />
                  <FieldDescription>URL-safe identifier used for organization policies and teams.</FieldDescription>
                </Field>
              </FieldGroup>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setCreateOrgOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingOrg || !orgName.trim()}>
                  {creatingOrg && <Spinner className="size-4" />}
                  {creatingOrg ? "Creating..." : "Create Workspace"}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      </SidebarInset>
    </>
  );
}
