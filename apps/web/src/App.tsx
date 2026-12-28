import * as React from "react";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { ThemeProvider } from "next-themes";
import { AppShell } from "@/components/shell/app-shell";
import { PlanefsLogo } from "@/components/brand/planefs-logo";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { authClient } from "@/lib/auth-client";
import { matchBucketRoute, RouterProvider, useRouter } from "@/lib/router";
import { AccessView } from "@/views/access-view";
import { AdminView } from "@/views/admin-view";
import { AuthView } from "@/views/auth-view";
import { BucketsView } from "@/views/buckets-view";
import { GatewaysView } from "@/views/gateways-view";
import { ObjectBrowserView } from "@/views/object-browser-view";
import { OrganizationsView } from "@/views/organizations-view";
import { OverviewView } from "@/views/overview-view";
import { SettingsView } from "@/views/settings-view";
import { SetupWizardView } from "@/views/setup-wizard-view";
import { TelegramView } from "@/views/telegram-view";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      staleTime: 10_000,
    },
  },
});

function ConsoleRouter() {
  const { path, navigate } = useRouter();
  const qc = useQueryClient();

  const statusQuery = useQuery({
    queryKey: ["system-status"],
    queryFn: () => api.getSystemStatus(),
    staleTime: 15_000,
  });

  const sessionState = authClient.useSession();

  // Restore density preference on boot
  React.useEffect(() => {
    try {
      const saved = localStorage.getItem("planefs-density");
      if (saved === "compact" || saved === "comfortable") {
        document.documentElement.dataset.density = saved;
      }
    } catch {
      // ignore
    }
  }, []);

  const refreshAuthAndStatus = React.useCallback(async () => {
    await Promise.all([
      sessionState.refetch(),
      qc.invalidateQueries({ queryKey: ["system-status"] }),
    ]);
  }, [qc, sessionState]);

  if (statusQuery.isLoading || sessionState.isPending) {
    return (
      <div className="planefs-grid-bg flex min-h-svh flex-col items-center justify-center p-6">
        <div className="planefs-page-enter flex w-full max-w-xs flex-col items-center gap-4 rounded-2xl border bg-card/80 p-6 shadow-xl backdrop-blur-md">
          <PlanefsLogo className="size-10" />
          <div className="w-full space-y-2.5 text-center">
            <div className="text-sm font-medium tracking-tight text-foreground">PlaneFS Control Plane</div>
            <div className="space-y-1.5 pt-1">
              <Skeleton className="mx-auto h-2 w-44 rounded-full" />
              <Skeleton className="mx-auto h-2 w-32 rounded-full" />
            </div>
            <div className="pt-1 text-[11px] text-muted-foreground">
              Verifying session &amp; PQC posture...
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (statusQuery.isError || !statusQuery.data) {
    return (
      <div className="planefs-grid-bg flex min-h-svh items-center justify-center p-4">
        <div className="w-full max-w-md space-y-3">
          <Alert variant="destructive">
            <AlertTitle>Unable to reach PlaneFS API</AlertTitle>
            <AlertDescription>
              {statusQuery.error instanceof Error
                ? statusQuery.error.message
                : "Verify the PlaneFS server or Worker is running and reachable at /_planefs/api/v1."}
            </AlertDescription>
          </Alert>
          <Button size="sm" onClick={() => void statusQuery.refetch()}>
            Retry Connection
          </Button>
        </div>
      </div>
    );
  }

  const status = statusQuery.data;
  const sessionData = sessionState.data;
  const user = sessionData?.user as
    | { id: string; name: string; email: string; role?: string | null; twoFactorEnabled?: boolean | null }
    | undefined;
  const session = sessionData?.session as
    | { id: string; activeOrganizationId?: string | null; impersonatedBy?: string | null }
    | undefined;
  const isAuthenticated = Boolean(user && session);

  // 1. Device Authorization Flow (/device) works both pre-auth and post-auth
  if (path === "/device") {
    return (
      <AuthView
        mode="device"
        status={status}
        isAuthenticated={isAuthenticated}
        userEmail={user?.email}
        onAuthSuccess={refreshAuthAndStatus}
      />
    );
  }

  // 2. Unauthenticated -> Auth views (/login, /register)
  if (!isAuthenticated || !user || !session) {
    return (
      <AuthView
        mode={path === "/register" || !status.initialized ? "register" : "login"}
        status={status}
        isAuthenticated={false}
        onAuthSuccess={refreshAuthAndStatus}
      />
    );
  }

  // 3. First-Run Setup Wizard (mandatory if !status.initialized, or directly visited at /setup)
  if (!status.initialized || path === "/setup") {
    return (
      <SetupWizardView
        status={status}
        onCompleted={async () => {
          await qc.invalidateQueries({ queryKey: ["system-status"] });
          await qc.invalidateQueries();
          navigate("/", { replace: true });
        }}
      />
    );
  }

  // 4. Redirect away from /login or /register once authenticated & initialized
  if (path === "/login" || path === "/register") {
    navigate("/", { replace: true });
    return null;
  }

  const isAdmin = user.role === "admin";
  const bucketParam = matchBucketRoute(path);

  let content: React.ReactNode;
  if (path === "/") {
    content = <OverviewView status={status} />;
  } else if (path === "/buckets") {
    content = <BucketsView status={status} />;
  } else if (bucketParam) {
    content = <ObjectBrowserView key={bucketParam} bucket={bucketParam} status={status} />;
  } else if (path === "/telegram") {
    content = <TelegramView isAdmin={isAdmin} />;
  } else if (path === "/gateways") {
    content = <GatewaysView status={status} />;
  } else if (path === "/access") {
    content = <AccessView status={status} activeOrganizationId={session.activeOrganizationId} />;
  } else if (path === "/organizations") {
    content = <OrganizationsView />;
  } else if (path === "/admin") {
    content = <AdminView isAdmin={isAdmin} currentUserId={user.id} status={status} />;
  } else if (path === "/settings") {
    content = (
      <SettingsView
        user={user}
        currentSessionId={session.id}
        onSessionRefresh={refreshAuthAndStatus}
      />
    );
  } else {
    content = <OverviewView status={status} />;
  }

  return (
    <AppShell user={user} session={session} status={status}>
      {content}
    </AppShell>
  );
}

export function App() {
  return (
    <ThemeProvider attribute="class" defaultTheme="dark" storageKey="planefs-theme" enableSystem>
      <QueryClientProvider client={queryClient}>
        <TooltipProvider>
          <RouterProvider>
            <ConsoleRouter />
            <Toaster position="bottom-right" richColors closeButton />
          </RouterProvider>
        </TooltipProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export default App;
