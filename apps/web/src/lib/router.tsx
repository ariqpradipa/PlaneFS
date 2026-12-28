import * as React from "react";

export const BASE_PREFIX = "/_planefs";

export interface RouteLocation {
  path: string;
  search: string;
  searchParams: URLSearchParams;
}

function readLocation(): RouteLocation {
  if (typeof window === "undefined") {
    return { path: "/", search: "", searchParams: new URLSearchParams() };
  }
  const raw = window.location.pathname;
  let stripped = raw.startsWith(BASE_PREFIX) ? raw.slice(BASE_PREFIX.length) : raw;
  if (!stripped || stripped === "") stripped = "/";
  if (!stripped.startsWith("/")) stripped = `/${stripped}`;
  if (stripped.length > 1 && stripped.endsWith("/")) stripped = stripped.slice(0, -1);
  return {
    path: stripped,
    search: window.location.search,
    searchParams: new URLSearchParams(window.location.search),
  };
}

type Listener = () => void;
const listeners = new Set<Listener>();

function emitChange() {
  for (const l of listeners) l();
}

export function navigate(to: string, opts?: { replace?: boolean }) {
  if (typeof window === "undefined") return;
  const normalized = to.startsWith(BASE_PREFIX)
    ? to
    : to.startsWith("/")
      ? `${BASE_PREFIX}${to === "/" ? "/" : to}`
      : `${BASE_PREFIX}/${to}`;

  if (opts?.replace) {
    window.history.replaceState(null, "", normalized);
  } else {
    window.history.pushState(null, "", normalized);
  }
  emitChange();
}

let popstateBound = false;
function ensurePopstate() {
  if (popstateBound || typeof window === "undefined") return;
  popstateBound = true;
  window.addEventListener("popstate", emitChange);
}

interface RouterContextValue extends RouteLocation {
  navigate: typeof navigate;
}

const RouterContext = React.createContext<RouterContextValue>({
  path: "/",
  search: "",
  searchParams: new URLSearchParams(),
  navigate,
});

export function RouterProvider({ children }: { children: React.ReactNode }) {
  const [loc, setLoc] = React.useState<RouteLocation>(() => readLocation());

  React.useEffect(() => {
    ensurePopstate();
    const onChange = () => setLoc(readLocation());
    listeners.add(onChange);
    return () => {
      listeners.delete(onChange);
    };
  }, []);

  const value = React.useMemo<RouterContextValue>(
    () => ({
      ...loc,
      navigate,
    }),
    [loc]
  );

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter() {
  return React.useContext(RouterContext);
}

export function matchBucketRoute(path: string): string | null {
  const match = path.match(/^\/buckets\/([^/]+)$/);
  if (!match?.[1]) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}
