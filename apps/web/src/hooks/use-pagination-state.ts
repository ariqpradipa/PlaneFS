import * as React from "react";

/**
 * Scope-bound pagination state without `useEffect` resets.
 * Whenever `scopeKey` (e.g. debounced search, status filter, prefix, workspace, or LUN ID)
 * changes, `page` synchronously resolves to `1` on the same render—avoiding cascading renders
 * and preventing stale high-page queries against the new filter.
 */
export function usePaginationState(scopeKey: string, initialPageSize = 25) {
  const [state, setState] = React.useState({ scope: scopeKey, page: 1 });
  const [pageSize, setPageSizeRaw] = React.useState(initialPageSize);

  const page = state.scope === scopeKey ? state.page : 1;

  const setPage = React.useCallback(
    (nextPage: number) => {
      setState({ scope: scopeKey, page: Math.max(1, nextPage) });
    },
    [scopeKey],
  );

  const setPageSize = React.useCallback(
    (nextSize: number) => {
      setPageSizeRaw(nextSize);
      setState({ scope: scopeKey, page: 1 });
    },
    [scopeKey],
  );

  return { page, pageSize, setPage, setPageSize };
}
