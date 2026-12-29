// Shared backend pagination parameter parser and response metadata builder.
// Supports both `?page=1&pageSize=25` and backwards-compatible `?limit=100&offset=0`.

import type { PaginationMetaDTO } from "@planefs/contracts";

export interface ParsedPagination {
  page: number;
  pageSize: number;
  offset: number;
  explicit: boolean;
}

export function parsePaginationParams(
  getParam: (name: string) => string | undefined,
  opts?: { defaultPageSize?: number; maxPageSize?: number },
): ParsedPagination {
  const defaultPageSize = opts?.defaultPageSize ?? 50;
  const maxPageSize = opts?.maxPageSize ?? 200;
  const rawPage = getParam("page");
  const rawPageSize = getParam("pageSize") ?? getParam("limit");
  const rawOffset = getParam("offset");
  const explicit = Boolean(rawPage || rawPageSize || rawOffset);

  const parsedSize = rawPageSize ? Number.parseInt(rawPageSize, 10) : defaultPageSize;
  const pageSize = Number.isFinite(parsedSize)
    ? Math.min(maxPageSize, Math.max(1, parsedSize))
    : defaultPageSize;

  let page = 1;
  let offset = 0;
  if (rawPage) {
    const parsedPage = Number.parseInt(rawPage, 10);
    page = Number.isFinite(parsedPage) ? Math.max(1, parsedPage) : 1;
    offset = (page - 1) * pageSize;
  } else if (rawOffset) {
    const parsedOffset = Number.parseInt(rawOffset, 10);
    offset = Number.isFinite(parsedOffset) ? Math.max(0, parsedOffset) : 0;
    page = Math.floor(offset / pageSize) + 1;
  }

  return { page, pageSize, offset, explicit };
}

export function buildPaginationMeta(total: number, page: number, pageSize: number): PaginationMetaDTO {
  const safeTotal = Math.max(0, Number(total) || 0);
  const safeSize = Math.max(1, Number(pageSize) || 1);
  const totalPages = Math.max(1, Math.ceil(safeTotal / safeSize));
  const safePage = Math.max(1, Number(page) || 1);
  return {
    page: safePage,
    pageSize: safeSize,
    total: safeTotal,
    totalPages,
    hasNext: safePage < totalPages,
    hasPrev: safePage > 1,
  };
}

export function paginateArray<T>(
  items: T[],
  page: number,
  pageSize: number,
): { items: T[]; pagination: PaginationMetaDTO } {
  const total = items.length;
  const pagination = buildPaginationMeta(total, page, pageSize);
  const start = (pagination.page - 1) * pagination.pageSize;
  return {
    items: items.slice(start, start + pagination.pageSize),
    pagination,
  };
}
