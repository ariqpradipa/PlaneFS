import * as React from "react";
import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { cn } from "cn";
import { Button } from "@/components/ui/button";
import {
  Pagination,
  PaginationContent,
  PaginationEllipsis,
  PaginationItem,
} from "@/components/ui/pagination";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";

export interface DataPaginationProps {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: number[];
  itemLabel?: string;
  isFetching?: boolean;
  compact?: boolean;
  className?: string;
}

function buildPageRange(current: number, totalPages: number): Array<number | "ellipsis"> {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1);
  }
  const pages: Array<number | "ellipsis"> = [1];
  const left = Math.max(2, current - 1);
  const right = Math.min(totalPages - 1, current + 1);

  if (left > 2) pages.push("ellipsis");
  for (let p = left; p <= right; p++) pages.push(p);
  if (right < totalPages - 1) pages.push("ellipsis");
  pages.push(totalPages);
  return pages;
}

export function DataPagination({
  page,
  pageSize,
  total,
  totalPages,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 25, 50, 100],
  itemLabel = "items",
  isFetching = false,
  compact = false,
  className,
}: DataPaginationProps) {
  const safeTotalPages = Math.max(1, totalPages);
  const safePage = Math.min(Math.max(1, page), safeTotalPages);
  const start = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const end = Math.min(total, safePage * pageSize);

  const pageNumbers = React.useMemo(
    () => buildPageRange(safePage, safeTotalPages),
    [safePage, safeTotalPages],
  );

  // Hide bar completely when there are zero items and we're on page 1
  if (total === 0 && safePage === 1) {
    return null;
  }

  return (
    <div
      data-slot="data-pagination"
      className={cn(
        "flex flex-wrap items-center justify-between gap-3 border-t bg-muted/20 px-4 py-2.5 text-xs text-muted-foreground",
        compact && "px-3 py-2",
        className,
      )}
    >
      <div className="flex items-center gap-2 tabular-nums">
        <span>
          Showing{" "}
          <span className="font-medium text-foreground">
            {start.toLocaleString()}–{end.toLocaleString()}
          </span>{" "}
          of <span className="font-medium text-foreground">{total.toLocaleString()}</span> {itemLabel}
        </span>
        {isFetching && <Spinner className="size-3.5 text-muted-foreground" />}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {onPageSizeChange && !compact && (
          <div className="flex items-center gap-1.5">
            <span className="hidden sm:inline">Rows</span>
            <Select
              value={String(pageSize)}
              onValueChange={(v) => {
                const next = Number(v);
                if (Number.isFinite(next) && next > 0) {
                  onPageSizeChange(next);
                }
              }}
            >
              <SelectTrigger size="sm" className="h-7 w-[4.5rem] font-mono text-xs" aria-label="Rows per page">
                <SelectValue />
              </SelectTrigger>
              <SelectContent align="end">
                {pageSizeOptions.map((opt) => (
                  <SelectItem key={opt} value={String(opt)} className="font-mono text-xs">
                    {opt}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        {safeTotalPages > 1 && (
          <Pagination className="mx-0 w-auto">
            <PaginationContent>
              <PaginationItem>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 gap-1 px-2 text-xs"
                  disabled={safePage <= 1}
                  onClick={() => onPageChange(safePage - 1)}
                  aria-label="Go to previous page"
                >
                  <ChevronLeftIcon className="size-3.5" />
                  <span className="hidden sm:inline">Prev</span>
                </Button>
              </PaginationItem>

              {compact ? (
                <PaginationItem>
                  <span className="px-2 font-mono text-xs text-foreground tabular-nums">
                    {safePage} / {safeTotalPages}
                  </span>
                </PaginationItem>
              ) : (
                pageNumbers.map((entry, idx) =>
                  entry === "ellipsis" ? (
                    <PaginationItem key={`ellipsis-${idx}`}>
                      <PaginationEllipsis className="size-7" />
                    </PaginationItem>
                  ) : (
                    <PaginationItem key={entry}>
                      <Button
                        variant={entry === safePage ? "outline" : "ghost"}
                        size="icon-xs"
                        className="size-7 font-mono text-xs tabular-nums"
                        aria-current={entry === safePage ? "page" : undefined}
                        onClick={() => onPageChange(entry)}
                      >
                        {entry}
                      </Button>
                    </PaginationItem>
                  ),
                )
              )}

              <PaginationItem>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 gap-1 px-2 text-xs"
                  disabled={safePage >= safeTotalPages}
                  onClick={() => onPageChange(safePage + 1)}
                  aria-label="Go to next page"
                >
                  <span className="hidden sm:inline">Next</span>
                  <ChevronRightIcon className="size-3.5" />
                </Button>
              </PaginationItem>
            </PaginationContent>
          </Pagination>
        )}
      </div>
    </div>
  );
}
