import { useEffect, useRef } from "react";
import type { ReactNode } from "react";

interface ScrollableTableProps {
  ariaLabel: string;
  children: ReactNode;
  className?: string;
  resetKey: string;
}

export function ScrollableTable({
  ariaLabel,
  children,
  className = "",
  resetKey,
}: ScrollableTableProps) {
  const tableRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    tableRef.current?.scrollTo({ top: 0 });
  }, [resetKey]);

  return (
    <div
      ref={tableRef}
      className={`${className} large-data-table-wrap`.trim()}
      tabIndex={0}
      aria-label={ariaLabel}
    >
      {children}
    </div>
  );
}

interface TablePaginationProps {
  ariaLabel: string;
  currentPage: number;
  pageCount: number;
  onPageChange: (page: number) => void;
}

type PageMarker = number | `ellipsis-${number}`;

function visiblePageMarkers(
  currentPage: number,
  pageCount: number,
): PageMarker[] {
  const candidates = Array.from(
    new Set([0, currentPage - 1, currentPage, currentPage + 1, pageCount - 1]),
  )
    .filter((page) => page >= 0 && page < pageCount)
    .sort((left, right) => left - right);
  const markers: PageMarker[] = [];

  candidates.forEach((page, index) => {
    const previous = candidates[index - 1];
    if (previous !== undefined && page - previous > 1) {
      markers.push(`ellipsis-${page}`);
    }
    markers.push(page);
  });

  return markers;
}

export function TablePagination({
  ariaLabel,
  currentPage,
  pageCount,
  onPageChange,
}: TablePaginationProps) {
  if (pageCount <= 1) return null;

  return (
    <nav className="large-table-pagination" aria-label={ariaLabel}>
      <button
        className="secondary"
        type="button"
        disabled={currentPage === 0}
        onClick={() => onPageChange(currentPage - 1)}
      >
        Назад
      </button>
      <div className="large-table-page-tabs">
        {visiblePageMarkers(currentPage, pageCount).map((marker) =>
          typeof marker === "number" ? (
            <button
              key={marker}
              className={
                marker === currentPage
                  ? "large-table-page-tab active"
                  : "large-table-page-tab secondary"
              }
              type="button"
              aria-label={`Страница ${marker + 1}`}
              aria-current={marker === currentPage ? "page" : undefined}
              onClick={() => onPageChange(marker)}
            >
              {marker + 1}
            </button>
          ) : (
            <span className="large-table-page-ellipsis" key={marker}>
              …
            </span>
          ),
        )}
      </div>
      <button
        className="secondary"
        type="button"
        disabled={currentPage === pageCount - 1}
        onClick={() => onPageChange(currentPage + 1)}
      >
        Далее
      </button>
    </nav>
  );
}
