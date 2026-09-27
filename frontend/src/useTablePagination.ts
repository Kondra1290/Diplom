import { useState } from "react";

export const LARGE_TABLE_PAGE_SIZE = 15;

export function usePaginatedRows<T>(rows: T[]): {
  currentPage: number;
  pageCount: number;
  pageRows: T[];
  setPage: (page: number) => void;
} {
  const [page, setPage] = useState(0);
  const pageCount = Math.max(
    1,
    Math.ceil(rows.length / LARGE_TABLE_PAGE_SIZE),
  );
  const currentPage = Math.min(page, pageCount - 1);

  return {
    currentPage,
    pageCount,
    pageRows: rows.slice(
      currentPage * LARGE_TABLE_PAGE_SIZE,
      (currentPage + 1) * LARGE_TABLE_PAGE_SIZE,
    ),
    setPage: (nextPage: number) =>
      setPage(Math.max(0, Math.min(nextPage, pageCount - 1))),
  };
}
