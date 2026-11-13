import type { MouseEvent as ReactMouseEvent } from "react";

import type {
  AccessApprovalSummary,
  CredentialRotationSummary,
  CurrentIdentity,
  LoginChoice,
  SessionTtlUnit,
} from "./app-model";

export function showFullTruncatedTableText(
  event: ReactMouseEvent<HTMLElement>,
) {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;

  const cell = target.closest("td");
  if (!(cell instanceof HTMLTableCellElement)) return;
  if (cell.matches(":has(button, input, select, textarea, a)")) return;

  const text = cell.innerText.replace(/\s+/g, " ").trim();
  if (!text || cell.title) return;

  const contentElements = [cell, ...cell.querySelectorAll<HTMLElement>("*")];
  const isTruncated = contentElements.some(
    (element) =>
      element.scrollWidth > element.clientWidth ||
      element.scrollHeight > element.clientHeight,
  );

  if (isTruncated) {
    cell.title = text;
  }
}

export const APPROVAL_STATUS_LABELS: Record<
  AccessApprovalSummary["status"],
  string
> = {
  PENDING: "Ожидает решения",
  APPROVED: "Одобрена, ожидает пользователя",
  RESERVED: "Создаётся сессия доступа",
  REJECTED: "Завершена: отклонена",
  CONSUMED: "Завершена: разрешение использовано",
  EXPIRED: "Завершена: срок истёк",
};

export const LOGIN_CHOICES: LoginChoice[] = [
  {
    id: "admin1",
    expectedUsernames: ["admin1"],
    title: "admin1",
    role: "Системный администратор",
    hardwareRequired: true,
  },
  {
    id: "system-admin",
    expectedUsernames: [],
    title: "Другой администратор",
    role: "Системный администратор",
  },
  {
    id: "approver",
    expectedUsernames: ["approver", "approver1"],
    title: "approver",
    role: "Согласующий доступа",
  },
  {
    id: "ivanov",
    expectedUsernames: ["ivanov"],
    title: "ivanov",
    role: "Привилегированный пользователь",
  },
  {
    id: "petrov",
    expectedUsernames: ["petrov"],
    title: "petrov",
    role: "Пользователь",
  },
];

export function loginChoiceMatchesIdentity(
  choice: LoginChoice,
  identity: CurrentIdentity,
): boolean {
  if (choice.id === "system-admin") {
    return identity.canManageSystem && identity.username !== "admin1";
  }

  if (!choice.expectedUsernames.includes(identity.username)) {
    return false;
  }

  if (choice.id === "admin1") {
    return identity.canManageSystem;
  }

  if (choice.id === "approver") {
    return identity.canApproveAccess && !identity.canManageSystem;
  }

  return !identity.canManageSystem && !identity.canApproveAccess;
}

export const SESSION_TTL_UNITS: Array<{
  value: SessionTtlUnit;
  label: string;
  multiplier: number;
  min: number;
  max: number;
}> = [
  { value: "seconds", label: "секунд", multiplier: 1, min: 60, max: 86400 },
  { value: "minutes", label: "минут", multiplier: 60, min: 1, max: 1440 },
  { value: "hours", label: "часов", multiplier: 3600, min: 1, max: 24 },
];

export function sessionTtlUnitFor(seconds: number): SessionTtlUnit {
  if (seconds > 0 && seconds % 3600 === 0) {
    return "hours";
  }
  if (seconds > 0 && seconds % 60 === 0) {
    return "minutes";
  }
  return "seconds";
}

export function sessionTtlLabel(seconds: number): string {
  if (seconds === 0) {
    return "Без ограничения времени";
  }
  const unit = sessionTtlUnitFor(seconds);
  const definition = SESSION_TTL_UNITS.find((item) => item.value === unit)!;
  return `${seconds / definition.multiplier} ${definition.label}`;
}

export function credentialRotationStatusLabel(
  status: CredentialRotationSummary["status"] | undefined,
): string {
  return (
    {
      NEVER: "Не выполнялась",
      RUNNING: "Выполняется",
      SUCCEEDED: "Успешно",
      FAILED: "Ошибка с откатом",
      RECOVERY_REQUIRED: "Требуется восстановление",
      MANUAL_RECOVERY_REQUIRED: "Требуется ручное восстановление",
      RECOVERED: "Восстановлено",
    }[status ?? "NEVER"] ?? "Не выполнялась"
  );
}
