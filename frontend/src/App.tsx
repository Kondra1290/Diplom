import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent, MouseEvent as ReactMouseEvent } from "react";
import "./App.css";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { TokenEnrollmentPanels } from "./TokenEnrollmentPanels";
import { LARGE_TABLE_PAGE_SIZE, usePaginatedRows } from "./useTablePagination";

const CONFIGURED_API_URL = (
  import.meta.env.VITE_API_URL ?? "https://localhost:3000"
).replace(/\/+$/, "");
const FRONTEND_URL = (
  import.meta.env.VITE_FRONTEND_URL ?? "https://localhost:5173"
).replace(/\/+$/, "");
const ADMIN_API_URL = (() => {
  const url = new URL(CONFIGURED_API_URL);
  if (url.hostname === "localhost") {
    url.hostname = "127.0.0.1";
  }
  return url.toString().replace(/\/+$/, "");
})();
const initialNormalizedPath =
  window.location.pathname.replace(/\/+$/, "") || "/";
if (
  initialNormalizedPath === "/admin" ||
  initialNormalizedPath === "/approver"
) {
  window.location.replace(`${ADMIN_API_URL}/ldap/login`);
}
const isBackendHostedConsole = [
  "/ldap/admin-console",
  "/ldap/approver-console",
  "/ldap/access-console",
].includes(initialNormalizedPath);
const API_URL = isBackendHostedConsole
  ? window.location.origin
  : initialNormalizedPath === "/admin"
    ? ADMIN_API_URL
    : CONFIGURED_API_URL;
const AUDIT_PAGE_SIZE = LARGE_TABLE_PAGE_SIZE;
const SHOW_SECURITY_CONTROLS = false;

function showFullTruncatedTableText(event: ReactMouseEvent<HTMLElement>) {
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

interface AccessAllowedResponse {
  allowed: true;
  correlationId: string;
  resource: string;
  session: {
    sessionId: string;
    expiresAt: string | null;
    launchUrl: string;
  };
}

interface AccessApprovalSummary {
  id: string;
  correlationId: string;
  requesterUsername: string;
  resourceCode: string;
  justification: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "CONSUMED" | "EXPIRED";
  requestedAt: string;
  expiresAt: string;
  decidedAt: string | null;
  decidedBy: string | null;
  decisionComment: string | null;
}

type ApprovalFilter = "ALL" | "ACTIVE" | "COMPLETED";

const APPROVAL_STATUS_LABELS: Record<AccessApprovalSummary["status"], string> =
  {
    PENDING: "Ожидает решения",
    APPROVED: "Одобрена, ожидает пользователя",
    REJECTED: "Завершена: отклонена",
    CONSUMED: "Завершена: разрешение использовано",
    EXPIRED: "Завершена: срок истёк",
  };

interface AccessPendingApprovalResponse {
  allowed: false;
  pendingApproval: true;
  correlationId: string;
  resource: string;
  approval: AccessApprovalSummary;
}

interface ActiveAccessSessionResponse {
  correlationId: string;
  resource: string;
  session: AccessAllowedResponse["session"];
}

interface ErrorResponse {
  correlationId?: string;
  message?: string | string[];
  reason?: string;
}

class HttpRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
  }
}

interface ResourceSummary {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
  connectorType: string;
  sessionTtlSeconds: number;
  approvalRequired: boolean;
  approvalTtlSeconds: number;
  dynamicAccounts: boolean;
  availableNow?: boolean;
}

interface CurrentIdentity {
  username: string;
  displayName: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
  canApproveAccess: boolean;
}

type LoginChoiceId =
  "admin1" | "system-admin" | "approver" | "ivanov" | "petrov";

interface LoginChoice {
  id: LoginChoiceId;
  expectedUsernames: string[];
  title: string;
  role: string;
  hardwareRequired?: boolean;
}

const LOGIN_CHOICES: LoginChoice[] = [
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

function loginChoiceMatchesIdentity(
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

interface AuditLogSummary {
  id: string;
  createdAt: string;
  correlationId: string;
  sessionId: string | null;
  eventType: string;
  result: string;
  actorUsername: string;
  objectName: string | null;
}

interface DemoCertificateRevocationSummary {
  serialNumber: string;
  commonName: string | null;
  certificateKind: "SOFTWARE_DEMO";
  revocationScope: "LOCAL_PROJECT_ONLY";
  status: "ACTIVE" | "SUSPENDED" | "REVOKED" | "EXPIRED" | "NOT_YET_VALID";
  validFrom: string;
  validTo: string;
  revokedAt: string | null;
  restoredAt: string | null;
}

type ClientAuthenticationAdministrationMode =
  "HARDWARE_TOKEN" | "SOFTWARE_DEMO";

interface ResourceAdministrationSummary {
  code: string;
  name: string;
  description: string | null;
  credentialReference: CredentialReferenceSummary;
  credentialReferences: CredentialReferenceSummary[];
  allowedAction: string;
  connectorType: string;
  connectorProfileCode: string;
  connectorConfig: Record<string, string | string[]>;
  targetUrl: string | null;
  sessionTtlSeconds: number;
  approvalRequired: boolean;
  criticalResource: boolean;
  approvalPolicyLocked: boolean;
  approvalTtlSeconds: number;
  dynamicAccounts: boolean;
  active: boolean;
  accessAllowedCidrs: string[];
  accessTimezone: string;
  accessStartHour: number;
  accessEndHour: number;
  accessAllowedWeekdays: AccessWeekday[];
  createdAt: string;
  updatedAt: string;
}

interface SecurityAlertSummary {
  id: string;
  eventType: string;
  severity: string;
  actorUsername: string;
  objectName: string | null;
  message: string | null;
  status: "OPEN" | "ACKNOWLEDGED";
  createdAt: string;
  acknowledgedBy: string | null;
}

interface ResourcePolicyChangeSummary {
  id: string;
  resourceCode: string;
  requestedApprovalRequired: boolean;
  justification: string;
  status: "PENDING" | "APPROVED" | "REJECTED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
}

interface CredentialReferenceSummary {
  id: string;
  label: string;
}

interface ResourceTargetAnalysis {
  targetUrl: string;
  connectorType:
    | "http_basic"
    | "demo_cookie_proxy"
    | "grafana_basic_proxy"
    | "form_cookie_proxy"
    | "postgres_broker";
  connectorLabel: string;
  suggestedConnectorType: ResourceTargetAnalysis["connectorType"];
  suggestedConnectorLabel: string;
  credentialReferences: CredentialReferenceSummary[];
}

interface ConnectorProfileSummary {
  code: string;
  label: string;
  description: string;
  connectorType: ResourceTargetAnalysis["connectorType"];
  supportedConnectorTypes: ResourceTargetAnalysis["connectorType"][];
  configurable: boolean;
  supportsCredentialRotation: boolean;
  supportsResourceActivityAudit: boolean;
}

type SessionTtlUnit = "seconds" | "minutes" | "hours";

const SESSION_TTL_UNITS: Array<{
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

function sessionTtlUnitFor(seconds: number): SessionTtlUnit {
  if (seconds > 0 && seconds % 3600 === 0) {
    return "hours";
  }
  if (seconds > 0 && seconds % 60 === 0) {
    return "minutes";
  }
  return "seconds";
}

function sessionTtlLabel(seconds: number): string {
  if (seconds === 0) {
    return "Без ограничения времени";
  }
  const unit = sessionTtlUnitFor(seconds);
  const definition = SESSION_TTL_UNITS.find((item) => item.value === unit)!;
  return `${seconds / definition.multiplier} ${definition.label}`;
}

interface CredentialRotationSummary {
  id: string;
  resourceCode: string;
  supported: boolean;
  automatic: boolean;
  configured: boolean;
  status:
    | "NEVER"
    | "RUNNING"
    | "SUCCEEDED"
    | "FAILED"
    | "RECOVERY_REQUIRED"
    | "MANUAL_RECOVERY_REQUIRED"
    | "RECOVERED";
  actorUsername: string | null;
  startedAt: string | null;
  completedAt: string | null;
  message: string | null;
}

function credentialRotationStatusLabel(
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

interface LdapUserAdministrationSummary {
  username: string;
  displayName: string;
  surname: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
  postgresAccess: "none" | "read_only" | "read_write";
  resourceAccesses: ResourceAccessAssignment[];
}

interface ResourceAccessAssignment {
  resourceCode: string;
  credentialReferenceId: string;
  accessLevel: "standard" | "read_only" | "read_write";
  accessPolicy: UserResourceAccessPolicy;
}

interface UserResourceAccessPolicy {
  allowedCidrs: string[];
  timezone: string;
  startHour: number;
  endHour: number;
  allowedWeekdays: AccessWeekday[];
}

type AccessWeekday =
  | "Monday"
  | "Tuesday"
  | "Wednesday"
  | "Thursday"
  | "Friday"
  | "Saturday"
  | "Sunday";

const ACCESS_WEEKDAY_OPTIONS: Array<{
  value: AccessWeekday;
  label: string;
}> = [
  { value: "Monday", label: "Пн" },
  { value: "Tuesday", label: "Вт" },
  { value: "Wednesday", label: "Ср" },
  { value: "Thursday", label: "Чт" },
  { value: "Friday", label: "Пт" },
  { value: "Saturday", label: "Сб" },
  { value: "Sunday", label: "Вс" },
];

const DEFAULT_ACCESS_CIDRS = ["127.0.0.0/8", "::1/128", "192.168.56.0/24"];

const DEFAULT_ACCESS_WEEKDAYS: AccessWeekday[] = [
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
];

function defaultUserAccessPolicy(): UserResourceAccessPolicy {
  return {
    allowedCidrs: [...DEFAULT_ACCESS_CIDRS],
    timezone: "Europe/Moscow",
    startHour: 8,
    endHour: 23,
    allowedWeekdays: [...DEFAULT_ACCESS_WEEKDAYS],
  };
}

function hasValidUserAccessPolicies(
  assignments: ResourceAccessAssignment[],
): boolean {
  return assignments.every(
    (assignment) =>
      assignment.accessPolicy.allowedCidrs.length > 0 &&
      assignment.accessPolicy.allowedWeekdays.length > 0 &&
      assignment.accessPolicy.timezone.trim().length > 0 &&
      assignment.accessPolicy.startHour !== assignment.accessPolicy.endHour,
  );
}

interface SelectOption {
  value: string;
  label: string;
}

interface ScrollableSelectProps {
  value: string;
  options: SelectOption[];
  placeholder: string;
  disabled?: boolean;
  ariaLabel: string;
  onChange: (value: string) => void;
}

function ScrollableSelect({
  value,
  options,
  placeholder,
  disabled = false,
  ariaLabel,
  onChange,
}: ScrollableSelectProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();
  const selected = options.find((option) => option.value === value);

  useEffect(() => {
    function closeOnOutsidePointer(event: MouseEvent): void {
      if (!containerRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    }

    document.addEventListener("mousedown", closeOnOutsidePointer);
    return () =>
      document.removeEventListener("mousedown", closeOnOutsidePointer);
  }, []);

  return (
    <div className={`custom-select${open ? " open" : ""}`} ref={containerRef}>
      <button
        className="custom-select-trigger"
        type="button"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        disabled={disabled}
        onClick={() => setOpen((current) => !current)}
      >
        <span>{selected?.label ?? placeholder}</span>
        <span className="custom-select-chevron" aria-hidden="true">
          ▾
        </span>
      </button>
      {open && !disabled && (
        <div
          className="custom-select-menu"
          id={listboxId}
          role="listbox"
          aria-label={ariaLabel}
        >
          {options.map((option) => (
            <button
              className={`custom-select-option ${option.value === value ? "selected" : ""}`}
              type="button"
              role="option"
              aria-selected={option.value === value}
              key={option.value}
              onClick={() => {
                onChange(option.value);
                setOpen(false);
              }}
            >
              {option.label}
            </button>
          ))}
          {options.length === 0 && (
            <span className="custom-select-empty">Нет доступных вариантов</span>
          )}
        </div>
      )}
    </div>
  );
}

interface ResourceServiceGroup {
  key: string;
  label: string;
  resources: ResourceAdministrationSummary[];
  primaryResource: ResourceAdministrationSummary;
  credentialReferences: CredentialReferenceSummary[];
}

function normalizeResourceTarget(targetUrl: string): string {
  const trimmedTarget = targetUrl.trim();

  try {
    const parsedTarget = new URL(trimmedTarget);
    const normalizedPath = parsedTarget.pathname.replace(/\/+$/, "") || "/";

    return `${parsedTarget.protocol.toLowerCase()}//${parsedTarget.host.toLowerCase()}${normalizedPath}${parsedTarget.search}`;
  } catch {
    return trimmedTarget.replace(/\/+$/, "").toLowerCase();
  }
}

function resourceServiceKey(resource: ResourceAdministrationSummary): string {
  // A critical resource is an explicit privileged entry point.  It must not be
  // merged with an ordinary resource merely because both point at the same
  // target (for example postgres-superuser-test and postgres-demo).
  if (resource.criticalResource) {
    return `critical:${resource.code}`;
  }

  const serviceTarget = resource.targetUrl
    ? normalizeResourceTarget(resource.targetUrl)
    : `code:${resource.code}`;

  return `${resource.connectorType.toLowerCase()}|${serviceTarget}`;
}

function resourceServiceLabel(
  resources: ResourceAdministrationSummary[],
): string {
  if (resources.length === 1 && resources[0].criticalResource) {
    return resources[0].name;
  }

  const connectorType = resources[0]?.connectorType;

  if (connectorType === "grafana_basic_proxy") {
    return "Grafana";
  }

  if (connectorType === "postgres_broker") {
    return "PostgreSQL: демонстрационная база данных";
  }

  return (
    [...resources].sort(
      (left, right) => left.name.length - right.name.length,
    )[0]?.name ?? "Ресурс"
  );
}

function groupResourceServices(
  resources: ResourceAdministrationSummary[],
): ResourceServiceGroup[] {
  const groups = new Map<string, ResourceAdministrationSummary[]>();

  for (const resource of resources.filter((item) => item.active)) {
    const key = resourceServiceKey(resource);
    groups.set(key, [...(groups.get(key) ?? []), resource]);
  }

  return [...groups.entries()]
    .map(([key, profiles]) => {
      const sortedProfiles = profiles.sort((left, right) =>
        left.name.localeCompare(right.name, "ru"),
      );
      const preferredCode = profiles.some(
        (item) => item.code === "postgres-demo",
      )
        ? "postgres-demo"
        : profiles.some((item) => item.code === "grafana")
          ? "grafana"
          : undefined;
      const primaryResource =
        sortedProfiles.find((item) => item.code === preferredCode) ??
        sortedProfiles[0];
      const references = new Map<string, CredentialReferenceSummary>();
      for (const profile of sortedProfiles) {
        for (const reference of profile.credentialReferences ?? [
          profile.credentialReference,
        ]) {
          references.set(reference.id, reference);
        }
      }
      return {
        key,
        label: resourceServiceLabel(profiles),
        resources: sortedProfiles,
        primaryResource,
        credentialReferences: [...references.values()].sort((left, right) =>
          left.label.localeCompare(right.label, "ru"),
        ),
      };
    })
    .sort((left, right) => left.label.localeCompare(right.label, "ru"));
}

interface AccessPolicyEditorProps {
  allowedCidrs: string;
  timezone: string;
  startHour: number;
  endHour: number;
  allowedWeekdays: AccessWeekday[];
  sessionTtlSeconds: number;
  showSessionTtl?: boolean;
  disabled?: boolean;
  onAllowedCidrsChange: (value: string) => void;
  onTimezoneChange: (value: string) => void;
  onStartHourChange: (value: number) => void;
  onEndHourChange: (value: number) => void;
  onAllowedWeekdaysChange: (value: AccessWeekday[]) => void;
  onSessionTtlSecondsChange: (value: number) => void;
}

function AccessPolicyEditor({
  allowedCidrs,
  timezone,
  startHour,
  endHour,
  allowedWeekdays,
  sessionTtlSeconds,
  showSessionTtl = true,
  disabled = false,
  onAllowedCidrsChange,
  onTimezoneChange,
  onStartHourChange,
  onEndHourChange,
  onAllowedWeekdaysChange,
  onSessionTtlSecondsChange,
}: AccessPolicyEditorProps) {
  const isFullDayAccess =
    startHour === 0 &&
    endHour === 24 &&
    ACCESS_WEEKDAY_OPTIONS.every((option) =>
      allowedWeekdays.includes(option.value),
    );

  return (
    <fieldset className="access-policy-fields">
      <legend>Условия доступа</legend>
      <label className="access-policy-cidrs">
        Разрешённые IP-адреса и подсети
        <textarea
          value={allowedCidrs}
          onChange={(event) => onAllowedCidrsChange(event.target.value)}
          rows={3}
          placeholder={"127.0.0.0/8\n192.168.56.0/24\n::1/128"}
          disabled={disabled}
          required
        />
      </label>
      <label>
        Часовой пояс
        <input
          type="text"
          value={timezone}
          onChange={(event) => onTimezoneChange(event.target.value)}
          placeholder="Europe/Moscow"
          disabled={disabled}
          required
        />
      </label>
      <label>
        Доступ с, час
        <input
          type="number"
          min={0}
          max={23}
          value={startHour}
          onChange={(event) => onStartHourChange(Number(event.target.value))}
          disabled={disabled}
          required
        />
      </label>
      <label>
        Доступ до, час (24 — конец суток)
        <input
          type="number"
          min={1}
          max={24}
          value={endHour}
          onChange={(event) => onEndHourChange(Number(event.target.value))}
          disabled={disabled}
          required
        />
      </label>
      <div className="access-policy-preset">
        <button
          type="button"
          className="secondary"
          disabled={disabled || isFullDayAccess}
          onClick={() => {
            onStartHourChange(0);
            onEndHourChange(24);
            onAllowedWeekdaysChange(
              ACCESS_WEEKDAY_OPTIONS.map((option) => option.value),
            );
          }}
        >
          {isFullDayAccess
            ? "Круглосуточный доступ установлен"
            : "Установить круглосуточный доступ"}
        </button>
        <small>Интервал 0–24, каждый день недели</small>
      </div>
      {showSessionTtl && (
        <label>
          TTL сессии, сек.
          <input
            type="number"
            min={60}
            max={3600}
            value={sessionTtlSeconds}
            onChange={(event) =>
              onSessionTtlSecondsChange(Number(event.target.value))
            }
            disabled={disabled}
            required
          />
        </label>
      )}
      <div className="access-policy-weekdays">
        <span>Разрешённые дни</span>
        <div className="weekday-options">
          {ACCESS_WEEKDAY_OPTIONS.map((option) => (
            <label key={option.value}>
              <input
                type="checkbox"
                checked={allowedWeekdays.includes(option.value)}
                onChange={() =>
                  onAllowedWeekdaysChange(
                    allowedWeekdays.includes(option.value)
                      ? allowedWeekdays.filter((item) => item !== option.value)
                      : [...allowedWeekdays, option.value],
                  )
                }
                disabled={disabled}
              />
              {option.label}
            </label>
          ))}
        </div>
      </div>
    </fieldset>
  );
}

function getUserAccessLabels(
  user: LdapUserAdministrationSummary,
  resources: ResourceAdministrationSummary[],
): string[] {
  const resourcesByCode = new Map(
    resources.map((resource) => [resource.code, resource]),
  );

  return user.resourceAccesses.map((assignment) => {
    const resource = resourcesByCode.get(assignment.resourceCode);
    const name = resource?.name ?? assignment.resourceCode;
    if (
      resource?.connectorType === "postgres_broker" &&
      resource.dynamicAccounts
    ) {
      return name;
    }
    const credential = resource?.credentialReferences.find(
      (reference) => reference.id === assignment.credentialReferenceId,
    );

    return credential ? `${name}: ${credential.label}` : name;
  });
}

function describeUserAccess(
  user: LdapUserAdministrationSummary,
  resources: ResourceAdministrationSummary[],
): string {
  const labels = getUserAccessLabels(user, resources);
  if (labels.length === 0) {
    return "Нет доступа";
  }

  const visibleLabels = labels.slice(0, 2).join(", ");
  return labels.length > 2 ? `${visibleLabels}, …` : visibleLabels;
}

interface ResourceAccessEditorProps {
  resources: ResourceAdministrationSummary[];
  value: ResourceAccessAssignment[];
  onChange: (value: ResourceAccessAssignment[]) => void;
  disabled?: boolean;
  addingDisabled?: boolean;
}

function ResourceAccessEditor({
  resources,
  value,
  onChange,
  disabled = false,
  addingDisabled = false,
}: ResourceAccessEditorProps) {
  const [selectedServiceKey, setSelectedServiceKey] = useState("");
  const [selectedCredentialReferenceId, setSelectedCredentialReferenceId] =
    useState("");
  const [policyResourceCode, setPolicyResourceCode] = useState<string>();
  const assignedCodes = new Set(value.map((item) => item.resourceCode));
  const serviceGroups = groupResourceServices(resources);
  const resourcesByCode = new Map(
    resources.map((resource) => [resource.code, resource]),
  );
  const availableServices = serviceGroups.filter(
    (group) => !group.resources.some((item) => assignedCodes.has(item.code)),
  );
  const selectedService = availableServices.find(
    (group) => group.key === selectedServiceKey,
  );
  const selectedServiceUsesDatabaseIdentity = Boolean(
    selectedService?.primaryResource.connectorType === "postgres_broker" &&
      selectedService.primaryResource.dynamicAccounts,
  );
  const policyAssignment = value.find(
    (assignment) => assignment.resourceCode === policyResourceCode,
  );
  const policyResource = policyResourceCode
    ? resourcesByCode.get(policyResourceCode)
    : undefined;

  function addResource(
    resourceCode: string,
    credentialReferenceId: string,
  ): void {
    const resource = resourcesByCode.get(resourceCode);

    if (!resourceCode || !resource || assignedCodes.has(resourceCode)) {
      return;
    }

    onChange([
      ...value,
      {
        resourceCode,
        credentialReferenceId,
        accessLevel: "standard",
        accessPolicy: defaultUserAccessPolicy(),
      },
    ]);
    setSelectedServiceKey("");
    setSelectedCredentialReferenceId("");
  }

  function removeResource(resourceCode: string): void {
    onChange(value.filter((item) => item.resourceCode !== resourceCode));
    if (policyResourceCode === resourceCode) {
      setPolicyResourceCode(undefined);
    }
  }

  function changeCredentialProfile(
    resourceCode: string,
    credentialReferenceId: string,
  ): void {
    if (!credentialReferenceId) {
      return;
    }

    onChange(
      value.map((item) =>
        item.resourceCode === resourceCode
          ? { ...item, credentialReferenceId }
          : item,
      ),
    );
  }

  function changeAccessPolicy(
    resourceCode: string,
    patch: Partial<UserResourceAccessPolicy>,
  ): void {
    onChange(
      value.map((item) =>
        item.resourceCode === resourceCode
          ? {
              ...item,
              accessPolicy: { ...item.accessPolicy, ...patch },
            }
          : item,
      ),
    );
  }

  return (
    <div className="resource-access-editor">
      <div className="resource-access-picker-grid">
        <label className="resource-picker">
          Сервис
          <ScrollableSelect
            value={selectedServiceKey}
            options={availableServices.map((group) => ({
              value: group.key,
              label: group.label,
            }))}
            placeholder={
              availableServices.length === 0
                ? "Все доступные сервисы уже добавлены"
                : "Выберите сервис"
            }
            ariaLabel="Выберите сервис"
            disabled={
              disabled || addingDisabled || availableServices.length === 0
            }
            onChange={(serviceKey) => {
              setSelectedServiceKey(serviceKey);
              setSelectedCredentialReferenceId("");
            }}
          />
        </label>

        {selectedService && !selectedServiceUsesDatabaseIdentity && (
          <label className="resource-picker">
            Учётная запись
            <ScrollableSelect
              value={selectedCredentialReferenceId}
              options={selectedService.credentialReferences.map((item) => ({
                value: item.id,
                label: item.label,
              }))}
              placeholder="Выберите учётную запись"
              ariaLabel={`Учётная запись для ${selectedService.label}`}
              disabled={disabled || addingDisabled}
              onChange={setSelectedCredentialReferenceId}
            />
          </label>
        )}

        {selectedService && (
          <button
            className="resource-access-add"
            type="button"
            disabled={
              disabled ||
              addingDisabled ||
              (!selectedServiceUsesDatabaseIdentity &&
                !selectedCredentialReferenceId)
            }
            onClick={() =>
              addResource(
                selectedService.primaryResource.code,
                selectedServiceUsesDatabaseIdentity
                  ? selectedService.primaryResource.credentialReference.id
                  : selectedCredentialReferenceId,
              )
            }
          >
            Добавить ресурс
          </button>
        )}
      </div>

      <div className="resource-access-list" aria-live="polite">
        {value.map((assignment) => {
          const resource = resourcesByCode.get(assignment.resourceCode);
          const service = serviceGroups.find((group) =>
            group.resources.some(
              (item) => item.code === assignment.resourceCode,
            ),
          );
          return (
            <div className="resource-access-item" key={assignment.resourceCode}>
              <div className="resource-access-name">
                <strong>
                  {service?.label ?? resource?.name ?? assignment.resourceCode}
                </strong>
                {!resource?.active && <span>Ресурс отключён</span>}
              </div>
              {service &&
                !(
                  resource?.connectorType === "postgres_broker" &&
                  resource.dynamicAccounts
                ) && (
                  <label>
                    Учётная запись
                    <ScrollableSelect
                      value={assignment.credentialReferenceId}
                      options={service.credentialReferences.map((item) => ({
                        value: item.id,
                        label: item.label,
                      }))}
                      placeholder="Выберите учётную запись"
                      ariaLabel={`Учётная запись для ${service.label}`}
                      disabled={disabled}
                      onChange={(credentialReferenceId) =>
                        changeCredentialProfile(
                          assignment.resourceCode,
                          credentialReferenceId,
                        )
                      }
                    />
                  </label>
                )}
              {resource?.connectorType === "postgres_broker" &&
                resource.dynamicAccounts && (
                  <span className="field-status">
                    Права пользователя определяются его ролью в PostgreSQL.
                  </span>
                )}
              <div className="resource-access-actions">
                <button
                  className="resource-policy-toggle"
                  type="button"
                  disabled={disabled}
                  onClick={() => setPolicyResourceCode(assignment.resourceCode)}
                >
                  Условия доступа
                </button>
                <button
                  className="resource-remove"
                  type="button"
                  disabled={disabled}
                  aria-label={`Убрать доступ к ресурсу ${resource?.name ?? assignment.resourceCode}`}
                  onClick={() => removeResource(assignment.resourceCode)}
                >
                  Убрать
                </button>
              </div>
            </div>
          );
        })}
        {value.length === 0 && (
          <p className="resource-access-empty">
            Доступ к ресурсам не назначен.
          </p>
        )}
      </div>

      {policyAssignment && (
        <div
          className="nested-modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !disabled) {
              setPolicyResourceCode(undefined);
            }
          }}
        >
          <section
            className="user-policy-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="user-policy-title"
          >
            <div className="access-details-heading">
              <div>
                <p className="eyebrow">Индивидуальные условия пользователя</p>
                <h2 id="user-policy-title">
                  {policyResource?.name ?? policyAssignment.resourceCode}
                </h2>
              </div>
              <button
                className="secondary modal-close"
                type="button"
                disabled={disabled}
                onClick={() => setPolicyResourceCode(undefined)}
              >
                Закрыть
              </button>
            </div>

            <AccessPolicyEditor
              allowedCidrs={policyAssignment.accessPolicy.allowedCidrs.join(
                "\n",
              )}
              timezone={policyAssignment.accessPolicy.timezone}
              startHour={policyAssignment.accessPolicy.startHour}
              endHour={policyAssignment.accessPolicy.endHour}
              allowedWeekdays={policyAssignment.accessPolicy.allowedWeekdays}
              sessionTtlSeconds={policyResource?.sessionTtlSeconds ?? 300}
              showSessionTtl={false}
              disabled={disabled}
              onAllowedCidrsChange={(cidrs) =>
                changeAccessPolicy(policyAssignment.resourceCode, {
                  allowedCidrs: cidrs
                    .split(/[\n,]+/)
                    .map((item) => item.trim())
                    .filter(Boolean),
                })
              }
              onTimezoneChange={(timezone) =>
                changeAccessPolicy(policyAssignment.resourceCode, { timezone })
              }
              onStartHourChange={(startHour) =>
                changeAccessPolicy(policyAssignment.resourceCode, { startHour })
              }
              onEndHourChange={(endHour) =>
                changeAccessPolicy(policyAssignment.resourceCode, { endHour })
              }
              onAllowedWeekdaysChange={(allowedWeekdays) =>
                changeAccessPolicy(policyAssignment.resourceCode, {
                  allowedWeekdays,
                })
              }
              onSessionTtlSecondsChange={() => undefined}
            />

            <div className="resource-modal-actions">
              <button
                type="button"
                disabled={disabled}
                onClick={() => setPolicyResourceCode(undefined)}
              >
                Готово
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}

function readErrorMessage(status: number, payload: ErrorResponse): string {
  if (status === 401) {
    return "Клиентский сертификат не предъявлен или не прошёл проверку.";
  }

  if (status === 403) {
    return "Доступ к выбранному ресурсу запрещён.";
  }

  if (status === 503) {
    if (Array.isArray(payload.message)) {
      return payload.message.join(" ");
    }

    return payload.message ?? "Сервис временно недоступен.";
  }

  if (Array.isArray(payload.message)) {
    return payload.message.join(" ");
  }

  return payload.message ?? `Ошибка HTTP ${status}.`;
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    cache: "no-store",
  });
  const payload = (await response.json()) as T | ErrorResponse;

  if (!response.ok) {
    throw new Error(
      readErrorMessage(response.status, payload as ErrorResponse),
    );
  }

  return payload as T;
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "POST",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const payload = (await response.json()) as T | ErrorResponse;

  if (!response.ok) {
    throw new Error(
      readErrorMessage(response.status, payload as ErrorResponse),
    );
  }

  return payload as T;
}

async function patchJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "PATCH",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const payload = (await response.json()) as T | ErrorResponse;

  if (!response.ok) {
    throw new Error(
      readErrorMessage(response.status, payload as ErrorResponse),
    );
  }

  return payload as T;
}

async function deleteRequest(path: string): Promise<void> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "DELETE",
    cache: "no-store",
  });

  if (!response.ok) {
    const payload = (await response.json()) as ErrorResponse;
    throw new HttpRequestError(
      response.status,
      readErrorMessage(response.status, payload),
    );
  }
}

function App() {
  const normalizedPath = window.location.pathname.replace(/\/+$/, "") || "/";
  const isAdminConsole =
    normalizedPath === "/admin" || normalizedPath === "/ldap/admin-console";
  const isApproverConsole =
    normalizedPath === "/approver" ||
    normalizedPath === "/ldap/approver-console";
  const isManagementConsole = isAdminConsole || isApproverConsole;
  const requiresLoginChoice = normalizedPath === "/";
  const [selectedLoginChoiceId, setSelectedLoginChoiceId] =
    useState<LoginChoiceId>();
  const [loginSelectionError, setLoginSelectionError] = useState<string>();
  const [resources, setResources] = useState<ResourceSummary[]>([]);
  const [resource, setResource] = useState("");
  const [action, setAction] = useState("open_session");
  const [identity, setIdentity] = useState<CurrentIdentity | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogSummary[]>([]);
  const [revocations, setRevocations] = useState<
    DemoCertificateRevocationSummary[]
  >([]);
  const [adminResources, setAdminResources] = useState<
    ResourceAdministrationSummary[]
  >([]);
  const [credentialReferences, setCredentialReferences] = useState<
    CredentialReferenceSummary[]
  >([]);
  const [connectorProfiles, setConnectorProfiles] = useState<
    ConnectorProfileSummary[]
  >([]);
  const [credentialRotations, setCredentialRotations] = useState<
    CredentialRotationSummary[]
  >([]);
  const [adminUsers, setAdminUsers] = useState<LdapUserAdministrationSummary[]>(
    [],
  );
  const [catalogError, setCatalogError] = useState<string>();
  const [auditError, setAuditError] = useState<string>();
  const [auditActorFilter, setAuditActorFilter] = useState("");
  const [auditEventFilter, setAuditEventFilter] = useState("");
  const [auditResultFilter, setAuditResultFilter] = useState("");
  const [auditFromFilter, setAuditFromFilter] = useState("");
  const [auditToFilter, setAuditToFilter] = useState("");
  const [auditOffset, setAuditOffset] = useState(0);
  const [certificateError, setCertificateError] = useState<string>();
  const [certificateMessage, setCertificateMessage] = useState<string>();
  const [certificateUsername, setCertificateUsername] = useState("");
  const [certificateValidityDays, setCertificateValidityDays] = useState(365);
  const [certificatePfxPassword, setCertificatePfxPassword] = useState("");
  const [certificatePfxPasswordAgain, setCertificatePfxPasswordAgain] =
    useState("");
  const [
    clientAuthenticationAdministrationMode,
    setClientAuthenticationAdministrationMode,
  ] = useState<ClientAuthenticationAdministrationMode>("HARDWARE_TOKEN");
  const [resourceAdminError, setResourceAdminError] = useState<string>();
  const [resourceAdminMessage, setResourceAdminMessage] = useState<string>();
  const [userAdminError, setUserAdminError] = useState<string>();
  const [userAdminMessage, setUserAdminMessage] = useState<string>();
  const [newUsername, setNewUsername] = useState("");
  const [newUserFirstName, setNewUserFirstName] = useState("");
  const [newUserMiddleName, setNewUserMiddleName] = useState("");
  const [newUserSurname, setNewUserSurname] = useState("");
  const [newUserResourceAccesses, setNewUserResourceAccesses] = useState<
    ResourceAccessAssignment[]
  >([]);
  const [newUserSystemAdministrator, setNewUserSystemAdministrator] =
    useState(false);
  const [isCreateUserModalOpen, setIsCreateUserModalOpen] = useState(false);
  const [editingUsername, setEditingUsername] = useState<string>();
  const [accessDetailsUsername, setAccessDetailsUsername] = useState<string>();
  const [editingUserResourceAccesses, setEditingUserResourceAccesses] =
    useState<ResourceAccessAssignment[]>([]);
  const [editingUserSystemAdministrator, setEditingUserSystemAdministrator] =
    useState(false);
  const [newResourceCode, setNewResourceCode] = useState("");
  const [newResourceName, setNewResourceName] = useState("");
  const [newResourceDescription, setNewResourceDescription] = useState("");
  const [
    newResourceCredentialReferenceId,
    setNewResourceCredentialReferenceId,
  ] = useState("");
  const [newResourceConnectorType, setNewResourceConnectorType] = useState<
    ResourceTargetAnalysis["connectorType"] | ""
  >("");
  const [newResourceConnectorProfileCode, setNewResourceConnectorProfileCode] =
    useState("");
  const [newResourceLoginPath, setNewResourceLoginPath] = useState("api/login");
  const [newResourceVerificationPath, setNewResourceVerificationPath] =
    useState("api/me");
  const [newResourceLogoutPath, setNewResourceLogoutPath] =
    useState("api/logout");
  const [newResourceUsernameField, setNewResourceUsernameField] =
    useState("username");
  const [newResourcePasswordField, setNewResourcePasswordField] =
    useState("password");
  const [newResourceCookieNames, setNewResourceCookieNames] =
    useState("session_id");
  const [newResourceAllowedPaths, setNewResourceAllowedPaths] = useState("/");
  const [newResourceAllowedMethods, setNewResourceAllowedMethods] =
    useState("GET, HEAD, POST");
  const [newResourceTargetUrl, setNewResourceTargetUrl] = useState("");
  const [newResourceSessionTtl, setNewResourceSessionTtl] = useState(300);
  const [newResourceSessionTtlUnit, setNewResourceSessionTtlUnit] =
    useState<SessionTtlUnit>("minutes");
  const [newResourceSessionUnlimited, setNewResourceSessionUnlimited] =
    useState(false);
  const [newResourceApprovalRequired, setNewResourceApprovalRequired] =
    useState(false);
  const [newResourceDynamicAccounts, setNewResourceDynamicAccounts] =
    useState(false);
  const [isResourceModalOpen, setIsResourceModalOpen] = useState(false);
  const [editingResourceCode, setEditingResourceCode] = useState<string>();
  const [isTargetAnalysisLoading, setIsTargetAnalysisLoading] = useState(false);
  const [targetAnalysisLabel, setTargetAnalysisLabel] = useState("");
  const [targetAnalysisError, setTargetAnalysisError] = useState<string>();
  const [isCatalogLoading, setIsCatalogLoading] = useState(true);
  const [result, setResult] = useState<AccessAllowedResponse | null>(null);
  const [pendingApproval, setPendingApproval] =
    useState<AccessApprovalSummary | null>(null);
  const [accessJustification, setAccessJustification] = useState("");
  const [adminApprovals, setAdminApprovals] = useState<AccessApprovalSummary[]>(
    [],
  );
  const [securityAlerts, setSecurityAlerts] = useState<SecurityAlertSummary[]>(
    [],
  );
  const [resourcePolicyChanges, setResourcePolicyChanges] = useState<
    ResourcePolicyChangeSummary[]
  >([]);
  const [resourcePolicyJustification, setResourcePolicyJustification] =
    useState("");
  const [approvalFilter, setApprovalFilter] = useState<ApprovalFilter>("ALL");
  const [hasRequestedAccess, setHasRequestedAccess] = useState(false);
  const [sessionSecondsRemaining, setSessionSecondsRemaining] = useState(0);
  const [sessionNotice, setSessionNotice] = useState<string>();
  const [correlationId, setCorrelationId] = useState<string>();
  const [error, setError] = useState<string>();
  const [sessionActionError, setSessionActionError] = useState<string>();
  const [isLoading, setIsLoading] = useState(false);
  const [isCertificateActionLoading, setIsCertificateActionLoading] =
    useState(false);
  const [isResourceActionLoading, setIsResourceActionLoading] = useState(false);
  const [rotatingResourceCode, setRotatingResourceCode] = useState<string>();
  const [isUserActionLoading, setIsUserActionLoading] = useState(false);
  const filteredAdminApprovals = adminApprovals.filter((approval) => {
    if (approvalFilter === "ACTIVE") {
      return ["PENDING", "APPROVED"].includes(approval.status);
    }
    if (approvalFilter === "COMPLETED") {
      return ["REJECTED", "CONSUMED", "EXPIRED"].includes(approval.status);
    }
    return true;
  });
  const approvalPages = usePaginatedRows(filteredAdminApprovals);
  const userPages = usePaginatedRows(adminUsers);
  const resourcePages = usePaginatedRows(adminResources);
  const securityAlertPages = usePaginatedRows(securityAlerts);
  const visibleAuditLogs = auditLogs.slice(0, AUDIT_PAGE_SIZE);
  const hasNextAuditPage = auditLogs.length > AUDIT_PAGE_SIZE;
  const accessDetailsUser = adminUsers.find(
    (user) => user.username === accessDetailsUsername,
  );
  const selectedResource = resources.find((item) => item.code === resource);
  const editingResource = adminResources.find(
    (item) => item.code === editingResourceCode,
  );
  const newResourceTtlDefinition = SESSION_TTL_UNITS.find(
    (item) => item.value === newResourceSessionTtlUnit,
  )!;
  const selectedConnectorProfile = connectorProfiles.find(
    (profile) => profile.code === newResourceConnectorProfileCode,
  );
  const isGenericConnectorProfile =
    selectedConnectorProfile?.code === "generic-json-cookie-v1";
  const newResourceSessionTtlValue = Math.max(
    newResourceTtlDefinition.min,
    Math.round(newResourceSessionTtl / newResourceTtlDefinition.multiplier),
  );
  const hasOpenApprovalForSelectedResource =
    pendingApproval?.resourceCode === resource &&
    ["PENDING", "APPROVED"].includes(pendingApproval.status);
  const selectedLoginChoice = LOGIN_CHOICES.find(
    (choice) => choice.id === selectedLoginChoiceId,
  );

  function chooseLogin(choiceId: LoginChoiceId): void {
    setLoginSelectionError(undefined);
    setCatalogError(undefined);

    const choice = LOGIN_CHOICES.find((item) => item.id === choiceId);
    if (choice?.hardwareRequired) {
      window.location.assign(`${ADMIN_API_URL}/ldap/admin-login`);
      return;
    }

    setIsCatalogLoading(true);
    setSelectedLoginChoiceId(choiceId);
  }

  useEffect(() => {
    let cancelled = false;

    if (requiresLoginChoice && !selectedLoginChoice) {
      return () => {
        cancelled = true;
      };
    }

    async function loadContext() {
      try {
        const currentIdentity = await getJson<CurrentIdentity>("/ldap/me");

        if (
          selectedLoginChoice &&
          !loginChoiceMatchesIdentity(selectedLoginChoice, currentIdentity)
        ) {
          throw new Error(
            `Браузер предъявил сертификат пользователя ${currentIdentity.username}, а выбран пользователь ${selectedLoginChoice.title}. Используйте отдельный профиль браузера и правильный сертификат.`,
          );
        }

        if (!isManagementConsole && currentIdentity.canManageSystem) {
          window.location.replace("/admin");
          return;
        }
        if (
          !isManagementConsole &&
          currentIdentity.canApproveAccess &&
          !currentIdentity.canManageSystem
        ) {
          window.location.replace("/approver");
          return;
        }

        const availableResources = isManagementConsole
          ? []
          : await getJson<ResourceSummary[]>("/resources");

        if (cancelled) {
          return;
        }

        if (!isManagementConsole) {
          setResources(availableResources);
        }
        setIdentity(currentIdentity);

        if (availableResources.length > 0) {
          setResource(availableResources[0].code);
          setAction(availableResources[0].allowedAction);
        }

        if (!isManagementConsole) {
          const activeSessions =
            await getJson<ActiveAccessSessionResponse[]>("/access/sessions");
          const restoredSession = activeSessions.find((session) =>
            availableResources.some(
              (resourceItem) => resourceItem.code === session.resource,
            ),
          );

          if (cancelled) {
            return;
          }

          if (restoredSession) {
            const restoredResource = availableResources.find(
              (resourceItem) => resourceItem.code === restoredSession.resource,
            );
            setResource(restoredSession.resource);
            setAction(restoredResource?.allowedAction ?? "open_session");
            setResult({ allowed: true, ...restoredSession });
            setCorrelationId(restoredSession.correlationId);
            setHasRequestedAccess(true);
          } else {
            const approvals =
              await getJson<AccessApprovalSummary[]>("/access/approvals");
            const recoverable = approvals.find((approval) =>
              ["PENDING", "APPROVED"].includes(approval.status),
            );
            if (recoverable) {
              const approvalResource = availableResources.find(
                (item) => item.code === recoverable.resourceCode,
              );
              if (approvalResource) {
                setResource(approvalResource.code);
                setAction(approvalResource.allowedAction);
                setAccessJustification(recoverable.justification);
                setPendingApproval(recoverable);
                setCorrelationId(recoverable.correlationId);
                setHasRequestedAccess(true);
              }
            }
          }
        }

        if (isAdminConsole && currentIdentity.canManageSystem) {
          try {
            const logs = await getJson<AuditLogSummary[]>(
              `/audit?limit=${AUDIT_PAGE_SIZE + 1}`,
            );

            if (!cancelled) {
              setAuditLogs(logs);
            }
          } catch (loadAuditError: unknown) {
            if (!cancelled) {
              setAuditError(
                loadAuditError instanceof Error
                  ? loadAuditError.message
                  : "Не удалось загрузить журнал аудита.",
              );
            }
          }

          try {
            const approvals = await getJson<AccessApprovalSummary[]>(
              "/admin/access-approvals",
            );
            if (!cancelled) setAdminApprovals(approvals);
          } catch (loadApprovalError: unknown) {
            if (!cancelled) {
              setResourceAdminError(
                loadApprovalError instanceof Error
                  ? loadApprovalError.message
                  : "Не удалось загрузить заявки на согласование.",
              );
            }
          }

          try {
            const [alerts, policyChanges] = await Promise.all([
              getJson<SecurityAlertSummary[]>("/admin/security-alerts"),
              getJson<ResourcePolicyChangeSummary[]>(
                "/admin/resource-policy-changes",
              ),
            ]);
            if (!cancelled) {
              setSecurityAlerts(alerts);
              setResourcePolicyChanges(policyChanges);
            }
          } catch (loadSecurityControlsError: unknown) {
            if (!cancelled) {
              setResourceAdminError(
                loadSecurityControlsError instanceof Error
                  ? loadSecurityControlsError.message
                  : "Не удалось загрузить защитные контроли.",
              );
            }
          }

          try {
            const certificateRevocations = await getJson<
              DemoCertificateRevocationSummary[]
            >("/admin/demo-client-certificates");

            if (!cancelled) {
              setRevocations(certificateRevocations);
            }
          } catch (loadCertificateError: unknown) {
            if (!cancelled) {
              setCertificateError(
                loadCertificateError instanceof Error
                  ? loadCertificateError.message
                  : "Не удалось загрузить реестр отзыва сертификатов.",
              );
            }
          }

          try {
            const [catalog, rotations, profiles] = await Promise.all([
              getJson<ResourceAdministrationSummary[]>("/admin/resources"),
              getJson<CredentialRotationSummary[]>(
                "/admin/resources/rotations",
              ),
              getJson<ConnectorProfileSummary[]>(
                "/admin/resources/connector-profiles",
              ),
            ]);

            if (!cancelled) {
              setAdminResources(catalog);
              setCredentialRotations(rotations);
              setConnectorProfiles(profiles);
            }
          } catch (loadResourceError: unknown) {
            if (!cancelled) {
              setResourceAdminError(
                loadResourceError instanceof Error
                  ? loadResourceError.message
                  : "Не удалось загрузить административный каталог ресурсов.",
              );
            }
          }

          try {
            const users =
              await getJson<LdapUserAdministrationSummary[]>("/admin/users");

            if (!cancelled) {
              setAdminUsers(users);
            }
          } catch (loadUserError: unknown) {
            if (!cancelled) {
              setUserAdminError(
                loadUserError instanceof Error
                  ? loadUserError.message
                  : "Не удалось загрузить пользователей LDAP.",
              );
            }
          }
        }

        if (
          isApproverConsole &&
          currentIdentity.canApproveAccess &&
          !currentIdentity.canManageSystem
        ) {
          try {
            const [approvals, policyChanges] = await Promise.all([
              getJson<AccessApprovalSummary[]>("/approver/access-approvals"),
              getJson<ResourcePolicyChangeSummary[]>(
                "/approver/resource-policy-changes",
              ),
            ]);
            if (!cancelled) {
              setAdminApprovals(approvals);
              setResourcePolicyChanges(policyChanges);
            }
          } catch (loadApprovalError: unknown) {
            if (!cancelled) {
              setResourceAdminError(
                loadApprovalError instanceof Error
                  ? loadApprovalError.message
                  : "Не удалось загрузить заявки на согласование.",
              );
            }
          }
        }
      } catch (loadError: unknown) {
        if (!cancelled) {
          const message =
            loadError instanceof TypeError
              ? selectedLoginChoice?.hardwareRequired
                ? "TLS-проверка сертификата admin1 не завершилась. Подключите Рутокен Lite и убедитесь, что закрытый ключ сертификата привязан к аппаратному CSP/KSP, а не к Microsoft Software Key Storage Provider. Затем полностью перезапустите браузер и повторите вход."
                : "Не удалось предъявить клиентский сертификат. Проверьте сертификат выбранного пользователя и повторите вход."
              : loadError instanceof Error
                ? loadError.message
                : "Не удалось загрузить контекст пользователя.";

          if (requiresLoginChoice && selectedLoginChoice) {
            setLoginSelectionError(message);
            setSelectedLoginChoiceId(undefined);
          } else {
            setCatalogError(message);
          }
        }
      } finally {
        if (!cancelled) {
          setIsCatalogLoading(false);
        }
      }
    }

    void loadContext();

    return () => {
      cancelled = true;
    };
  }, [
    isAdminConsole,
    isApproverConsole,
    isManagementConsole,
    requiresLoginChoice,
    selectedLoginChoice,
  ]);

  useEffect(() => {
    if (!isAdminConsole || !identity?.canManageSystem) {
      return;
    }

    let disposed = false;
    let checking = false;
    let activeController: AbortController | undefined;

    async function verifyHardwarePresence(): Promise<void> {
      if (checking || disposed) {
        return;
      }

      checking = true;
      const controller = new AbortController();
      activeController = controller;
      const timeout = window.setTimeout(() => controller.abort(), 2500);

      try {
        const response = await fetch(
          `${API_URL}/ldap/admin-presence?nonce=${Date.now()}`,
          {
            cache: "no-store",
            signal: controller.signal,
          },
        );
        if (!response.ok) {
          throw new Error("Hardware administrator presence check failed");
        }
      } catch {
        if (!disposed) {
          window.location.replace(`${FRONTEND_URL}/token-required`);
        }
      } finally {
        window.clearTimeout(timeout);
        if (activeController === controller) {
          activeController = undefined;
        }
        checking = false;
      }
    }

    void verifyHardwarePresence();
    const interval = window.setInterval(
      () => void verifyHardwarePresence(),
      2000,
    );
    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void verifyHardwarePresence();
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      disposed = true;
      activeController?.abort();
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [identity?.canManageSystem, isAdminConsole]);

  useEffect(() => {
    if (!isResourceModalOpen) {
      return;
    }

    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !isResourceActionLoading) {
        setIsResourceModalOpen(false);
      }
    };

    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [isResourceModalOpen, isResourceActionLoading]);

  useEffect(() => {
    if (!isCreateUserModalOpen && !editingUsername) {
      return;
    }

    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || isUserActionLoading) {
        return;
      }

      setIsCreateUserModalOpen(false);
      setEditingUsername(undefined);
    };

    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [isCreateUserModalOpen, editingUsername, isUserActionLoading]);

  useEffect(() => {
    if (!isResourceModalOpen) {
      return;
    }

    const targetUrl = newResourceTargetUrl.trim();

    if (!targetUrl) {
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      try {
        const parsed = new URL(targetUrl);
        if (parsed.protocol !== "https:" && parsed.protocol !== "postgresql:") {
          setTargetAnalysisError(
            "Используйте URL с протоколом HTTPS или PostgreSQL.",
          );
          return;
        }
      } catch {
        setTargetAnalysisError("Введите корректный URL ресурса.");
        return;
      }

      setIsTargetAnalysisLoading(true);
      void postJson<ResourceTargetAnalysis>("/admin/resources/analyze-target", {
        targetUrl,
        ...(selectedConnectorProfile
          ? {
              connectorType:
                newResourceConnectorType &&
                selectedConnectorProfile.supportedConnectorTypes.includes(
                  newResourceConnectorType,
                )
                  ? newResourceConnectorType
                  : selectedConnectorProfile.connectorType,
            }
          : {}),
      })
        .then((analysis) => {
          if (cancelled) {
            return;
          }

          setNewResourceTargetUrl(analysis.targetUrl);
          setNewResourceConnectorType(analysis.connectorType);
          if (analysis.connectorType === "demo_cookie_proxy") {
            setNewResourceCookieNames((current) =>
              current.trim() === "session_id" ? "demo_session" : current,
            );
          }
          setNewResourceConnectorProfileCode((current) => {
            if (current) return current;
            return (
              connectorProfiles.find(
                (profile) =>
                  profile.supportedConnectorTypes.includes(
                    analysis.connectorType,
                  ),
              )?.code ?? ""
            );
          });
          setTargetAnalysisLabel(
            selectedConnectorProfile
              ? `Выбран профиль: ${selectedConnectorProfile.label}`
              : `Определено автоматически: ${analysis.connectorLabel}`,
          );
          setCredentialReferences(analysis.credentialReferences);
          setNewResourceCredentialReferenceId((current) =>
            analysis.credentialReferences.some(
              (reference) => reference.id === current,
            )
              ? current
              : (analysis.credentialReferences[0]?.id ?? ""),
          );
          setTargetAnalysisError(
            analysis.credentialReferences.length === 0
              ? "Для этого URL не зарегистрировано ни одной служебной учётной записи."
              : undefined,
          );
        })
        .catch((analysisError: unknown) => {
          if (!cancelled) {
            setTargetAnalysisError(
              analysisError instanceof Error
                ? analysisError.message
                : "Не удалось определить способ подключения к ресурсу.",
            );
          }
        })
        .finally(() => {
          if (!cancelled) {
            setIsTargetAnalysisLoading(false);
          }
        });
    }, 500);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [
    connectorProfiles,
    isResourceModalOpen,
    newResourceConnectorProfileCode,
    newResourceConnectorType,
    newResourceTargetUrl,
    selectedConnectorProfile,
  ]);

  function changeNewResourceTargetUrl(value: string): void {
    setNewResourceTargetUrl(value);
    setNewResourceConnectorType("");
    setNewResourceConnectorProfileCode("");
    setNewResourceLoginPath("api/login");
    setNewResourceVerificationPath("api/me");
    setNewResourceLogoutPath("api/logout");
    setNewResourceUsernameField("username");
    setNewResourcePasswordField("password");
    setNewResourceCookieNames("session_id");
    setNewResourceAllowedPaths("/");
    setNewResourceAllowedMethods("GET, HEAD, POST");
    setCredentialReferences([]);
    setNewResourceCredentialReferenceId("");
    setTargetAnalysisLabel("");
    setTargetAnalysisError(undefined);
  }

  function changeConnectorProfile(code: string): void {
    const profile = connectorProfiles.find((item) => item.code === code);
    setNewResourceConnectorProfileCode(code);
    setNewResourceConnectorType((current) =>
      profile &&
      current &&
      profile.supportedConnectorTypes.includes(current)
        ? current
        : (profile?.connectorType ?? ""),
    );
    setCredentialReferences([]);
    setNewResourceCredentialReferenceId("");
    setTargetAnalysisLabel(profile ? `Выбран профиль: ${profile.label}` : "");
    setTargetAnalysisError(undefined);
  }

  function changeResourceSessionTtlUnit(unit: SessionTtlUnit): void {
    const definition = SESSION_TTL_UNITS.find((item) => item.value === unit)!;
    const value = Math.min(
      definition.max,
      Math.max(
        definition.min,
        Math.ceil(newResourceSessionTtl / definition.multiplier),
      ),
    );
    setNewResourceSessionTtl(value * definition.multiplier);
    setNewResourceSessionTtlUnit(unit);
  }

  function openResourceModal(): void {
    setEditingResourceCode(undefined);
    setNewResourceCode("");
    setNewResourceName("");
    setNewResourceDescription("");
    setNewResourceCredentialReferenceId("");
    setNewResourceConnectorType("");
    setNewResourceConnectorProfileCode("");
    setNewResourceLoginPath("api/login");
    setNewResourceVerificationPath("api/me");
    setNewResourceLogoutPath("api/logout");
    setNewResourceUsernameField("username");
    setNewResourcePasswordField("password");
    setNewResourceCookieNames("session_id");
    setNewResourceAllowedPaths("/");
    setNewResourceAllowedMethods("GET, HEAD, POST");
    setNewResourceTargetUrl("");
    setNewResourceApprovalRequired(false);
    setNewResourceDynamicAccounts(false);
    setNewResourceSessionTtl(300);
    setNewResourceSessionTtlUnit("minutes");
    setNewResourceSessionUnlimited(false);
    setCredentialReferences([]);
    setTargetAnalysisLabel("");
    setTargetAnalysisError(undefined);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);
    setResourcePolicyJustification("");
    setIsResourceModalOpen(true);
  }

  function openEditResourceModal(item: ResourceAdministrationSummary): void {
    const ttlUnit = sessionTtlUnitFor(item.sessionTtlSeconds);
    setEditingResourceCode(item.code);
    setNewResourceCode(item.code);
    setNewResourceName(item.name);
    setNewResourceDescription(item.description ?? "");
    setNewResourceCredentialReferenceId(item.credentialReference.id);
    setNewResourceConnectorType(
      item.connectorType as ResourceTargetAnalysis["connectorType"],
    );
    setNewResourceConnectorProfileCode(item.connectorProfileCode);
    const connectorConfig = item.connectorConfig ?? {};
    setNewResourceLoginPath(String(connectorConfig.loginPath ?? "api/login"));
    setNewResourceVerificationPath(
      String(connectorConfig.verificationPath ?? "api/me"),
    );
    setNewResourceLogoutPath(
      String(connectorConfig.logoutPath ?? "api/logout"),
    );
    setNewResourceUsernameField(
      String(connectorConfig.usernameField ?? "username"),
    );
    setNewResourcePasswordField(
      String(connectorConfig.passwordField ?? "password"),
    );
    setNewResourceCookieNames(
      Array.isArray(connectorConfig.sessionCookieNames)
        ? connectorConfig.sessionCookieNames.join(", ")
        : "session_id",
    );
    setNewResourceAllowedPaths(
      Array.isArray(connectorConfig.allowedPathPrefixes)
        ? connectorConfig.allowedPathPrefixes.join(", ")
        : "/",
    );
    setNewResourceAllowedMethods(
      Array.isArray(connectorConfig.allowedMethods)
        ? connectorConfig.allowedMethods.join(", ")
        : "GET, HEAD, POST",
    );
    setNewResourceTargetUrl(item.targetUrl ?? "");
    setNewResourceApprovalRequired(item.approvalRequired);
    setNewResourceDynamicAccounts(item.dynamicAccounts);
    setNewResourceSessionTtl(item.sessionTtlSeconds || 300);
    setNewResourceSessionTtlUnit(ttlUnit);
    setNewResourceSessionUnlimited(item.sessionTtlSeconds === 0);
    setCredentialReferences([item.credentialReference]);
    setTargetAnalysisLabel("");
    setTargetAnalysisError(undefined);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);
    setResourcePolicyJustification("");
    setIsResourceModalOpen(true);
  }

  function closeResourceModal(): void {
    if (!isResourceActionLoading) {
      setIsResourceModalOpen(false);
      setEditingResourceCode(undefined);
    }
  }

  useEffect(() => {
    if (!isManagementConsole && identity?.canManageSystem) {
      window.location.replace("/admin");
    }
    if (
      !isManagementConsole &&
      identity?.canApproveAccess &&
      !identity.canManageSystem
    ) {
      window.location.replace("/approver");
    }
  }, [identity, isManagementConsole]);

  useEffect(() => {
    if (!result) {
      return;
    }

    const expiresAt = result.session.expiresAt;
    if (expiresAt === null) {
      return;
    }

    const updateRemainingTime = () => {
      const seconds = Math.max(
        0,
        Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1000),
      );
      setSessionSecondsRemaining(seconds);

      if (seconds === 0) {
        setResult(null);
        setSessionNotice("Срок действия сессии истёк.");
      }
    };

    updateRemainingTime();
    const intervalId = window.setInterval(updateRemainingTime, 1000);

    return () => {
      window.clearInterval(intervalId);
    };
  }, [result]);

  function buildAuditQuery(offset = auditOffset): URLSearchParams {
    const parameters = new URLSearchParams({
      limit: String(AUDIT_PAGE_SIZE + 1),
      offset: String(offset),
    });

    if (auditActorFilter.trim()) {
      parameters.set("actorUsername", auditActorFilter.trim());
    }

    if (auditEventFilter) {
      parameters.set("eventType", auditEventFilter);
    }

    if (auditResultFilter) {
      parameters.set("result", auditResultFilter);
    }

    if (auditFromFilter) {
      parameters.set("from", new Date(auditFromFilter).toISOString());
    }

    if (auditToFilter) {
      parameters.set("to", new Date(auditToFilter).toISOString());
    }

    return parameters;
  }

  async function refreshAudit(nextOffset = auditOffset): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      const parameters = buildAuditQuery(nextOffset);
      setAuditLogs(
        await getJson<AuditLogSummary[]>(`/audit?${parameters.toString()}`),
      );
      setAuditOffset(nextOffset);
      setAuditError(undefined);
    } catch (refreshError: unknown) {
      setAuditError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить журнал аудита.",
      );
    }
  }

  async function applyAuditFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await refreshAudit(0);
  }

  async function exportAudit(): Promise<void> {
    try {
      const parameters = buildAuditQuery(0);
      parameters.delete("limit");
      parameters.delete("offset");
      const response = await fetch(
        `${API_URL}/audit/export?${parameters.toString()}`,
        { cache: "no-store" },
      );

      if (!response.ok) {
        const payload = (await response.json()) as ErrorResponse;
        throw new Error(readErrorMessage(response.status, payload));
      }

      const blob = await response.blob();
      const downloadUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = `audit-${new Date().toISOString().slice(0, 10)}.csv`;
      link.click();
      URL.revokeObjectURL(downloadUrl);
      setAuditError(undefined);
    } catch (exportError: unknown) {
      setAuditError(
        exportError instanceof Error
          ? exportError.message
          : "Не удалось экспортировать журнал аудита.",
      );
    }
  }

  async function refreshRevocations(): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      setRevocations(
        await getJson<DemoCertificateRevocationSummary[]>(
          "/admin/demo-client-certificates",
        ),
      );
      setCertificateError(undefined);
    } catch (refreshError: unknown) {
      setCertificateError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить реестр отзыва сертификатов.",
      );
    }
  }

  async function refreshAdminResources(): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      const [catalog, rotations] = await Promise.all([
        getJson<ResourceAdministrationSummary[]>("/admin/resources"),
        getJson<CredentialRotationSummary[]>("/admin/resources/rotations"),
      ]);
      setAdminResources(catalog);
      setCredentialRotations(rotations);
      setResourceAdminError(undefined);
    } catch (refreshError: unknown) {
      setResourceAdminError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить каталог ресурсов.",
      );
    }
  }

  async function refreshAdminUsers(): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      setAdminUsers(
        await getJson<LdapUserAdministrationSummary[]>("/admin/users"),
      );
      setUserAdminError(undefined);
    } catch (refreshError: unknown) {
      setUserAdminError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить список пользователей LDAP.",
      );
    }
  }

  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      const created = await postJson<LdapUserAdministrationSummary>(
        "/admin/users",
        {
          username: newUsername,
          firstName: newUserFirstName,
          middleName: newUserMiddleName.trim() || undefined,
          surname: newUserSurname,
          systemAdministrator: newUserSystemAdministrator,
          resourceAccesses: newUserResourceAccesses,
        },
      );

      setUserAdminMessage(
        `Пользователь ${created.username} создан. Теперь выпустите клиентский сертификат с CN=${created.username}.`,
      );
      setNewUsername("");
      setNewUserFirstName("");
      setNewUserMiddleName("");
      setNewUserSurname("");
      setNewUserSystemAdministrator(false);
      setNewUserResourceAccesses([]);
      setIsCreateUserModalOpen(false);
      await Promise.all([refreshAdminUsers(), refreshAudit()]);
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось создать пользователя LDAP.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  async function removeUser(username: string): Promise<void> {
    if (
      !window.confirm(
        `Удалить пользователя ${username}? Его активные сессии будут немедленно закрыты.`,
      )
    ) {
      return;
    }

    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      await deleteRequest(`/admin/users/${encodeURIComponent(username)}`);
      setUserAdminMessage(
        `Пользователь ${username} удалён из LDAP и больше не может создавать сессии доступа.`,
      );
      await Promise.all([refreshAdminUsers(), refreshAudit()]);
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось удалить пользователя LDAP.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  async function terminateUserSessions(username: string): Promise<void> {
    if (
      !window.confirm(
        `Завершить все активные сессии пользователя ${username}? Постоянные права доступа останутся без изменений.`,
      )
    ) {
      return;
    }

    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      const outcome = await postJson<{ closedSessions: number }>(
        `/admin/users/${encodeURIComponent(username)}/sessions/terminate`,
        {},
      );
      setUserAdminMessage(
        outcome.closedSessions > 0
          ? `Активные сессии пользователя ${username} завершены: ${outcome.closedSessions}. Права доступа не изменены.`
          : `У пользователя ${username} нет активных сессий. Права доступа не изменены.`,
      );
      await refreshAudit();
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось завершить активные сессии пользователя.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  function startEditingUser(user: LdapUserAdministrationSummary): void {
    setEditingUsername(user.username);
    setEditingUserSystemAdministrator(user.canManageSystem);
    setEditingUserResourceAccesses(
      user.resourceAccesses.map((assignment) => ({
        ...assignment,
        accessPolicy: assignment.accessPolicy ?? defaultUserAccessPolicy(),
      })),
    );
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);
  }

  function openCreateUserModal(): void {
    setNewUsername("");
    setNewUserFirstName("");
    setNewUserMiddleName("");
    setNewUserSurname("");
    setNewUserSystemAdministrator(false);
    setNewUserResourceAccesses([]);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);
    setIsCreateUserModalOpen(true);
  }

  function closeCreateUserModal(): void {
    if (!isUserActionLoading) {
      setIsCreateUserModalOpen(false);
    }
  }

  function cancelEditingUser(): void {
    setEditingUsername(undefined);
  }

  async function updateUserAccess(
    event: FormEvent<HTMLFormElement>,
  ): Promise<void> {
    event.preventDefault();

    if (!editingUsername) {
      return;
    }

    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      const updated = await patchJson<LdapUserAdministrationSummary>(
        `/admin/users/${encodeURIComponent(editingUsername)}/access`,
        {
          systemAdministrator: editingUserSystemAdministrator,
          resourceAccesses: editingUserResourceAccesses,
        },
      );
      setUserAdminMessage(`Права пользователя ${updated.username} изменены.`);
      setEditingUsername(undefined);
      await Promise.all([refreshAdminUsers(), refreshAudit()]);
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить права пользователя.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  async function refreshResourceCatalog(): Promise<ResourceSummary[]> {
    try {
      const availableResources = await getJson<ResourceSummary[]>("/resources");
      setResources(availableResources);
      setCatalogError(undefined);
      setResource((currentResource) => {
        if (availableResources.some((item) => item.code === currentResource)) {
          return currentResource;
        }

        const replacement = availableResources[0];
        setAction(replacement?.allowedAction ?? "open_session");
        setResult(null);
        setSessionSecondsRemaining(0);
        setCorrelationId(undefined);
        setSessionActionError(undefined);

        if (currentResource) {
          setError(undefined);
          setSessionNotice(
            "Выбранный ресурс отключён администратором. Активная сессия завершена.",
          );
        }

        return replacement?.code ?? "";
      });

      return availableResources;
    } catch (refreshError: unknown) {
      setCatalogError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить каталог ресурсов.",
      );
      return [];
    }
  }

  useEffect(() => {
    if (isManagementConsole) {
      return;
    }

    let refreshInProgress = false;
    const refresh = () => {
      if (refreshInProgress) {
        return;
      }

      refreshInProgress = true;
      void refreshResourceCatalog().finally(() => {
        refreshInProgress = false;
      });
    };
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") {
        refresh();
      }
    };
    const timer = window.setInterval(refresh, 5_000);

    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refreshWhenVisible);

    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [isManagementConsole]);

  useEffect(() => {
    if (
      (!isAdminConsole || !identity?.canManageSystem) &&
      (!isApproverConsole ||
        !identity?.canApproveAccess ||
        identity.canManageSystem)
    ) {
      return;
    }

    let refreshInProgress = false;
    const refresh = () => {
      if (refreshInProgress || document.visibilityState !== "visible") {
        return;
      }
      refreshInProgress = true;
      const approvalEndpoint = isApproverConsole
        ? "/approver/access-approvals"
        : "/admin/access-approvals";
      const policyEndpoint = isApproverConsole
        ? "/approver/resource-policy-changes"
        : "/admin/resource-policy-changes";
      void Promise.allSettled([
        getJson<AccessApprovalSummary[]>(approvalEndpoint).then(
          setAdminApprovals,
        ),
        getJson<ResourcePolicyChangeSummary[]>(policyEndpoint).then(
          setResourcePolicyChanges,
        ),
      ])
        .finally(() => {
          refreshInProgress = false;
        });
    };
    const timer = window.setInterval(refresh, 3_000);
    window.addEventListener("focus", refresh);

    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [
    isAdminConsole,
    isApproverConsole,
    identity?.canManageSystem,
    identity?.canApproveAccess,
  ]);

  useEffect(() => {
    if (
      isManagementConsole ||
      !pendingApproval ||
      !["PENDING", "APPROVED"].includes(pendingApproval.status)
    ) {
      return;
    }

    const approvalId = pendingApproval.id;
    let refreshInProgress = false;
    const refresh = () => {
      if (refreshInProgress || document.visibilityState !== "visible") {
        return;
      }
      refreshInProgress = true;
      void getJson<AccessApprovalSummary[]>("/access/approvals")
        .then((approvals) => {
          const updated = approvals.find((item) => item.id === approvalId);
          if (updated) {
            setPendingApproval(updated);
          }
        })
        .catch(() => undefined)
        .finally(() => {
          refreshInProgress = false;
        });
    };
    const timer = window.setInterval(refresh, 3_000);
    window.addEventListener("focus", refresh);

    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, [isManagementConsole, pendingApproval]);

  async function createResource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const resourceInput = {
        name: newResourceName,
        description: newResourceDescription,
        credentialReferenceId: newResourceCredentialReferenceId,
        allowedAction: "open_session",
        connectorType: newResourceConnectorType,
        connectorProfileCode: newResourceConnectorProfileCode,
        connectorConfig: isGenericConnectorProfile
          ? {
              loginPath: newResourceLoginPath,
              verificationPath: newResourceVerificationPath,
              ...(newResourceLogoutPath.trim()
                ? { logoutPath: newResourceLogoutPath }
                : {}),
              usernameField: newResourceUsernameField,
              passwordField: newResourcePasswordField,
              sessionCookieNames: newResourceCookieNames
                .split(",")
                .map((value) => value.trim())
                .filter(Boolean),
              allowedPathPrefixes: newResourceAllowedPaths
                .split(",")
                .map((value) => value.trim())
                .filter(Boolean),
              allowedMethods: newResourceAllowedMethods
                .split(",")
                .map((value) => value.trim().toUpperCase())
                .filter(Boolean),
            }
          : {},
        targetUrl: newResourceTargetUrl,
        sessionTtlSeconds: newResourceSessionUnlimited
          ? 0
          : newResourceSessionTtl,
        approvalRequired: newResourceApprovalRequired,
        approvalTtlSeconds: 60,
        dynamicAccounts: newResourceDynamicAccounts,
      };
      const saved = editingResourceCode
        ? await patchJson<ResourceAdministrationSummary>(
            `/admin/resources/${encodeURIComponent(editingResourceCode)}`,
            resourceInput,
          )
        : await postJson<ResourceAdministrationSummary>("/admin/resources", {
            code: newResourceCode,
            ...resourceInput,
            active: true,
            accessAllowedCidrs: ["0.0.0.0/0", "::/0"],
            accessTimezone: "Europe/Moscow",
            accessStartHour: 0,
            accessEndHour: 24,
            accessAllowedWeekdays: ACCESS_WEEKDAY_OPTIONS.map(
              (option) => option.value,
            ),
          });

      setResourceAdminMessage(
        editingResourceCode
          ? `Параметры ресурса ${saved.code} обновлены.`
          : `Ресурс ${saved.code} добавлен в каталог.`,
      );
      setEditingResourceCode(undefined);
      setNewResourceCode("");
      setNewResourceName("");
      setNewResourceDescription("");
      setNewResourceCredentialReferenceId("");
      setNewResourceConnectorType("");
      setNewResourceConnectorProfileCode("");
      setNewResourceLoginPath("api/login");
      setNewResourceVerificationPath("api/me");
      setNewResourceLogoutPath("api/logout");
      setNewResourceUsernameField("username");
      setNewResourcePasswordField("password");
      setNewResourceCookieNames("session_id");
      setNewResourceAllowedPaths("/");
      setNewResourceAllowedMethods("GET, HEAD, POST");
      setNewResourceTargetUrl("");
      setNewResourceSessionTtl(300);
      setNewResourceSessionTtlUnit("minutes");
      setNewResourceSessionUnlimited(false);
      setNewResourceApprovalRequired(false);
      setNewResourceDynamicAccounts(false);
      setCredentialReferences([]);
      setTargetAnalysisLabel("");
      setIsResourceModalOpen(false);
      await Promise.all([
        refreshAdminResources(),
        refreshResourceCatalog(),
        refreshAudit(),
      ]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : editingResourceCode
            ? "Не удалось изменить ресурс."
            : "Не удалось добавить ресурс.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function setResourceActive(code: string, active: boolean) {
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const updated = await patchJson<ResourceAdministrationSummary>(
        `/admin/resources/${encodeURIComponent(code)}`,
        { active },
      );

      setResourceAdminMessage(
        `Ресурс ${updated.code} ${updated.active ? "включён" : "отключён"}.`,
      );
      await Promise.all([
        refreshAdminResources(),
        refreshResourceCatalog(),
        refreshAudit(),
      ]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить состояние ресурса.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function setResourcePamMode(
    item: ResourceAdministrationSummary,
    changes: { approvalRequired?: boolean; dynamicAccounts?: boolean },
  ) {
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);
    try {
      await patchJson<ResourceAdministrationSummary>(
        `/admin/resources/${encodeURIComponent(item.code)}`,
        changes,
      );
      setResourceAdminMessage(`Режим доступа ${item.code} обновлён.`);
      await Promise.all([
        refreshAdminResources(),
        refreshResourceCatalog(),
        refreshAudit(),
      ]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить режим доступа.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function rotateResourceCredential(code: string) {
    const rotation = credentialRotations.find(
      (entry) => entry.resourceCode === code,
    );
    const privileged = rotation?.supported && rotation.automatic === false;

    if (
      privileged &&
      !window.confirm(
        "Это привилегированная учётная запись. Автоматическая ротация для неё отключена. Выполнить разовую ручную ротацию?",
      )
    ) {
      return;
    }

    setRotatingResourceCode(code);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const rotation = await postJson<CredentialRotationSummary>(
        `/admin/resources/${encodeURIComponent(code)}/rotate`,
        { confirmPrivileged: privileged },
      );
      setResourceAdminMessage(
        rotation.status === "SUCCEEDED"
          ? `Учётные данные ресурса ${code} успешно изменены.`
          : rotation.message || "Ротация завершена.",
      );
      await Promise.all([refreshAdminResources(), refreshAudit()]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить учётные данные ресурса.",
      );
      await refreshAdminResources();
    } finally {
      setRotatingResourceCode(undefined);
    }
  }

  async function retryRotationRecovery(rotation: CredentialRotationSummary) {
    setRotatingResourceCode(rotation.resourceCode);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const result = await postJson<CredentialRotationSummary>(
        `/admin/resources/rotations/${encodeURIComponent(rotation.id)}/retry`,
        {},
      );
      setResourceAdminMessage(
        result.message || "Согласованность учётных данных восстановлена.",
      );
      await Promise.all([refreshAdminResources(), refreshAudit()]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось восстановить учётные данные.",
      );
      await refreshAdminResources();
    } finally {
      setRotatingResourceCode(undefined);
    }
  }

  async function issueCertificate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    if (!certificateUsername) {
      setCertificateError("Выберите пользователя.");
      return;
    }

    if (certificatePfxPassword.length < 12) {
      setCertificateError("Пароль PFX должен содержать не менее 12 символов.");
      return;
    }

    if (certificatePfxPassword !== certificatePfxPasswordAgain) {
      setCertificateError("Пароли PFX не совпадают.");
      return;
    }

    setIsCertificateActionLoading(true);

    try {
      const response = await fetch(
        `${API_URL}/admin/demo-client-certificates/issue`,
        {
          method: "POST",
          credentials: "include",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: certificateUsername,
            pfxPassword: certificatePfxPassword,
            validityDays: certificateValidityDays,
          }),
        },
      );

      if (!response.ok) {
        const payload = (await response.json()) as ErrorResponse;
        throw new HttpRequestError(
          response.status,
          readErrorMessage(response.status, payload),
        );
      }

      const pfx = await response.blob();
      const downloadUrl = URL.createObjectURL(pfx);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = `${certificateUsername}.pfx`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(downloadUrl);

      setCertificateMessage(
        `Новый сертификат для ${certificateUsername} выпущен и загружен.`,
      );
      setCertificatePfxPassword("");
      setCertificatePfxPasswordAgain("");
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось выпустить клиентский сертификат.",
      );
    } finally {
      setCertificatePfxPassword("");
      setCertificatePfxPasswordAgain("");
      setIsCertificateActionLoading(false);
    }
  }

  async function suspendCertificate(serialNumber: string) {
    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<DemoCertificateRevocationSummary>(
        "/admin/demo-client-certificates/suspend",
        { serialNumber },
      );

      setCertificateMessage(
        `Действие сертификата ${result.commonName ?? result.serialNumber} временно приостановлено.`,
      );
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось приостановить сертификат.",
      );
    } finally {
      setIsCertificateActionLoading(false);
    }
  }

  async function revokeCertificate(serialNumber: string) {
    if (
      !window.confirm(
        "Окончательно отозвать сертификат? Восстановить его будет невозможно.",
      )
    ) {
      return;
    }

    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<DemoCertificateRevocationSummary>(
        "/admin/demo-client-certificates/revoke",
        { serialNumber },
      );

      setCertificateMessage(
        `Сертификат ${result.commonName ?? result.serialNumber} отозван.`,
      );
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось отозвать сертификат.",
      );
    } finally {
      setIsCertificateActionLoading(false);
    }
  }

  async function restoreCertificate(serialNumber: string) {
    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<DemoCertificateRevocationSummary>(
        "/admin/demo-client-certificates/restore",
        { serialNumber },
      );

      setCertificateMessage(
        `Сертификат ${result.commonName ?? result.serialNumber} восстановлен.`,
      );
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось восстановить сертификат.",
      );
    } finally {
      setIsCertificateActionLoading(false);
    }
  }

  async function requestAccess(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await performAccessRequest();
  }

  async function performAccessRequest(approvalId?: string) {
    setHasRequestedAccess(true);
    setIsLoading(true);
    setResult(null);
    setSessionSecondsRemaining(0);
    setSessionNotice(undefined);
    setError(undefined);
    setCorrelationId(undefined);
    setSessionActionError(undefined);

    try {
      const response = await fetch(`${API_URL}/access/request`, {
        method: "POST",
        cache: "no-store",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          resource,
          action,
          justification: accessJustification || undefined,
          approvalId,
        }),
      });
      const payload = (await response.json()) as
        AccessAllowedResponse | AccessPendingApprovalResponse | ErrorResponse;

      if (!response.ok) {
        const denied = payload as ErrorResponse;
        setCorrelationId(denied.correlationId);
        throw new Error(readErrorMessage(response.status, denied));
      }

      if ("pendingApproval" in payload) {
        setPendingApproval(payload.approval);
        setCorrelationId(payload.correlationId);
        await refreshAudit();
        return;
      }

      setPendingApproval(null);
      setResult(payload as AccessAllowedResponse);
      setCorrelationId((payload as AccessAllowedResponse).correlationId);
      await refreshAudit();
    } catch (requestError: unknown) {
      setError(
        requestError instanceof TypeError
          ? "Не удалось подключиться к backend. Проверьте запуск HTTPS и доверие к локальному CA."
          : requestError instanceof Error
            ? requestError.message
            : "Неизвестная ошибка запроса.",
      );
    } finally {
      setIsLoading(false);
    }
  }

  async function refreshPendingApproval(): Promise<void> {
    if (!pendingApproval) return;
    setIsLoading(true);
    try {
      const approvals =
        await getJson<AccessApprovalSummary[]>("/access/approvals");
      const updated = approvals.find((item) => item.id === pendingApproval.id);
      if (updated) setPendingApproval(updated);
    } catch (requestError: unknown) {
      setError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось проверить согласование.",
      );
    } finally {
      setIsLoading(false);
    }
  }

  async function decideApproval(
    id: string,
    decision: "approve" | "reject",
  ): Promise<void> {
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    try {
      await postJson<AccessApprovalSummary>(
        `/approver/access-approvals/${encodeURIComponent(id)}/${decision}`,
        {},
      );
      await refreshAdminApprovals();
      await refreshAudit();
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось обработать заявку.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function refreshAdminApprovals(): Promise<void> {
    const endpoint = isApproverConsole
      ? "/approver/access-approvals"
      : "/admin/access-approvals";
    const approvals = await getJson<AccessApprovalSummary[]>(endpoint);
    setAdminApprovals(approvals);
  }

  async function refreshResourcePolicyChanges(): Promise<void> {
    const endpoint = isApproverConsole
      ? "/approver/resource-policy-changes"
      : "/admin/resource-policy-changes";
    const changes = await getJson<ResourcePolicyChangeSummary[]>(endpoint);
    setResourcePolicyChanges(changes);
  }

  async function refreshSecurityControls(): Promise<void> {
    if (isAdminConsole) {
      const [alerts, changes] = await Promise.all([
        getJson<SecurityAlertSummary[]>("/admin/security-alerts"),
        getJson<ResourcePolicyChangeSummary[]>(
          "/admin/resource-policy-changes",
        ),
      ]);
      setSecurityAlerts(alerts);
      setResourcePolicyChanges(changes);
    } else if (isApproverConsole) {
      setResourcePolicyChanges(
        await getJson<ResourcePolicyChangeSummary[]>(
          "/approver/resource-policy-changes",
        ),
      );
    }
  }

  async function requestApprovalPolicyChange(
    item: ResourceAdministrationSummary,
    providedJustification?: string,
  ): Promise<boolean> {
    const justification =
      providedJustification?.trim() ||
      window
        .prompt(
          `Обоснуйте ${item.approvalRequired ? "отключение" : "включение"} согласования для ${item.name}`,
        )
        ?.trim();
    if (!justification) return false;
    setIsResourceActionLoading(true);
    try {
      const createdChange = await postJson<ResourcePolicyChangeSummary>(
        `/admin/resource-policy-changes/${encodeURIComponent(item.code)}`,
        {
          approvalRequired: !item.approvalRequired,
          justification,
        },
      );
      setResourcePolicyChanges((current) => [
        createdChange,
        ...current.filter((change) => change.id !== createdChange.id),
      ]);
      await refreshResourcePolicyChanges().catch(() => undefined);
      setResourceAdminMessage(
        "Заявка изменения политики отправлена согласующему.",
      );
      return true;
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось создать заявку изменения политики.",
      );
      return false;
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function decidePolicyChange(
    id: string,
    decision: "approve" | "reject",
  ): Promise<void> {
    setIsResourceActionLoading(true);
    try {
      await postJson(
        `/approver/resource-policy-changes/${encodeURIComponent(id)}/${decision}`,
        {},
      );
      await refreshResourcePolicyChanges();
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось обработать изменение политики.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  function changeResource(code: string) {
    const selected = resources.find((item) => item.code === code);

    setResource(code);
    setAction(selected?.allowedAction ?? "open_session");
    setHasRequestedAccess(false);
    setResult(null);
    setPendingApproval(null);
    setAccessJustification("");
    setSessionSecondsRemaining(0);
    setSessionNotice(undefined);
    setError(undefined);
    setCorrelationId(undefined);
    setSessionActionError(undefined);
  }

  async function openResource(): Promise<void> {
    if (!result) {
      return;
    }

    const availableResources = await refreshResourceCatalog();

    if (!availableResources.some((item) => item.code === result.resource)) {
      setResult(null);
      setSessionSecondsRemaining(0);
      setSessionActionError(undefined);
      setError("Ресурс отключён администратором системы.");
      return;
    }

    window.open(`${API_URL}${result.session.launchUrl}`, "_blank", "noopener");
  }

  async function closeSession(): Promise<void> {
    if (!result) {
      return;
    }

    setSessionActionError(undefined);

    try {
      await deleteRequest(
        `/access/sessions/${encodeURIComponent(result.session.sessionId)}`,
      );
      setResult(null);
      setSessionSecondsRemaining(0);
      setError(undefined);
      setSessionActionError(undefined);
      setSessionNotice("Сессия доступа завершена.");
      await refreshAudit();
    } catch (closeError: unknown) {
      if (closeError instanceof HttpRequestError && closeError.status === 404) {
        setResult(null);
        setSessionSecondsRemaining(0);
        setError(undefined);
        setSessionActionError(undefined);
        setSessionNotice("Сессия уже завершена.");
        await Promise.all([refreshResourceCatalog(), refreshAudit()]);
        return;
      }

      setSessionActionError(
        closeError instanceof Error
          ? closeError.message
          : "Не удалось завершить сессию доступа.",
      );
    }
  }

  if (requiresLoginChoice && !selectedLoginChoice) {
    return (
      <main className="login-choice-shell">
        <section
          className="login-choice-panel"
          aria-labelledby="login-choice-title"
        >
          <div className="login-choice-brand" aria-hidden="true">
            PM
          </div>
          <p className="eyebrow">Password Manager</p>
          <h1 id="login-choice-title">Выберите пользователя</h1>
          {loginSelectionError && (
            <div
              className="message error-message login-choice-error"
              role="alert"
            >
              <strong>Вход не выполнен</strong>
              <p>{loginSelectionError}</p>
            </div>
          )}

          <div className="login-choice-grid">
            {LOGIN_CHOICES.map((choice) => (
              <button
                className={`login-choice-card${choice.hardwareRequired ? " hardware-required" : ""}`}
                type="button"
                key={choice.id}
                onClick={() => chooseLogin(choice.id)}
              >
                <span className="login-choice-title">{choice.title}</span>
                <span className="login-choice-role">{choice.role}</span>
                {choice.hardwareRequired && (
                  <span className="login-choice-hardware">
                    Требуется Рутокен Lite
                  </span>
                )}
              </button>
            ))}
          </div>
        </section>
      </main>
    );
  }

  if (requiresLoginChoice && selectedLoginChoice && isCatalogLoading) {
    return (
      <main className="login-choice-shell">
        <section
          className="login-choice-panel login-verification"
          aria-live="polite"
        >
          <div className="login-choice-brand" aria-hidden="true">
            PM
          </div>
          <p className="eyebrow">Проверка сертификата</p>
          <h1>Проверяем пользователя {selectedLoginChoice.title}</h1>
        </section>
      </main>
    );
  }

  return (
    <main
      className={`shell${isManagementConsole ? " admin-shell" : ""}${isApproverConsole ? " approver-shell" : ""}`}
      onMouseOver={
        isManagementConsole ? showFullTruncatedTableText : undefined
      }
    >
      <header className="header">
        <div className="brand-mark" aria-hidden="true">
          PM
        </div>
        <div>
          <p className="eyebrow">Password Manager</p>
          <h1>
            {isAdminConsole
              ? "Консоль управления"
              : isApproverConsole
                ? "Консоль согласования доступа"
                : "Доступ к защищённым ресурсам"}
          </h1>
        </div>
        <div className="identity-status">
          <span className="certificate-status">mTLS</span>
          {identity && (
            <span className="identity-name">
              {identity.displayName} ·{" "}
              {identity.canManageSystem
                ? "system administrator"
                : identity.canApproveAccess
                  ? "access approver"
                  : identity.role === "admin"
                    ? "privileged resource user"
                    : "user"}
            </span>
          )}
        </div>
      </header>

      {!isManagementConsole && isCatalogLoading && (
        <section className="panel console-state" aria-live="polite">
          <p className="eyebrow">Проверка сертификата</p>
          <h2>Определяем доступный интерфейс…</h2>
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-navigation" aria-labelledby="admin-title">
          <div>
            <p className="eyebrow">Консоль управления</p>
            <h2 id="admin-title">Управление Password Manager</h2>
          </div>
          <nav aria-label="Разделы администрирования">
            <a href="#access-approvals">Согласования</a>
            <a href="#ldap-users">Пользователи</a>
            <a href="#resource-catalog">Каталог ресурсов</a>
            <a href="#client-authentication-administration">
              Клиентская аутентификация
            </a>
            {SHOW_SECURITY_CONTROLS && (
              <a href="#security-controls">Контроли безопасности</a>
            )}
            <a href="#audit-log">Журнал аудита</a>
          </nav>
        </section>
      )}

      {isApproverConsole &&
        identity?.canApproveAccess &&
        !identity.canManageSystem && (
          <TokenEnrollmentPanels apiUrl={API_URL} mode="approver" />
        )}

      {((isAdminConsole && identity?.canManageSystem) ||
        (isApproverConsole &&
          identity?.canApproveAccess &&
          !identity.canManageSystem)) && (
        <section className="admin-panel" id="access-approvals">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Контроль доступа</p>
              <h2>Заявки на согласование</h2>
            </div>
            <div className="approval-toolbar">
              <label>
                Показать
                <select
                  value={approvalFilter}
                  onChange={(event) => {
                    setApprovalFilter(event.target.value as ApprovalFilter);
                    approvalPages.setPage(0);
                  }}
                >
                  <option value="ALL">Все заявки</option>
                  <option value="ACTIVE">Требуют внимания</option>
                  <option value="COMPLETED">Завершённые</option>
                </select>
              </label>
              <button
                type="button"
                className="secondary"
                disabled={isResourceActionLoading}
                onClick={() => void refreshAdminApprovals()}
              >
                Обновить
              </button>
            </div>
          </div>
          {isAdminConsole && (
            <div className="approval-resource-settings">
              <div>
                <strong>Ресурсы с обязательным согласованием</strong>
              </div>
              <div className="approval-resource-list">
                {adminResources
                  .filter((item) => item.active)
                  .map((item) => (
                    <button
                      type="button"
                      className={
                        item.approvalRequired
                          ? "approval-resource-enabled"
                          : "secondary"
                      }
                      aria-pressed={item.approvalRequired}
                      disabled={isResourceActionLoading}
                      key={item.code}
                      onClick={() =>
                        void setResourcePamMode(item, {
                          approvalRequired: !item.approvalRequired,
                        })
                      }
                    >
                      {item.name}:{" "}
                      {item.approvalRequired ? "включено" : "выключено"}
                    </button>
                  ))}
                {adminResources.filter((item) => item.active).length === 0 && (
                  <span>Активных ресурсов нет.</span>
                )}
              </div>
            </div>
          )}
          <ScrollableTable
            className="audit-table-wrap approval-requests-table-wrap"
            ariaLabel="Заявки на согласование"
            resetKey={`${approvalFilter}:${approvalPages.currentPage}:${filteredAdminApprovals.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Создана</th>
                  <th>Пользователь</th>
                  <th>Ресурс</th>
                  <th>Обоснование</th>
                  <th>Статус</th>
                  <th>Решение</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {approvalPages.pageRows.map((approval) => (
                  <tr key={approval.id}>
                    <td>
                      {new Date(approval.requestedAt).toLocaleString("ru-RU")}
                    </td>
                    <td>{approval.requesterUsername}</td>
                    <td>
                      <code>{approval.resourceCode}</code>
                    </td>
                    <td
                      className="approval-justification"
                      title={approval.justification}
                    >
                      {approval.justification}
                    </td>
                    <td>
                      <span
                        className={`approval-status approval-status-${approval.status.toLowerCase()}`}
                      >
                        {APPROVAL_STATUS_LABELS[approval.status]}
                      </span>
                      {approval.status === "APPROVED" && (
                        <small>
                          до{" "}
                          {new Date(approval.expiresAt).toLocaleString("ru-RU")}
                        </small>
                      )}
                    </td>
                    <td>
                      {approval.decidedBy ? (
                        <>
                          {approval.decidedBy}
                          <small>
                            {approval.decidedAt
                              ? new Date(approval.decidedAt).toLocaleString(
                                  "ru-RU",
                                )
                              : ""}
                          </small>
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>
                      {isApproverConsole && approval.status === "PENDING" && (
                        <div className="table-action-group">
                          <button
                            type="button"
                            className="table-action"
                            disabled={isResourceActionLoading}
                            onClick={() =>
                              void decideApproval(approval.id, "approve")
                            }
                          >
                            Одобрить
                          </button>
                          <button
                            type="button"
                            className="secondary table-action"
                            disabled={isResourceActionLoading}
                            onClick={() =>
                              void decideApproval(approval.id, "reject")
                            }
                          >
                            Отклонить
                          </button>
                        </div>
                      )}
                      {isApproverConsole && approval.status === "APPROVED" && (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={isResourceActionLoading}
                          onClick={() =>
                            void decideApproval(approval.id, "reject")
                          }
                        >
                          Отозвать разрешение
                        </button>
                      )}
                      {!isApproverConsole ||
                      ["REJECTED", "CONSUMED", "EXPIRED"].includes(
                        approval.status,
                      )
                        ? "—"
                        : null}
                    </td>
                  </tr>
                ))}
                {filteredAdminApprovals.length === 0 && (
                  <tr>
                    <td colSpan={7}>Заявок в выбранной категории нет.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы заявок на согласование"
            currentPage={approvalPages.currentPage}
            pageCount={approvalPages.pageCount}
            onPageChange={approvalPages.setPage}
          />
        </section>
      )}

      {isManagementConsole && identity && (
        <section className="admin-panel" id="resource-policy-changes">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Разделение полномочий</p>
              <h2>Изменения политики согласования</h2>
            </div>
            <button
              type="button"
              className="secondary"
              disabled={isResourceActionLoading}
              onClick={() => {
                void refreshResourcePolicyChanges().catch(
                  (requestError: unknown) => {
                    setResourceAdminError(
                      requestError instanceof Error
                        ? requestError.message
                        : "Не удалось обновить заявки изменения политики.",
                    );
                  },
                );
              }}
            >
              Обновить
            </button>
          </div>
          <div className="audit-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Ресурс</th>
                  <th>Запрошено</th>
                  <th>Обоснование</th>
                  <th>Статус</th>
                  <th>Инициатор</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {resourcePolicyChanges.map((change) => (
                  <tr key={change.id}>
                    <td>
                      <code>{change.resourceCode}</code>
                    </td>
                    <td>
                      {change.requestedApprovalRequired
                        ? "Включить согласование"
                        : "Отключить согласование"}
                    </td>
                    <td>{change.justification}</td>
                    <td>{change.status}</td>
                    <td>{change.requestedBy}</td>
                    <td>
                      {isApproverConsole && change.status === "PENDING" ? (
                        <div className="table-action-group">
                          <button
                            type="button"
                            className="table-action"
                            disabled={isResourceActionLoading}
                            onClick={() =>
                              void decidePolicyChange(change.id, "approve")
                            }
                          >
                            Одобрить
                          </button>
                          <button
                            type="button"
                            className="secondary table-action"
                            disabled={isResourceActionLoading}
                            onClick={() =>
                              void decidePolicyChange(change.id, "reject")
                            }
                          >
                            Отклонить
                          </button>
                        </div>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {resourcePolicyChanges.length === 0 && (
                  <tr>
                    <td colSpan={6}>
                      Заявок изменения политики согласования нет.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {SHOW_SECURITY_CONTROLS &&
        isAdminConsole &&
        identity?.canManageSystem && (
        <section className="admin-panel" id="security-controls">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Контроль безопасности</p>
              <h2>Оповещения безопасности</h2>
            </div>
            <div className="audit-actions">
              <button
                type="button"
                className="secondary"
                disabled={isResourceActionLoading}
                onClick={() => void refreshSecurityControls()}
              >
                Обновить
              </button>
            </div>
          </div>

          <h3>Открытые оповещения</h3>
          <ScrollableTable
            className="audit-table-wrapper"
            ariaLabel="Список оповещений безопасности"
            resetKey={`${securityAlertPages.currentPage}:${securityAlerts.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Время</th>
                  <th>Событие</th>
                  <th>Пользователь</th>
                  <th>Объект</th>
                  <th>Статус</th>
                </tr>
              </thead>
              <tbody>
                {securityAlertPages.pageRows.map((alert) => (
                  <tr key={alert.id}>
                    <td>{new Date(alert.createdAt).toLocaleString("ru-RU")}</td>
                    <td>{alert.eventType}</td>
                    <td>{alert.actorUsername}</td>
                    <td>{alert.objectName ?? "—"}</td>
                    <td>{alert.status}</td>
                  </tr>
                ))}
                {securityAlerts.length === 0 && (
                  <tr>
                    <td colSpan={5}>Оповещений нет.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>

          <TablePagination
            ariaLabel="Страницы оповещений"
            currentPage={securityAlertPages.currentPage}
            pageCount={securityAlertPages.pageCount}
            onPageChange={securityAlertPages.setPage}
          />
        </section>
        )}

      {isAdminConsole && isCatalogLoading && (
        <section className="panel console-state" aria-live="polite">
          <p className="eyebrow">Проверка полномочий</p>
          <h2>Загрузка административной консоли…</h2>
        </section>
      )}

      {isApproverConsole && isCatalogLoading && (
        <section className="panel console-state" aria-live="polite">
          <p className="eyebrow">Проверка полномочий</p>
          <h2>Загрузка консоли согласования…</h2>
        </section>
      )}

      {isAdminConsole && !isCatalogLoading && !identity?.canManageSystem && (
        <section className="panel console-state">
          <div className="message error-message">
            <strong>Доступ к консоли запрещён</strong>
            <p>
              Требуется действительный клиентский сертификат пользователя из
              специальной LDAP-группы администраторов системы.
            </p>
          </div>
          {catalogError && <p className="audit-error">{catalogError}</p>}
        </section>
      )}

      {isApproverConsole &&
        !isCatalogLoading &&
        (!identity?.canApproveAccess || identity.canManageSystem) && (
          <section className="panel console-state">
            <div className="message error-message">
              <strong>Доступ к консоли запрещён</strong>
              <p>Требуется отдельная роль согласующего доступа.</p>
            </div>
            {catalogError && <p className="audit-error">{catalogError}</p>}
          </section>
        )}

      {!isManagementConsole &&
        !isCatalogLoading &&
        !identity?.canManageSystem &&
        !identity?.canApproveAccess && (
          <div
            className={`content-grid ${hasRequestedAccess ? "" : "result-hidden"}`}
          >
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">Новый запрос</p>
                  <h2>Выберите ресурс</h2>
                </div>
                <span className="step">01</span>
              </div>

              {catalogError && (
                <div className="message error-message">
                  <strong>Каталог недоступен</strong>
                  <p>{catalogError}</p>
                </div>
              )}

              <form onSubmit={requestAccess}>
                <label>
                  Ресурс
                  <select
                    value={resource}
                    onChange={(event) => changeResource(event.target.value)}
                    required
                    disabled={isCatalogLoading || resources.length === 0}
                  >
                    {resources.length === 0 && (
                      <option value="">
                        {isCatalogLoading
                          ? "Загрузка каталога…"
                          : "Нет доступных ресурсов"}
                      </option>
                    )}
                    {resources.map((item) => (
                      <option key={item.code} value={item.code}>
                        {item.name}
                        {item.approvalRequired ? " — по заявке" : ""}
                      </option>
                    ))}
                  </select>
                </label>

                {selectedResource?.availableNow === false && (
                  <p className="resource-availability-notice" role="status">
                    Ресурс назначен пользователю, но сейчас недоступен по
                    сетевым или временным условиям. Проверьте часы, дни недели,
                    часовой пояс и разрешённые IP-адреса в правах пользователя.
                  </p>
                )}

                {selectedResource?.approvalRequired && (
                  <div className="approval-request-box">
                    <div>
                      <strong>Для ресурса требуется согласование</strong>
                    </div>
                    <label>
                      Обоснование заявки
                      <textarea
                        value={accessJustification}
                        onChange={(event) =>
                          setAccessJustification(event.target.value)
                        }
                        maxLength={1000}
                        placeholder="Например: диагностика отчётов по рабочей задаче № 125"
                        required
                        disabled={hasOpenApprovalForSelectedResource}
                      />
                    </label>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={
                    isLoading ||
                    isCatalogLoading ||
                    !resource ||
                    selectedResource?.availableNow === false ||
                    hasOpenApprovalForSelectedResource
                  }
                >
                  {isLoading
                    ? "Обрабатываем запрос…"
                    : selectedResource?.availableNow === false
                      ? "Ресурс сейчас недоступен"
                    : hasOpenApprovalForSelectedResource
                      ? "Заявка уже отправлена"
                      : selectedResource?.approvalRequired
                        ? "Отправить заявку"
                        : "Получить доступ"}
                </button>
              </form>
            </section>

            {hasRequestedAccess && (
              <section className="panel result-panel" aria-live="polite">
                <div className="panel-heading">
                  <div>
                    <p className="eyebrow">Результат</p>
                    <h2>Решение системы</h2>
                  </div>
                  <span className="step">02</span>
                </div>

                {isLoading && !result && !error && !sessionNotice && (
                  <div className="empty-state">
                    <p>Обработка запроса…</p>
                  </div>
                )}

                {!result && !error && sessionNotice && (
                  <div className="message success-message">
                    <strong>Сессия завершена</strong>
                    <p>{sessionNotice}</p>
                  </div>
                )}

                {error && (
                  <div className="message error-message">
                    <strong>Доступ не получен</strong>
                    <p>{error}</p>
                  </div>
                )}

                {result && (
                  <div className="session-card">
                    <div className="message success-message">
                      <strong>Сессия доступа готова</strong>
                      <p>
                        {result.session.expiresAt === null
                          ? "Сессия действует без ограничения времени."
                          : `До завершения сессии: ${sessionSecondsRemaining} сек.`}
                      </p>
                    </div>
                    {sessionActionError && (
                      <div className="message error-message">
                        <strong>Не удалось завершить сессию</strong>
                        <p>{sessionActionError}</p>
                      </div>
                    )}
                    <div className="session-actions">
                      <button type="button" onClick={openResource}>
                        Открыть ресурс
                      </button>
                      <button
                        className="secondary"
                        type="button"
                        onClick={() => void closeSession()}
                      >
                        Завершить сессию
                      </button>
                    </div>
                  </div>
                )}

                {pendingApproval && !result && (
                  <div className="session-card">
                    <div
                      className={`message ${pendingApproval.status === "REJECTED" || pendingApproval.status === "EXPIRED" ? "error-message" : "success-message"}`}
                    >
                      <strong>
                        {pendingApproval.status === "PENDING"
                          ? "Заявка ожидает согласования"
                          : pendingApproval.status === "APPROVED"
                            ? "Заявка одобрена"
                            : pendingApproval.status === "REJECTED"
                              ? "Заявка отклонена"
                              : "Срок согласования истёк"}
                      </strong>
                      <p>{pendingApproval.justification}</p>
                      {pendingApproval.status === "APPROVED" && (
                        <p>
                          Разрешение выдано. Для создания сессии нажмите
                          «Получить доступ» до окончания срока согласования.
                        </p>
                      )}
                    </div>
                    <div className="session-actions">
                      {pendingApproval.status === "APPROVED" ? (
                        <button
                          type="button"
                          onClick={() =>
                            void performAccessRequest(pendingApproval.id)
                          }
                        >
                          Получить доступ
                        </button>
                      ) : pendingApproval.status === "PENDING" ? (
                        <button
                          type="button"
                          className="secondary"
                          onClick={() => void refreshPendingApproval()}
                        >
                          Проверить решение
                        </button>
                      ) : null}
                    </div>
                  </div>
                )}

                {correlationId && (
                  <p className="correlation">
                    Correlation ID <code>{correlationId}</code>
                  </p>
                )}
              </section>
            )}
          </div>
        )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-panel" id="ldap-users">
          <div className="audit-heading">
            <div>
              {/* <p className="eyebrow">Только для администратора</p> */}
              <h2>Пользователи</h2>
            </div>
            <div className="catalog-heading-actions">
              <button
                type="button"
                onClick={openCreateUserModal}
                disabled={isUserActionLoading}
              >
                Добавить пользователя
              </button>
              <button
                className="secondary"
                type="button"
                onClick={refreshAdminUsers}
                disabled={isUserActionLoading}
              >
                Обновить
              </button>
            </div>
          </div>

          {userAdminError && (
            <p className="certificate-feedback error-text">{userAdminError}</p>
          )}
          {userAdminMessage && (
            <p className="certificate-feedback success-text">
              {userAdminMessage}
            </p>
          )}

          <ScrollableTable
            className="user-table-wrap"
            ariaLabel="Пользователи"
            resetKey={`${userPages.currentPage}:${adminUsers.length}`}
          >
            <table className="user-table">
              <colgroup>
                <col className="user-column-username" />
                <col className="user-column-name" />
                <col className="user-column-role" />
                <col className="user-column-access" />
                <col className="user-column-actions" />
              </colgroup>
              <thead>
                <tr>
                  <th>Пользователь</th>
                  <th>Имя</th>
                  <th>Роль</th>
                  <th>Права доступа</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {userPages.pageRows.map((user) => (
                  <tr key={user.username}>
                    <td>
                      <code className="serial-number">{user.username}</code>
                    </td>
                    <td>{user.displayName}</td>
                    <td>
                      <span
                        className={`result-tag ${
                          user.canManageSystem || user.role === "admin"
                            ? "result-ALLOW"
                            : "result-SUCCESS"
                        }`}
                      >
                        {user.canManageSystem
                          ? "SYSTEM ADMIN"
                          : user.role === "admin"
                            ? "PRIVILEGED USER"
                            : "USER"}
                      </span>
                    </td>
                    <td>
                      <div className="user-access-summary">
                        <span
                          title={getUserAccessLabels(user, adminResources).join(
                            ", ",
                          )}
                        >
                          {describeUserAccess(user, adminResources)}
                        </span>
                        <button
                          className="secondary table-action access-details-button"
                          type="button"
                          onClick={() =>
                            setAccessDetailsUsername(user.username)
                          }
                        >
                          Показать все права
                        </button>
                      </div>
                    </td>
                    <td>
                      <div className="table-action-group">
                        <button
                          className="secondary table-action"
                          type="button"
                          disabled={isUserActionLoading}
                          onClick={() => startEditingUser(user)}
                        >
                          Изменить
                        </button>
                        <button
                          className="secondary table-action"
                          type="button"
                          disabled={isUserActionLoading}
                          onClick={() =>
                            void terminateUserSessions(user.username)
                          }
                        >
                          Завершить сессии
                        </button>
                        <button
                          className="danger table-action"
                          type="button"
                          disabled={
                            isUserActionLoading ||
                            user.username === identity.username
                          }
                          onClick={() => void removeUser(user.username)}
                        >
                          Удалить
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {adminUsers.length === 0 && (
                  <tr>
                    <td colSpan={5}>Пользователи не найдены.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы пользователей"
            currentPage={userPages.currentPage}
            pageCount={userPages.pageCount}
            onPageChange={userPages.setPage}
          />
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && isCreateUserModalOpen && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeCreateUserModal();
            }
          }}
        >
          <section
            className="user-management-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="user-create-title"
          >
            <div className="access-details-heading">
              <div>
                <p className="eyebrow">Пользователи</p>
                <h2 id="user-create-title">Добавить пользователя</h2>
              </div>
              <button
                className="secondary modal-close"
                type="button"
                onClick={closeCreateUserModal}
                disabled={isUserActionLoading}
              >
                Закрыть
              </button>
            </div>

            <form className="user-modal-form" onSubmit={createUser}>
              <fieldset className="user-identity-fields">
                <legend>Данные пользователя</legend>
                <label>
                  Пользователь
                  <input
                    autoFocus
                    type="text"
                    value={newUsername}
                    onChange={(event) => setNewUsername(event.target.value)}
                    pattern="[A-Za-z0-9]+"
                    title="Только латинские буквы и цифры"
                    minLength={1}
                    maxLength={64}
                    placeholder="sidorov01"
                    autoComplete="off"
                    required
                  />
                </label>
                <label>
                  Фамилия
                  <input
                    type="text"
                    value={newUserSurname}
                    onChange={(event) => setNewUserSurname(event.target.value)}
                    pattern="[A-Za-zА-Яа-яЁё]+"
                    title="Только кириллические или латинские буквы"
                    minLength={1}
                    maxLength={128}
                    placeholder="Сидоров"
                    required
                  />
                </label>
                <label>
                  Имя
                  <input
                    type="text"
                    value={newUserFirstName}
                    onChange={(event) =>
                      setNewUserFirstName(event.target.value)
                    }
                    pattern="[A-Za-zА-Яа-яЁё]+"
                    title="Только кириллические или латинские буквы"
                    minLength={1}
                    maxLength={128}
                    placeholder="Семён"
                    required
                  />
                </label>
                <label>
                  Отчество (необязательно)
                  <input
                    type="text"
                    value={newUserMiddleName}
                    onChange={(event) =>
                      setNewUserMiddleName(event.target.value)
                    }
                    pattern="[A-Za-zА-Яа-яЁё]+"
                    title="Только кириллические или латинские буквы"
                    minLength={1}
                    maxLength={128}
                    placeholder="Сергеевич"
                  />
                </label>
              </fieldset>

              <fieldset className="user-role-fields">
                <legend>Роль в системе</legend>
                <label className="inline-checkbox-label">
                  <span>
                    Системный администратор — доступ к Консоли управления
                  </span>
                  <input
                    type="checkbox"
                    checked={newUserSystemAdministrator}
                    onChange={(event) =>
                      setNewUserSystemAdministrator(event.target.checked)
                    }
                    disabled={
                      isUserActionLoading ||
                      (!newUserSystemAdministrator &&
                        newUserResourceAccesses.length > 0)
                    }
                  />
                </label>
                {newUserResourceAccesses.length > 0 && (
                  <small>
                    Чтобы предоставить доступ к Консоли управления, сначала
                    удалите все назначенные ресурсы.
                  </small>
                )}
              </fieldset>

              <fieldset className="user-resource-fields">
                <legend>Доступ к ресурсам</legend>
                {newUserSystemAdministrator && (
                  <small>
                    Системному администратору нельзя назначать защищённые
                    ресурсы. Снимите роль администратора, чтобы выбрать ресурс.
                  </small>
                )}
                <ResourceAccessEditor
                  resources={adminResources}
                  value={newUserResourceAccesses}
                  onChange={setNewUserResourceAccesses}
                  disabled={isUserActionLoading}
                  addingDisabled={newUserSystemAdministrator}
                />
              </fieldset>

              {userAdminError && (
                <p className="user-modal-feedback error-text">
                  {userAdminError}
                </p>
              )}

              <div className="resource-modal-actions">
                <button
                  className="secondary"
                  type="button"
                  onClick={closeCreateUserModal}
                  disabled={isUserActionLoading}
                >
                  Отмена
                </button>
                <button
                  type="submit"
                  disabled={
                    isUserActionLoading ||
                    !newUsername ||
                    !newUserFirstName ||
                    !newUserSurname ||
                    (newUserSystemAdministrator &&
                      newUserResourceAccesses.length > 0) ||
                    !hasValidUserAccessPolicies(newUserResourceAccesses)
                  }
                >
                  {isUserActionLoading ? "Выполняется…" : "Добавить"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {isAdminConsole && identity?.canManageSystem && editingUsername && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              cancelEditingUser();
            }
          }}
        >
          <section
            className="user-management-modal user-access-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="user-access-title"
          >
            <div className="access-details-heading">
              <div>
                <p className="eyebrow">Изменение прав доступа</p>
                <h2 id="user-access-title">Пользователь {editingUsername}</h2>
              </div>
              <button
                className="secondary modal-close"
                type="button"
                disabled={isUserActionLoading}
                onClick={cancelEditingUser}
              >
                Закрыть
              </button>
            </div>

            <form className="user-modal-form" onSubmit={updateUserAccess}>
              <fieldset className="user-role-fields">
                <legend>Роль в системе</legend>
                <label className="inline-checkbox-label">
                  <span>
                    Системный администратор — доступ к Консоли управления
                  </span>
                  <input
                    type="checkbox"
                    checked={editingUserSystemAdministrator}
                    onChange={(event) =>
                      setEditingUserSystemAdministrator(event.target.checked)
                    }
                    disabled={
                      isUserActionLoading ||
                      editingUsername === identity.username ||
                      (!editingUserSystemAdministrator &&
                        editingUserResourceAccesses.length > 0)
                    }
                  />
                </label>
                {editingUsername === identity.username && (
                  <small>
                    Нельзя снять роль администратора у текущей учётной записи.
                  </small>
                )}
                {editingUsername !== identity.username &&
                  editingUserResourceAccesses.length > 0 && (
                    <small>
                      Чтобы предоставить доступ к Консоли управления, сначала
                      удалите все назначенные ресурсы.
                    </small>
                  )}
              </fieldset>

              <fieldset className="user-resource-fields">
                <legend>Доступ к ресурсам</legend>
                {editingUserSystemAdministrator && (
                  <small>
                    Системному администратору нельзя назначать защищённые
                    ресурсы. Снимите роль администратора, чтобы выбрать ресурс.
                  </small>
                )}
                <ResourceAccessEditor
                  resources={adminResources}
                  value={editingUserResourceAccesses}
                  onChange={setEditingUserResourceAccesses}
                  disabled={isUserActionLoading}
                  addingDisabled={editingUserSystemAdministrator}
                />
              </fieldset>

              {userAdminError && (
                <p className="user-modal-feedback error-text">
                  {userAdminError}
                </p>
              )}

              <div className="resource-modal-actions">
                <button
                  className="secondary"
                  type="button"
                  disabled={isUserActionLoading}
                  onClick={cancelEditingUser}
                >
                  Отмена
                </button>
                <button
                  type="submit"
                  disabled={
                    isUserActionLoading ||
                    (editingUserSystemAdministrator &&
                      editingUserResourceAccesses.length > 0) ||
                    !hasValidUserAccessPolicies(editingUserResourceAccesses)
                  }
                >
                  {isUserActionLoading ? "Выполняется…" : "Сохранить права"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {accessDetailsUser && (
        <div className="modal-backdrop" role="presentation">
          <section
            className="access-details-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="access-details-title"
          >
            <div className="access-details-heading">
              <div>
                <p className="eyebrow">Назначенные ресурсы</p>
                <h2 id="access-details-title">
                  Права пользователя {accessDetailsUser.username}
                </h2>
              </div>
              <button
                className="secondary modal-close"
                type="button"
                aria-label="Закрыть список прав"
                onClick={() => setAccessDetailsUsername(undefined)}
              >
                Закрыть
              </button>
            </div>
            <div className="access-details-list">
              {getUserAccessLabels(accessDetailsUser, adminResources).map(
                (label, index) => (
                  <div
                    className="access-details-item"
                    key={accessDetailsUser.resourceAccesses[index].resourceCode}
                  >
                    {label}
                  </div>
                ),
              )}
              {accessDetailsUser.resourceAccesses.length === 0 && (
                <p className="resource-access-empty">
                  Доступ к ресурсам не назначен.
                </p>
              )}
            </div>
          </section>
        </div>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-panel" id="resource-catalog">
          <div className="audit-heading">
            <div>
              {/* <p className="eyebrow">Только для администратора</p> */}
              <h2>Каталог ресурсов</h2>
            </div>
            <div className="catalog-heading-actions">
              <button
                type="button"
                onClick={openResourceModal}
                disabled={isResourceActionLoading}
              >
                Добавить ресурс
              </button>
              <button
                className="secondary"
                type="button"
                onClick={refreshAdminResources}
                disabled={isResourceActionLoading}
              >
                Обновить
              </button>
            </div>
          </div>

          {resourceAdminError && (
            <p className="certificate-feedback error-text">
              {resourceAdminError}
            </p>
          )}
          {resourceAdminMessage && (
            <p className="certificate-feedback success-text">
              {resourceAdminMessage}
            </p>
          )}

          <ScrollableTable
            className="audit-table-wrap"
            ariaLabel="Каталог ресурсов"
            resetKey={`${resourcePages.currentPage}:${adminResources.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Код</th>
                  <th>Название</th>
                  <th>Учётные данные</th>
                  <th>Профиль</th>
                  <th>Целевой URL</th>
                  <th>TTL сессии</th>
                  <th>Статус</th>
                  <th>Режим доступа</th>
                  <th>Ротация</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {resourcePages.pageRows.map((item) => {
                  const rotation = credentialRotations.find(
                    (entry) => entry.resourceCode === item.code,
                  );

                  return (
                    <tr key={item.code}>
                      <td>
                        <code className="serial-number">{item.code}</code>
                      </td>
                      <td>
                        <span>{item.name}</span>
                      </td>
                      <td>{item.credentialReference.label}</td>
                      <td>
                        {connectorProfiles.find(
                          (profile) =>
                            profile.code === item.connectorProfileCode,
                        )?.label ?? item.connectorProfileCode}
                      </td>
                      <td>
                        <code className="serial-number">
                          {item.targetUrl ?? "не настроен"}
                        </code>
                      </td>
                      <td>{sessionTtlLabel(item.sessionTtlSeconds)}</td>
                      <td>
                        <span
                          className={`result-tag ${
                            item.active ? "result-SUCCESS" : "result-DENY"
                          }`}
                        >
                          {item.active ? "ACTIVE" : "DISABLED"}
                        </span>
                      </td>
                      <td>
                        <div className="table-action-group">
                          <button
                            className="secondary table-action"
                            type="button"
                            disabled={isResourceActionLoading}
                            onClick={() => openEditResourceModal(item)}
                          >
                            Изменить
                          </button>
                          <button
                            className="secondary table-action"
                            type="button"
                            disabled={isResourceActionLoading}
                            onClick={() =>
                              void (item.approvalPolicyLocked
                                ? requestApprovalPolicyChange(item)
                                : setResourcePamMode(item, {
                                    approvalRequired: !item.approvalRequired,
                                  }))
                            }
                          >
                            {item.approvalRequired
                              ? `Согласование: включено${item.approvalPolicyLocked ? " (защищено)" : ""}`
                              : `Согласование: выключено${item.approvalPolicyLocked ? " (защищено)" : ""}`}
                          </button>
                        </div>
                      </td>
                      <td>
                        <span
                          className={`result-tag ${
                            rotation?.status === "SUCCEEDED"
                              ? "result-SUCCESS"
                              : rotation?.status === "FAILED" ||
                                  rotation?.status === "RECOVERY_REQUIRED" ||
                                  rotation?.status ===
                                    "MANUAL_RECOVERY_REQUIRED"
                                ? "result-DENY"
                                : ""
                          }`}
                        >
                          {credentialRotationStatusLabel(rotation?.status)}
                        </span>
                      </td>
                      <td>
                        <div className="table-action-group">
                          <button
                            className="secondary table-action"
                            type="button"
                            disabled={
                              isResourceActionLoading ||
                              Boolean(rotatingResourceCode)
                            }
                            onClick={() =>
                              void setResourceActive(item.code, !item.active)
                            }
                          >
                            {item.active ? "Отключить" : "Включить"}
                          </button>
                          <button
                            data-testid={`rotate-${item.code}`}
                            className="secondary table-action"
                            type="button"
                            disabled={
                              Boolean(rotatingResourceCode) ||
                              !rotation?.supported ||
                              !rotation?.configured ||
                              rotation?.status === "RUNNING" ||
                              rotation?.status === "RECOVERY_REQUIRED" ||
                              rotation?.status === "MANUAL_RECOVERY_REQUIRED"
                            }
                            onClick={() =>
                              void rotateResourceCredential(item.code)
                            }
                            title={
                              rotation?.supported && !rotation.automatic
                                ? "Только ручная ротация с подтверждением"
                                : rotation?.automatic
                                  ? "Поддерживается ручная и автоматическая ротация"
                                  : "Ротация не поддерживается"
                            }
                          >
                            {rotatingResourceCode === item.code
                              ? "Ротация…"
                              : "Сменить пароль"}
                          </button>
                          {(rotation?.status === "RECOVERY_REQUIRED" ||
                            rotation?.status ===
                              "MANUAL_RECOVERY_REQUIRED") && (
                            <button
                              data-testid={`recover-${item.code}`}
                              className="secondary table-action"
                              type="button"
                              disabled={Boolean(rotatingResourceCode)}
                              onClick={() =>
                                void retryRotationRecovery(rotation)
                              }
                            >
                              {rotatingResourceCode === item.code
                                ? "Восстановление…"
                                : "Повторить восстановление"}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {adminResources.length === 0 && (
                  <tr>
                    <td colSpan={10}>Каталог ресурсов пуст.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы каталога ресурсов"
            currentPage={resourcePages.currentPage}
            pageCount={resourcePages.pageCount}
            onPageChange={resourcePages.setPage}
          />
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && isResourceModalOpen && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeResourceModal();
            }
          }}
        >
          <section
            className="resource-create-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="resource-create-title"
          >
            <div className="access-details-heading">
              <div>
                <p className="eyebrow">Каталог ресурсов</p>
                <h2 id="resource-create-title">
                  {editingResourceCode ? "Изменить ресурс" : "Добавить ресурс"}
                </h2>
              </div>
              <button
                className="secondary modal-close"
                type="button"
                onClick={closeResourceModal}
                disabled={isResourceActionLoading}
              >
                Закрыть
              </button>
            </div>

            <form className="resource-modal-form" onSubmit={createResource}>
              <label>
                Код
                <input
                  autoFocus
                  type="text"
                  value={newResourceCode}
                  onChange={(event) => setNewResourceCode(event.target.value)}
                  pattern="[a-z0-9][a-z0-9._-]+"
                  minLength={2}
                  maxLength={128}
                  placeholder="reports"
                  disabled={Boolean(editingResourceCode)}
                  required
                />
              </label>
              <label>
                Название
                <input
                  type="text"
                  value={newResourceName}
                  onChange={(event) => setNewResourceName(event.target.value)}
                  minLength={2}
                  maxLength={255}
                  placeholder="Сервис отчётов"
                  required
                />
              </label>
              <label className="resource-modal-wide-field">
                Описание (необязательно)
                <textarea
                  value={newResourceDescription}
                  onChange={(event) =>
                    setNewResourceDescription(event.target.value)
                  }
                  maxLength={2000}
                  rows={3}
                  placeholder="Назначение ресурса"
                />
              </label>
              <label className="resource-modal-wide-field">
                URL ресурса
                <input
                  type="text"
                  inputMode="url"
                  value={newResourceTargetUrl}
                  onChange={(event) =>
                    changeNewResourceTargetUrl(event.target.value)
                  }
                  maxLength={2000}
                  placeholder="https://192.168.56.11:8443/app/"
                  required
                />
                <span className="field-status" aria-live="polite">
                  {isTargetAnalysisLoading
                    ? "Проверка URL и служебных учётных записей…"
                    : targetAnalysisLabel
                      ? targetAnalysisLabel
                      : "Введите URL — тип ресурса определится автоматически"}
                </span>
              </label>
              <label className="resource-modal-wide-field">
                Профиль коннектора
                <select
                  value={newResourceConnectorProfileCode}
                  onChange={(event) =>
                    changeConnectorProfile(event.target.value)
                  }
                  disabled={isTargetAnalysisLoading}
                  required
                >
                  <option value="">Определить автоматически</option>
                  {connectorProfiles.map((profile) => (
                    <option key={profile.code} value={profile.code}>
                      {profile.label}
                    </option>
                  ))}
                </select>
              </label>

              {isGenericConnectorProfile && (
                <>
                  <label>
                    Путь входа
                    <input
                      value={newResourceLoginPath}
                      onChange={(event) =>
                        setNewResourceLoginPath(event.target.value)
                      }
                      placeholder="api/login"
                      maxLength={512}
                      required
                    />
                  </label>
                  <label>
                    Путь проверки сессии
                    <input
                      value={newResourceVerificationPath}
                      onChange={(event) =>
                        setNewResourceVerificationPath(event.target.value)
                      }
                      placeholder="api/me"
                      maxLength={512}
                      required
                    />
                  </label>
                  <label>
                    Путь выхода (необязательно)
                    <input
                      value={newResourceLogoutPath}
                      onChange={(event) =>
                        setNewResourceLogoutPath(event.target.value)
                      }
                      placeholder="api/logout"
                      maxLength={512}
                    />
                  </label>
                  <label>
                    Имена session cookie
                    <input
                      value={newResourceCookieNames}
                      onChange={(event) =>
                        setNewResourceCookieNames(event.target.value)
                      }
                      placeholder="session_id, csrf_session"
                      maxLength={512}
                      required
                    />
                  </label>
                  <label>
                    JSON-поле логина
                    <input
                      value={newResourceUsernameField}
                      onChange={(event) =>
                        setNewResourceUsernameField(event.target.value)
                      }
                      placeholder="username"
                      maxLength={64}
                      required
                    />
                  </label>
                  <label>
                    JSON-поле пароля
                    <input
                      value={newResourcePasswordField}
                      onChange={(event) =>
                        setNewResourcePasswordField(event.target.value)
                      }
                      placeholder="password"
                      maxLength={64}
                      required
                    />
                  </label>
                  <label className="resource-modal-wide-field">
                    Разрешённые пути через запятую
                    <input
                      value={newResourceAllowedPaths}
                      onChange={(event) =>
                        setNewResourceAllowedPaths(event.target.value)
                      }
                      placeholder="/, /api/reports"
                      maxLength={2000}
                      required
                    />
                  </label>
                  <label className="resource-modal-wide-field">
                    Разрешённые HTTP-методы через запятую
                    <input
                      value={newResourceAllowedMethods}
                      onChange={(event) =>
                        setNewResourceAllowedMethods(event.target.value)
                      }
                      placeholder="GET, HEAD, POST"
                      maxLength={128}
                      required
                    />
                  </label>
                </>
              )}
              <label className="resource-modal-wide-field">
                Учётная запись
                <ScrollableSelect
                  value={newResourceCredentialReferenceId}
                  options={credentialReferences.map((reference) => ({
                    value: reference.id,
                    label: reference.label,
                  }))}
                  placeholder={
                    isTargetAnalysisLoading
                      ? "Поиск учётных записей…"
                      : "Выберите учётную запись"
                  }
                  ariaLabel="Учётная запись ресурса"
                  onChange={setNewResourceCredentialReferenceId}
                  disabled={
                    isTargetAnalysisLoading || credentialReferences.length === 0
                  }
                />
              </label>
              <fieldset className="resource-ttl-fields resource-modal-wide-field">
                <legend>TTL сессии</legend>
                <div className="resource-ttl-value">
                  <input
                    aria-label="Значение TTL сессии"
                    type="number"
                    min={newResourceTtlDefinition.min}
                    max={newResourceTtlDefinition.max}
                    value={newResourceSessionTtlValue}
                    onChange={(event) =>
                      setNewResourceSessionTtl(
                        Number(event.target.value) *
                          newResourceTtlDefinition.multiplier,
                      )
                    }
                    disabled={
                      isResourceActionLoading || newResourceSessionUnlimited
                    }
                    required={!newResourceSessionUnlimited}
                  />
                  <select
                    aria-label="Единица измерения TTL сессии"
                    value={newResourceSessionTtlUnit}
                    onChange={(event) =>
                      changeResourceSessionTtlUnit(
                        event.target.value as SessionTtlUnit,
                      )
                    }
                    disabled={
                      isResourceActionLoading || newResourceSessionUnlimited
                    }
                  >
                    {SESSION_TTL_UNITS.map((unit) => (
                      <option key={unit.value} value={unit.value}>
                        {unit.label}
                      </option>
                    ))}
                  </select>
                </div>
                <label className="resource-modal-checkbox resource-ttl-unlimited">
                  <span>Без ограничения времени</span>
                  <input
                    type="checkbox"
                    checked={newResourceSessionUnlimited}
                    onChange={(event) =>
                      setNewResourceSessionUnlimited(event.target.checked)
                    }
                    disabled={
                      isResourceActionLoading || newResourceDynamicAccounts
                    }
                  />
                </label>
              </fieldset>

              <label className="resource-modal-checkbox resource-setting-row resource-modal-wide-field">
                <span>Требуется согласование администратора</span>
                <input
                  type="checkbox"
                  checked={newResourceApprovalRequired}
                  onChange={(event) =>
                    setNewResourceApprovalRequired(event.target.checked)
                  }
                  disabled={Boolean(editingResource?.approvalPolicyLocked)}
                />
              </label>

              {editingResource?.approvalPolicyLocked && (
                <div className="resource-policy-locked resource-modal-wide-field">
                  <div>
                    <strong>Защищённая политика согласования</strong>
                    <p>
                      Для администраторской учётной записи прямое изменение
                      запрещено. Отправьте обоснованную заявку независимому
                      согласующему.
                    </p>
                  </div>
                  <label>
                    Обоснование изменения политики
                    <textarea
                      value={resourcePolicyJustification}
                      onChange={(event) =>
                        setResourcePolicyJustification(event.target.value)
                      }
                      placeholder={
                        editingResource.approvalRequired
                          ? "Почему обязательное согласование необходимо отключить"
                          : "Почему обязательное согласование необходимо включить"
                      }
                      maxLength={2000}
                    />
                  </label>
                  <button
                    type="button"
                    className="secondary"
                    disabled={
                      isResourceActionLoading ||
                      resourcePolicyJustification.trim().length === 0
                    }
                    onClick={() => {
                      void requestApprovalPolicyChange(
                        editingResource,
                        resourcePolicyJustification,
                      ).then((submitted) => {
                        if (!submitted) return;
                        setResourcePolicyJustification("");
                        setIsResourceModalOpen(false);
                        setEditingResourceCode(undefined);
                      });
                    }}
                  >
                    {editingResource.approvalRequired
                      ? "Запросить отключение согласования"
                      : "Запросить включение согласования"}
                  </button>
                </div>
              )}

              {newResourceConnectorType === "postgres_broker" && (
                <label className="resource-modal-checkbox resource-setting-row resource-modal-wide-field">
                  <span>
                    Создавать индивидуальную учётную запись на время сессии
                  </span>
                  <input
                    type="checkbox"
                    checked={newResourceDynamicAccounts}
                    onChange={(event) => {
                      setNewResourceDynamicAccounts(event.target.checked);
                      if (event.target.checked) {
                        setNewResourceSessionUnlimited(false);
                      }
                    }}
                  />
                </label>
              )}

              {targetAnalysisError && (
                <p
                  className="resource-modal-error error-text"
                  aria-live="polite"
                >
                  {targetAnalysisError}
                </p>
              )}

              <div className="resource-modal-actions">
                <button
                  className="secondary"
                  type="button"
                  onClick={closeResourceModal}
                  disabled={isResourceActionLoading}
                >
                  Отмена
                </button>
                <button
                  type="submit"
                  disabled={
                    isResourceActionLoading ||
                    isTargetAnalysisLoading ||
                    !newResourceCode ||
                    !newResourceName ||
                    !newResourceCredentialReferenceId ||
                    !newResourceConnectorType ||
                    !newResourceConnectorProfileCode ||
                    !newResourceTargetUrl
                  }
                >
                  {isResourceActionLoading
                    ? "Выполняется…"
                    : editingResourceCode
                      ? "Сохранить"
                      : "Добавить"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section
          className="admin-panel"
          id="client-authentication-administration"
        >
          <div className="client-authentication-selector">
            <div>
              <p className="eyebrow">Два независимых режима</p>
              <h2>Управление клиентской аутентификацией</h2>
            </div>
            <label className="client-authentication-mode-select">
              Режим управления
              <select
                value={clientAuthenticationAdministrationMode}
                onChange={(event) =>
                  setClientAuthenticationAdministrationMode(
                    event.target
                      .value as ClientAuthenticationAdministrationMode,
                  )
                }
              >
                <option value="HARDWARE_TOKEN">
                  Регистрация и привязка токенов
                </option>
                <option value="SOFTWARE_DEMO">
                  Отзыв клиентских сертификатов
                </option>
              </select>
            </label>
          </div>

          {clientAuthenticationAdministrationMode === "HARDWARE_TOKEN" ? (
            <TokenEnrollmentPanels
              apiUrl={API_URL}
              mode="admin"
              currentUsername={identity.username}
              users={adminUsers.map((user) => ({
                username: user.username,
                displayName: user.displayName,
              }))}
              embedded
            />
          ) : (
            <div
              className="client-authentication-mode-content"
              id="demo-certificate-revocations"
            >
              <div className="audit-heading">
                <div>
                  <p className="eyebrow">
                    Только демонстрационный режим диплома
                  </p>
                  <h2>Локальный отзыв программных сертификатов</h2>
                </div>
                <button
                  className="secondary"
                  type="button"
                  onClick={refreshRevocations}
                  disabled={isCertificateActionLoading}
                >
                  Обновить
                </button>
              </div>

              <form className="admin-form" onSubmit={issueCertificate}>
                <label>
                  Пользователь
                  <select
                    value={certificateUsername}
                    onChange={(event) =>
                      setCertificateUsername(event.target.value)
                    }
                    disabled={isCertificateActionLoading}
                    required
                  >
                    <option value="">Выберите пользователя</option>
                    {adminUsers.map((user) => (
                      <option key={user.username} value={user.username}>
                        {user.displayName} ({user.username})
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Срок действия, дней
                  <input
                    type="number"
                    min={30}
                    max={825}
                    value={certificateValidityDays}
                    onChange={(event) =>
                      setCertificateValidityDays(Number(event.target.value))
                    }
                    disabled={isCertificateActionLoading}
                    required
                  />
                </label>
                <label>
                  Пароль файла PFX
                  <input
                    type="password"
                    minLength={12}
                    maxLength={128}
                    autoComplete="new-password"
                    value={certificatePfxPassword}
                    onChange={(event) =>
                      setCertificatePfxPassword(event.target.value)
                    }
                    disabled={isCertificateActionLoading}
                    required
                  />
                </label>
                <label>
                  Повторите пароль PFX
                  <input
                    type="password"
                    minLength={12}
                    maxLength={128}
                    autoComplete="new-password"
                    value={certificatePfxPasswordAgain}
                    onChange={(event) =>
                      setCertificatePfxPasswordAgain(event.target.value)
                    }
                    disabled={isCertificateActionLoading}
                    required
                  />
                </label>
                <button
                  className="secondary"
                  type="submit"
                  disabled={isCertificateActionLoading}
                >
                  Выпустить новый сертификат
                </button>
              </form>

              {certificateError && (
                <p className="certificate-feedback error-text">
                  {certificateError}
                </p>
              )}
              {certificateMessage && (
                <p className="certificate-feedback success-text">
                  {certificateMessage}
                </p>
              )}

              <div className="audit-table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Программный демо-сертификат</th>
                      <th>Серийный номер</th>
                      <th>Статус</th>
                      <th>Действителен до</th>
                      <th>Действие</th>
                    </tr>
                  </thead>
                  <tbody>
                    {revocations.map((record) => (
                      <tr key={record.serialNumber}>
                        <td>
                          {record.commonName ?? "—"}
                          <br />
                          <small>SOFTWARE_DEMO · локальный отзыв</small>
                        </td>
                        <td>
                          <code className="serial-number">
                            {record.serialNumber}
                          </code>
                        </td>
                        <td>
                          <span
                            className={`result-tag ${
                              record.status === "REVOKED" ||
                              record.status === "SUSPENDED" ||
                              record.status === "EXPIRED"
                                ? "result-DENY"
                                : "result-SUCCESS"
                            }`}
                          >
                            {record.status}
                          </span>
                        </td>
                        <td>
                          {new Date(record.validTo).toLocaleString("ru-RU")}
                        </td>
                        <td>
                          {record.status === "SUSPENDED" ? (
                            <button
                              className="secondary table-action"
                              type="button"
                              disabled={isCertificateActionLoading}
                              onClick={() =>
                                void restoreCertificate(record.serialNumber)
                              }
                            >
                              Восстановить
                            </button>
                          ) : record.status === "ACTIVE" ? (
                            <div className="table-action-group">
                              <button
                                className="secondary table-action"
                                type="button"
                                disabled={
                                  isCertificateActionLoading ||
                                  record.commonName === identity.username
                                }
                                onClick={() =>
                                  void suspendCertificate(record.serialNumber)
                                }
                              >
                                Приостановить
                              </button>
                              <button
                                className="danger table-action"
                                type="button"
                                disabled={
                                  isCertificateActionLoading ||
                                  record.commonName === identity.username
                                }
                                onClick={() =>
                                  void revokeCertificate(record.serialNumber)
                                }
                              >
                                Отозвать
                              </button>
                            </div>
                          ) : (
                            "—"
                          )}
                        </td>
                      </tr>
                    ))}
                    {revocations.length === 0 && (
                      <tr>
                        <td colSpan={5}>
                          Демонстрационные программные сертификаты не найдены.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="audit-panel" id="audit-log">
          <div className="audit-heading">
            <div>
              {/* <p className="eyebrow">Только для администратора</p> */}
              <h2>Последние события аудита</h2>
            </div>
            <div className="audit-actions">
              <button
                className="secondary"
                type="button"
                onClick={() => void exportAudit()}
              >
                Экспорт CSV
              </button>
              <button
                className="secondary"
                type="button"
                onClick={() => void refreshAudit()}
              >
                Обновить
              </button>
            </div>
          </div>

          <form className="audit-filter-form" onSubmit={applyAuditFilters}>
            <label>
              Пользователь
              <input
                type="text"
                value={auditActorFilter}
                onChange={(event) => setAuditActorFilter(event.target.value)}
                maxLength={128}
                placeholder="ivanov"
              />
            </label>
            <label>
              Событие
              <select
                value={auditEventFilter}
                onChange={(event) => setAuditEventFilter(event.target.value)}
              >
                <option value="">Все</option>
                <option value="OPA_ALLOW">OPA_ALLOW</option>
                <option value="OPA_DENY">OPA_DENY</option>
                <option value="SESSION_OPENED">SESSION_OPENED</option>
                <option value="SESSION_CLOSED">SESSION_CLOSED</option>
                <option value="SESSION_EXPIRED">SESSION_EXPIRED</option>
                <option value="RESOURCE_CREATED">RESOURCE_CREATED</option>
                <option value="RESOURCE_UPDATED">RESOURCE_UPDATED</option>
                <option value="LDAP_USER_CREATED">LDAP_USER_CREATED</option>
                <option value="LDAP_USER_DELETED">LDAP_USER_DELETED</option>
                <option value="LDAP_USER_RESOURCE_ACCESS_GRANTED">
                  LDAP_USER_RESOURCE_ACCESS_GRANTED
                </option>
                <option value="LDAP_USER_RESOURCE_ACCESS_REVOKED">
                  LDAP_USER_RESOURCE_ACCESS_REVOKED
                </option>
                <option value="LDAP_USER_SESSIONS_TERMINATED">
                  LDAP_USER_SESSIONS_TERMINATED
                </option>
                <option value="LDAP_USER_CREATE_FAILED">
                  LDAP_USER_CREATE_FAILED
                </option>
                <option value="LDAP_USER_DELETE_FAILED">
                  LDAP_USER_DELETE_FAILED
                </option>
                <option value="CLIENT_CERTIFICATE_REVOKED">
                  CLIENT_CERTIFICATE_REVOKED
                </option>
                <option value="CLIENT_CERTIFICATE_RESTORED">
                  CLIENT_CERTIFICATE_RESTORED
                </option>
                <option value="CREDENTIAL_ROTATION_STARTED">
                  CREDENTIAL_ROTATION_STARTED
                </option>
                <option value="CREDENTIAL_ROTATION_SUCCEEDED">
                  CREDENTIAL_ROTATION_SUCCEEDED
                </option>
                <option value="CREDENTIAL_ROTATION_FAILED">
                  CREDENTIAL_ROTATION_FAILED
                </option>
              </select>
            </label>
            <label>
              Результат
              <select
                value={auditResultFilter}
                onChange={(event) => setAuditResultFilter(event.target.value)}
              >
                <option value="">Все</option>
                <option value="SUCCESS">SUCCESS</option>
                <option value="ALLOW">ALLOW</option>
                <option value="DENY">DENY</option>
                <option value="ERROR">ERROR</option>
              </select>
            </label>
            <label>
              От
              <input
                type="datetime-local"
                value={auditFromFilter}
                onChange={(event) => setAuditFromFilter(event.target.value)}
              />
            </label>
            <label>
              До
              <input
                type="datetime-local"
                value={auditToFilter}
                onChange={(event) => setAuditToFilter(event.target.value)}
              />
            </label>
            <button type="submit">Применить</button>
          </form>

          {auditError && <p className="audit-error">{auditError}</p>}

          <ScrollableTable
            className="audit-table-wrap"
            ariaLabel="Последние события аудита"
            resetKey={`${auditOffset}:${auditLogs.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Время</th>
                  <th>Пользователь</th>
                  <th>Событие</th>
                  <th>Результат</th>
                  <th>Объект</th>
                  <th>Сессия</th>
                </tr>
              </thead>
              <tbody>
                {visibleAuditLogs.map((log) => (
                  <tr key={log.id}>
                    <td>{new Date(log.createdAt).toLocaleString("ru-RU")}</td>
                    <td>{log.actorUsername}</td>
                    <td>{log.eventType}</td>
                    <td>
                      <span className={`result-tag result-${log.result}`}>
                        {log.result}
                      </span>
                    </td>
                    <td>{log.objectName ?? "—"}</td>
                    <td title={log.sessionId ?? undefined}>
                      {log.sessionId ? log.sessionId.slice(0, 8) : "—"}
                    </td>
                  </tr>
                ))}
                {auditLogs.length === 0 && (
                  <tr>
                    <td colSpan={6}>Событий пока нет.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          {(auditOffset > 0 || hasNextAuditPage) && (
            <nav
              className="large-table-pagination"
              aria-label="Страницы журнала аудита"
            >
              <button
                className="secondary"
                type="button"
                disabled={auditOffset === 0}
                onClick={() =>
                  void refreshAudit(Math.max(0, auditOffset - AUDIT_PAGE_SIZE))
                }
              >
                Назад
              </button>
              <div className="large-table-page-tabs">
                <button
                  className="large-table-page-tab active"
                  type="button"
                  aria-current="page"
                  aria-label={`Страница ${Math.floor(auditOffset / AUDIT_PAGE_SIZE) + 1}`}
                >
                  {Math.floor(auditOffset / AUDIT_PAGE_SIZE) + 1}
                </button>
              </div>
              <button
                className="secondary"
                type="button"
                disabled={!hasNextAuditPage}
                onClick={() => void refreshAudit(auditOffset + AUDIT_PAGE_SIZE)}
              >
                Далее
              </button>
            </nav>
          )}
        </section>
      )}
    </main>
  );
}

export default App;
