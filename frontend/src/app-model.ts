export interface AccessAllowedResponse {
  allowed: true;
  correlationId: string;
  resource: string;
  session: { sessionId: string; expiresAt: string | null; launchUrl: string };
}

export interface AccessApprovalSummary {
  id: string;
  correlationId: string;
  requesterUsername: string;
  resourceCode: string;
  justification: string;
  status:
    "PENDING" | "APPROVED" | "RESERVED" | "REJECTED" | "CONSUMED" | "EXPIRED";
  requestedAt: string;
  expiresAt: string;
  decidedAt: string | null;
  decidedBy: string | null;
  decisionComment: string | null;
  reservedAt: string | null;
  reservationExpiresAt: string | null;
}

export type ApprovalFilter = "ALL" | "ACTIVE" | "COMPLETED";

export interface AccessPendingApprovalResponse {
  allowed: false;
  pendingApproval: true;
  correlationId: string;
  resource: string;
  approval: AccessApprovalSummary;
}

export interface ActiveAccessSessionResponse {
  correlationId: string;
  resource: string;
  session: AccessAllowedResponse["session"];
}

export interface ErrorResponse {
  correlationId?: string;
  message?: string | string[];
  reason?: string;
  code?: string;
  scope?: "SYSTEM" | "RESOURCE";
  component?: string;
  resource?: string;
  retryable?: boolean;
}

export type OperationalHealthStatus =
  | "UNKNOWN"
  | "HEALTHY"
  | "DEGRADED"
  | "UNREACHABLE"
  | "TIMEOUT"
  | "TLS_FAILED"
  | "AUTH_FAILED"
  | "CONFIGURATION_ERROR"
  | "DISABLED";

export interface ComponentHealthSummary {
  code: string;
  name: string;
  status: "HEALTHY" | "UNAVAILABLE" | "DISABLED";
  latencyMs: number | null;
  checkedAt: string;
  message: string;
}

export interface ResourceHealthSummary {
  resourceCode: string;
  resourceName: string;
  connectorType: string;
  configuredActive: boolean;
  status: OperationalHealthStatus;
  failureCode: string | null;
  message: string;
  latencyMs: number | null;
  checkedAt: string | null;
  lastSuccessAt: string | null;
  statusChangedAt: string | null;
  consecutiveFailures: number;
}

export interface DiagnosticsSummary {
  status: "HEALTHY" | "DEGRADED";
  checkedAt: string;
  components: ComponentHealthSummary[];
  resources: ResourceHealthSummary[];
}

export interface ResourceSummary {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
  connectorType: string;
  sessionTtlSeconds: number;
  approvalRequired: boolean;
  approvalTtlSeconds: number;
  availableNow?: boolean;
  operationalStatus?: OperationalHealthStatus;
  operationalMessage?: string;
  operationalCheckedAt?: string | null;
}

export interface CurrentIdentity {
  username: string;
  displayName: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
  canApproveAccess: boolean;
}

export type LoginChoiceId =
  "admin1" | "system-admin" | "approver" | "ivanov" | "petrov";

export interface LoginChoice {
  id: LoginChoiceId;
  expectedUsernames: string[];
  title: string;
  role: string;
  hardwareRequired?: boolean;
}

export interface AuditLogSummary {
  id: string;
  createdAt: string;
  correlationId: string;
  sessionId: string | null;
  eventType: string;
  result: string;
  actorUsername: string;
  objectName: string | null;
}

export interface DemoCertificateRevocationSummary {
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

export type ClientAuthenticationAdministrationMode =
  "HARDWARE_TOKEN" | "SOFTWARE_DEMO";

export interface CredentialReferenceSummary {
  id: string;
  label: string;
  ownerUsername?: string | null;
  accountType?: string;
}

export type AccessWeekday =
  | "Monday"
  | "Tuesday"
  | "Wednesday"
  | "Thursday"
  | "Friday"
  | "Saturday"
  | "Sunday";

export interface ResourceAdministrationSummary {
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
  active: boolean;
  accessAllowedCidrs: string[];
  accessTimezone: string;
  accessStartHour: number;
  accessEndHour: number;
  accessAllowedWeekdays: AccessWeekday[];
  createdAt: string;
  updatedAt: string;
}

export interface SecurityAlertSummary {
  id: string;
  eventType: string;
  severity: string;
  actorUsername: string;
  objectName: string | null;
  message: string | null;
  status: "OPEN" | "ACKNOWLEDGED" | "RESOLVED";
  occurrenceCount: number;
  lastOccurredAt: string;
  resolvedAt: string | null;
  createdAt: string;
  acknowledgedBy: string | null;
}

export interface ResourcePolicyChangeSummary {
  id: string;
  resourceCode: string;
  requestedApprovalRequired: boolean;
  justification: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
}

export interface ResourceTargetAnalysis {
  targetUrl: string;
  connectorType:
    | "http_basic"
    | "demo_cookie_proxy"
    | "grafana_basic_proxy"
    | "form_cookie_proxy"
    | "postgres_broker"
    | "ssh_broker"
    | "mail_broker";
  connectorLabel: string;
  suggestedConnectorType: ResourceTargetAnalysis["connectorType"];
  suggestedConnectorLabel: string;
  credentialReferences: CredentialReferenceSummary[];
}

export interface ConnectorProfileSummary {
  code: string;
  label: string;
  description: string;
  connectorType: ResourceTargetAnalysis["connectorType"];
  supportedConnectorTypes: ResourceTargetAnalysis["connectorType"][];
  configurable: boolean;
  supportsCredentialRotation: boolean;
  supportsResourceActivityAudit: boolean;
}

export type SessionTtlUnit = "seconds" | "minutes" | "hours";

export interface CredentialRotationSummary {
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

export interface LdapUserAdministrationSummary {
  username: string;
  displayName: string;
  surname: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
  canApproveAccess: boolean;
  postgresAccess: "none" | "read_only" | "read_write";
  resourceAccesses: ResourceAccessAssignment[];
}

export interface ResourceAccessAssignment {
  resourceCode: string;
  credentialReferenceId: string;
  accessLevel: "standard" | "read_only" | "read_write";
  accessPolicy: UserResourceAccessPolicy;
}

export interface UserResourceAccessPolicy {
  allowedCidrs: string[];
  timezone: string;
  startHour: number;
  endHour: number;
  allowedWeekdays: AccessWeekday[];
}
