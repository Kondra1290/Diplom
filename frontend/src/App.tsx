import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import "./App.css";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { TokenEnrollmentPanels } from "./TokenEnrollmentPanels";
import { AccessApprovalsPanel } from "./AccessApprovalsPanel";
import { ResourcePolicyChangesPanel } from "./ResourcePolicyChangesPanel";
import { ResourceApprovalPolicyModal } from "./ResourceApprovalPolicyModal";
import { LdapUsersPanel } from "./LdapUsersPanel";
import { CreateLdapUserModal } from "./CreateLdapUserModal";
import { EditLdapUserModal } from "./EditLdapUserModal";
import { DeleteLdapUserModal } from "./DeleteLdapUserModal";
import { UserAccessDetailsModal } from "./UserAccessDetailsModal";
import { ResourceCatalogPanel } from "./ResourceCatalogPanel";
import { ResourceEditorModal } from "./ResourceEditorModal";
import { UserAccessPanel } from "./UserAccessPanel";
import { ClientAuthenticationPanel } from "./ClientAuthenticationPanel";
import { AuditLogPanel } from "./AuditLogPanel";
import { LARGE_TABLE_PAGE_SIZE, usePaginatedRows } from "./useTablePagination";
import {
  LOGIN_CHOICES,
  SESSION_TTL_UNITS,
  loginChoiceMatchesIdentity,
  sessionTtlUnitFor,
  showFullTruncatedTableText,
} from "./app-presenters";
import {
  ADMIN_API_URL,
  API_URL,
  FRONTEND_URL,
  HttpRequestError,
  deleteRequest,
  getJson,
  patchJson,
  postJson,
  readErrorMessage,
} from "./app-api";
import { useVisibilityPolling } from "./useVisibilityPolling";
import { ACCESS_WEEKDAY_OPTIONS } from "./access-policy-options";
import { defaultUserAccessPolicy } from "./resource-access-policy";
import type {
  AccessAllowedResponse,
  AccessApprovalSummary,
  AccessPendingApprovalResponse,
  ActiveAccessSessionResponse,
  ApprovalFilter,
  AuditLogSummary,
  ClientAuthenticationAdministrationMode,
  ConnectorProfileSummary,
  CredentialReferenceSummary,
  CredentialRotationSummary,
  CurrentIdentity,
  DemoCertificateRevocationSummary,
  ErrorResponse,
  LdapUserAdministrationSummary,
  LoginChoiceId,
  ResourceAccessAssignment,
  ResourceAdministrationSummary,
  ResourcePolicyChangeSummary,
  ResourceSummary,
  ResourceTargetAnalysis,
  SecurityAlertSummary,
  SessionTtlUnit,
} from "./app-model";

const AUDIT_PAGE_SIZE = LARGE_TABLE_PAGE_SIZE;
const SHOW_SECURITY_CONTROLS = false;

interface AuditFilterValues {
  actor: string;
  event: string;
  result: string;
  from: string;
  to: string;
}

function buildAuditQuery(
  offset: number,
  filters: AuditFilterValues,
): URLSearchParams {
  const parameters = new URLSearchParams({
    limit: String(AUDIT_PAGE_SIZE + 1),
    offset: String(offset),
  });

  if (filters.actor.trim()) {
    parameters.set("actorUsername", filters.actor.trim());
  }

  if (filters.event) {
    parameters.set("eventType", filters.event);
  }

  if (filters.result) {
    parameters.set("result", filters.result);
  }

  if (filters.from) {
    parameters.set("from", new Date(filters.from).toISOString());
  }

  if (filters.to) {
    parameters.set("to", new Date(filters.to).toISOString());
  }

  return parameters;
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
  const auditRequestSequence = useRef(0);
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
  const [deletingUsername, setDeletingUsername] = useState<string>();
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
  const [policyChangeResourceCode, setPolicyChangeResourceCode] =
    useState<string>();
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
  const policyChangeResource = adminResources.find(
    (item) => item.code === policyChangeResourceCode,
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
              connectorProfiles.find((profile) =>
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
      profile && current && profile.supportedConnectorTypes.includes(current)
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

  const loadAudit = useCallback(async (
    nextOffset: number,
    filters: AuditFilterValues,
  ): Promise<void> => {
    if (!identity?.canManageSystem) {
      return;
    }

    const requestSequence = ++auditRequestSequence.current;

    try {
      const parameters = buildAuditQuery(nextOffset, filters);
      const logs = await getJson<AuditLogSummary[]>(
        `/audit?${parameters.toString()}`,
      );

      if (requestSequence !== auditRequestSequence.current) {
        return;
      }

      setAuditLogs(logs);
      setAuditOffset(nextOffset);
      setAuditError(undefined);
    } catch (refreshError: unknown) {
      if (requestSequence !== auditRequestSequence.current) {
        return;
      }

      setAuditError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить журнал аудита.",
      );
    }
  }, [identity?.canManageSystem]);

  function currentAuditFilters(): AuditFilterValues {
    return {
      actor: auditActorFilter,
      event: auditEventFilter,
      result: auditResultFilter,
      from: auditFromFilter,
      to: auditToFilter,
    };
  }

  async function refreshAudit(nextOffset = auditOffset): Promise<void> {
    await loadAudit(nextOffset, currentAuditFilters());
  }

  async function applyAuditFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await refreshAudit(0);
  }

  useEffect(() => {
    if (!isAdminConsole || !identity?.canManageSystem) {
      return;
    }

    const timeout = window.setTimeout(() => {
      void loadAudit(0, {
        actor: auditActorFilter,
        event: auditEventFilter,
        result: auditResultFilter,
        from: auditFromFilter,
        to: auditToFilter,
      });
    }, 300);

    return () => window.clearTimeout(timeout);
  }, [
    auditActorFilter,
    auditEventFilter,
    auditFromFilter,
    auditResultFilter,
    auditToFilter,
    identity?.canManageSystem,
    isAdminConsole,
    loadAudit,
  ]);

  useVisibilityPolling(
    () => loadAudit(auditOffset, currentAuditFilters()),
    3_000,
    isAdminConsole && Boolean(identity?.canManageSystem),
  );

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

  function requestUserRemoval(username: string): void {
    if (username === identity?.username) {
      setUserAdminError(
        "Нельзя удалить пользователя текущей административной сессии.",
      );
      return;
    }

    setUserAdminError(undefined);
    setUserAdminMessage(undefined);
    setDeletingUsername(username);
  }

  function cancelUserRemoval(): void {
    if (!isUserActionLoading) {
      setDeletingUsername(undefined);
      setUserAdminError(undefined);
    }
  }

  async function removeUser(): Promise<void> {
    if (!deletingUsername) {
      return;
    }

    const username = deletingUsername;

    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      await deleteRequest(`/admin/users/${encodeURIComponent(username)}`);
      setUserAdminMessage(
        `Пользователь ${username} удалён из LDAP и больше не может создавать сессии доступа.`,
      );
      setDeletingUsername(undefined);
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

  useVisibilityPolling(
    () => refreshResourceCatalog(),
    5_000,
    !isManagementConsole,
  );

  useVisibilityPolling(
    () => {
      const approvalEndpoint = isApproverConsole
        ? "/approver/access-approvals"
        : "/admin/access-approvals";
      const policyEndpoint = isApproverConsole
        ? "/approver/resource-policy-changes"
        : "/admin/resource-policy-changes";
      const refreshes: Promise<unknown>[] = [
        getJson<AccessApprovalSummary[]>(approvalEndpoint).then(
          setAdminApprovals,
        ),
        getJson<ResourcePolicyChangeSummary[]>(policyEndpoint).then(
          setResourcePolicyChanges,
        ),
      ];
      if (isAdminConsole) {
        refreshes.push(
          getJson<ResourceAdministrationSummary[]>("/admin/resources").then(
            setAdminResources,
          ),
        );
      }
      return Promise.allSettled(refreshes);
    },
    3_000,
    (isAdminConsole && Boolean(identity?.canManageSystem)) ||
      (isApproverConsole &&
        Boolean(identity?.canApproveAccess) &&
        !identity?.canManageSystem),
  );

  useVisibilityPolling(
    async () => {
      if (!pendingApproval) return;
      const approvals = await getJson<AccessApprovalSummary[]>(
        "/access/approvals",
      ).catch(() => undefined);
      const updated = approvals?.find((item) => item.id === pendingApproval.id);
      if (updated) setPendingApproval(updated);
    },
    3_000,
    !isManagementConsole &&
      Boolean(
        pendingApproval &&
        ["PENDING", "APPROVED"].includes(pendingApproval.status),
      ),
  );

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
    changes: { approvalRequired?: boolean },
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

  function openApprovalPolicyChangeModal(
    item: ResourceAdministrationSummary,
  ): void {
    const pendingChange = resourcePolicyChanges.find(
      (change) =>
        change.resourceCode === item.code && change.status === "PENDING",
    );
    if (pendingChange) {
      setResourceAdminError(undefined);
      setResourceAdminMessage(
        `Заявка для ${item.code} уже создана и ожидает решения согласующего.`,
      );
      window.setTimeout(
        () =>
          document
            .getElementById("resource-policy-changes")
            ?.scrollIntoView({ behavior: "smooth", block: "start" }),
        0,
      );
      return;
    }

    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);
    setResourcePolicyJustification("");
    setPolicyChangeResourceCode(item.code);
  }

  function closeApprovalPolicyChangeModal(): void {
    if (!isResourceActionLoading) {
      setPolicyChangeResourceCode(undefined);
      setResourcePolicyJustification("");
      setResourceAdminError(undefined);
    }
  }

  async function changeResourceApproval(
    item: ResourceAdministrationSummary,
  ): Promise<void> {
    if (item.approvalPolicyLocked) {
      openApprovalPolicyChangeModal(item);
      return;
    }

    await setResourcePamMode(item, {
      approvalRequired: !item.approvalRequired,
    });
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
    const justification = providedJustification?.trim();
    if (!justification) {
      openApprovalPolicyChangeModal(item);
      return false;
    }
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
      setResourceAdminMessage(
        `Заявка ${createdChange.id} отправлена согласующему.`,
      );
      window.setTimeout(
        () =>
          document
            .getElementById("resource-policy-changes")
            ?.scrollIntoView({ behavior: "smooth", block: "start" }),
        0,
      );
      return true;
    } catch (requestError: unknown) {
      const message =
        requestError instanceof Error
          ? requestError.message
          : "Не удалось создать заявку изменения политики.";
      await Promise.allSettled([
        refreshAdminResources(),
        refreshResourcePolicyChanges(),
      ]);
      if (message === "Запрошенная политика уже действует") {
        setResourceAdminError(undefined);
        setResourceAdminMessage(
          "Политика уже была применена согласующим. Состояние ресурсов обновлено.",
        );
        return true;
      }
      setResourceAdminError(message);
      return false;
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function submitApprovalPolicyChange(): Promise<void> {
    if (!policyChangeResource) return;

    const submitted = await requestApprovalPolicyChange(
      policyChangeResource,
      resourcePolicyJustification,
    );
    if (submitted) {
      setPolicyChangeResourceCode(undefined);
      setResourcePolicyJustification("");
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

  async function cancelPolicyChange(id: string): Promise<void> {
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);
    try {
      await postJson(
        `/admin/resource-policy-changes/${encodeURIComponent(id)}/cancel`,
        {},
      );
      await refreshResourcePolicyChanges();
      setResourceAdminMessage("Заявка изменения политики отозвана.");
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось отозвать изменение политики.",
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
      onMouseOver={isManagementConsole ? showFullTruncatedTableText : undefined}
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
          <>
            <section
              className="admin-navigation"
              aria-labelledby="approver-title"
            >
              <div>
                <p className="eyebrow">Консоль согласующего</p>
                <h2 id="approver-title">Заявки на согласование</h2>
              </div>
              <nav aria-label="Разделы согласования">
                <a href="#resource-policy-changes">Изменения политики</a>
                <a href="#access-approvals">Доступ к ресурсам</a>
                <a href="#hardware-tokens">Аппаратные токены</a>
                <a href="#trusted-devices">Доверенные устройства</a>
              </nav>
            </section>
            <ResourcePolicyChangesPanel
              isApproverConsole
              currentUsername={identity.username}
              isResourceActionLoading={isResourceActionLoading}
              resourcePolicyChanges={resourcePolicyChanges}
              refreshResourcePolicyChanges={refreshResourcePolicyChanges}
              setResourceAdminError={setResourceAdminError}
              decidePolicyChange={decidePolicyChange}
              cancelPolicyChange={cancelPolicyChange}
            />
            <TokenEnrollmentPanels apiUrl={API_URL} mode="approver" />
          </>
        )}

      {((isAdminConsole && identity?.canManageSystem) ||
        (isApproverConsole &&
          identity?.canApproveAccess &&
          !identity.canManageSystem)) && (
        <AccessApprovalsPanel
          isAdminConsole={isAdminConsole}
          isApproverConsole={isApproverConsole}
          approvalFilter={approvalFilter}
          setApprovalFilter={setApprovalFilter}
          approvalPages={approvalPages}
          filteredAdminApprovals={filteredAdminApprovals}
          adminResources={adminResources}
          resourcePolicyChanges={resourcePolicyChanges}
          isResourceActionLoading={isResourceActionLoading}
          refreshAdminApprovals={refreshAdminApprovals}
          changeResourceApproval={changeResourceApproval}
          decideApproval={decideApproval}
        />
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <ResourcePolicyChangesPanel
          isApproverConsole={false}
          currentUsername={identity.username}
          isResourceActionLoading={isResourceActionLoading}
          resourcePolicyChanges={resourcePolicyChanges}
          refreshResourcePolicyChanges={refreshResourcePolicyChanges}
          setResourceAdminError={setResourceAdminError}
          decidePolicyChange={decidePolicyChange}
          cancelPolicyChange={cancelPolicyChange}
        />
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
                      <td>
                        {new Date(alert.createdAt).toLocaleString("ru-RU")}
                      </td>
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
          <UserAccessPanel
            hasRequestedAccess={hasRequestedAccess}
            catalogError={catalogError}
            requestAccess={requestAccess}
            resource={resource}
            changeResource={changeResource}
            isCatalogLoading={isCatalogLoading}
            resources={resources}
            selectedResource={selectedResource}
            accessJustification={accessJustification}
            setAccessJustification={setAccessJustification}
            hasOpenApprovalForSelectedResource={
              hasOpenApprovalForSelectedResource
            }
            isLoading={isLoading}
            result={result}
            error={error}
            sessionNotice={sessionNotice}
            sessionActionError={sessionActionError}
            sessionSecondsRemaining={sessionSecondsRemaining}
            openResource={openResource}
            closeSession={closeSession}
            pendingApproval={pendingApproval}
            performAccessRequest={performAccessRequest}
            refreshPendingApproval={refreshPendingApproval}
            correlationId={correlationId}
          />
        )}

      {isAdminConsole && identity?.canManageSystem && (
        <LdapUsersPanel
          currentUsername={identity.username}
          users={adminUsers}
          resources={adminResources}
          pages={userPages}
          isLoading={isUserActionLoading}
          error={userAdminError}
          message={userAdminMessage}
          openCreateUserModal={openCreateUserModal}
          refreshUsers={refreshAdminUsers}
          setAccessDetailsUsername={setAccessDetailsUsername}
          startEditingUser={startEditingUser}
          terminateUserSessions={terminateUserSessions}
          requestUserRemoval={requestUserRemoval}
        />
      )}

      {isAdminConsole &&
        identity?.canManageSystem &&
        deletingUsername && (
          <DeleteLdapUserModal
            username={deletingUsername}
            isLoading={isUserActionLoading}
            error={userAdminError}
            cancel={cancelUserRemoval}
            confirm={removeUser}
          />
        )}

      {isAdminConsole && identity?.canManageSystem && isCreateUserModalOpen && (
        <CreateLdapUserModal
          resources={adminResources}
          resourceAccesses={newUserResourceAccesses}
          setResourceAccesses={setNewUserResourceAccesses}
          username={newUsername}
          setUsername={setNewUsername}
          surname={newUserSurname}
          setSurname={setNewUserSurname}
          firstName={newUserFirstName}
          setFirstName={setNewUserFirstName}
          middleName={newUserMiddleName}
          setMiddleName={setNewUserMiddleName}
          systemAdministrator={newUserSystemAdministrator}
          setSystemAdministrator={setNewUserSystemAdministrator}
          isLoading={isUserActionLoading}
          error={userAdminError}
          close={closeCreateUserModal}
          createUser={createUser}
        />
      )}

      {isAdminConsole && identity?.canManageSystem && editingUsername && (
        <EditLdapUserModal
          currentUsername={identity.username}
          editingUsername={editingUsername}
          resources={adminResources}
          resourceAccesses={editingUserResourceAccesses}
          setResourceAccesses={setEditingUserResourceAccesses}
          systemAdministrator={editingUserSystemAdministrator}
          setSystemAdministrator={setEditingUserSystemAdministrator}
          isLoading={isUserActionLoading}
          error={userAdminError}
          cancel={cancelEditingUser}
          updateUserAccess={updateUserAccess}
        />
      )}

      {accessDetailsUser && (
        <UserAccessDetailsModal
          user={accessDetailsUser}
          resources={adminResources}
          close={() => setAccessDetailsUsername(undefined)}
        />
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <ResourceCatalogPanel
          resources={adminResources}
          connectorProfiles={connectorProfiles}
          rotations={credentialRotations}
          pages={resourcePages}
          isLoading={isResourceActionLoading}
          rotatingResourceCode={rotatingResourceCode}
          error={resourceAdminError}
          message={resourceAdminMessage}
          openResourceModal={openResourceModal}
          openEditResourceModal={openEditResourceModal}
          refreshResources={refreshAdminResources}
          requestApprovalPolicyChange={openApprovalPolicyChangeModal}
          setResourcePamMode={setResourcePamMode}
          setResourceActive={setResourceActive}
          rotateResourceCredential={rotateResourceCredential}
          retryRotationRecovery={retryRotationRecovery}
        />
      )}

      {isAdminConsole && identity?.canManageSystem && isResourceModalOpen && (
        <ResourceEditorModal
          editingResourceCode={editingResourceCode}
          editingResource={editingResource}
          isLoading={isResourceActionLoading}
          close={closeResourceModal}
          submit={createResource}
          code={newResourceCode}
          setCode={setNewResourceCode}
          name={newResourceName}
          setName={setNewResourceName}
          description={newResourceDescription}
          setDescription={setNewResourceDescription}
          targetUrl={newResourceTargetUrl}
          changeTargetUrl={changeNewResourceTargetUrl}
          isTargetAnalysisLoading={isTargetAnalysisLoading}
          targetAnalysisLabel={targetAnalysisLabel}
          connectorProfileCode={newResourceConnectorProfileCode}
          changeConnectorProfile={changeConnectorProfile}
          connectorProfiles={connectorProfiles}
          genericConnectorProfile={isGenericConnectorProfile}
          loginPath={newResourceLoginPath}
          setLoginPath={setNewResourceLoginPath}
          verificationPath={newResourceVerificationPath}
          setVerificationPath={setNewResourceVerificationPath}
          logoutPath={newResourceLogoutPath}
          setLogoutPath={setNewResourceLogoutPath}
          cookieNames={newResourceCookieNames}
          setCookieNames={setNewResourceCookieNames}
          usernameField={newResourceUsernameField}
          setUsernameField={setNewResourceUsernameField}
          passwordField={newResourcePasswordField}
          setPasswordField={setNewResourcePasswordField}
          allowedPaths={newResourceAllowedPaths}
          setAllowedPaths={setNewResourceAllowedPaths}
          allowedMethods={newResourceAllowedMethods}
          setAllowedMethods={setNewResourceAllowedMethods}
          credentialReferenceId={newResourceCredentialReferenceId}
          setCredentialReferenceId={setNewResourceCredentialReferenceId}
          credentialReferences={credentialReferences}
          ttlDefinition={newResourceTtlDefinition}
          sessionTtlValue={newResourceSessionTtlValue}
          setSessionTtl={setNewResourceSessionTtl}
          sessionTtlUnit={newResourceSessionTtlUnit}
          changeSessionTtlUnit={changeResourceSessionTtlUnit}
          sessionUnlimited={newResourceSessionUnlimited}
          setSessionUnlimited={setNewResourceSessionUnlimited}
          approvalRequired={newResourceApprovalRequired}
          setApprovalRequired={setNewResourceApprovalRequired}
          policyJustification={resourcePolicyJustification}
          setPolicyJustification={setResourcePolicyJustification}
          requestApprovalPolicyChange={requestApprovalPolicyChange}
          closeAfterPolicyRequest={() => {
            setResourcePolicyJustification("");
            setIsResourceModalOpen(false);
            setEditingResourceCode(undefined);
          }}
          connectorType={newResourceConnectorType}
          targetAnalysisError={targetAnalysisError}
        />
      )}

      {isAdminConsole &&
        identity?.canManageSystem &&
        policyChangeResource && (
          <ResourceApprovalPolicyModal
            resource={policyChangeResource}
            justification={resourcePolicyJustification}
            setJustification={setResourcePolicyJustification}
            isLoading={isResourceActionLoading}
            error={resourceAdminError}
            cancel={closeApprovalPolicyChangeModal}
            submit={submitApprovalPolicyChange}
          />
        )}

      {isAdminConsole && identity?.canManageSystem && (
        <ClientAuthenticationPanel
          apiUrl={API_URL}
          currentUsername={identity.username}
          users={adminUsers}
          mode={clientAuthenticationAdministrationMode}
          setMode={setClientAuthenticationAdministrationMode}
          isLoading={isCertificateActionLoading}
          refreshRevocations={refreshRevocations}
          issueCertificate={issueCertificate}
          certificateUsername={certificateUsername}
          setCertificateUsername={setCertificateUsername}
          certificateValidityDays={certificateValidityDays}
          setCertificateValidityDays={setCertificateValidityDays}
          certificatePfxPassword={certificatePfxPassword}
          setCertificatePfxPassword={setCertificatePfxPassword}
          certificatePfxPasswordAgain={certificatePfxPasswordAgain}
          setCertificatePfxPasswordAgain={setCertificatePfxPasswordAgain}
          error={certificateError}
          message={certificateMessage}
          revocations={revocations}
          restoreCertificate={restoreCertificate}
          suspendCertificate={suspendCertificate}
          revokeCertificate={revokeCertificate}
        />
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <AuditLogPanel
          logs={auditLogs}
          visibleLogs={visibleAuditLogs}
          offset={auditOffset}
          pageSize={AUDIT_PAGE_SIZE}
          hasNextPage={hasNextAuditPage}
          error={auditError}
          actorFilter={auditActorFilter}
          setActorFilter={setAuditActorFilter}
          eventFilter={auditEventFilter}
          setEventFilter={setAuditEventFilter}
          resultFilter={auditResultFilter}
          setResultFilter={setAuditResultFilter}
          fromFilter={auditFromFilter}
          setFromFilter={setAuditFromFilter}
          toFilter={auditToFilter}
          setToFilter={setAuditToFilter}
          applyFilters={applyAuditFilters}
          refreshAudit={refreshAudit}
        />
      )}
    </main>
  );
}

export default App;
