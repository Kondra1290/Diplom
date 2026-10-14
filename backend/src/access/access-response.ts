import { AccessApprovalSummary } from './access-approval.service';
import { AccessSessionSummary } from './access-session.service';

export interface AccessDeniedResponse {
  allowed: false;
  correlationId: string;
  reason: 'denied_by_policy';
}

export interface AccessAllowedResponse {
  allowed: true;
  correlationId: string;
  resource: string;
  session: AccessSessionSummary;
}

export interface AccessPendingApprovalResponse {
  allowed: false;
  pendingApproval: true;
  correlationId: string;
  resource: string;
  approval: AccessApprovalSummary;
}

export type AccessResponse =
  AccessDeniedResponse | AccessAllowedResponse | AccessPendingApprovalResponse;
