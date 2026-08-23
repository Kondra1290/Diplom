export type ConnectorType =
  | 'http_basic'
  | 'demo_cookie_proxy'
  | 'grafana_basic_proxy'
  | 'postgres_broker';

export interface ConnectorContract {
  type: ConnectorType;
  label: string;
  targetProtocols: readonly string[];
  credentialFields: readonly ['username', 'password'];
  sessionKind: 'basic-proxy' | 'cookie-proxy' | 'postgres-client';
  rotationStrategy: 'unsupported' | 'target-then-vault-cas';
  recoveryStrategy: 'unsupported' | 'vault-staged-candidate';
  usesHttpProxy: boolean;
  supportsCredentialRotation: boolean;
  supportsResourceActivityAudit: boolean;
  allowedMethods: readonly string[];
}

export const CONNECTOR_CONTRACTS: Record<ConnectorType, ConnectorContract> = {
  http_basic: {
    type: 'http_basic',
    label: 'HTTP Basic',
    targetProtocols: ['https:'],
    credentialFields: ['username', 'password'],
    sessionKind: 'basic-proxy',
    rotationStrategy: 'unsupported',
    recoveryStrategy: 'unsupported',
    usesHttpProxy: true,
    supportsCredentialRotation: false,
    supportsResourceActivityAudit: false,
    allowedMethods: ['GET', 'HEAD'],
  },
  demo_cookie_proxy: {
    type: 'demo_cookie_proxy',
    label: 'Демонстрационное приложение',
    targetProtocols: ['https:'],
    credentialFields: ['username', 'password'],
    sessionKind: 'cookie-proxy',
    rotationStrategy: 'target-then-vault-cas',
    recoveryStrategy: 'vault-staged-candidate',
    usesHttpProxy: true,
    supportsCredentialRotation: true,
    supportsResourceActivityAudit: true,
    allowedMethods: ['GET', 'HEAD', 'POST'],
  },
  grafana_basic_proxy: {
    type: 'grafana_basic_proxy',
    label: 'Grafana',
    targetProtocols: ['https:'],
    credentialFields: ['username', 'password'],
    sessionKind: 'cookie-proxy',
    rotationStrategy: 'target-then-vault-cas',
    recoveryStrategy: 'vault-staged-candidate',
    usesHttpProxy: true,
    supportsCredentialRotation: true,
    supportsResourceActivityAudit: true,
    allowedMethods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'],
  },
  postgres_broker: {
    type: 'postgres_broker',
    label: 'PostgreSQL',
    targetProtocols: ['postgresql:'],
    credentialFields: ['username', 'password'],
    sessionKind: 'postgres-client',
    rotationStrategy: 'target-then-vault-cas',
    recoveryStrategy: 'vault-staged-candidate',
    usesHttpProxy: false,
    supportsCredentialRotation: true,
    supportsResourceActivityAudit: true,
    allowedMethods: ['GET', 'POST', 'PATCH', 'DELETE'],
  },
};

export function asConnectorType(value: unknown): ConnectorType | undefined {
  return value === 'http_basic' ||
    value === 'demo_cookie_proxy' ||
    value === 'grafana_basic_proxy' ||
    value === 'postgres_broker'
    ? value
    : undefined;
}

export function connectorContract(type: string): ConnectorContract {
  const connectorType = asConnectorType(type);

  if (!connectorType) {
    throw new Error(`Unsupported connector type: ${type}`);
  }

  return CONNECTOR_CONTRACTS[connectorType];
}
