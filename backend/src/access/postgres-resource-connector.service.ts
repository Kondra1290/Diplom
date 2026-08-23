import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Client } from 'pg';
import { randomBytes } from 'node:crypto';
import { ConfigService } from '@nestjs/config';

import { createPostgresTlsOptions } from '../config/postgres-tls';
import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import { PostgresSessionState } from './target-session-state';

interface ColumnSummary {
  name: string;
  dataType: string;
  writable: boolean;
}

export interface PostgresTableSummary {
  name: string;
}

export interface PostgresTableContent {
  table: string;
  accessMode: 'read_only' | 'read_write';
  databaseRole: string;
  columns: ColumnSummary[];
  rows: Record<string, unknown>[];
}

@Injectable()
export class PostgresResourceConnectorService {
  constructor(private readonly configService: ConfigService) {}

  async rotateCredential(
    resource: Resource,
    current: SensitiveCredential,
    replacement: SensitiveCredential,
  ): Promise<void> {
    if (resource.connectorType !== 'postgres_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'PostgreSQL resource connector is not configured',
      );
    }

    const target = this.parseTarget(resource.targetUrl);

    await current.withPlaintext(async (username, currentPassword) =>
      replacement.withPlaintext(async (replacementUsername, newPassword) => {
        if (
          replacementUsername !== username ||
          !this.isExpectedRotationRole(resource, username)
        ) {
          throw new ServiceUnavailableException(
            'Unexpected PostgreSQL rotation role',
          );
        }

        const client = this.createRotationClient(
          target,
          username,
          currentPassword,
        );

        try {
          await client.connect();
          this.clearClientPassword(client);
          // The read-only demo role has this setting as a role default. A
          // password change is a control-plane operation and must run outside
          // that read-only session default.
          await client.query('SET default_transaction_read_only = off');
          const quotedRole = `"${username.replaceAll('"', '""')}"`;
          const quotedPassword = `'${newPassword.replaceAll("'", "''")}'`;
          await client.query(
            `ALTER ROLE ${quotedRole} PASSWORD ${quotedPassword}`,
          );
        } finally {
          this.clearClientPassword(client);
          await client.end().catch(() => undefined);
        }
      }),
    );

    await replacement.withPlaintext(async (username, password) => {
      const verification = this.createRotationClient(
        target,
        username,
        password,
      );

      try {
        await verification.connect();
        this.clearClientPassword(verification);
        const result = await verification.query<{ current_user: string }>(
          'SELECT current_user',
        );
        if (result.rows[0]?.current_user !== username) {
          throw new Error('PostgreSQL returned an unexpected role');
        }
      } finally {
        this.clearClientPassword(verification);
        await verification.end().catch(() => undefined);
      }
    });
  }

  async verifyCredential(
    resource: Resource,
    credential: SensitiveCredential,
  ): Promise<void> {
    if (resource.connectorType !== 'postgres_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'PostgreSQL resource connector is not configured',
      );
    }

    const target = this.parseTarget(resource.targetUrl);

    await credential.withPlaintext(async (username, password) => {
      const verification = this.createRotationClient(
        target,
        username,
        password,
      );

      try {
        await verification.connect();
        this.clearClientPassword(verification);
        const result = await verification.query<{ current_user: string }>(
          'SELECT current_user',
        );

        if (result.rows[0]?.current_user !== username) {
          throw new Error('PostgreSQL returned an unexpected role');
        }
      } finally {
        this.clearClientPassword(verification);
        await verification.end().catch(() => undefined);
      }
    });
  }

  async createSession(
    resource: Resource,
    identityUsername: string,
    identityGroups: string[],
    credentials: SensitiveCredential,
  ): Promise<PostgresSessionState> {
    if (resource.connectorType !== 'postgres_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'PostgreSQL resource connector is not configured',
      );
    }

    const target = this.parseTarget(resource.targetUrl);
    const expected = this.expectedAccess(resource, identityGroups);

    return credentials.withPlaintext(async (username, password) => {
      const client = new Client({
        host: target.hostname,
        port: target.port,
        database: target.database,
        user: username,
        password,
        application_name: `password-manager-${identityUsername}`,
        connectionTimeoutMillis: 5_000,
        statement_timeout: 5_000,
        query_timeout: 7_000,
        ssl: this.createTlsOptions(target.hostname),
      });

      try {
        await client.connect();
        this.clearClientPassword(client);

        const identity = await client.query<{
          current_user: string;
          current_database: string;
        }>('SELECT current_user, current_database() AS current_database');
        const connectedRole = identity.rows[0]?.current_user;
        const connectedDatabase = identity.rows[0]?.current_database;

        if (
          !connectedRole ||
          !expected.databaseRoles.includes(connectedRole) ||
          connectedDatabase !== target.database
        ) {
          throw new Error(
            'PostgreSQL broker connected with an unexpected role',
          );
        }

        return {
          kind: 'postgres-client',
          client,
          databaseRole: connectedRole,
          accessMode: expected.accessMode,
        };
      } catch (error: unknown) {
        this.clearClientPassword(client);
        await client.end().catch(() => undefined);
        throw new ServiceUnavailableException(
          error instanceof Error
            ? `PostgreSQL resource authentication failed: ${error.message}`
            : 'PostgreSQL resource authentication failed',
        );
      }
    });
  }

  async createDynamicSession(
    resource: Resource,
    identityUsername: string,
    identityGroups: string[],
    managerCredential: SensitiveCredential,
    targetUsername: string,
    expiresAt: Date,
  ): Promise<{ session: PostgresSessionState; inheritedRole: string }> {
    if (resource.connectorType !== 'postgres_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'PostgreSQL resource connector is not configured',
      );
    }
    const target = this.parseTarget(resource.targetUrl);
    const expected = this.expectedAccess(resource, identityGroups);
    const inheritedRole = expected.databaseRoles[0];
    const generatedPassword = randomBytes(36).toString('base64url');
    const quotedUser = this.quoteRoleIdentifier(targetUsername);
    const quotedInheritedRole = this.quoteRoleIdentifier(inheritedRole);
    const quotedPassword = `'${generatedPassword.replaceAll("'", "''")}'`;
    const quotedExpiry = `'${expiresAt.toISOString().replaceAll("'", "''")}'`;

    try {
      await managerCredential.withPlaintext(
        async (managerUsername, managerPassword) => {
          if (managerUsername !== 'postgres') {
            throw new ServiceUnavailableException(
              'Unexpected PostgreSQL JIT manager role',
            );
          }
          const manager = this.createRotationClient(
            target,
            managerUsername,
            managerPassword,
          );
          try {
            await manager.connect();
            this.clearClientPassword(manager);
            await manager.query('BEGIN');
            await manager.query(
              `CREATE ROLE ${quotedUser} LOGIN PASSWORD ${quotedPassword} VALID UNTIL ${quotedExpiry}`,
            );
            await manager.query(
              `GRANT ${quotedInheritedRole} TO ${quotedUser}`,
            );
            await manager.query('COMMIT');
          } catch (error) {
            await manager.query('ROLLBACK').catch(() => undefined);
            throw error;
          } finally {
            this.clearClientPassword(manager);
            await manager.end().catch(() => undefined);
          }
        },
      );

      const client = new Client({
        host: target.hostname,
        port: target.port,
        database: target.database,
        user: targetUsername,
        password: generatedPassword,
        application_name: `password-manager-jit-${identityUsername}`,
        connectionTimeoutMillis: 5_000,
        statement_timeout: 5_000,
        query_timeout: 7_000,
        ssl: this.createTlsOptions(target.hostname),
      });
      try {
        await client.connect();
        this.clearClientPassword(client);
        const membership = await client.query<{ member: boolean }>(
          "SELECT pg_has_role(current_user, $1, 'member') AS member",
          [inheritedRole],
        );
        if (!membership.rows[0]?.member)
          throw new Error('JIT role membership was not applied');
        return {
          session: {
            kind: 'postgres-client',
            client,
            databaseRole: targetUsername,
            accessMode: expected.accessMode,
          },
          inheritedRole,
        };
      } catch (error) {
        this.clearClientPassword(client);
        await client.end().catch(() => undefined);
        await this.dropDynamicRole(
          resource,
          targetUsername,
          managerCredential,
        ).catch(() => undefined);
        throw error;
      }
    } finally {
      // This only releases the local immutable reference; the generated value
      // is never persisted and leaves the process only inside TLS to PostgreSQL.
    }
  }

  async dropDynamicRole(
    resource: Resource,
    targetUsername: string,
    managerCredential: SensitiveCredential,
  ): Promise<void> {
    if (
      !resource.targetUrl ||
      !/^pm_jit_[a-z0-9_]{1,55}$/.test(targetUsername)
    ) {
      throw new ServiceUnavailableException(
        'Invalid PostgreSQL JIT account cleanup request',
      );
    }
    const target = this.parseTarget(resource.targetUrl);
    const quotedUser = this.quoteRoleIdentifier(targetUsername);
    await managerCredential.withPlaintext(
      async (managerUsername, managerPassword) => {
        if (managerUsername !== 'postgres')
          throw new Error('Unexpected PostgreSQL JIT manager role');
        const manager = this.createRotationClient(
          target,
          managerUsername,
          managerPassword,
        );
        try {
          await manager.connect();
          this.clearClientPassword(manager);
          await manager.query(
            'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()',
            [targetUsername],
          );
          await manager.query(`DROP ROLE IF EXISTS ${quotedUser}`);
        } finally {
          this.clearClientPassword(manager);
          await manager.end().catch(() => undefined);
        }
      },
    );
  }

  async listTables(
    session: PostgresSessionState,
  ): Promise<PostgresTableSummary[]> {
    const result = await session.client.query<{ table_name: string }>(
      `SELECT table_name
         FROM information_schema.tables
        WHERE table_schema = 'demo' AND table_type = 'BASE TABLE'
        ORDER BY table_name`,
    );

    return result.rows.map((row) => ({ name: row.table_name }));
  }

  async readTable(
    session: PostgresSessionState,
    table: string,
  ): Promise<PostgresTableContent> {
    const columns = await this.readColumns(session, table);
    const quotedTable = this.quoteIdentifier(table);
    const result = await session.client.query<Record<string, unknown>>(
      `SELECT * FROM "demo".${quotedTable} ORDER BY 1 LIMIT 100`,
    );

    return {
      table,
      accessMode: session.accessMode,
      databaseRole: session.databaseRole,
      columns,
      rows: result.rows,
    };
  }

  async insertRow(
    session: PostgresSessionState,
    table: string,
    values: unknown,
  ): Promise<Record<string, unknown>> {
    this.requireWriteAccess(session);
    const normalized = await this.normalizeWriteValues(session, table, values);
    const names = Object.keys(normalized);

    if (names.length === 0) {
      throw new BadRequestException('No writable column values were supplied');
    }

    const placeholders = names.map((_name, index) => `$${index + 1}`);
    const result = await session.client.query<Record<string, unknown>>(
      `INSERT INTO "demo".${this.quoteIdentifier(table)} (${names
        .map((name) => this.quoteIdentifier(name))
        .join(', ')}) VALUES (${placeholders.join(', ')}) RETURNING *`,
      names.map((name) => normalized[name]),
    );

    return result.rows[0];
  }

  async updateRow(
    session: PostgresSessionState,
    table: string,
    rowId: number,
    values: unknown,
  ): Promise<Record<string, unknown>> {
    this.requireWriteAccess(session);
    this.requireRowId(rowId);
    const normalized = await this.normalizeWriteValues(session, table, values);
    const names = Object.keys(normalized);

    if (names.length === 0) {
      throw new BadRequestException('No writable column values were supplied');
    }

    const assignments = names.map(
      (name, index) => `${this.quoteIdentifier(name)} = $${index + 1}`,
    );
    const result = await session.client.query<Record<string, unknown>>(
      `UPDATE "demo".${this.quoteIdentifier(table)} SET ${assignments.join(
        ', ',
      )} WHERE id = $${names.length + 1} RETURNING *`,
      [...names.map((name) => normalized[name]), rowId],
    );

    if (!result.rows[0]) {
      throw new BadRequestException('The requested row was not found');
    }

    return result.rows[0];
  }

  async deleteRow(
    session: PostgresSessionState,
    table: string,
    rowId: number,
  ): Promise<void> {
    this.requireWriteAccess(session);
    this.requireRowId(rowId);
    await this.readColumns(session, table);
    const result = await session.client.query(
      `DELETE FROM "demo".${this.quoteIdentifier(table)} WHERE id = $1`,
      [rowId],
    );

    if (result.rowCount !== 1) {
      throw new BadRequestException('The requested row was not found');
    }
  }

  private expectedAccess(
    resource: Resource,
    identityGroups: string[],
  ): {
    databaseRoles: string[];
    accessMode: 'read_only' | 'read_write';
  } {
    if (resource.code === 'postgres-superuser-test') {
      if (identityGroups.includes('resource-postgres-superuser-test-users')) {
        return {
          databaseRoles: ['postgres'],
          accessMode: 'read_write',
        };
      }

      throw new ForbiddenException(
        'This identity has no PostgreSQL superuser test role',
      );
    }

    if (identityGroups.includes('postgres-demo-editors')) {
      return {
        databaseRoles: ['pm_demo_editor', 'pm_demo_editor_secondary'],
        accessMode: 'read_write',
      };
    }

    if (identityGroups.includes('postgres-demo-readers')) {
      return {
        databaseRoles: ['pm_demo_reader', 'pm_demo_reader_secondary'],
        accessMode: 'read_only',
      };
    }

    throw new ForbiddenException(
      'This identity has no PostgreSQL demonstration role',
    );
  }

  private isExpectedRotationRole(
    resource: Resource,
    username: string,
  ): boolean {
    if (resource.code === 'postgres-superuser-test') {
      return username === 'postgres';
    }

    if (resource.code !== 'postgres-demo') {
      return false;
    }

    return [
      'pm_demo_editor',
      'pm_demo_editor_secondary',
      'pm_demo_reader',
      'pm_demo_reader_secondary',
    ].includes(username);
  }

  private parseTarget(targetUrl: string): {
    hostname: string;
    port: number;
    database: string;
  } {
    let target: URL;

    try {
      target = new URL(targetUrl);
    } catch {
      throw new ServiceUnavailableException('PostgreSQL target URL is invalid');
    }

    if (
      target.protocol !== 'postgresql:' ||
      !['127.0.0.1', 'localhost', '::1'].includes(target.hostname) ||
      target.username ||
      target.password
    ) {
      throw new ServiceUnavailableException(
        'The demonstration PostgreSQL resource must use a credential-free loopback URL',
      );
    }

    const database = decodeURIComponent(
      target.pathname.replace(/^\/+|\/+$/g, ''),
    );

    if (database !== 'protected_resource_demo') {
      throw new ServiceUnavailableException(
        'Unexpected PostgreSQL demonstration database',
      );
    }

    return {
      hostname: target.hostname,
      port: Number(target.port || 5432),
      database,
    };
  }

  private createRotationClient(
    target: { hostname: string; port: number; database: string },
    username: string,
    password: string,
  ): Client {
    return new Client({
      host: target.hostname,
      port: target.port,
      database: target.database,
      user: username,
      password,
      application_name: 'password-manager-credential-rotation',
      connectionTimeoutMillis: 5_000,
      statement_timeout: 5_000,
      query_timeout: 7_000,
      ssl: this.createTlsOptions(target.hostname),
    });
  }

  private async readColumns(
    session: PostgresSessionState,
    table: string,
  ): Promise<ColumnSummary[]> {
    this.requireTableName(table);
    const result = await session.client.query<{
      column_name: string;
      data_type: string;
      is_identity: 'YES' | 'NO';
      is_generated: 'ALWAYS' | 'NEVER';
      column_default: string | null;
    }>(
      `SELECT column_name, data_type, is_identity, is_generated, column_default
         FROM information_schema.columns
        WHERE table_schema = 'demo' AND table_name = $1
        ORDER BY ordinal_position`,
      [table],
    );

    if (result.rows.length === 0) {
      throw new BadRequestException('The requested table is not available');
    }

    return result.rows.map((column) => ({
      name: column.column_name,
      dataType: column.data_type,
      writable:
        column.column_name !== 'id' &&
        column.is_identity === 'NO' &&
        column.is_generated === 'NEVER' &&
        column.column_default === null,
    }));
  }

  private async normalizeWriteValues(
    session: PostgresSessionState,
    table: string,
    values: unknown,
  ): Promise<Record<string, string | number | boolean | null>> {
    if (!values || Array.isArray(values) || typeof values !== 'object') {
      throw new BadRequestException('Row values must be a JSON object');
    }

    const columns = await this.readColumns(session, table);
    const allowedColumns = new Set(
      columns.filter((column) => column.writable).map((column) => column.name),
    );
    const normalized: Record<string, string | number | boolean | null> = {};

    for (const [name, value] of Object.entries(
      values as Record<string, unknown>,
    )) {
      if (!allowedColumns.has(name)) {
        throw new BadRequestException(`Column is not writable: ${name}`);
      }

      if (
        value !== null &&
        typeof value !== 'string' &&
        typeof value !== 'number' &&
        typeof value !== 'boolean'
      ) {
        throw new BadRequestException(`Unsupported value for column: ${name}`);
      }

      if (typeof value === 'string' && value.length > 2_000) {
        throw new BadRequestException(`Value is too long for column: ${name}`);
      }

      normalized[name] = value;
    }

    return normalized;
  }

  private requireWriteAccess(session: PostgresSessionState): void {
    if (session.accessMode !== 'read_write') {
      throw new ForbiddenException('The PostgreSQL session is read-only');
    }
  }

  private requireTableName(table: string): void {
    if (!/^[a-z][a-z0-9_]{0,62}$/.test(table)) {
      throw new BadRequestException('Invalid table name');
    }
  }

  private requireRowId(rowId: number): void {
    if (!Number.isSafeInteger(rowId) || rowId <= 0) {
      throw new BadRequestException('Invalid row identifier');
    }
  }

  private quoteIdentifier(identifier: string): string {
    this.requireTableName(identifier);
    return `"${identifier}"`;
  }

  private quoteRoleIdentifier(identifier: string): string {
    if (!/^[a-z][a-z0-9_]{0,62}$/.test(identifier)) {
      throw new ServiceUnavailableException(
        'Invalid PostgreSQL role identifier',
      );
    }
    return `"${identifier}"`;
  }

  private clearClientPassword(client: Client): void {
    const parameters = (
      client as Client & {
        connectionParameters: { password?: string | null };
      }
    ).connectionParameters;
    parameters.password = null;
  }

  private createTlsOptions(host: string) {
    return createPostgresTlsOptions(this.configService, host, {
      mode: 'POSTGRES_RESOURCE_SSL_MODE',
      caPath: 'POSTGRES_RESOURCE_SSL_CA_PATH',
      certPath: 'POSTGRES_RESOURCE_SSL_CERT_PATH',
      keyPath: 'POSTGRES_RESOURCE_SSL_KEY_PATH',
      serverName: 'POSTGRES_RESOURCE_SSL_SERVER_NAME',
    });
  }
}
