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

export interface PostgresObjectSummary {
  kind:
    | 'schema'
    | 'table'
    | 'partitioned_table'
    | 'view'
    | 'materialized_view'
    | 'foreign_table'
    | 'sequence'
    | 'function'
    | 'trigger_function'
    | 'procedure'
    | 'trigger'
    | 'index'
    | 'column'
    | 'constraint'
    | 'rule'
    | 'type'
    | 'extension';
  schema: string | null;
  name: string;
  parent: string | null;
  detail: string | null;
}

export interface PostgresCatalogSummary {
  server: {
    host: string;
    port: number;
  };
  database: string;
  objects: PostgresObjectSummary[];
}

export interface PostgresSqlField {
  name: string;
  dataTypeId: number;
}

export interface PostgresSqlResultSet {
  command: string;
  rowCount: number | null;
  fields: PostgresSqlField[];
  rows: Record<string, unknown>[];
  truncated: boolean;
}

export interface PostgresSqlExecution {
  databaseRole: string;
  accessMode: 'read_only' | 'read_write';
  commands: string[];
  mutating: boolean;
  rowsAffected: number;
  results: PostgresSqlResultSet[];
}

export type PostgresManagedPrivilegeProfile =
  'connect_only' | 'query_only' | 'developer' | 'delegated_admin';

@Injectable()
export class PostgresResourceConnectorService {
  private readonly queryQueues = new WeakMap<Client, Promise<void>>();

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
    _identityGroups: string[],
    credentials: SensitiveCredential,
  ): Promise<PostgresSessionState> {
    if (resource.connectorType !== 'postgres_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'PostgreSQL resource connector is not configured',
      );
    }

    const target = this.parseTarget(resource.targetUrl);
    return credentials.withPlaintext(async (username, password) => {
      const normalizedIdentity = identityUsername.trim().toLowerCase();
      const normalizedDatabaseUsername = username.trim().toLowerCase();

      if (
        resource.code === 'postgres-demo' &&
        normalizedDatabaseUsername !== normalizedIdentity
      ) {
        throw new ServiceUnavailableException(
          'Персональная учётная запись PostgreSQL не соответствует пользователю PAM',
        );
      }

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
          transaction_read_only: string;
        }>(
          "SELECT current_user, current_database() AS current_database, current_setting('transaction_read_only') AS transaction_read_only",
        );
        const connectedRole = identity.rows[0]?.current_user;
        const connectedDatabase = identity.rows[0]?.current_database;

        if (
          !connectedRole ||
          connectedRole !== username ||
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
          accessMode:
            identity.rows[0]?.transaction_read_only === 'on'
              ? 'read_only'
              : 'read_write',
          serverHost: target.hostname,
          serverPort: target.port,
          databaseName: connectedDatabase,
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
    const quotedInheritedRole = this.quoteRoleIdentifier(inheritedRole);
    const generatedPassword = randomBytes(36).toString('base64url');

    try {
      await managerCredential.withPlaintext(
        async (managerUsername, managerPassword) => {
          if (managerUsername !== 'pm_jit_executor') {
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
            await manager.query(
              'SELECT pam_security.create_jit_role($1, $2, $3, $4)',
              [targetUsername, generatedPassword, inheritedRole, expiresAt],
            );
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
        await client.query(`SET ROLE ${quotedInheritedRole}`);
        return {
          session: {
            kind: 'postgres-client',
            client,
            databaseRole: inheritedRole,
            accessMode: expected.accessMode,
            serverHost: target.hostname,
            serverPort: target.port,
            databaseName: target.database,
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

  async createIdentityMappedSession(
    resource: Resource,
    identityUsername: string,
    _identityGroups: string[],
    managerCredential: SensitiveCredential,
  ): Promise<PostgresSessionState> {
    if (resource.connectorType !== 'postgres_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'PostgreSQL resource connector is not configured',
      );
    }
    const targetUsername = identityUsername.trim().toLowerCase();
    if (
      !/^[a-z][a-z0-9_]{0,62}$/.test(targetUsername) ||
      targetUsername === 'postgres' ||
      targetUsername.startsWith('pg_') ||
      targetUsername.startsWith('pm_')
    ) {
      throw new ForbiddenException(
        'PAM username cannot be mapped to a PostgreSQL identity role',
      );
    }

    const target = this.parseTarget(resource.targetUrl);
    const passwordBuffer = randomBytes(36);
    let temporaryPassword = passwordBuffer.toString('base64url');
    let connectedClient: Client | undefined;
    let accessMode: 'read_only' | 'read_write' | undefined;

    try {
      await managerCredential.withPlaintext(
        async (managerUsername, managerPassword) => {
          if (managerUsername !== 'pm_jit_executor') {
            throw new ServiceUnavailableException(
              'Unexpected PostgreSQL identity manager role',
            );
          }
          const manager = this.createRotationClient(
            target,
            managerUsername,
            managerPassword,
          );
          let lockAcquired = false;
          let roleActivated = false;
          try {
            try {
              await manager.connect();
            } catch (error: unknown) {
              throw new Error(
                `JIT manager connection failed: ${this.connectionErrorMessage(error)}`,
              );
            }
            this.clearClientPassword(manager);
            await manager.query(
              'SELECT pg_advisory_lock(hashtextextended($1, 0))',
              [targetUsername],
            );
            lockAcquired = true;
            try {
              await manager.query(
                'SELECT pam_security.activate_identity_role($1, $2, $3)',
                [
                  targetUsername,
                  temporaryPassword,
                  new Date(Date.now() + 30_000),
                ],
              );
            } catch (error: unknown) {
              throw new Error(
                `Identity role activation failed: ${this.connectionErrorMessage(error)}`,
              );
            }
            roleActivated = true;

            const client = new Client({
              host: target.hostname,
              port: target.port,
              database: target.database,
              user: targetUsername,
              password: temporaryPassword,
              application_name: `password-manager-identity-${targetUsername}`,
              connectionTimeoutMillis: 5_000,
              statement_timeout: 5_000,
              query_timeout: 7_000,
              ssl: this.createTlsOptions(target.hostname),
            });
            try {
              try {
                await client.connect();
              } catch (error: unknown) {
                throw new Error(
                  `Identity role connection failed: ${this.connectionErrorMessage(error)}`,
                );
              }
              this.clearClientPassword(client);
              const identity = await client.query<{
                current_user: string;
                current_database: string;
                transaction_read_only: string;
                can_write: boolean;
              }>(
                `SELECT current_user,
                        current_database() AS current_database,
                        current_setting('transaction_read_only') AS transaction_read_only,
                        has_schema_privilege(current_user, 'demo', 'CREATE')
                        OR EXISTS (
                          SELECT 1
                            FROM pg_class AS relation
                            JOIN pg_namespace AS namespace
                              ON namespace.oid = relation.relnamespace
                           WHERE namespace.nspname = 'demo'
                             AND relation.relkind IN ('r', 'p')
                             AND (
                               has_table_privilege(current_user, relation.oid, 'INSERT')
                               OR has_table_privilege(current_user, relation.oid, 'UPDATE')
                               OR has_table_privilege(current_user, relation.oid, 'DELETE')
                               OR has_table_privilege(current_user, relation.oid, 'TRUNCATE')
                             )
                        ) AS can_write`,
              );
              if (
                identity.rows[0]?.current_user !== targetUsername ||
                identity.rows[0]?.current_database !== target.database
              ) {
                throw new Error(
                  'PostgreSQL identity mapping returned an unexpected role',
                );
              }
              accessMode =
                identity.rows[0].transaction_read_only === 'on' ||
                identity.rows[0].can_write !== true
                  ? 'read_only'
                  : 'read_write';
              connectedClient = client;
            } catch (error) {
              this.clearClientPassword(client);
              await client.end().catch(() => undefined);
              throw error;
            }

            await manager.query(
              'SELECT pam_security.deactivate_identity_role($1)',
              [targetUsername],
            );
            roleActivated = false;
          } finally {
            if (roleActivated) {
              await manager
                .query('SELECT pam_security.deactivate_identity_role($1)', [
                  targetUsername,
                ])
                .catch(() => undefined);
            }
            if (lockAcquired) {
              await manager
                .query('SELECT pg_advisory_unlock(hashtextextended($1, 0))', [
                  targetUsername,
                ])
                .catch(() => undefined);
            }
            this.clearClientPassword(manager);
            await manager.end().catch(() => undefined);
          }
        },
      );

      if (!connectedClient || !accessMode) {
        throw new Error('PostgreSQL identity session was not established');
      }
      return {
        kind: 'postgres-client',
        client: connectedClient,
        databaseRole: targetUsername,
        accessMode,
        serverHost: target.hostname,
        serverPort: target.port,
        databaseName: target.database,
      };
    } catch (error: unknown) {
      if (connectedClient) {
        this.clearClientPassword(connectedClient);
        await connectedClient.end().catch(() => undefined);
      }
      throw new ServiceUnavailableException(
        error instanceof Error
          ? `PostgreSQL identity authentication failed: ${error.message}`
          : 'PostgreSQL identity authentication failed',
      );
    } finally {
      temporaryPassword = '';
      passwordBuffer.fill(0);
    }
  }

  async deactivateIdentityRole(
    resource: Resource,
    identityUsername: string,
    managerCredential: SensitiveCredential,
  ): Promise<void> {
    if (!resource.targetUrl) return;
    const target = this.parseTarget(resource.targetUrl);
    await managerCredential.withPlaintext(
      async (managerUsername, managerPassword) => {
        if (managerUsername !== 'pm_jit_executor') {
          throw new Error('Unexpected PostgreSQL identity manager role');
        }
        const manager = this.createRotationClient(
          target,
          managerUsername,
          managerPassword,
        );
        try {
          await manager.connect();
          this.clearClientPassword(manager);
          await manager.query(
            'SELECT pam_security.deactivate_identity_role($1)',
            [identityUsername],
          );
        } finally {
          this.clearClientPassword(manager);
          await manager.end().catch(() => undefined);
        }
      },
    );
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
    await managerCredential.withPlaintext(
      async (managerUsername, managerPassword) => {
        if (managerUsername !== 'pm_jit_executor')
          throw new Error('Unexpected PostgreSQL JIT manager role');
        const manager = this.createRotationClient(
          target,
          managerUsername,
          managerPassword,
        );
        try {
          await manager.connect();
          this.clearClientPassword(manager);
          await manager.query('SELECT pam_security.drop_jit_role($1)', [
            targetUsername,
          ]);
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

  async listObjects(
    session: PostgresSessionState,
  ): Promise<PostgresCatalogSummary> {
    const result = await this.runSerialized(session, () =>
      session.client.query<{
        kind: PostgresObjectSummary['kind'];
        schema_name: string | null;
        object_name: string;
        parent_name: string | null;
        detail: string | null;
      }>(`WITH visible_namespaces AS (
             SELECT oid, nspname
               FROM pg_namespace
              WHERE nspname <> 'information_schema'
                AND nspname NOT LIKE 'pg_%'
                AND has_schema_privilege(oid, 'USAGE')
           ), objects AS (
             SELECT 'schema'::text AS kind,
                    NULL::text AS schema_name,
                    nspname AS object_name,
                    NULL::text AS parent_name,
                    NULL::text AS detail
               FROM visible_namespaces
             UNION ALL
             SELECT CASE c.relkind
                      WHEN 'r' THEN 'table'
                      WHEN 'p' THEN 'partitioned_table'
                      WHEN 'v' THEN 'view'
                      WHEN 'm' THEN 'materialized_view'
                      WHEN 'f' THEN 'foreign_table'
                      WHEN 'S' THEN 'sequence'
                    END,
                    n.nspname,
                    c.relname,
                    NULL::text,
                    pg_get_userbyid(c.relowner)
               FROM pg_class c
               JOIN visible_namespaces n ON n.oid = c.relnamespace
              WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
                AND (
                  c.relkind = 'S'
                  OR has_any_column_privilege(c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                  OR has_table_privilege(c.oid, 'DELETE,TRUNCATE,TRIGGER')
                  OR pg_has_role(c.relowner, 'USAGE')
                )
             UNION ALL
             SELECT CASE
                      WHEN p.prokind = 'p' THEN 'procedure'
                      WHEN p.prorettype = 'pg_catalog.trigger'::regtype THEN 'trigger_function'
                      ELSE 'function'
                    END,
                    n.nspname,
                    p.proname,
                    NULL::text,
                    pg_get_function_identity_arguments(p.oid)
               FROM pg_proc p
               JOIN visible_namespaces n ON n.oid = p.pronamespace
              WHERE has_function_privilege(p.oid, 'EXECUTE')
                 OR pg_has_role(p.proowner, 'USAGE')
             UNION ALL
             SELECT 'trigger', n.nspname, t.tgname, c.relname,
                    pg_get_triggerdef(t.oid, true)
               FROM pg_trigger t
               JOIN pg_class c ON c.oid = t.tgrelid
               JOIN visible_namespaces n ON n.oid = c.relnamespace
              WHERE NOT t.tgisinternal
                AND (has_table_privilege(c.oid, 'TRIGGER') OR pg_has_role(c.relowner, 'USAGE'))
             UNION ALL
             SELECT 'index', n.nspname, i.relname, c.relname,
                    pg_get_indexdef(i.oid)
               FROM pg_index x
               JOIN pg_class i ON i.oid = x.indexrelid
               JOIN pg_class c ON c.oid = x.indrelid
               JOIN visible_namespaces n ON n.oid = c.relnamespace
              WHERE has_any_column_privilege(c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                 OR pg_has_role(c.relowner, 'USAGE')
             UNION ALL
             SELECT 'column', n.nspname, a.attname, c.relname,
                    format_type(a.atttypid, a.atttypmod) ||
                    CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE '' END
               FROM pg_attribute a
               JOIN pg_class c ON c.oid = a.attrelid
               JOIN visible_namespaces n ON n.oid = c.relnamespace
              WHERE a.attnum > 0
                AND NOT a.attisdropped
                AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
                AND (
                  has_column_privilege(c.oid, a.attnum, 'SELECT,INSERT,UPDATE,REFERENCES')
                  OR pg_has_role(c.relowner, 'USAGE')
                )
             UNION ALL
             SELECT 'constraint', n.nspname, x.conname, c.relname,
                    pg_get_constraintdef(x.oid, true)
               FROM pg_constraint x
               JOIN pg_class c ON c.oid = x.conrelid
               JOIN visible_namespaces n ON n.oid = c.relnamespace
              WHERE has_any_column_privilege(c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                 OR pg_has_role(c.relowner, 'USAGE')
             UNION ALL
             SELECT 'rule', n.nspname, r.rulename, c.relname,
                    pg_get_ruledef(r.oid, true)
               FROM pg_rewrite r
               JOIN pg_class c ON c.oid = r.ev_class
               JOIN visible_namespaces n ON n.oid = c.relnamespace
              WHERE r.rulename <> '_RETURN'
                AND (
                  has_any_column_privilege(c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                  OR pg_has_role(c.relowner, 'USAGE')
                )
             UNION ALL
             SELECT 'type', n.nspname, t.typname, NULL::text,
                    CASE t.typtype WHEN 'e' THEN 'enum' WHEN 'd' THEN 'domain' ELSE 'type' END
               FROM pg_type t
               JOIN visible_namespaces n ON n.oid = t.typnamespace
              WHERE t.typtype IN ('c', 'd', 'e', 'r', 'm')
                AND t.typname NOT LIKE '\\_%'
             UNION ALL
             SELECT 'extension', NULL::text, extname, NULL::text, extversion
               FROM pg_extension
           )
           SELECT kind, schema_name, object_name, parent_name, detail
             FROM objects
            WHERE kind IS NOT NULL
            ORDER BY COALESCE(schema_name, ''), kind, object_name`),
    );

    return {
      server: {
        host: session.serverHost ?? 'PostgreSQL',
        port: session.serverPort ?? 5432,
      },
      database: session.databaseName ?? 'Текущая база данных',
      objects: result.rows.map((row) => ({
        kind: row.kind,
        schema: row.schema_name,
        name: row.object_name,
        parent: row.parent_name,
        detail: row.detail,
      })),
    };
  }

  async executeSql(
    session: PostgresSessionState,
    sql: string,
  ): Promise<PostgresSqlExecution> {
    const statement = sql.trim();
    if (!statement) {
      throw new BadRequestException('SQL query cannot be empty');
    }
    if (statement.length > 100_000) {
      throw new BadRequestException(
        'SQL query exceeds the 100000 character limit',
      );
    }

    let raw: unknown;
    try {
      raw = await this.runSerialized(session, () =>
        session.client.query(statement),
      );
    } catch (error: unknown) {
      this.throwSqlError(error);
    }
    const queryResults = (Array.isArray(raw) ? raw : [raw]) as Array<{
      command?: string;
      rowCount?: number | null;
      fields?: Array<{ name: string; dataTypeID: number }>;
      rows?: Record<string, unknown>[];
    }>;
    const resultSets = queryResults.map((queryResult) => {
      const allRows = Array.isArray(queryResult.rows) ? queryResult.rows : [];
      return {
        command: String(queryResult.command || 'UNKNOWN').toUpperCase(),
        rowCount:
          typeof queryResult.rowCount === 'number'
            ? queryResult.rowCount
            : null,
        fields: (queryResult.fields || []).map((field) => ({
          name: field.name,
          dataTypeId: field.dataTypeID,
        })),
        rows: allRows
          .slice(0, 1_000)
          .map((row) => this.normalizeResultRow(row)),
        truncated: allRows.length > 1_000,
      } satisfies PostgresSqlResultSet;
    });
    const commands = resultSets.map((result) => result.command);
    const readOnlyCommands = new Set([
      'SELECT',
      'SHOW',
      'FETCH',
      'MOVE',
      'VALUES',
      'TABLE',
    ]);

    return {
      databaseRole: session.databaseRole,
      accessMode: session.accessMode,
      commands,
      mutating: commands.some((command) => !readOnlyCommands.has(command)),
      rowsAffected: resultSets.reduce(
        (total, result) => total + (result.rowCount ?? result.rows.length),
        0,
      ),
      results: resultSets,
    };
  }

  async createManagedAccount(
    session: PostgresSessionState,
    username: string,
    password: string,
    privilegeProfile: PostgresManagedPrivilegeProfile,
  ): Promise<void> {
    if (
      session.databaseRole !== 'postgres' ||
      session.databaseName !== 'protected_resource_demo'
    ) {
      throw new ForbiddenException(
        'Создание управляемых ролей разрешено только в привилегированной сессии демонстрационной базы',
      );
    }
    if (!/^[a-z][a-z0-9_]{2,30}$/.test(username)) {
      throw new BadRequestException('Некорректное имя PostgreSQL-роли');
    }
    if (
      !['connect_only', 'query_only', 'developer', 'delegated_admin'].includes(
        privilegeProfile,
      )
    ) {
      throw new BadRequestException('Некорректный профиль PostgreSQL-роли');
    }

    const existing = await this.runSerialized(session, () =>
      session.client.query<{ exists: boolean }>(
        'SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1) AS exists',
        [username],
      ),
    );
    if (existing.rows[0]?.exists) {
      throw new BadRequestException('PostgreSQL-роль уже существует');
    }

    const role = this.quoteRoleIdentifier(username);
    const passwordLiteral = `'${password.replaceAll("'", "''")}'`;

    try {
      await this.runSerialized(session, async () => {
        await session.client.query(
          `CREATE ROLE ${role} LOGIN PASSWORD ${passwordLiteral} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`,
        );
        await session.client.query(
          `GRANT CONNECT ON DATABASE "protected_resource_demo" TO ${role}`,
        );

        if (privilegeProfile === 'connect_only') {
          await session.client.query(
            `ALTER ROLE ${role} SET default_transaction_read_only = on`,
          );
          return;
        }

        await session.client.query(`GRANT USAGE ON SCHEMA "demo" TO ${role}`);

        if (privilegeProfile === 'query_only') {
          await session.client.query(
            `GRANT SELECT ON ALL TABLES IN SCHEMA "demo" TO ${role}`,
          );
          await session.client.query(
            `ALTER DEFAULT PRIVILEGES IN SCHEMA "demo" GRANT SELECT ON TABLES TO ${role}`,
          );
          await session.client.query(
            `ALTER ROLE ${role} SET default_transaction_read_only = on`,
          );
          return;
        }

        await session.client.query(`GRANT CREATE ON SCHEMA "demo" TO ${role}`);
        await session.client.query(
          `GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA "demo" TO ${role}`,
        );
        await session.client.query(
          `GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA "demo" TO ${role}`,
        );
        await session.client.query(
          `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA "demo" TO ${role}`,
        );
        await session.client.query(
          `ALTER DEFAULT PRIVILEGES IN SCHEMA "demo" GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLES TO ${role}`,
        );
        await session.client.query(
          `ALTER DEFAULT PRIVILEGES IN SCHEMA "demo" GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO ${role}`,
        );
        await session.client.query(
          `ALTER DEFAULT PRIVILEGES IN SCHEMA "demo" GRANT EXECUTE ON FUNCTIONS TO ${role}`,
        );

        if (privilegeProfile === 'delegated_admin') {
          await session.client.query(`ALTER ROLE ${role} CREATEROLE`);
        }
      });
    } catch (error: unknown) {
      await this.dropManagedAccount(session, username).catch(() => undefined);
      throw error;
    }
  }

  async dropManagedAccount(
    session: PostgresSessionState,
    username: string,
  ): Promise<void> {
    if (session.databaseRole !== 'postgres') {
      throw new ForbiddenException(
        'Удаление управляемой роли требует привилегированной PostgreSQL-сессии',
      );
    }
    if (!/^[a-z][a-z0-9_]{2,30}$/.test(username)) {
      throw new BadRequestException('Некорректное имя PostgreSQL-роли');
    }
    const role = this.quoteRoleIdentifier(username);
    await this.runSerialized(session, async () => {
      await session.client.query(`REASSIGN OWNED BY ${role} TO postgres`);
      await session.client.query(`DROP OWNED BY ${role}`);
      await session.client.query(`DROP ROLE IF EXISTS ${role}`);
    });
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

    return (
      /^[a-z][a-z0-9_]{0,62}$/.test(username) &&
      username !== 'postgres' &&
      !username.startsWith('pg_') &&
      !username.startsWith('pm_')
    );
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
      target.username ||
      target.password
    ) {
      throw new ServiceUnavailableException(
        'The demonstration PostgreSQL resource must use a credential-free PostgreSQL URL',
      );
    }

    const port = Number(target.port || 5432);
    const hostname = target.hostname.toLowerCase();
    const loopback = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(
      hostname,
    );
    const allowedTargets = new Set(
      this.configService
        .get<string>('ACCESS_TARGET_ALLOWLIST', '')
        .split(',')
        .map((entry) => entry.trim().toLowerCase())
        .filter(Boolean),
    );
    const authority = `${hostname}:${port}`;
    const pamHostname = this.configService
      .get<string>('PGHOST')
      ?.trim()
      .toLowerCase();
    const configuredPamPort = Number(
      this.configService.get<string>('PGPORT') ?? 5432,
    );

    if (
      pamHostname &&
      Number.isInteger(configuredPamPort) &&
      authority === `${pamHostname}:${configuredPamPort}`
    ) {
      throw new ServiceUnavailableException(
        'The PAM PostgreSQL endpoint cannot be used as a protected resource',
      );
    }

    if (!loopback && !allowedTargets.has(authority)) {
      throw new ServiceUnavailableException(
        'PostgreSQL target is absent from ACCESS_TARGET_ALLOWLIST',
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
      port,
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

  private async runSerialized<T>(
    session: PostgresSessionState,
    execute: () => Promise<T>,
  ): Promise<T> {
    const previous = this.queryQueues.get(session.client) ?? Promise.resolve();
    let release: () => void = () => undefined;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const queued = previous.then(() => current);
    this.queryQueues.set(session.client, queued);

    await previous;
    try {
      return await execute();
    } finally {
      release();
      if (this.queryQueues.get(session.client) === queued) {
        this.queryQueues.delete(session.client);
      }
    }
  }

  private normalizeResultRow(
    row: Record<string, unknown>,
  ): Record<string, unknown> {
    return Object.fromEntries(
      Object.entries(row).map(([name, value]) => [
        name,
        this.normalizeResultValue(value, 0),
      ]),
    );
  }

  private normalizeResultValue(value: unknown, depth: number): unknown {
    if (value === null || value === undefined) return value ?? null;
    if (typeof value === 'bigint') return value.toString();
    if (value instanceof Date) return value.toISOString();
    if (Buffer.isBuffer(value)) return `\\x${value.toString('hex')}`;
    if (typeof value === 'string') {
      return value.length > 100_000 ? `${value.slice(0, 100_000)}…` : value;
    }
    if (depth >= 8) return '[maximum depth reached]';
    if (Array.isArray(value)) {
      return value
        .slice(0, 1_000)
        .map((item) => this.normalizeResultValue(item, depth + 1));
    }
    if (typeof value === 'object') {
      return Object.fromEntries(
        Object.entries(value as Record<string, unknown>)
          .slice(0, 1_000)
          .map(([name, item]) => [
            name,
            this.normalizeResultValue(item, depth + 1),
          ]),
      );
    }
    return value;
  }

  private throwSqlError(error: unknown): never {
    const postgresError = error as {
      code?: string;
      message?: string;
      position?: string;
    };
    const code = String(postgresError?.code || 'UNKNOWN').slice(0, 12);
    const message = String(postgresError?.message || 'PostgreSQL query failed')
      .replace(/[\r\n]+/gu, ' ')
      .slice(0, 500);
    const position = /^\d{1,10}$/.test(String(postgresError?.position || ''))
      ? ` Position: ${postgresError.position}.`
      : '';
    const publicMessage = `${message} [SQLSTATE ${code}].${position}`;

    if (code === '42501' || code === '25006') {
      throw new ForbiddenException(publicMessage);
    }
    if (code.startsWith('08')) {
      throw new ServiceUnavailableException(publicMessage);
    }
    throw new BadRequestException(publicMessage);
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

  private connectionErrorMessage(error: unknown): string {
    return error instanceof Error ? error.message : 'unknown PostgreSQL error';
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
