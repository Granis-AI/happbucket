import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  type AdminWebsocket,
  type AgentPubKey,
  type AppInfo,
  type CellId,
  CellType,
  type DnaHash,
} from "@holochain/client";

export interface EnsureHappBucketCellOptions {
  adminUrl: string;
  happPath: string;
  appId?: string;
  appPort?: number;
  origin?: string;
  defaultTimeoutMs?: number;
}

export interface EnsureHappBucketCellResult {
  appUrl: string;
  token: number[];
  cellId: CellId;
  agentPubKey: AgentPubKey;
  dnaHash: DnaHash;
  closeAdmin: () => Promise<void>;
}

function findProvisionedCellId(info: AppInfo): CellId {
  for (const cells of Object.values(info.cell_info)) {
    for (const cell of cells) {
      if (cell.type === CellType.Provisioned) {
        return cell.value.cell_id;
      }
    }
  }
  throw new Error(`Installed app "${info.installed_app_id}" has no provisioned cell`);
}

function isAlreadyInstalledError(error: unknown): boolean {
  const msg = error instanceof Error ? error.message : String(error);
  return /already\s*installed|AppAlreadyInstalled/i.test(msg);
}

function formatAppWsUrl(adminUrl: string, port: number): string {
  const parsed = new URL(adminUrl);
  const protocol = parsed.protocol === "wss:" ? "wss:" : "ws:";
  return `${protocol}//${parsed.hostname}:${port}`;
}

/**
 * Ensure the `happbucket` hApp is installed, enabled, bound to an App interface,
 * authorized for zome-call signing, and issued an App authentication token.
 */
export async function ensureHappBucketCell(
  options: EnsureHappBucketCellOptions,
): Promise<EnsureHappBucketCellResult> {
  const { AdminWebsocket } = await import("@holochain/client");
  const appId = options.appId ?? "happbucket";
  const appPort = options.appPort ?? 8888;
  const origin = options.origin ?? "happbucket-gateway";
  const happPath = resolve(options.happPath);

  const admin: AdminWebsocket = await AdminWebsocket.connect({
    url: new URL(options.adminUrl),
    wsClientOptions: { origin, headers: { Origin: origin } } as never,
    defaultTimeout: options.defaultTimeoutMs ?? 60_000,
  });

  try {
    let apps = await admin.listApps({});
    let appInfo = apps.find((app) => app.installed_app_id === appId);

    if (!appInfo) {
      const source = existsSync(happPath)
        ? { type: "bytes" as const, value: new Uint8Array(readFileSync(happPath)) }
        : { type: "path" as const, value: happPath };
      try {
        appInfo = await admin.installApp({
          source,
          installed_app_id: appId,
        });
      } catch (err) {
        if (!isAlreadyInstalledError(err)) throw err;
        apps = await admin.listApps({});
        appInfo = apps.find((app) => app.installed_app_id === appId);
        if (!appInfo) throw err;
      }
    }

    if (appInfo.status.type !== "enabled") {
      appInfo = await admin.enableApp({ installed_app_id: appId });
    }

    const cellId = findProvisionedCellId(appInfo);
    const dnaHash = cellId[0];
    const agentPubKey = cellId[1];

    const interfaces = await admin.listAppInterfaces();
    const existingInterface = interfaces.find((iface) => {
      const originAllowed =
        iface.allowed_origins === origin ||
        iface.allowed_origins === "*" ||
        iface.allowed_origins
          .split(",")
          .map((s) => s.trim())
          .includes(origin);
      const portMatches = appPort <= 0 || iface.port === appPort;
      const appMatches = !iface.installed_app_id || iface.installed_app_id === appId;
      return originAllowed && portMatches && appMatches;
    });

    const boundPort = existingInterface
      ? existingInterface.port
      : (
          await admin.attachAppInterface({
            ...(appPort > 0 ? { port: appPort } : {}),
            allowed_origins: origin,
            installed_app_id: appId,
          })
        ).port;

    await admin.authorizeSigningCredentials(cellId);

    const { token } = await admin.issueAppAuthenticationToken({
      installed_app_id: appId,
      expiry_seconds: 0,
      single_use: false,
    });

    return {
      appUrl: formatAppWsUrl(options.adminUrl, boundPort),
      token,
      cellId,
      agentPubKey,
      dnaHash,
      closeAdmin: async () => {
        await admin.client.close();
      },
    };
  } catch (err) {
    await admin.client.close().catch(() => undefined);
    throw err;
  }
}
