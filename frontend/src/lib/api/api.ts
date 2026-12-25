import type {
  AppRule, CoreInfo, ImportRequest, LogLine, ProcessInfo, Probe, RoutingProfile, Server, Settings, SiteCheck, Status, Subscription, UsageDay,
} from '../types';

export type EventName = 'status' | 'probe' | 'subscriptions' | 'log' | 'import-request';

/** Same method names and arguments as the Go service `App` (CONTRACT.md). */
export interface Api {
  AddSubscription(url: string): Promise<Subscription>;
  UpdateSubscription(id: string): Promise<void>;
  RemoveSubscription(id: string): Promise<void>;
  ListSubscriptions(): Promise<Subscription[]>;
  ListServers(subID: string): Promise<Server[]>;
  ImportText(text: string): Promise<unknown>;
  Connect(serverID: string): Promise<void>;
  Disconnect(): Promise<void>;
  GetStatus(): Promise<Status>;
  ProbeAll(subID: string): Promise<Probe[] | void>;
  GetSettings(): Promise<Settings>;
  SaveSettings(s: Settings): Promise<void>;
  ListProfiles(): Promise<RoutingProfile[]>;
  ImportProfile(textOrURL: string): Promise<RoutingProfile | void>;
  ListProcesses(): Promise<(ProcessInfo | string)[]>;
  CoreVersion(): Promise<string>;
  UpdateCore(): Promise<string | void>;
  GetLogs(n: number): Promise<(LogLine | string)[]>;
  ExportDiagnostics(): Promise<string>;
  GetReportProgress(): Promise<{ busy: boolean; text: string }>;
  RevealFile(path: string): Promise<void>;
  /** Optional (not in the contract yet): last probe per server, so the list is filled on start. */
  GetProbes?(): Promise<Probe[]>;
  // 0.3.0
  IsAdmin(): Promise<boolean>;
  /** Restarts elevated through UAC and continues connecting there. Rejects when UAC is refused. */
  RestartAsAdmin(serverID: string): Promise<void>;
  ProbeServer(id: string): Promise<Probe | void>;
  CheckSites(): Promise<SiteCheck[]>;
  GetUsage(days: number): Promise<UsageDay[]>;
  /** QR code picture as a data: URL; adds what the code holds, like ImportText. */
  ImportImage(dataURL: string): Promise<unknown>;
  ConfirmImport(id: string, accept: boolean): Promise<void>;
  /** Optional until the engine has it: both cores with version, licence and source link. */
  CoreVersions?(): Promise<CoreInfo[]>;

  on(event: EventName, cb: (data: any) => void): () => void;
  readClipboard(): Promise<string>;
  writeClipboard(text: string): Promise<void>;
  openURL(url: string): void;
}

export type { AppRule, ImportRequest };
