import type {
  AppRule, LogLine, ProcessInfo, Probe, RoutingProfile, Server, Settings, Status, Subscription,
} from '../types';

export type EventName = 'status' | 'probe' | 'subscriptions' | 'log';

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
  /** Optional (not in the contract yet): last probe per server, so the list is filled on start. */
  GetProbes?(): Promise<Probe[]>;

  on(event: EventName, cb: (data: any) => void): () => void;
  readClipboard(): Promise<string>;
  writeClipboard(text: string): Promise<void>;
  openURL(url: string): void;
}

export type { AppRule };
