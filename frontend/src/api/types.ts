// Types mirroring the service's JSON API (internal/service, internal/store,
// internal/tunnel, internal/stats, internal/gameping, internal/monitor).

export type Protocol = "wireguard" | "amneziawg" | "openvpn";

export type TunnelState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnecting"
  | "error";

export interface Status {
  state: TunnelState;
  profileId?: string;
  profileName?: string;
  protocol?: Protocol;
  since?: string;
  error?: string;
  errorCode?: string;
  warning?: string;
  rx: number;
  tx: number;
  rxRate: number;
  txRate: number;
  lastHandshake?: string;
  localIp?: string;
  publicIp?: string;
  country?: string;
  latencyMs?: number;
  split: boolean;
  killSwitch: boolean;
  /** The kill switch keeps the internet closed because the VPN is down. */
  blocked?: boolean;
  detail?: string;
}

/** What smart connect is doing; empty when it is not running. */
export interface SmartState {
  state?: "testing" | "connecting";
  profileId?: string;
}

export interface Quota {
  limitBytes: number;
  period: "month" | "total";
  resetDay?: number;
}

export interface Profile {
  id: string;
  name: string;
  protocol: Protocol;
  server: string;
  createdAt: string;
  lastUsedAt?: string;
  favorite?: boolean;
  order: number;
  quota?: Quota;
  warnings?: string[];
  needsCredentials?: boolean;
  fullTunnel: boolean;
  subscriptionId?: string;
  group?: string;
  today: number;
  month: number;
  total: number;
  quotaUsed?: number;
}

export type SplitMode = "off" | "include" | "exclude";

export interface AppRule {
  kind: "exe" | "folder" | "name";
  value: string;
  label?: string;
  preset?: string;
}

export interface Gaming {
  gameId?: string;
  regionId?: string;
  /** Game programs picked from the installed or running programs. */
  apps?: AppRule[];
  includeDiscord: boolean;
  pauseBackground: boolean;
  quietNotifications: boolean;
}

export type UsageMode = "everyday" | "gaming" | "custom";

export interface Settings {
  language: "fa" | "en";
  theme: "dark" | "light" | "system";
  autoConnect: boolean;
  lastProfileId?: string;
  killSwitch: boolean;
  autoReconnect: boolean;
  customDns?: string[];
  useCustomDns: boolean;
  blockIpv6: boolean;
  split: {
    mode: SplitMode;
    apps: AppRule[];
    bypassIranDomains: boolean;
    bypassIranIps: boolean;
  };
  notifications: boolean;
  checkUpdates: boolean;
  allowLan: boolean;
  mtuOverride?: number;
  onboardingDone: boolean;
  mode: UsageMode;
  gaming: Gaming;
  failover: boolean;
}

export interface Counter {
  rx: number;
  tx: number;
}

export interface UsagePoint {
  t: number;
  rx: number;
  tx: number;
}

export interface UsageSummary {
  today: Counter;
  yesterday: Counter;
  week: Counter;
  month: Counter;
  total: Counter;
}

export interface AppUsage extends Counter {
  app: string;
}

export type Grade = "excellent" | "good" | "fair" | "poor" | "unreachable";
export type Method = "udp" | "icmp" | "tcp";

export interface PingResult {
  ok: boolean;
  method?: Method;
  host?: string;
  ip?: string;
  port?: number;
  tcpRefused?: boolean;
  ms: number;
  jitterMs: number;
  lossPct: number;
  sent: number;
  received: number;
  samples?: number[];
  score: number;
  grade: Grade;
  error?: string;
}

export type Level = 0 | 1 | 2 | 3 | 4;

export interface ProbeResult {
  id: string;
  at: string;
  ok: boolean;
  latencyMs?: number;
  error?: string;
  errorCode?: string;
  kind: string;
  quality?: PingResult;
  server?: PingResult;
  serverLevel?: Level;
}

export interface LocalText {
  en: string;
  fa?: string;
}

export interface GameTarget {
  host: string;
  tcpPorts?: number[];
  icmp: boolean;
  udpEcho?: number;
  note?: string;
}

export interface GameRegion {
  id: string;
  name: LocalText;
  targets: GameTarget[];
}

export interface Game {
  id: string;
  name: LocalText;
  platforms: string[];
  icon?: string;
  regions: GameRegion[];
  dynamic?: unknown;
  processes?: { windows?: string[]; android?: string[] };
}

export interface GamesInfo {
  updated: string;
  source: string;
  games: Game[];
}

export interface GameEntry {
  profileId: string;
  result: PingResult;
  errorCode?: string;
}

export interface GameRanking {
  gameId: string;
  regionId: string;
  at: string;
  entries: GameEntry[];
}

export type HopId = "router" | "iran" | "server" | "internet" | "game";

export interface HopStats {
  id: HopId;
  label?: string;
  status: "measuring" | "ok" | "unreachable";
  host?: string;
  ip?: string;
  port?: number;
  method?: Method;
  via?: string;
  lastMs: number;
  medianMs: number;
  avgMs: number;
  minMs: number;
  maxMs: number;
  jitterMs: number;
  stdDevMs: number;
  fluctuationMs: number;
  spikes: number;
  lossPct: number;
  samples: number;
  pingLevel: Level;
  jitterLevel: Level;
  lossLevel: Level;
  level: Level;
  history: number[];
}

export interface MonitorSnapshot {
  at: string;
  profileId?: string;
  hops: HopStats[];
  level: Level;
  diagnosis: string;
  culprit?: HopId;
}

export interface ImportResult {
  imported: Profile[];
  skipped: { source: string; reason: string }[];
  duplicates: number;
}

export interface Subscription {
  id: string;
  name: string;
  url: string;
  lastUpdate?: string;
  lastError?: string;
  count: number;
  autoRefresh: boolean;
}

export interface LogLine {
  t: string;
  msg: string;
}

export interface AppInfo {
  name: string;
  path: string;
  /** "folder" for games of a launcher, else one program. */
  kind?: "folder";
  icon?: string;
  running: boolean;
  source: string;
}

export interface UpdateInfo {
  current: string;
  latest: string;
  newer: boolean;
  url: string;
  notes?: string;
  asset?: string;
  checked?: string;
}

/** How far the installation of an update is. */
export interface UpdateState {
  phase: "" | "downloading" | "starting" | "failed";
  done?: number;
  total?: number;
  error?: string;
  detail?: string;
}

export interface ServiceEvent {
  type: string;
  data?: any;
}
