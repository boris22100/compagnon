export interface SiteInfo {
  id: string;
  internal_ref: string;
  name: string;
}

export interface WsStatus {
  enabled: boolean;
  connected: boolean;
  mock: boolean;
  messages_received: number;
  events_detected: number;
  last_error: string | null;
}

export interface NotifyChannels {
  discord: boolean;
  ntfy: boolean;
  gotify: boolean;
  webhook: boolean;
  any_enabled: boolean;
  min_severity: string;
  cooldown_secs: number;
}

export interface HealthResponse {
  status: string;
  version: string;
  mode: string;
  mock_mode: boolean;
  unifi_configured: boolean;
  classic_radio_configured: boolean;
  websocket: WsStatus;
  notifications: NotifyChannels;
  poll_interval_secs: number;
  saved_blueprints: number;
  saved_snapshots: number;
  detected_config_changes: number;
  realtime_events: number;
  active_mutes: number;
  auth_enabled: boolean;
  metrics_auth_enabled: boolean;
}

export interface DeviceInfo {
  id: string;
  name: string;
  model: string;
  mac: string;
  ip: string;
  state: string;
  is_ap: boolean;
  firmware_version: string | null;
  firmware_updatable: boolean | null;
  cpu_pct: number | null;
  memory_pct: number | null;
  tx_retries_pct: number | null;
}

export interface NetworkInfo {
  id: string;
  name: string;
  enabled: boolean;
  vlan_id: number | null;
  is_default: boolean;
  internet_access_enabled: boolean | null;
}

export interface WifiInfo {
  id: string;
  name: string;
  enabled: boolean;
  wifi_type: string;
  security_type: string;
  client_isolation: boolean | null;
  hide_name: boolean | null;
  frequencies_ghz: string[];
  band_steering: boolean | null;
  bss_transition: boolean | null;
  mlo_enabled: boolean | null;
}

export interface ClientInfo {
  id: string;
  name: string;
  ip: string;
  mac: string;
  connection_type: string;
  signal_dbm: number | null;
  essid: string | null;
  band: string | null;
  ap_mac: string | null;
  satisfaction: number | null;
  oui: string | null;
  network: string | null;
}

export interface RadioInfo {
  device_name: string;
  device_mac: string;
  band: string;
  channel: number | null;
  channel_config: string;
  width_mhz: number | null;
  tx_power_mode: string;
  tx_power_dbm: number | null;
  channel_util_pct: number | null;
  tx_retries_pct: number | null;
  num_clients: number | null;
}

export interface StickyClient {
  name: string;
  mac: string;
  essid: string;
  band: string;
  channel: number | null;
  signal_dbm: number;
  ap_mac: string;
  satisfaction: number | null;
}

export interface NeighborAp {
  essid: string;
  bssid: string;
  channel: number;
  band: string;
  signal_dbm: number | null;
}

export interface ClassicTelemetry {
  enabled: boolean;
  connected: boolean;
  error: string | null;
  radios: RadioInfo[];
  wireless_clients_count: number;
  avg_signal_dbm: number | null;
  avg_channel_util_pct: number | null;
  sticky_clients: StickyClient[];
  neighbor_aps: NeighborAp[];
}

export interface PortForwardInfo {
  name: string;
  enabled: boolean;
  dst_port: string;
  fwd_ip: string;
  fwd_port: string;
  proto: string;
}

export interface SecurityTelemetry {
  upnp_enabled: boolean | null;
  port_forwards: PortForwardInfo[];
}

export interface EndpointsStatus {
  info: boolean;
  devices: boolean;
  clients: boolean;
  networks: boolean;
  wifi: boolean;
  classic_radio: boolean;
}

export interface SiteSnapshot {
  application_version: string | null;
  site_id: string;
  site_internal_ref: string;
  site_name: string;
  mock: boolean;
  endpoints_status: EndpointsStatus;
  devices: DeviceInfo[];
  networks: NetworkInfo[];
  wifis: WifiInfo[];
  clients: ClientInfo[];
  classic: ClassicTelemetry;
  security: SecurityTelemetry;
}

export interface AuditFinding {
  id: string;
  severity: string;
  category: string;
  title: string;
  detail: string;
  unifi_path: string;
  muted: boolean;
  mute_reason: string | null;
  mute_expires_at: string | null;
}

export interface ChecklistEvaluation {
  id: string;
  title: string;
  category: string;
  expected: string;
  unifi_path: string;
  status: string;
  evidence: string;
}

export interface AuditSummary {
  devices_total: number;
  devices_online: number;
  aps_count: number;
  networks_count: number;
  wifi_enabled_count: number;
  clients_count: number;
  critical_count: number;
  warning_count: number;
  muted_count: number;
  max_tx_retries_pct: number | null;
  smoothed_tx_retries_pct: number | null;
  avg_signal_dbm: number | null;
  avg_channel_util_pct: number | null;
  sticky_clients_count: number;
}

export interface AuditReport {
  site_name: string;
  application_version: string | null;
  health_score: number;
  blueprint_active: boolean;
  config_hash: string;
  config_summary: string;
  summary: AuditSummary;
  findings: AuditFinding[];
  checklist: ChecklistEvaluation[];
}

export interface AuditEnvelope {
  audit: AuditReport;
  snapshot: SiteSnapshot;
}

export interface MutedFindingRow {
  id: number;
  site_name: string;
  finding_id: string;
  reason: string;
  expires_at: string | null;
  created_at: string;
}

export interface BlueprintInput {
  surface_m2: number;
  floors: number;
  wall_material: string;
  clients_total: number;
  iot_devices: number;
  guest_wifi: boolean;
  camera_count: number;
  work_vlan: boolean;
  has_poe_wiring: boolean;
  isp_bridge_mode: boolean;
}

export interface VlanSpec {
  id: number;
  name: string;
  cidr: string;
  purpose: string;
}

export interface ChecklistItem {
  id: string;
  title: string;
  category: string;
  expected: string;
  unifi_path: string;
}

export interface BlueprintPlan {
  recommended_aps: number;
  vlans: string[];
  vlan_specs: VlanSpec[];
  ssid_strategy: string[];
  radio_notes: string[];
  firewall_rules: string[];
  checklist: ChecklistItem[];
}

export interface LatestBlueprintResponse {
  found: boolean;
  input?: BlueprintInput;
  plan?: BlueprintPlan;
}

export interface MetricBaseline {
  metric: string;
  label: string;
  unit: string;
  latest: number | null;
  ewma: number | null;
  mean: number | null;
  std_dev: number | null;
  z_score: number | null;
  status: string;
}

export interface AnomalyAlert {
  metric: string;
  severity: string;
  message: string;
  z_score: number;
}

export interface HourlyBucket {
  hour_utc: number;
  samples: number;
  avg_clients: number;
  avg_score: number;
  avg_retries: number | null;
  avg_channel_util: number | null;
}

export interface ChangeImpact {
  id: number;
  created_at: string;
  change_summary: string;
  score_before: number;
  score_after: number | null;
  delta_score: number | null;
  retries_before: number | null;
  retries_after: number | null;
  delta_retries: number | null;
  signal_before: number | null;
  signal_after: number | null;
  delta_signal: number | null;
  samples_after: number;
  verdict: string;
}

export interface SparkPoint {
  created_at: string;
  health_score: number;
  clients_count: number;
  max_tx_retries_pct: number | null;
}

export interface AnalyticsReport {
  window_days: number;
  sample_count: number;
  baseline_ready: boolean;
  baselines: MetricBaseline[];
  anomalies: AnomalyAlert[];
  peak_hour_utc: number | null;
  hourly_profile: HourlyBucket[];
  change_impacts: ChangeImpact[];
  series: SparkPoint[];
}

export interface HistoryPoint {
  id: number;
  created_at: string;
  site_name: string;
  health_score: number;
  devices_total: number;
  aps_count: number;
  clients_count: number;
  critical_count: number;
  warning_count: number;
  max_tx_retries_pct: number | null;
  avg_signal_dbm: number | null;
  avg_channel_util_pct: number | null;
  sticky_clients_count: number;
}

export interface RealtimeEventRow {
  id: number;
  created_at: string;
  site_name: string;
  kind: string;
  severity: string;
  title: string;
  detail: string;
  mac: string | null;
}

export interface EventsResponse {
  websocket: WsStatus;
  events: RealtimeEventRow[];
}

export interface NotifyTestResponse {
  enabled: boolean;
  message?: string;
  delivered?: string[];
  errors?: string[];
}

export interface AuthStatusResponse {
  auth_enabled: boolean;
  authenticated: boolean;
  username: string | null;
}
