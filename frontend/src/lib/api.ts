import type {
  AnalyticsReport,
  AuditEnvelope,
  AuthStatusResponse,
  BlueprintInput,
  BlueprintPlan,
  EventsResponse,
  HealthResponse,
  HistoryPoint,
  LatestBlueprintResponse,
  MutedFindingRow,
  NotifyTestResponse,
  SiteInfo,
} from './types';

async function getJson<T>(url: string): Promise<T> {
  const res = await fetch(url);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `Erreur HTTP ${res.status}`);
  }
  return data as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return getJson<HealthResponse>('/api/health');
}

export async function fetchSites(): Promise<{
  configured: boolean;
  mock: boolean;
  sites: SiteInfo[];
}> {
  return getJson('/api/sites');
}

export function fetchAudit(siteId?: string): Promise<AuditEnvelope> {
  const q = siteId ? `?site=${encodeURIComponent(siteId)}` : '';
  return getJson<AuditEnvelope>(`/api/audit${q}`);
}

export function fetchAnalytics(siteName?: string): Promise<AnalyticsReport> {
  const q = siteName ? `?site=${encodeURIComponent(siteName)}` : '';
  return getJson<AnalyticsReport>(`/api/analytics${q}`);
}

export async function fetchHistory(siteName?: string): Promise<HistoryPoint[]> {
  const q = siteName ? `?site=${encodeURIComponent(siteName)}` : '';
  const data = await getJson<{ history: HistoryPoint[] }>(`/api/history${q}`);
  return data.history ?? [];
}

export function fetchEvents(siteName?: string): Promise<EventsResponse> {
  const q = siteName ? `?site=${encodeURIComponent(siteName)}` : '';
  return getJson<EventsResponse>(`/api/events${q}`);
}

export function fetchLatestBlueprint(): Promise<LatestBlueprintResponse> {
  return getJson<LatestBlueprintResponse>('/api/blueprint/latest');
}

export async function saveBlueprint(input: BlueprintInput): Promise<BlueprintPlan> {
  const res = await fetch('/api/blueprint', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `Erreur HTTP ${res.status}`);
  }
  return data as BlueprintPlan;
}

export async function muteFinding(
  siteName: string,
  findingId: string,
  reason: string,
  durationDays: number | null,
): Promise<MutedFindingRow[]> {
  const res = await fetch('/api/mutes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      site_name: siteName,
      finding_id: findingId,
      reason,
      duration_days: durationDays,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `Erreur HTTP ${res.status}`);
  }
  return (data.mutes ?? []) as MutedFindingRow[];
}

export async function unmuteFinding(findingId: string, siteName?: string): Promise<void> {
  const q = siteName ? `?site=${encodeURIComponent(siteName)}` : '';
  const res = await fetch(`/api/mutes/${encodeURIComponent(findingId)}${q}`, {
    method: 'DELETE',
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data?.error || `Erreur HTTP ${res.status}`);
  }
}

export async function testNotify(): Promise<NotifyTestResponse> {
  const res = await fetch('/api/notify/test', { method: 'POST' });
  return (await res.json()) as NotifyTestResponse;
}

export function fetchAuthStatus(): Promise<AuthStatusResponse> {
  return getJson<AuthStatusResponse>('/api/auth/status');
}

export async function loginUser(
  username: string,
  password: string,
  rememberMe: boolean,
): Promise<{ ok: boolean; username?: string }> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password, remember_me: rememberMe }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data?.error || `Erreur HTTP ${res.status}`);
  }
  return data as { ok: boolean; username?: string };
}

export async function logoutUser(): Promise<void> {
  await fetch('/api/auth/logout', { method: 'POST' });
}
