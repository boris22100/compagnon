<script lang="ts">
  import { onMount } from 'svelte';
  import {
    fetchAnalytics,
    fetchAudit,
    fetchEvents,
    fetchHealth,
    fetchHistory,
    fetchLatestBlueprint,
    fetchSites,
    muteFinding,
    saveBlueprint,
    testNotify,
    unmuteFinding,
  } from './lib/api';
  import type {
    AnalyticsReport,
    AuditEnvelope,
    BlueprintInput,
    BlueprintPlan,
    EventsResponse,
    HealthResponse,
    HistoryPoint,
    SiteInfo,
  } from './lib/types';
  import AnalyticsTab from './lib/components/AnalyticsTab.svelte';
  import AuditTab from './lib/components/AuditTab.svelte';
  import BlueprintTab from './lib/components/BlueprintTab.svelte';
  import ChecklistTab from './lib/components/ChecklistTab.svelte';
  import RadioTab from './lib/components/RadioTab.svelte';

  type TabId = 'audit' | 'checklist' | 'radio' | 'analytics' | 'blueprint';

  const tabs: Array<{ id: TabId; label: string }> = [
    { id: 'audit', label: 'Audit, AP & Clients' },
    { id: 'checklist', label: 'Checklist' },
    { id: 'radio', label: 'Radio & Temps réel' },
    { id: 'analytics', label: 'Analytics & Avant/Après' },
    { id: 'blueprint', label: 'Entonnoir v2' },
  ];

  const defaultBlueprintInput: BlueprintInput = {
    surface_m2: 105,
    floors: 1,
    wall_material: 'brique',
    clients_total: 35,
    iot_devices: 12,
    guest_wifi: true,
    camera_count: 0,
    work_vlan: false,
    has_poe_wiring: true,
    isp_bridge_mode: true,
  };

  let activeTab = $state<TabId>('audit');
  let loading = $state(false);
  let savingBlueprint = $state(false);
  let showRaw = $state(false);
  let autoRefresh = $state(false);
  let errorMsg = $state<string | null>(null);
  let toastMsg = $state<string | null>(null);

  let health = $state<HealthResponse | null>(null);
  let sites = $state<SiteInfo[]>([]);
  let selectedSiteId = $state<string>('');
  let selectedSiteName = $state<string>('');

  let auditData = $state<AuditEnvelope | null>(null);
  let analyticsData = $state<AnalyticsReport | null>(null);
  let historyData = $state<HistoryPoint[]>([]);
  let eventsData = $state<EventsResponse | null>(null);
  let bpInput = $state<BlueprintInput>(defaultBlueprintInput);
  let bpPlan = $state<BlueprintPlan | null>(null);

  let exportQuery = $derived(
    selectedSiteId ? `&site=${encodeURIComponent(selectedSiteId)}` : '',
  );

  function notifyToast(msg: string) {
    toastMsg = msg;
    setTimeout(() => {
      if (toastMsg === msg) toastMsg = null;
    }, 5000);
  }

  async function refreshAll() {
    loading = true;
    errorMsg = null;
    try {
      const [h, env] = await Promise.all([
        fetchHealth(),
        fetchAudit(selectedSiteId || undefined),
      ]);
      health = h;
      auditData = env;
      selectedSiteName = env.audit.site_name;

      const [ana, hist, evs] = await Promise.all([
        fetchAnalytics(selectedSiteName),
        fetchHistory(selectedSiteName),
        fetchEvents(selectedSiteName),
      ]);
      analyticsData = ana;
      historyData = hist;
      eventsData = evs;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function handleSiteChange() {
    const found = sites.find((s) => s.id === selectedSiteId);
    selectedSiteName = found?.name ?? '';
    await refreshAll();
  }

  async function handleMute(findingId: string, reason: string, durationDays: number | null) {
    const site = auditData?.audit.site_name || selectedSiteName || 'Default';
    try {
      await muteFinding(site, findingId, reason, durationDays);
      notifyToast(
        durationDays
          ? `Constat ignoré pendant ${durationDays} jours.`
          : 'Constat ignoré de façon permanente.',
      );
      await refreshAll();
    } catch (err) {
      notifyToast(err instanceof Error ? err.message : 'Erreur lors de la mise en sourdine');
    }
  }

  async function handleUnmute(findingId: string) {
    const site = auditData?.audit.site_name || selectedSiteName || undefined;
    try {
      await unmuteFinding(findingId, site);
      notifyToast('Constat réactivé dans le score et les alertes.');
      await refreshAll();
    } catch (err) {
      notifyToast(err instanceof Error ? err.message : 'Erreur lors de la réactivation');
    }
  }

  async function handleSaveBlueprint(input: BlueprintInput) {
    savingBlueprint = true;
    try {
      bpPlan = await saveBlueprint(input);
      bpInput = input;
      notifyToast('Plan cible enregistré et audit recalculé.');
      await refreshAll();
    } catch (err) {
      notifyToast(err instanceof Error ? err.message : 'Erreur de sauvegarde');
    } finally {
      savingBlueprint = false;
    }
  }

  async function handleTestNotify() {
    try {
      const res = await testNotify();
      if (!res.enabled) {
        notifyToast(res.message || 'Aucun canal configuré.');
      } else if (res.errors && res.errors.length > 0) {
        notifyToast(
          `Envoyé : ${(res.delivered ?? []).join(', ') || 'aucun'} | Erreurs : ${res.errors.join(' ; ')}`,
        );
      } else {
        notifyToast(`Alerte de test envoyée : ${(res.delivered ?? []).join(', ')}`);
      }
    } catch (err) {
      notifyToast(err instanceof Error ? err.message : 'Erreur test alerte');
    }
  }

  $effect(() => {
    if (!autoRefresh) return;
    const id = setInterval(() => {
      if (!loading) void refreshAll();
    }, 60_000);
    return () => clearInterval(id);
  });

  onMount(async () => {
    try {
      const [siteRes, bpRes] = await Promise.all([fetchSites(), fetchLatestBlueprint()]);
      sites = siteRes.sites ?? [];
      if (sites.length > 0) {
        selectedSiteId = sites[0].id;
        selectedSiteName = sites[0].name;
      }
      if (bpRes.found && bpRes.input && bpRes.plan) {
        bpInput = bpRes.input;
        bpPlan = bpRes.plan;
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    }
    await refreshAll();
  });
</script>

<main>
  <header class="topbar">
    <div class="brand">
      <img src="/favicon.svg" alt="Logo Compagnon UniFi" class="brand-icon" width="46" height="46" />
      <div>
        <h1>
          Compagnon <span class="brand-accent">UniFi</span>
          {#if health?.mock_mode}<span class="badge mock">Mode Démo</span>{/if}
        </h1>
        <div class="sub status-line">
          {#if health}
            <span>v{health.version}</span>
            <span>•</span>
            <span>Lecture seule</span>
            <span>•</span>
            <span class:good={health.websocket.connected}>WS {health.websocket.connected ? 'ON' : 'OFF'}</span>
            <span>•</span>
            <span class:good={health.notifications.any_enabled}>Alertes {health.notifications.any_enabled ? 'ON' : 'OFF'}</span>
            <span>•</span>
            <span>{health.saved_snapshots} snapshots</span>
            {#if health.active_mutes > 0}
              <span>•</span>
              <span>{health.active_mutes} ignoré(s)</span>
            {/if}
          {:else}
            Initialisation...
          {/if}
        </div>
      </div>
    </div>

    <div class="toolbar">
      {#if sites.length > 0}
        <select
          aria-label="Site UniFi"
          style="width: auto;"
          bind:value={selectedSiteId}
          onchange={handleSiteChange}
        >
          {#each sites as s (s.id)}
            <option value={s.id}>{s.name}</option>
          {/each}
        </select>
      {/if}

      <button type="button" class="btn" disabled={loading} onclick={refreshAll}>
        {loading ? 'Audit...' : 'Ré-auditer'}
      </button>

      <button
        type="button"
        class="btn btn-secondary"
        class:active-toggle={autoRefresh}
        onclick={() => (autoRefresh = !autoRefresh)}
        title="Actualisation automatique toutes les 60 secondes"
      >
        Auto 60s : {autoRefresh ? 'ON' : 'OFF'}
      </button>

      <a class="btn btn-secondary" href={`/api/export?format=md${exportQuery}`}>Export MD</a>
      <a class="btn btn-secondary" href={`/api/export?format=json${exportQuery}`}>Export JSON</a>
      <button type="button" class="btn btn-secondary" onclick={handleTestNotify}>Tester alertes</button>
      <a class="btn btn-secondary" href="/metrics" target="_blank" rel="noreferrer">/metrics</a>
      <button type="button" class="btn btn-secondary" onclick={() => (showRaw = !showRaw)}>
        {showRaw ? 'Masquer JSON' : 'JSON'}
      </button>
    </div>
  </header>

  {#if toastMsg}
    <div class="toast">{toastMsg}</div>
  {/if}

  {#if errorMsg}
    <div class="item-card critical">{errorMsg}</div>
  {/if}

  {#if showRaw && auditData}
    <section class="card">
      <h2 class="card-title">
        <span>Réponse JSON brute (/api/audit)</span>
        <button type="button" class="btn btn-secondary btn-pill" onclick={() => (showRaw = false)}>Fermer</button>
      </h2>
      <pre class="json-box">{JSON.stringify(auditData, null, 2)}</pre>
    </section>
  {/if}

  <nav class="tabs" aria-label="Navigation principale">
    {#each tabs as tab (tab.id)}
      <button
        type="button"
        class="tab-btn"
        class:active={activeTab === tab.id}
        onclick={() => (activeTab = tab.id)}
      >
        {tab.label}
      </button>
    {/each}
  </nav>

  {#if activeTab === 'audit'}
    <AuditTab
      audit={auditData?.audit ?? null}
      snapshot={auditData?.snapshot ?? null}
      {loading}
      onMute={handleMute}
      onUnmute={handleUnmute}
    />
  {:else if activeTab === 'checklist'}
    <ChecklistTab items={auditData?.audit?.checklist ?? []} />
  {:else if activeTab === 'radio'}
    <RadioTab snapshot={auditData?.snapshot ?? null} {eventsData} />
  {:else if activeTab === 'analytics'}
    <AnalyticsTab analytics={analyticsData} history={historyData} />
  {:else}
    <BlueprintTab
      initialInput={bpInput}
      plan={bpPlan}
      saving={savingBlueprint}
      onSave={handleSaveBlueprint}
    />
  {/if}
</main>

<style>
  .topbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.8rem;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 0.75rem;
  }
  .brand-icon {
    width: 46px;
    height: 46px;
    flex-shrink: 0;
    border-radius: 12px;
    filter: drop-shadow(0 4px 12px rgba(56, 189, 248, 0.18));
  }
  .brand-accent {
    color: var(--accent);
  }
  h1 {
    margin: 0;
    font-size: 1.5rem;
    display: flex;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
  }
  .status-line {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem;
    margin-top: 0.25rem;
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    align-items: center;
  }
  .active-toggle {
    border-color: var(--accent);
    color: var(--accent-hover);
  }
  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    border-bottom: 1px solid var(--border);
    padding-bottom: 0.65rem;
  }
  .tab-btn {
    padding: 0.52rem 0.95rem;
    border-radius: 9px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: #cbd5e1;
    font-weight: 600;
    font-size: 0.85rem;
    cursor: pointer;
  }
  .tab-btn.active {
    background: var(--accent);
    color: #082f49;
    border-color: var(--accent);
  }
  .toast {
    padding: 0.65rem 0.95rem;
    border-radius: 9px;
    background: #0c4a6e;
    border: 1px solid #0284c7;
    color: #e0f2fe;
    font-size: 0.85rem;
  }
</style>
