<script lang="ts">
  import type { AuditReport, DeviceInfo, RadioInfo, SiteSnapshot } from '../types';

  interface Props {
    audit: AuditReport | null;
    snapshot: SiteSnapshot | null;
    loading: boolean;
    onMute: (findingId: string, reason: string, durationDays: number | null) => Promise<void>;
    onUnmute: (findingId: string) => Promise<void>;
  }

  let { audit, snapshot, loading, onMute, onUnmute }: Props = $props();

  let severityFilter = $state<string>('all');
  let findingQuery = $state<string>('');
  let expandedDeviceId = $state<string | null>(null);

  let mutingFindingId = $state<string | null>(null);
  let muteReason = $state<string>('');
  let muteDuration = $state<string>('30');
  let mutingBusy = $state<boolean>(false);

  let clientQuery = $state<string>('');
  let clientTypeFilter = $state<string>('all');
  let clientSort = $state<'name' | 'signal' | 'ip'>('signal');

  const clientTypeOptions = [
    { key: 'all', label: 'Tous' },
    { key: 'WIRELESS', label: 'Wi-Fi' },
    { key: 'WIRED', label: 'Filaire' },
    { key: 'weak', label: 'Signal < -75 dBm' },
  ];

  let severityOptions = $derived.by(() => [
    { key: 'all', label: `Tous (${audit?.findings.length ?? 0})` },
    { key: 'critical', label: `Critique (${audit?.summary.critical_count ?? 0})` },
    { key: 'warning', label: `Warning (${audit?.summary.warning_count ?? 0})` },
    { key: 'info', label: 'Info' },
    { key: 'ok', label: 'OK' },
    { key: 'muted', label: `Ignorés (${audit?.summary.muted_count ?? 0})` },
  ]);

  let scoreColor = $derived.by(() => {
    const sc = audit?.health_score ?? 0;
    if (sc >= 85) return '#22c55e';
    if (sc >= 60) return '#f59e0b';
    return '#ef4444';
  });

  let scoreDash = $derived.by(() => {
    const sc = audit?.health_score ?? 0;
    const circumference = 2 * Math.PI * 36;
    return `${(circumference * sc) / 100} ${circumference}`;
  });

  let filteredFindings = $derived.by(() => {
    if (!audit) return [];
    const q = findingQuery.trim().toLowerCase();
    return audit.findings.filter((f) => {
      if (severityFilter === 'muted') {
        if (!f.muted) return false;
      } else if (severityFilter !== 'all') {
        if (f.muted || f.severity !== severityFilter) return false;
      }
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.detail.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.unifi_path.toLowerCase().includes(q)
      );
    });
  });

  let apNameByMac = $derived.by(() => {
    const map = new Map<string, string>();
    for (const d of snapshot?.devices ?? []) {
      if (d.mac) map.set(d.mac.toLowerCase(), d.name);
    }
    return map;
  });

  function radiosForDevice(dev: DeviceInfo): RadioInfo[] {
    const radios = snapshot?.classic?.radios ?? [];
    const devMac = dev.mac.toLowerCase();
    return radios.filter(
      (r) =>
        (devMac && r.device_mac.toLowerCase() === devMac) ||
        r.device_name.toLowerCase() === dev.name.toLowerCase(),
    );
  }

  let filteredClients = $derived.by(() => {
    const list = snapshot?.clients ?? [];
    const q = clientQuery.trim().toLowerCase();
    const out = list.filter((c) => {
      if (clientTypeFilter === 'WIRELESS' && c.connection_type !== 'WIRELESS') return false;
      if (clientTypeFilter === 'WIRED' && c.connection_type !== 'WIRED') return false;
      if (clientTypeFilter === 'weak' && (c.signal_dbm === null || c.signal_dbm >= -75))
        return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.ip.toLowerCase().includes(q) ||
        c.mac.toLowerCase().includes(q) ||
        (c.essid ?? '').toLowerCase().includes(q) ||
        (c.network ?? '').toLowerCase().includes(q) ||
        (c.oui ?? '').toLowerCase().includes(q)
      );
    });

    return [...out].sort((a, b) => {
      if (clientSort === 'signal') {
        const sa = a.signal_dbm ?? 999;
        const sb = b.signal_dbm ?? 999;
        return sa - sb;
      }
      if (clientSort === 'ip') return a.ip.localeCompare(b.ip, undefined, { numeric: true });
      return a.name.localeCompare(b.name);
    });
  });

  let activePortForwards = $derived(
    (snapshot?.security?.port_forwards ?? []).filter((pf) => pf.enabled),
  );

  function openMuteBox(findingId: string) {
    mutingFindingId = findingId;
    muteReason = '';
    muteDuration = '30';
  }

  async function submitMute(findingId: string) {
    mutingBusy = true;
    try {
      const days = muteDuration === '' ? null : Number(muteDuration);
      await onMute(findingId, muteReason, days);
      mutingFindingId = null;
      muteReason = '';
    } finally {
      mutingBusy = false;
    }
  }

  async function handleUnmuteClick(findingId: string) {
    mutingBusy = true;
    try {
      await onUnmute(findingId);
    } finally {
      mutingBusy = false;
    }
  }

  function barClass(val: number | null, warnAt = 70, badAt = 85): string {
    if (val === null) return '';
    if (val >= badAt) return 'bad';
    if (val >= warnAt) return 'warn';
    return '';
  }

  function signalClass(sig: number | null): string {
    if (sig === null) return '';
    if (sig < -75) return 'bad';
    if (sig < -67) return 'warn';
    return 'good';
  }
</script>

<section class="card">
  <h2 class="card-title">
    <span>Audit en direct — Plan cible vs Réalité</span>
    <span class="sub">
      {#if snapshot?.application_version}UniFi Network {snapshot.application_version}{/if}
      {#if audit?.config_summary} • {audit.config_summary}{/if}
    </span>
  </h2>

  {#if loading && !audit}
    <div class="sub">Interrogation du contrôleur UniFi en lecture seule...</div>
  {:else if audit && snapshot}
    <div class="hero-row">
      <div class="score-box">
        <svg viewBox="0 0 84 84" class="score-ring" role="img" aria-label="Score de santé">
          <circle cx="42" cy="42" r="36" fill="none" stroke="#1e293b" stroke-width="7" />
          <circle
            cx="42"
            cy="42"
            r="36"
            fill="none"
            stroke={scoreColor}
            stroke-width="7"
            stroke-linecap="round"
            stroke-dasharray={scoreDash}
            transform="rotate(-90 42 42)"
          />
        </svg>
        <div class="score-text">
          <div class="score-num" style="color: {scoreColor}">{audit.health_score}</div>
          <div class="sub">/ 100</div>
        </div>
      </div>

      <div class="kpis" style="flex: 1;">
        <div class="kpi">
          <div class="kpi-label">Équipements (AP)</div>
          <div class="kpi-val">{audit.summary.devices_online}/{audit.summary.devices_total} <span class="sub">({audit.summary.aps_count} AP)</span></div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Clients actifs</div>
          <div class="kpi-val">{audit.summary.clients_count}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Réseaux / SSID</div>
          <div class="kpi-val">{audit.summary.networks_count} / {audit.summary.wifi_enabled_count}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">TX Retries (lissé 3x)</div>
          <div class="kpi-val" class:bad={(audit.summary.smoothed_tx_retries_pct ?? 0) >= 15}>
            {audit.summary.smoothed_tx_retries_pct !== null
              ? `${audit.summary.smoothed_tx_retries_pct.toFixed(1)}%`
              : audit.summary.max_tx_retries_pct !== null
                ? `${audit.summary.max_tx_retries_pct.toFixed(1)}%`
                : '--'}
          </div>
          {#if audit.summary.max_tx_retries_pct !== null}
            <div class="sub">inst. {audit.summary.max_tx_retries_pct.toFixed(1)}%</div>
          {/if}
        </div>
        <div class="kpi">
          <div class="kpi-label">Signal moyen</div>
          <div class="kpi-val {signalClass(audit.summary.avg_signal_dbm)}">
            {audit.summary.avg_signal_dbm !== null ? `${audit.summary.avg_signal_dbm} dBm` : '--'}
          </div>
        </div>
      </div>
    </div>

    <div class="filters-row" style="margin-top: 1rem;">
      {#each severityOptions as opt (opt.key)}
        <button
          type="button"
          class="btn btn-secondary btn-pill"
          class:active={severityFilter === opt.key}
          onclick={() => (severityFilter = opt.key)}
        >
          {opt.label}
        </button>
      {/each}
      <input
        type="search"
        placeholder="Filtrer les constats..."
        bind:value={findingQuery}
      />
    </div>

    <div class="stack">
      {#if filteredFindings.length === 0}
        <div class="sub">Aucun constat pour ce filtre.</div>
      {:else}
        {#each filteredFindings as f (f.id)}
          <div class="item-card {f.muted ? 'muted-card' : f.severity}">
            <div class="item-head">
              <span>{f.title}</span>
              <div class="finding-actions">
                {#if f.muted}
                  <span class="badge info">ignoré</span>
                  <button
                    type="button"
                    class="btn btn-secondary btn-pill"
                    disabled={mutingBusy}
                    onclick={() => handleUnmuteClick(f.id)}
                  >
                    Réactiver
                  </button>
                {:else}
                  <span class="badge {f.severity}">{f.category} • {f.severity}</span>
                  {#if f.severity !== 'ok'}
                    <button
                      type="button"
                      class="btn btn-secondary btn-pill"
                      disabled={mutingBusy}
                      onclick={() =>
                        mutingFindingId === f.id ? (mutingFindingId = null) : openMuteBox(f.id)}
                    >
                      {mutingFindingId === f.id ? 'Annuler' : 'Ignorer'}
                    </button>
                  {/if}
                {/if}
              </div>
            </div>

            <div class="sub" style="margin-top: 0.28rem;">{f.detail}</div>
            <div class="unifi-path">UniFi : {f.unifi_path}</div>

            {#if f.muted}
              <div class="mute-meta sub">
                Risque accepté{f.mute_reason ? ` — « ${f.mute_reason} »` : ''}
                • {f.mute_expires_at ? `expire le ${f.mute_expires_at} UTC` : 'permanent'}
              </div>
            {/if}

            {#if mutingFindingId === f.id && !f.muted}
              <form
                class="mute-form"
                onsubmit={(e) => {
                  e.preventDefault();
                  void submitMute(f.id);
                }}
              >
                <input
                  type="text"
                  placeholder="Motif optionnel (ex. un seul AP assumé)"
                  bind:value={muteReason}
                />
                <select aria-label="Durée snooze" bind:value={muteDuration} style="width: auto;">
                  <option value="7">7 jours</option>
                  <option value="30">30 jours</option>
                  <option value="90">90 jours</option>
                  <option value="">Permanent</option>
                </select>
                <button type="submit" class="btn btn-pill" disabled={mutingBusy}>
                  Confirmer
                </button>
              </form>
            {/if}
          </div>
        {/each}
      {/if}
    </div>
  {/if}
</section>

{#if snapshot}
  {#if snapshot.classic.connected}
    <section class="card">
      <h2 class="card-title">
        <span>Sécurité réseau & exposition WAN (Classic API lecture seule)</span>
        <span class="sub">
          UPnP :
          {#if snapshot.security.upnp_enabled === true}
            <strong class="warn">Activé</strong>
          {:else if snapshot.security.upnp_enabled === false}
            <strong class="good">Désactivé</strong>
          {:else}
            Non remonté
          {/if}
          • {activePortForwards.length} redirection(s) active(s)
        </span>
      </h2>

      {#if activePortForwards.length === 0}
        <div class="sub">Aucune règle Port Forwarding active détectée sur ce site.</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Règle</th>
                <th>Proto</th>
                <th>Port WAN</th>
                <th>Destination LAN</th>
              </tr>
            </thead>
            <tbody>
              {#each activePortForwards as pf}
                <tr>
                  <td><strong>{pf.name}</strong></td>
                  <td class="mono">{pf.proto}</td>
                  <td class="mono">{pf.dst_port}</td>
                  <td class="mono">{pf.fwd_ip}:{pf.fwd_port || pf.dst_port}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}

  <section class="card">
    <h2 class="card-title">
      <span>Vue détaillée par équipement & AP ({snapshot.devices.length})</span>
      <span class="sub">Métriques système et radios corrélées par borne</span>
    </h2>
    <div class="ap-grid">
      {#each snapshot.devices as dev (dev.id)}
        {@const devRadios = radiosForDevice(dev)}
        {@const isOpen = expandedDeviceId === dev.id || snapshot.devices.length <= 2}
        <div class="ap-card">
          <div class="ap-head">
            <div>
              <strong>{dev.name}</strong>
              <span class="sub"> ({dev.model})</span>
              {#if dev.is_ap}<span class="badge info" style="margin-left:0.35rem;">AP</span>{/if}
              {#if dev.firmware_updatable}<span class="badge warning" style="margin-left:0.3rem;">MAJ FW</span>{/if}
            </div>
            <div style="display:flex; gap:0.4rem; align-items:center;">
              <span class="badge {dev.state.toLowerCase() === 'online' ? 'online' : 'offline'}">{dev.state}</span>
              {#if snapshot.devices.length > 2}
                <button
                  type="button"
                  class="btn btn-secondary btn-pill"
                  onclick={() => (expandedDeviceId = expandedDeviceId === dev.id ? null : dev.id)}
                >
                  {isOpen ? 'Réduire' : 'Détails'}
                </button>
              {/if}
            </div>
          </div>

          <div class="sub mono" style="margin-top:0.25rem;">
            {dev.ip || '-'} • {dev.mac || '-'} • FW {dev.firmware_version || '-'}
          </div>

          <div class="meters">
            <div>
              <div class="meter-lbl"><span>CPU</span><span>{dev.cpu_pct !== null ? `${dev.cpu_pct.toFixed(0)}%` : '-'}</span></div>
              <div class="bar-track"><div class="bar-fill {barClass(dev.cpu_pct)}" style="width: {Math.min(100, dev.cpu_pct ?? 0)}%"></div></div>
            </div>
            <div>
              <div class="meter-lbl"><span>RAM</span><span>{dev.memory_pct !== null ? `${dev.memory_pct.toFixed(0)}%` : '-'}</span></div>
              <div class="bar-track"><div class="bar-fill {barClass(dev.memory_pct)}" style="width: {Math.min(100, dev.memory_pct ?? 0)}%"></div></div>
            </div>
            <div>
              <div class="meter-lbl"><span>TX Retries</span><span>{dev.tx_retries_pct !== null ? `${dev.tx_retries_pct.toFixed(1)}%` : '-'}</span></div>
              <div class="bar-track"><div class="bar-fill {barClass(dev.tx_retries_pct, 10, 15)}" style="width: {Math.min(100, (dev.tx_retries_pct ?? 0) * 3)}%"></div></div>
            </div>
          </div>

          {#if isOpen && devRadios.length > 0}
            <div class="radio-chips">
              {#each devRadios as r}
                <div class="radio-chip">
                  <div><strong>{r.band}</strong> • Ch {r.channel ?? '-'} ({r.width_mhz ?? '-'} MHz)</div>
                  <div class="sub">
                    TX {r.tx_power_mode}{r.tx_power_dbm !== null ? ` (${r.tx_power_dbm} dBm)` : ''}
                    • Occup. {r.channel_util_pct !== null ? `${r.channel_util_pct.toFixed(0)}%` : '-'}
                    • {r.num_clients ?? 0} clients
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  </section>

  <div class="grid-2">
    <section class="card">
      <h2 class="card-title"><span>Réseaux / VLANs ({snapshot.networks.length})</span></h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Nom</th><th>VLAN</th><th>Statut</th><th>WAN</th></tr></thead>
          <tbody>
            {#each snapshot.networks as n (n.id)}
              <tr>
                <td><strong>{n.name}</strong> {#if n.is_default}<span class="badge">default</span>{/if}</td>
                <td class="mono">{n.vlan_id ?? '-'}</td>
                <td><span class="badge {n.enabled ? 'ok' : 'fail'}">{n.enabled ? 'actif' : 'off'}</span></td>
                <td>{n.internet_access_enabled === false ? 'Bloqué' : 'Autorisé'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2 class="card-title"><span>SSID Wi-Fi ({snapshot.wifis.length})</span></h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>SSID</th><th>Sécurité</th><th>Bandes</th><th>Options</th></tr></thead>
          <tbody>
            {#each snapshot.wifis as w (w.id)}
              <tr>
                <td><strong>{w.name}</strong> {#if !w.enabled}<span class="badge">off</span>{/if}</td>
                <td class="mono">{w.security_type}</td>
                <td>{w.frequencies_ghz.join(', ') || '-'} GHz</td>
                <td class="sub">
                  {w.client_isolation ? 'Isolé' : 'LAN'}
                  {w.bss_transition ? ' • 802.11v' : ''}
                  {w.mlo_enabled ? ' • MLO' : ''}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <section class="card">
    <h2 class="card-title">
      <span>Vue détaillée par client ({filteredClients.length} / {snapshot.clients.length})</span>
      <span class="sub">
        {snapshot.classic.connected ? 'Signal, SSID, réseau & fabricant enrichis via Classic API' : 'Active Classic API View Only pour afficher signal, VLAN et fabricant'}
      </span>
    </h2>

    <div class="filters-row">
      <input
        type="search"
        placeholder="Rechercher nom, IP, MAC, SSID, fabricant..."
        bind:value={clientQuery}
      />
      {#each clientTypeOptions as opt (opt.key)}
        <button
          type="button"
          class="btn btn-secondary btn-pill"
          class:active={clientTypeFilter === opt.key}
          onclick={() => (clientTypeFilter = opt.key)}
        >
          {opt.label}
        </button>
      {/each}
      <select
        aria-label="Tri des clients"
        style="width: auto;"
        bind:value={clientSort}
      >
        <option value="signal">Trier : pire signal d'abord</option>
        <option value="name">Trier : nom (A-Z)</option>
        <option value="ip">Trier : adresse IP</option>
      </select>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Client</th>
            <th>IP / MAC</th>
            <th>Lien / Réseau</th>
            <th>SSID & Bande</th>
            <th>AP</th>
            <th>Signal</th>
          </tr>
        </thead>
        <tbody>
          {#if filteredClients.length === 0}
            <tr><td colspan="6" class="sub">Aucun client ne correspond aux filtres.</td></tr>
          {:else}
            {#each filteredClients as c (c.id || c.mac)}
              <tr>
                <td>
                  <strong>{c.name}</strong>
                  {#if c.oui}<div class="sub">{c.oui}</div>{/if}
                </td>
                <td class="mono">{c.ip || '-'}<div class="sub">{c.mac}</div></td>
                <td>
                  <span class="badge">{c.connection_type}</span>
                  {#if c.network}<div class="sub">{c.network}</div>{/if}
                </td>
                <td>
                  {#if c.essid}
                    {c.essid} <span class="sub">{c.band ?? ''}</span>
                  {:else}
                    <span class="sub">-</span>
                  {/if}
                </td>
                <td class="sub">{c.ap_mac ? (apNameByMac.get(c.ap_mac.toLowerCase()) ?? c.ap_mac) : '-'}</td>
                <td class="mono {signalClass(c.signal_dbm)}">
                  {#if c.signal_dbm !== null}
                    <strong>{c.signal_dbm} dBm</strong>
                  {:else}
                    <span class="sub">-</span>
                  {/if}
                </td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
{/if}

<style>
  .hero-row {
    display: flex;
    gap: 1rem;
    align-items: center;
    flex-wrap: wrap;
  }
  .score-box {
    position: relative;
    width: 92px;
    height: 92px;
    flex-shrink: 0;
  }
  .score-ring {
    width: 92px;
    height: 92px;
  }
  .score-text {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    line-height: 1.1;
  }
  .score-num {
    font-size: 1.55rem;
    font-weight: 800;
  }
  .finding-actions {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    flex-wrap: wrap;
  }
  .muted-card {
    opacity: 0.68;
    border-left-color: #475569;
  }
  .mute-meta {
    margin-top: 0.35rem;
    font-style: italic;
  }
  .mute-form {
    display: flex;
    flex-wrap: wrap;
    gap: 0.45rem;
    align-items: center;
    margin-top: 0.65rem;
    padding-top: 0.6rem;
    border-top: 1px solid var(--border);
  }
  .mute-form input[type='text'] {
    flex: 1;
    min-width: 200px;
  }
  .ap-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
    gap: 0.85rem;
  }
  .ap-card {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.9rem;
  }
  .ap-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
  }
  .meters {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 0.65rem;
    margin-top: 0.75rem;
  }
  .meter-lbl {
    display: flex;
    justify-content: space-between;
    font-size: 0.75rem;
    color: var(--muted);
    margin-bottom: 0.25rem;
  }
  .radio-chips {
    display: grid;
    gap: 0.45rem;
    margin-top: 0.75rem;
    padding-top: 0.7rem;
    border-top: 1px solid var(--border);
  }
  .radio-chip {
    background: #0b1324;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.45rem 0.65rem;
    font-size: 0.81rem;
  }
</style>
