<script lang="ts">
  import type { EventsResponse, SiteSnapshot } from '../types';

  interface Props {
    snapshot: SiteSnapshot | null;
    eventsData: EventsResponse | null;
  }

  let { snapshot, eventsData }: Props = $props();
  let kindFilter = $state<string>('all');

  const kindOptions = [
    { key: 'all', label: 'Tous' },
    { key: 'dfs_radar', label: 'Radar DFS' },
    { key: 'roaming_pingpong', label: 'Roaming Ping-Pong' },
    { key: 'disconnect_loop', label: 'Boucles IoT' },
    { key: 'device_event', label: 'Équipements' },
  ];

  let classic = $derived(snapshot?.classic ?? null);

  let channel24Load = $derived.by(() => {
    const neighbors = (classic?.neighbor_aps ?? []).filter((n) => n.band === '2.4 GHz');
    return [1, 6, 11].map((ch) => ({
      channel: ch,
      count: neighbors.filter((n) => Math.abs(n.channel - ch) <= 2).length,
    }));
  });

  let filteredEvents = $derived.by(() => {
    const list = eventsData?.events ?? [];
    if (kindFilter === 'all') return list;
    return list.filter((e) => e.kind === kindFilter);
  });
</script>

<section class="card">
  <h2 class="card-title">
    <span>Télémétrie Radio profonde (Classic API lecture seule)</span>
    <span class="sub">
      {#if !classic?.enabled}
        Non configurée
      {:else if !classic.connected}
        Erreur de connexion
      {:else}
        Connectée • {classic.radios.length} radio(s) • {classic.neighbor_aps.length} AP voisin(s)
      {/if}
    </span>
  </h2>

  {#if !classic?.enabled}
    <div class="sub">
      Ajoute un compte local UniFi <strong>View Only</strong> via <code>UNIFI_CLASSIC_USER</code> et
      <code>UNIFI_CLASSIC_PASSWORD</code> dans <code>.env</code> pour débloquer l'analyse des canaux,
      largeurs de bande, puissances TX, clients faibles et le flux WebSocket temps réel.
    </div>
  {:else if !classic.connected}
    <div class="item-card warning">{classic.error || 'Connexion Classic API impossible'}</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>AP</th>
            <th>Bande</th>
            <th>Canal</th>
            <th>Largeur</th>
            <th>Puissance TX</th>
            <th>Occupation canal</th>
            <th>Clients</th>
          </tr>
        </thead>
        <tbody>
          {#each classic.radios as rad}
            <tr>
              <td><strong>{rad.device_name}</strong></td>
              <td>{rad.band}</td>
              <td class="mono">Ch {rad.channel ?? '-'} <span class="sub">({rad.channel_config})</span></td>
              <td>
                <span class:warn={rad.band === '2.4 GHz' && (rad.width_mhz ?? 20) > 20}>
                  {rad.width_mhz ? `${rad.width_mhz} MHz` : '-'}
                </span>
              </td>
              <td>
                <span class:warn={rad.tx_power_mode.toLowerCase() === 'auto'}>
                  {rad.tx_power_mode}
                </span>
                {#if rad.tx_power_dbm !== null}<span class="sub"> ({rad.tx_power_dbm} dBm)</span>{/if}
              </td>
              <td style="min-width: 130px;">
                {#if rad.channel_util_pct !== null}
                  <div style="display:flex; align-items:center; gap:0.5rem;">
                    <div class="bar-track" style="max-width: 80px;">
                      <div
                        class="bar-fill"
                        class:warn={rad.channel_util_pct >= 50 && rad.channel_util_pct < 70}
                        class:bad={rad.channel_util_pct >= 70}
                        style="width: {Math.min(100, rad.channel_util_pct)}%"
                      ></div>
                    </div>
                    <span class="mono">{rad.channel_util_pct.toFixed(0)}%</span>
                  </div>
                {:else}
                  -
                {/if}
              </td>
              <td>{rad.num_clients ?? '-'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <div class="grid-2" style="margin-top: 1rem;">
      <div>
        <div class="sub" style="margin-bottom: 0.45rem;">Encombrement voisinage 2.4 GHz (canaux orthogonaux 1 / 6 / 11)</div>
        <div class="kpis">
          {#each channel24Load as item}
            <div class="kpi">
              <div class="kpi-label">Canal {item.channel}</div>
              <div class="kpi-val" class:good={item.count === 0} class:warn={item.count >= 2 && item.count < 4} class:bad={item.count >= 4}>
                {item.count} <span class="sub">AP voisin(s)</span>
              </div>
            </div>
          {/each}
        </div>
      </div>

      <div>
        <div class="sub" style="margin-bottom: 0.45rem;">Clients avec signal faible (&lt; -75 dBm)</div>
        {#if classic.sticky_clients.length === 0}
          <div class="item-card ok">Aucun client faible détecté.</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead><tr><th>Client</th><th>SSID</th><th>Bande</th><th>Signal</th></tr></thead>
              <tbody>
                {#each classic.sticky_clients as sc (sc.mac)}
                  <tr>
                    <td><strong>{sc.name}</strong></td>
                    <td>{sc.essid}</td>
                    <td>{sc.band}</td>
                    <td class="mono bad"><strong>{sc.signal_dbm} dBm</strong></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </div>
    </div>
  {/if}
</section>

<section class="card">
  <h2 class="card-title">
    <span>Flux temps réel WebSocket UniFi (DFS, Roaming, IoT)</span>
    <span class="sub">
      {#if !eventsData?.websocket?.enabled}
        Désactivé (nécessite Classic API View Only)
      {:else if eventsData.websocket.connected}
        Connecté • {eventsData.websocket.messages_received} trames • {eventsData.websocket.events_detected} détection(s)
      {:else}
        Reconnexion ({eventsData.websocket.last_error || 'en cours'})
      {/if}
    </span>
  </h2>

  <div class="filters-row">
    {#each kindOptions as opt (opt.key)}
      <button
        type="button"
        class="btn btn-secondary btn-pill"
        class:active={kindFilter === opt.key}
        onclick={() => (kindFilter = opt.key)}
      >
        {opt.label}
      </button>
    {/each}
  </div>

  <div class="stack">
    {#if filteredEvents.length === 0}
      <div class="sub">Aucun événement enregistré sur les 14 derniers jours pour ce filtre.</div>
    {:else}
      {#each filteredEvents as ev (ev.id)}
        <div class="item-card {ev.severity}">
          <div class="item-head">
            <span>{ev.title}</span>
            <span class="badge {ev.severity}">{ev.kind} • {ev.created_at} UTC</span>
          </div>
          <div class="sub" style="margin-top: 0.25rem;">{ev.detail}</div>
        </div>
      {/each}
    {/if}
  </div>
</section>
