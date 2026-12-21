<script lang="ts">
  import { t } from '../i18n.svelte';
  import type { EventsResponse, SiteSnapshot } from '../types';

  interface Props {
    snapshot: SiteSnapshot | null;
    eventsData: EventsResponse | null;
  }

  let { snapshot, eventsData }: Props = $props();
  let kindFilter = $state<string>('all');

  let kindOptions = $derived([
    { key: 'all', label: t('common.all') },
    { key: 'dfs_radar', label: t('radio.evDfs') },
    { key: 'roaming_pingpong', label: t('radio.evRoaming') },
    { key: 'disconnect_loop', label: t('radio.evIot') },
    { key: 'device_event', label: t('radio.evDevice') },
  ]);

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
    <span>{t('radio.title')}</span>
    <span class="sub">
      {#if !classic?.enabled}
        {t('radio.notConfigured')}
      {:else if !classic.connected}
        {t('radio.connError')}
      {:else}
        {t('radio.connectedMeta', {
          radios: classic.radios.length,
          neighbors: classic.neighbor_aps.length,
        })}
      {/if}
    </span>
  </h2>

  {#if !classic?.enabled}
    <div class="sub">{t('radio.setupHint')}</div>
  {:else if !classic.connected}
    <div class="item-card warning">{classic.error || t('radio.connFailed')}</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t('radio.colAp')}</th>
            <th>{t('radio.colBand')}</th>
            <th>{t('radio.colChannel')}</th>
            <th>{t('radio.colWidth')}</th>
            <th>{t('radio.colTxPower')}</th>
            <th>{t('radio.colUtil')}</th>
            <th>{t('radio.colClients')}</th>
          </tr>
        </thead>
        <tbody>
          {#each classic.radios as rad}
            <tr>
              <td><strong>{rad.device_name}</strong></td>
              <td>{rad.band}</td>
              <td class="mono">Ch {rad.channel ?? '-'} <span class="sub">({rad.channel_config})</span></td>
              <td>
                <span class={{ warn: rad.band === '2.4 GHz' && (rad.width_mhz ?? 20) > 20 }}>
                  {rad.width_mhz ? `${rad.width_mhz} MHz` : '-'}
                </span>
              </td>
              <td>
                <span class={{ warn: rad.tx_power_mode.toLowerCase() === 'auto' }}>
                  {rad.tx_power_mode}
                </span>
                {#if rad.tx_power_dbm !== null}<span class="sub"> ({rad.tx_power_dbm} dBm)</span>{/if}
              </td>
              <td style="min-width: 130px;">
                {#if rad.channel_util_pct !== null}
                  <div style="display:flex; align-items:center; gap:0.5rem;">
                    <div class="bar-track" style="max-width: 80px;">
                      <div
                        class={[
                          'bar-fill',
                          {
                            warn: rad.channel_util_pct >= 50 && rad.channel_util_pct < 70,
                            bad: rad.channel_util_pct >= 70,
                          },
                        ]}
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
        <div class="sub" style="margin-bottom: 0.45rem;">{t('radio.neighborsTitle')}</div>
        <div class="kpis">
          {#each channel24Load as item}
            <div class="kpi">
              <div class="kpi-label">{t('radio.channelN', { ch: item.channel })}</div>
              <div
                class={[
                  'kpi-val',
                  {
                    good: item.count === 0,
                    warn: item.count >= 2 && item.count < 4,
                    bad: item.count >= 4,
                  },
                ]}
              >
                {item.count} <span class="sub">{t('radio.neighborsUnit')}</span>
              </div>
            </div>
          {/each}
        </div>
      </div>

      <div>
        <div class="sub" style="margin-bottom: 0.45rem;">{t('radio.weakTitle')}</div>
        {#if classic.sticky_clients.length === 0}
          <div class="item-card ok">{t('radio.noWeak')}</div>
        {:else}
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('clients.colClient')}</th>
                  <th>{t('wifi.colSsid')}</th>
                  <th>{t('radio.colBand')}</th>
                  <th>{t('clients.colSignal')}</th>
                </tr>
              </thead>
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
    <span>{t('radio.wsTitle')}</span>
    <span class="sub">
      {#if !eventsData?.websocket?.enabled}
        {t('radio.wsDisabled')}
      {:else if eventsData.websocket.connected}
        {t('radio.wsConnected', {
          msgs: eventsData.websocket.messages_received,
          events: eventsData.websocket.events_detected,
        })}
      {:else}
        {t('radio.wsReconnecting', {
          err: eventsData.websocket.last_error || t('radio.wsPending'),
        })}
      {/if}
    </span>
  </h2>

  <div class="filters-row">
    {#each kindOptions as opt (opt.key)}
      <button
        type="button"
        class={['btn btn-secondary btn-pill', { active: kindFilter === opt.key }]}
        onclick={() => (kindFilter = opt.key)}
      >
        {opt.label}
      </button>
    {/each}
  </div>

  <div class="stack">
    {#if filteredEvents.length === 0}
      <div class="sub">{t('radio.noEvents')}</div>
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
