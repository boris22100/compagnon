<script lang="ts">
  import { t, tMetric, tStatus } from '../i18n.svelte';
  import type { AnalyticsReport, HistoryPoint } from '../types';
  import Sparkline from './Sparkline.svelte';

  interface Props {
    analytics: AnalyticsReport | null;
    history: HistoryPoint[];
  }

  let { analytics, history }: Props = $props();

  let scorePoints = $derived(
    (analytics?.series ?? []).map((p) => ({ label: p.created_at, value: p.health_score })),
  );
  let clientPoints = $derived(
    (analytics?.series ?? []).map((p) => ({ label: p.created_at, value: p.clients_count })),
  );
  let retryPoints = $derived(
    (analytics?.series ?? [])
      .filter((p) => p.max_tx_retries_pct !== null)
      .map((p) => ({ label: p.created_at, value: Number((p.max_tx_retries_pct ?? 0).toFixed(1)) })),
  );

  let maxHourlyClients = $derived(
    Math.max(1, ...(analytics?.hourly_profile ?? []).map((h) => h.avg_clients)),
  );
</script>

<section class="card">
  <h2 class="card-title">
    <span>{t('analytics.title')}</span>
    <span class="sub">
      {#if analytics}
        {t('analytics.meta', { samples: analytics.sample_count, days: analytics.window_days })}
        {#if analytics.peak_hour_utc !== null}
          • {t('analytics.peak', { hour: String(analytics.peak_hour_utc).padStart(2, '0') })}
        {/if}
      {/if}
    </span>
  </h2>

  {#if analytics}
    <div class="kpis" style="margin-bottom: 0.9rem;">
      {#each analytics.baselines as b (b.metric)}
        <div class="kpi">
          <div class="kpi-label">
            <span>{tMetric(b.metric, b.label)}</span>
            <span class="badge {b.status}">{tStatus(b.status)}</span>
          </div>
          <div class="kpi-val">{b.latest !== null ? `${b.latest}${b.unit}` : '--'}</div>
          <div class="sub">
            EWMA : {b.ewma !== null ? `${b.ewma}${b.unit}` : '-'}
            {#if b.z_score !== null} • Z={b.z_score}{/if}
          </div>
        </div>
      {/each}
    </div>

    {#if analytics.anomalies.length > 0}
      <div class="stack" style="margin-bottom: 0.9rem;">
        {#each analytics.anomalies as an (an.metric)}
          <div class="item-card {an.severity}">
            <div class="item-head">
              <span>{t('analytics.anomalyTitle', { metric: tMetric(an.metric, an.metric) })}</span>
              <span class="badge anomaly">Z={an.z_score}</span>
            </div>
            <div class="sub" style="margin-top: 0.25rem;">{an.message}</div>
          </div>
        {/each}
      </div>
    {/if}

    <div class="charts-grid">
      <Sparkline title={t('analytics.chartScore')} unit="/100" color="#4ade80" points={scorePoints} minFloor={0} maxCeil={100} />
      <Sparkline title={t('analytics.chartClients')} color="#38bdf8" points={clientPoints} minFloor={0} />
      <Sparkline title={t('analytics.chartRetries')} unit="%" color="#f59e0b" points={retryPoints} minFloor={0} />
    </div>

    {#if analytics.hourly_profile.length > 0}
      <div style="margin-top: 1rem;">
        <div class="sub" style="margin-bottom: 0.45rem;">{t('analytics.hourlyTitle')}</div>
        <div class="hourly-bars">
          {#each analytics.hourly_profile as hb (hb.hour_utc)}
            <div
              class="h-col"
              title={t('analytics.hourlyTooltip', {
                hour: String(hb.hour_utc).padStart(2, '0'),
                clients: hb.avg_clients,
                score: hb.avg_score,
                samples: hb.samples,
              })}
            >
              <div class="h-bar-wrap">
                <div
                  class="h-bar"
                  style="height: {Math.max(10, Math.round((hb.avg_clients / maxHourlyClients) * 100))}%"
                ></div>
              </div>
              <span class="h-lbl">{String(hb.hour_utc).padStart(2, '0')}h</span>
            </div>
          {/each}
        </div>
      </div>
    {/if}
  {/if}
</section>

<div class="grid-2">
  <section class="card">
    <h2 class="card-title"><span>{t('analytics.changesTitle')}</span></h2>
    <div class="stack">
      {#if !analytics || analytics.change_impacts.length === 0}
        <div class="sub">{t('analytics.noChanges')}</div>
      {:else}
        {#each analytics.change_impacts as c (c.id)}
          <div class="item-card {c.verdict}">
            <div class="item-head">
              <span>{c.created_at} UTC — {c.change_summary}</span>
              <span class="badge {c.verdict}">{tStatus(c.verdict)} ({c.samples_after} pts)</span>
            </div>
            <div class="sub" style="margin-top: 0.25rem;">
              {t('analytics.colScore')} : {c.score_before} → {c.score_after ?? '...'}
              {#if c.delta_score !== null} ({c.delta_score >= 0 ? '+' : ''}{c.delta_score}){/if}
              {#if c.delta_retries !== null} • {t('analytics.colRetries')} : {c.delta_retries >= 0 ? '+' : ''}{c.delta_retries}%{/if}
              {#if c.delta_signal !== null} • {t('clients.colSignal')} : {c.delta_signal >= 0 ? '+' : ''}{c.delta_signal} dBm{/if}
            </div>
          </div>
        {/each}
      {/if}
    </div>
  </section>

  <section class="card">
    <h2 class="card-title"><span>{t('analytics.historyTitle')}</span></h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t('analytics.colDate')}</th>
            <th>{t('analytics.colScore')}</th>
            <th>{t('analytics.colAp')}</th>
            <th>{t('analytics.colClients')}</th>
            <th>{t('analytics.colRetries')}</th>
          </tr>
        </thead>
        <tbody>
          {#if history.length === 0}
            <tr><td colspan="5" class="sub">{t('analytics.noHistory')}</td></tr>
          {:else}
            {#each history.slice(0, 14) as h (h.id)}
              <tr>
                <td class="mono">{h.created_at}</td>
                <td><strong>{h.health_score}/100</strong></td>
                <td>{h.aps_count}</td>
                <td>{h.clients_count}</td>
                <td class="mono">{h.max_tx_retries_pct !== null ? `${h.max_tx_retries_pct.toFixed(1)}%` : '-'}</td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
</div>

<style>
  .charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 0.8rem;
  }
  .hourly-bars {
    display: flex;
    align-items: flex-end;
    gap: 0.35rem;
    height: 82px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.6rem 0.65rem 0.35rem;
    overflow-x: auto;
  }
  .h-col {
    flex: 1;
    min-width: 24px;
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.25rem;
  }
  .h-bar-wrap {
    flex: 1;
    width: 100%;
    display: flex;
    align-items: flex-end;
    justify-content: center;
  }
  .h-bar {
    width: 100%;
    max-width: 22px;
    border-radius: 4px 4px 0 0;
    background: linear-gradient(180deg, #38bdf8, #0284c7);
  }
  .h-lbl {
    font-size: 0.68rem;
    color: var(--muted);
  }
</style>
