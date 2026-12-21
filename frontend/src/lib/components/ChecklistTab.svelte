<script lang="ts">
  import { t } from '../i18n.svelte';
  import type { ChecklistEvaluation } from '../types';

  interface Props {
    items: ChecklistEvaluation[];
  }

  let { items }: Props = $props();
  let statusFilter = $state<string>('all');

  let stats = $derived.by(() => {
    const pass = items.filter((i) => i.status === 'pass').length;
    const fail = items.filter((i) => i.status === 'fail').length;
    const manual = items.filter((i) => i.status === 'manual').length;
    const autoTotal = pass + fail;
    const pct = autoTotal > 0 ? Math.round((pass / autoTotal) * 100) : 0;
    return { pass, fail, manual, autoTotal, pct };
  });

  let filterOptions = $derived([
    { key: 'all', label: t('audit.filterAll', { count: items.length }) },
    { key: 'fail', label: t('checklist.filterTodo', { count: stats.fail }) },
    { key: 'pass', label: t('checklist.filterPass', { count: stats.pass }) },
    { key: 'manual', label: t('checklist.filterManual', { count: stats.manual }) },
  ]);

  let filtered = $derived(
    statusFilter === 'all' ? items : items.filter((i) => i.status === statusFilter),
  );
</script>

<section class="card">
  <h2 class="card-title">
    <span>{t('checklist.title')}</span>
    <span class="sub">
      {#if items.length > 0}
        {t('checklist.summary', {
          pass: stats.pass,
          total: stats.autoTotal,
          pct: stats.pct,
          manual: stats.manual,
        })}
      {:else}
        {t('checklist.none')}
      {/if}
    </span>
  </h2>

  {#if items.length === 0}
    <div class="sub">{t('checklist.emptyHint')}</div>
  {:else}
    <div class="bar-track" style="height: 10px; margin-bottom: 0.9rem;">
      <div class="bar-fill" style="width: {stats.pct}%"></div>
    </div>

    <div class="filters-row">
      {#each filterOptions as opt (opt.key)}
        <button
          type="button"
          class={['btn btn-secondary btn-pill', { active: statusFilter === opt.key }]}
          onclick={() => (statusFilter = opt.key)}
        >
          {opt.label}
        </button>
      {/each}
    </div>

    <div class="stack">
      {#each filtered as c (c.id)}
        <div class="item-card {c.status}">
          <div class="item-head">
            <span>{c.title}</span>
            <span class="badge {c.status}">
              {c.status === 'pass' ? 'OK' : c.status === 'fail' ? t('checklist.badgeTodo') : t('checklist.badgeManual')}
            </span>
          </div>
          <div class="sub" style="margin-top: 0.25rem;">
            <strong>{t('checklist.expected')}</strong> {c.expected} — <strong>{t('checklist.observed')}</strong> {c.evidence}
          </div>
          <div class="unifi-path">UniFi : {c.unifi_path}</div>
        </div>
      {/each}
    </div>
  {/if}
</section>
