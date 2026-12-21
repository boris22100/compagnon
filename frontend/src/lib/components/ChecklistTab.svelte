<script lang="ts">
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
    { key: 'all', label: `Tous (${items.length})` },
    { key: 'fail', label: `À faire (${stats.fail})` },
    { key: 'pass', label: `OK (${stats.pass})` },
    { key: 'manual', label: `Manuel (${stats.manual})` },
  ]);

  let filtered = $derived(
    statusFilter === 'all' ? items : items.filter((i) => i.status === statusFilter),
  );
</script>

<section class="card">
  <h2 class="card-title">
    <span>Checklist d'installation & conformité</span>
    <span class="sub">
      {#if items.length > 0}
        {stats.pass}/{stats.autoTotal} contrôles auto validés ({stats.pct}%) • {stats.manual} manuel(s)
      {:else}
        Aucun plan cible enregistré
      {/if}
    </span>
  </h2>

  {#if items.length === 0}
    <div class="sub">
      Configure et enregistre ton plan cible dans l'onglet <strong>Entonnoir v2</strong> pour activer la vérification automatique.
    </div>
  {:else}
    <div class="bar-track" style="height: 10px; margin-bottom: 0.9rem;">
      <div class="bar-fill" style="width: {stats.pct}%"></div>
    </div>

    <div class="filters-row">
      {#each filterOptions as opt (opt.key)}
        <button
          type="button"
          class="btn btn-secondary btn-pill"
          class:active={statusFilter === opt.key}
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
              {c.status === 'pass' ? 'OK' : c.status === 'fail' ? 'À faire' : 'Manuel'}
            </span>
          </div>
          <div class="sub" style="margin-top: 0.25rem;">
            <strong>Attendu :</strong> {c.expected} — <strong>Constaté :</strong> {c.evidence}
          </div>
          <div class="unifi-path">UniFi : {c.unifi_path}</div>
        </div>
      {/each}
    </div>
  {/if}
</section>
